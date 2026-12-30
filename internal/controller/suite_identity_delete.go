/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The reasons of an entry of status.identityResiduals of a SuitePlatform.
const (
	residualForbidden      = "Forbidden"
	residualCannotVerify   = "CannotVerify"
	residualUnreachable    = "Unreachable"
	residualRecordMismatch = "RecordMismatch"
	// residualEndpointChanged is a realm that a live Suite still uses on the Keycloak of the new key of its platform, while its record
	// named another key: the same Keycloak under another URL, or another Keycloak that still holds its clients.
	residualEndpointChanged = "EndpointChanged"
	residualNotManaged      = "RealmsNotManaged"
	residualNotEnrolled     = "NotEnrolled"
)

// maxIdentityResiduals is the MaxItems of status.identityResiduals.
const maxIdentityResiduals = 32

// maxResidualsDropped is the Maximum of status.identityResidualsDropped.
const maxResidualsDropped = 1000000000

// maxRealmNameLength is the MaxLength of a recorded realm name, and of spec.identity.realm.
const maxRealmNameLength = 255

// identityCleanupBound is how long a Suite whose namespace is being deleted waits for Keycloak to clean up its identity: then it is
// released, and what it leaves is recorded on its platform (user decision E). Its namespace keeps nothing, and a Keycloak that does
// not come back would hold the namespace for ever. A variable for the specs only.
var identityCleanupBound = 30 * time.Minute

// residual is an entry to write in status.identityResiduals: a realm, and why the clients of the Suite are left there.
type residual struct {
	realm, reason string
}

// cleanUpIdentity cleans up, when a Suite is deleted, what the operator made for it in Keycloak, from its record (M1): with
// deletionPolicy Delete it deletes the realms that it recorded, and revokes the clients of the Suite in a realm that it only derived
// from the spec; with Retain it revokes the clients of the Suite in every realm of the record and keeps the realms and their users
// (user decision B). A Suite with no record gets the realm of its spec, revoke only (C1): that look holds no realm, but the identity
// sync client of Messages holds the Suite while no Admin API client can be made or its revoke fails, until the bound (M2 of round 4
// of decision I): no released operator writes a record, so a Suite with none may still have that client (identity.md).
//
// What Keycloak answers decides (M7): a realm or a client that is gone is done; a refusal (403), or a realm that cannot be read with
// its owner, is a Warning and an entry of status.identityResiduals of the platform, and the Suite is released; any other error is
// retried, through the finalizer (user decision D). goingSince is when the namespace began to go away, or nil: such a Suite waits
// identityCleanupBound from the later of that time and its own deletion, then is released with an entry too (user decision E). A
// platform that is gone releases the Suite.
func (r *SuiteReconciler) cleanUpIdentity(ctx context.Context, s *lasuitev1alpha1.Suite, goingSince *time.Time) error {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp); err != nil {
		return client.IgnoreNotFound(err)
	}
	return r.cleanUpIdentityOf(ctx, s, sp, goingSince)
}

// cleanUpIdentityOf is cleanUpIdentity on sp, the SuitePlatform that the caller read and checked (A1' of lsn-main's round-3 verdict):
// the delete of a Suite reads its platform once.
func (r *SuiteReconciler) cleanUpIdentityOf(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	goingSince *time.Time) error {
	// The record is read live: a cache that has not seen the write of persistRecord yet would miss verified, and a realm shown as
	// the Suite's would be a look again (S2 of lsn-main's review of 11fc4df1).
	live, err := r.liveSuite(ctx, s)
	if live == nil { // gone, made again, or not read (err)
		return err
	}
	rec, fallback := deletionRecord(live, sp)
	work := identityWork(s, rec)
	if nothingToCleanUp(s, rec, work) {
		return nil
	}
	realms := make([]string, 0, len(work))
	look := realmLook{fromSpec: map[string]bool{}, verified: map[string]bool{}}
	for _, x := range work {
		realms = append(realms, x.Name)
		// Every entry FromSpec is a look, whatever its Verified or Kept bits (M1 of round 4, design (a)): only a live read of this
		// pass that shows it as the Suite's (followShown) holds it.
		look.fromSpec[x.Name] = x.FromSpec
	}
	switch {
	case !recordsThisKeycloak(rec, sp):
		return r.leaveOrLook(ctx, s, sp, look, realms, residualRecordMismatch, "they were recorded on another Keycloak than the one "+
			"of the platform now")
	case !identity.RealmsManaged(sp):
		return r.leaveOrLook(ctx, s, sp, look, realms, residualNotManaged, "the platform no longer manages the realms")
	}
	bounded := cleanupBounded(s, goingSince)
	// left are the entries of this pass so far: a wait past the bound writes them with its own (one entry per realm).
	var left []residual
	// wait holds the Suite for the realms of open that are recorded, or verified as the Suite's; the others are a look.
	waitAs := func(reason string, open []string, why string, err error) error {
		return r.cleanupWait(ctx, s, sp, look, bounded, reason, open, why, err, left...)
	}
	wait := func(open []string, why string, err error) error { return waitAs(residualUnreachable, open, why, err) }
	admin, why, err := r.realmAdmin(ctx, s, sp)
	if err != nil || why != "" {
		class := adminWaitClass(why, err)
		return r.waitForAdmin(ctx, s, sp, rec, bounded, class, err, func() error {
			if why == "" {
				why = keycloakUnreachable
			} else {
				r.warn(s, "IdentityCleanupWaiting", "the clients of this Suite are not revoked yet: %s", why)
			}
			return wait(realms, why, err)
		})
	}
	left, hold := r.revokeSyncAtDeletion(ctx, admin, s, rec, bounded)
	var guessedLeft []string
	defer r.tellGuessedLeft(ctx, s, &guessedLeft)
	for i, x := range work {
		open := realms[i:]
		outcome, shown, err := r.cleanRealm(ctx, admin, s, sp, rec, x)
		if shown {
			if err := r.followShown(ctx, s, rec, look, x, fallback); err != nil {
				return err
			}
		}
		guess := len(look.held([]string{x.Name})) == 0
		outcome = notTheSuites(outcome, guess)
		switch {
		case err != nil && guess:
			// A look never holds the Suite, nor keeps the realms after it from being asked (S6 of the R11 re-check).
			r.notChecked(ctx, s, []string{x.Name}, "Keycloak gave no verdict on it")
		case err != nil:
			return wait(open, "Keycloak did not clean up realm "+x.Name, err)
		case outcome == cleanupKeptLeft, outcome == cleanupGuessFailed:
			if err := r.guessedAtDeletion(s, outcome, bounded, x.Name, &guessedLeft); err != nil {
				return err
			}
		case outcome == cleanupNotBegun:
			if stop, err := r.notBegunAtDeletion(ctx, s, x.Name, guess, bounded, sp, open, waitAs); stop {
				return err
			}
		case guess && (outcome == cleanupRefused || outcome == cleanupUnverified || outcome == cleanupUnseen):
			r.notChecked(ctx, s, []string{x.Name}, "Keycloak refused it, or does not show its owner")
		default:
			if reason := r.outcomeReason(s, x.Name, outcome); reason != "" {
				left = append(left, residual{x.Name, reason})
			}
		}
	}
	switch {
	case hold != nil:
		// The identity sync client of Messages holds the Suite once the cleanup of this pass is over (S4 of round 4): the realms are
		// cleaned up meanwhile, and the entries wait for the release.
		return hold
	case len(left) == 0:
		return nil
	}
	return r.leaveResiduals(ctx, s, sp, left, "Keycloak refused to clean them up, or the operator cannot read them with "+
		"their owner")
}

// keycloakUnreachable is the class of a deletion with no Admin API client for an error of the login or of the transport.
const keycloakUnreachable = "Keycloak cannot be reached"

// keycloakFailedClass is the class of a held pass whose Admin API client works and whose call failed: a 5xx, a transport error, no
// answer, or an answer that the operator cannot use (R2-N1 of round 5). A fixed text: never the error.
const keycloakFailedClass = "Keycloak did not answer, failed, or gave an answer that the operator cannot use"

// syncWaitText is the Warning IdentityCleanupWaiting of every pass that the identity sync client of Messages holds: the realms where it
// may be, through cappedNames, and a fixed class (S4 of round 4, R2-N1 of round 5).
const syncWaitText = "the deletion of this Suite waits: the identity sync client of Messages may be left in the realms %s, and " +
	"%s; once its namespace goes away, past the bound, it is released (identity.md)"

// adminWaitClass is the fixed reason why a deletion has no Admin API client, for the Warning of the identity sync client of Messages:
// it names no value of Keycloak, of the tenant or of an error.
func adminWaitClass(why string, err error) string {
	switch {
	case errors.Is(err, errHoldHTTPS):
		return "the HTTPS check holds"
	case err != nil:
		return keycloakUnreachable
	case why != "":
		return "the operator client is not bootstrapped"
	}
	return keycloakUnreachable
}

// waitForAdmin is a deletion that has no Admin API client (Keycloak cannot be reached, no Secret of the client of the operator, the
// hold of HTTPS, or another reason why, of the fixed class): while the flag of the identity sync client of Messages is unset, the
// realms where it may be hold the Suite until the bound, looks included (M2 of round 4: before, a Suite with looks only, or no realm
// left, was released with that client live), with a fixed Warning on every pass that holds (never a silent stall); past the bound,
// the split of syncSplit, then the cleanup wait of the other realms (look).
func (r *SuiteReconciler) waitForAdmin(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	rec *lasuitev1alpha1.IdentityRecord, bounded bool, class string, err error, look func() error) error {
	// The flag counts only on a record of this Keycloak (R2-R5-1 of round 5): cleanUpIdentityOf gives no other one here, and a
	// later change of its order must not make a flag of another Keycloak release the Suite.
	if rec.IdentitySyncRevoked && recordsThisKeycloak(rec, sp) {
		return look()
	}
	if !bounded {
		r.warn(s, "IdentityCleanupWaiting", syncWaitText, cappedNames(syncRealms(s, rec)), class)
		if err != nil {
			return err
		}
		return errors.New("the identity sync client of Messages is not revoked yet: " + class)
	}
	if entries := r.syncSplit(ctx, s, rec, syncRealms(s, rec), residualUnreachable); len(entries) > 0 {
		if err := r.leaveResiduals(ctx, s, sp, entries, "the namespace is being deleted and "+class); err != nil {
			return err
		}
	}
	return look()
}

// syncSplit is the release of the realms where the identity sync client of Messages of a deleted Suite may be left (item 1b and S4
// of round 4): an entry of reason for a recorded realm (an entry of rec without FromSpec), and the Warning, with a line in the log,
// for any other realm.
func (r *SuiteReconciler) syncSplit(ctx context.Context, s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord,
	realms []string, reason string) []residual {
	recorded := slices.DeleteFunc(slices.Clone(realms), func(n string) bool {
		i := slices.IndexFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == n })
		return i < 0 || rec.Realms[i].FromSpec
	})
	if other := slices.DeleteFunc(slices.Clone(realms), func(n string) bool { return slices.Contains(recorded, n) }); len(other) > 0 {
		// Every name, not cappedNames: after the release, this line is the only trace of these realms (A3 of round 6). It is bounded:
		// the realm of the spec, the default realm and the realms of the record, each name within its bound.
		logf.FromContext(ctx).Info("the identity sync client of Messages of a deleted Suite may be left in realms that its record "+
			"does not name: the Suite is released with a Warning, and no entry", "realms", other)
		r.warn(s, "IdentitySyncNotRevoked", syncNotRevokedText, cappedNames(other))
	}
	return allBecause(recorded, reason)
}

// syncNotRevokedText is the Warning IdentitySyncNotRevoked: that client is a credential that an operator issued, which the operator
// deletes in every realm that the Suite names on this Keycloak, whoever owns the realm (ruling A of round 2); it tells no act in the
// realm of another team (S2 of round 4).
const syncNotRevokedText = "the identity sync client of Messages of this deleted Suite may be left in the realms %s, which its " +
	"record does not name: the operator could not delete it there; that credential is the operator's, see identity.md, The " +
	"identity sync client of Messages"

// revokeSyncAtDeletion revokes, when the record does not say that it is gone, the identity sync client of Messages of a deleted Suite
// in every realm where it may be (syncRealms), without a read of the realm (ruling A of round 2; R3-1 of round 3: before, only the
// left path revoked it). The verdicts are the classes of the cleanup (S4 of round 4, which replaces S1):
//   - failed (5xx, a transport error, no answer): hold gives the error that holds the Suite once the cleanup of this pass is over
//     (user decision D); past the bound, an entry (Unreachable) for a recorded realm, the Warning for any other;
//   - refused (403): an entry (Forbidden) for a recorded realm, the Warning for any other, and no hold (M7);
//   - unsure (404 that the operator cannot confirm): as cleanupUnseen, an entry (Forbidden) with IdentityRealmNotConfirmed for a
//     recorded realm, the Warning for any other, and no hold.
//
// A recorded realm is an entry of rec without FromSpec, rec being the record on this Keycloak: no realm is read here, by ruling A.
func (r *SuiteReconciler) revokeSyncAtDeletion(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	rec *lasuitev1alpha1.IdentityRecord, bounded bool) (left []residual, hold error) {
	if rec.IdentitySyncRevoked {
		return nil, nil
	}
	out := r.revokeSyncInRealms(ctx, admin, s, syncRealms(s, rec))
	left = r.syncSplit(ctx, s, rec, out.refused, residualForbidden)
	for _, x := range r.syncSplit(ctx, s, rec, out.unsure, residualForbidden) {
		r.warn(s, "IdentityRealmNotConfirmed", realmNotConfirmedText, x.realm)
		left = append(left, x)
	}
	switch {
	case len(out.failed) == 0:
	case !bounded:
		// The same fixed Warning as a pass with no Admin API client (R2-N1 of round 5): every held pass names the realms and a class.
		r.warn(s, "IdentityCleanupWaiting", syncWaitText, cappedNames(out.failed), keycloakFailedClass+" there")
		hold = errors.New("the identity sync client of Messages is not revoked yet")
	default:
		left = append(left, r.syncSplit(ctx, s, rec, out.failed, residualUnreachable)...)
	}
	return left, hold
}

// realmNotConfirmedText is the Warning IdentityRealmNotConfirmed of a recorded realm that answered 404 to a client that sees no realm.
const realmNotConfirmedText = "realm %s answered 404 and the list of the realms was refused (the client of the operator sees no " +
	"realm): the realm is probably gone; check it, then remove its entry of status.identityResiduals; with Delete, its users remain " +
	"if it still exists (identity.md)"

// tellGuessedLeft says, once per pass, that a deleted Suite left clients in guesses (ruling B of round 2): a fixed Warning and one
// Info log, and no entry (R3-3 of round 3).
func (r *SuiteReconciler) tellGuessedLeft(ctx context.Context, s *lasuitev1alpha1.Suite, realms *[]string) {
	if len(*realms) == 0 {
		return
	}
	logf.FromContext(ctx).Info("clients tagged with the deleted Suite are left in realms that carry no Suite UID: the operator "+
		"writes nothing there", "realms", cappedNames(*realms))
	r.warn(s, "IdentityLeftUntouched", "%s", guessedLeftText(*realms))
}

// followShown follows, as a recorded realm, a realm of the spec that Keycloak showed tagged with the Suite at deletion. It is
// written at once, before any return of this pass that holds the Suite (a refused write of the platform entries included): the next
// pass may not read the realm (C2 of lsn-security's R11 re-check). A write that fails holds the Suite: the status is the only place
// that keeps it.
func (r *SuiteReconciler) followShown(ctx context.Context, s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord,
	look realmLook, x lasuitev1alpha1.RecordedRealm, fallback bool) error {
	if !x.FromSpec || look.verified[x.Name] {
		return nil
	}
	look.verified[x.Name] = true
	if markVerified(rec, x.Name) {
		if err := r.persistRecord(ctx, s, rec, x.Name, fallback); err != nil {
			return fmt.Errorf("record that realm %s is the Suite's: %w", x.Name, err)
		}
	}
	return nil
}

// guessedAtDeletion is what a guess with clients left, or with no verdict, does to the deletion: no entry, since a team controls
// this case (R3-3 of round 3), and the Warning of tellGuessedLeft; no verdict holds the Suite until the bound, with a fixed Warning
// (N2 of round 4).
func (r *SuiteReconciler) guessedAtDeletion(s *lasuitev1alpha1.Suite, outcome cleanupOutcome, bounded bool, realm string,
	left *[]string) error {
	if outcome == cleanupGuessFailed && !bounded {
		r.warn(s, "IdentityCleanupWaiting", "the deletion of this Suite waits: Keycloak gave no verdict on realm %s, which only its "+
			"spec names (%s); the operator writes nothing there, and once its namespace goes away, past the bound, it is released "+
			"with a Warning (identity.md)", realm, keycloakFailedClass)
		return errors.New("Keycloak gave no verdict on realm " + realm + ", which only the spec of the Suite names")
	}
	*left = append(*left, realm)
	return nil
}

// notTheSuites maps cleanupNotTheSuites: not the Suite's, with no client of the Suite left to report, a look is done and a followed
// realm cannot be verified. Any other outcome is as it is.
func notTheSuites(outcome cleanupOutcome, look bool) cleanupOutcome {
	switch {
	case outcome != cleanupNotTheSuites:
		return outcome
	case look:
		return cleanupDone
	}
	return cleanupUnverified
}

// errNotBegunLook holds the deletion of a Suite for a look whose platform has not begun the marking (notBegunAtDeletion).
var errNotBegunLook = errors.New("the platform has not begun to mark the realms of its Suites")

// notBegunAtDeletion is what a realm of a deleted Suite whose platform has not begun the marking does: never deleted nor taken as
// the Suite's on a guess, it holds the Suite, and a namespace that goes away releases it with an entry that says why (lsn-security's
// condition 3 on decision I). A look holds it too: released at once, the clients of a Suite before v0.12 would stay (M5 of round 1);
// past the bound a look gives no entry but the Warning and a line in the log, and the cleanup goes on (M1 of round 4: R3-3 holds
// here too). stop ends the pass with err.
func (r *SuiteReconciler) notBegunAtDeletion(ctx context.Context, s *lasuitev1alpha1.Suite, realm string, guess, bounded bool,
	sp *lasuitev1alpha1.SuitePlatform, open []string, waitAs func(reason string, open []string, why string, err error) error) (stop bool,
	err error) {
	why := "SuitePlatform " + sp.Name + " has not written when it began to mark the realms of its Suites"
	switch {
	case guess && bounded:
		logf.FromContext(ctx).Info("a deleted Suite is released past the bound while its platform has not begun the marking: the "+
			"realm that only its spec names is left as it is, with no entry", "realm", realm)
		r.warn(s, "IdentityLeftUntouched", "realm %s, which only the spec of this deleted Suite names, carries no Suite UID and its "+
			"platform has not begun to mark the realms: the operator wrote nothing there; ask the owner of the realm (identity.md)", realm)
		return false, nil
	case guess:
		// A7 of round 2: a fixed text says why the deletion waits.
		r.warn(s, "IdentityCleanupWaiting", "the deletion of this Suite waits for SuitePlatform %s to begin marking the realms of "+
			"its Suites (realm %s carries no Suite UID); once its namespace goes away, past the bound, it is released with a Warning "+
			"(identity.md)", sp.Name, realm)
		return true, errNotBegunLook
	}
	return true, waitAs(residualMarkingNotBegun, open, why, nil)
}

// cleanupWait holds a deleted Suite for the realms of open that are recorded, or verified as the Suite's; the others are a look. A
// Suite whose namespace goes away past the bound (bounded) is released with entries of reason, and the entries done of the pass so far.
func (r *SuiteReconciler) cleanupWait(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	look realmLook, bounded bool, reason string, open []string, why string, err error, done ...residual) error {
	switch {
	case bounded:
		return r.leaveOrLook(ctx, s, sp, look, open, reason, "the namespace is being deleted and "+why, done...)
	case len(look.held(open)) == 0:
		r.notChecked(ctx, s, open, why)
		if len(done) > 0 {
			return r.leaveResiduals(ctx, s, sp, done, why)
		}
		return nil
	case err == nil:
		return errors.New(why)
	}
	return err
}

// cleanRealm cleans up one realm of a deleted Suite: it deletes a realm that the Suite recorded, with Delete, and revokes the
// clients of the Suite otherwise. shown says that Keycloak showed the realm tagged with the Suite exactly.
func (r *SuiteReconciler) cleanRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord, x lasuitev1alpha1.RecordedRealm) (outcome cleanupOutcome,
	shown bool, err error) {
	if s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete && !x.FromSpec {
		outcome, err = r.deleteRecordedRealm(ctx, admin, s, sp, rec, x.Name)
		return outcome, false, err
	}
	return r.revokeAtDeletion(ctx, admin, s, sp, rec, x.Name)
}

// outcomeReason is the reason of the entry that an outcome of the cleanup of a followed realm gives, or "" for none.
func (r *SuiteReconciler) outcomeReason(s *lasuitev1alpha1.Suite, realm string, outcome cleanupOutcome) string {
	switch {
	case outcome == cleanupRefused:
		return residualForbidden
	case outcome == cleanupUnverified:
		return residualCannotVerify
	case outcome == cleanupUnseen:
		r.warn(s, "IdentityRealmNotConfirmed", realmNotConfirmedText, realm)
		return residualForbidden
	case outcome == cleanupKept:
		// Nothing is left for the cluster admin to revoke: the clients of the Suite are revoked, and the realm stays for the
		// Suites of its own namespace. No entry: a team controls this case, and its entries would push out of the bounded list
		// the ones of other teams that the admin must act on (C1 of lsn-security's R11 re-check). The event RealmKept says it.
	case outcome == cleanupOwnedNoRecord && s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete:
		r.warn(s, "RealmKeptNoRecord", "realm %s is tagged with this Suite and is not deleted: the Suite has no record of it, "+
			"and the operator deletes only a realm that it recorded; its clients are revoked; delete it by hand if it is the "+
			"Suite's (identity.md)", realm)
	}
	return ""
}

// markVerified sets Verified on the realm name of rec, and tells whether it did.
func markVerified(rec *lasuitev1alpha1.IdentityRecord, name string) bool {
	for i := range rec.Realms {
		if rec.Realms[i].Name == name {
			rec.Realms[i].Verified = true
			return true
		}
	}
	return false
}

// persistRecord writes the record of a Suite that is being deleted as soon as the cleanup learns that a realm is the Suite's: a
// realm that Keycloak showed tagged with the Suite stays followed when a later pass cannot read it (C2 of lsn-security's R11
// re-check). A merge patch with an optimistic lock on the Suite read again, retried on a conflict. The record written is the one
// read again, with Verified set on realm: an edit of the record by the cluster admin between the passes stays. Only a record that
// the cleanup derived from the spec (derived: fallbackRecord) is written when none is stored; a stored record that was emptied or
// removed since the pass read it is never written back: the pass reads again (S4 of the reviews of f684f820).
func (r *SuiteReconciler) persistRecord(ctx context.Context, s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord,
	realm string, derived bool) error {
	var written *lasuitev1alpha1.IdentityRecord
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &lasuitev1alpha1.Suite{}
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(s), fresh); err != nil {
			return err
		}
		if fresh.UID != s.UID {
			return errors.New("the Suite was made again while its cleanup ran")
		}
		base := fresh.DeepCopy()
		var next *lasuitev1alpha1.IdentityRecord
		switch stored := fresh.Status.ManagedIdentity; {
		case stored != nil && len(stored.Realms) > 0:
			next = stored.DeepCopy()
			if !markVerified(next, realm) {
				written = next // the cluster admin took that realm out of the record: it is not written back
				return nil
			}
		case derived:
			next = rec.DeepCopy()
			// The flag counts only from a stored record of the same Keycloak as the derived one (R2-R5-1 of round 5): a flag-only
			// record of a former platform or endpoint measured another Keycloak, never this one.
			if stored != nil && sameKeycloak(stored, next) {
				next.IdentitySyncRevoked = next.IdentitySyncRevoked || stored.IdentitySyncRevoked
			}
		default:
			return errors.New("the record of the Suite was emptied since this pass read it: the next pass reads it again")
		}
		written = next
		fresh.Status.ManagedIdentity = next.DeepCopy()
		if err := r.Status().Patch(ctx, fresh, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}),
			strictFields); err != nil {
			return crdsTooOld(err, "status.managedIdentity of Suite "+identity.Owner(s))
		}
		s.ResourceVersion = fresh.ResourceVersion
		return nil
	})
	if err != nil {
		return client.IgnoreNotFound(err)
	}
	s.Status.ManagedIdentity = written.DeepCopy()
	return nil
}

// persistRecordLive writes the record of a live Suite now, before the realm that it names is made, on the version of the Suite
// that the pass read: the record came from it, so a newer stored Suite is a conflict that requeues the pass, never a record of a
// stale pass over a newer one (S-j of lsn-security's review of 72625407). A Suite that is gone stops the pass: no realm is made for
// it (S-k).
func (r *SuiteReconciler) persistRecordLive(ctx context.Context, s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord) error {
	stored := &lasuitev1alpha1.Suite{}
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(s), stored); err != nil {
		return err
	}
	if stored.ResourceVersion != s.ResourceVersion {
		return apierrors.NewConflict(lasuitev1alpha1.GroupVersion.WithResource("suites").GroupResource(), s.Name,
			errors.New("the Suite changed since this pass read it"))
	}
	base := stored.DeepCopy()
	stored.Status.ManagedIdentity = rec.DeepCopy()
	if err := r.Status().Patch(ctx, stored, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}),
		strictFields); err != nil {
		return crdsTooOld(err, "status.managedIdentity of Suite "+identity.Owner(s))
	}
	s.ResourceVersion = stored.ResourceVersion
	s.Status.ManagedIdentity = rec.DeepCopy()
	return nil
}

// strictFields makes the API server refuse a write that names a field that its CRDs do not know, rather than prune it without a
// word: the CRDs of v0.11 have no record and no residuals, and the write that holds the Suite must never vanish (MUST-3 of
// lsn-security's review of 72625407: the copy that a write returns is decoded over the one that was sent, so reading it back proves
// nothing).
var strictFields = client.FieldValidation("Strict")

// crdsTooOld names the CRD problem when the API server refuses a strict write as a bad request.
//
// The API server refuses such a write as a bad request (an update) or as invalid (a merge patch, 422), with the whole object in
// its message: the error keeps the names of the unknown fields only, never that message (F3 of lsn-security's review of
// d8d13f21).
func crdsTooOld(err error, what string) error {
	if err == nil {
		return nil
	}
	// The field that the API server names is in plain quotes; an object that it quotes in its message has every quote of a
	// tenant text escaped, so that text never matches (n7 of lsn-main's review of f684f820).
	if strict := (apierrors.IsBadRequest(err) || apierrors.IsInvalid(err)) &&
		strings.Contains(err.Error(), `strict decoding error: unknown field "`); !strict {
		return err
	}
	var fields []string
	for _, m := range unknownField.FindAllStringSubmatch(err.Error(), maxUnknownFields) {
		fields = append(fields, m[1])
	}
	slices.Sort(fields)
	fields = slices.Compact(fields)
	if len(fields) == 0 {
		return errCRDsTooOld(what) // no text of the API server, which quotes the object (S8 of lsn-main's review)
	}
	return fmt.Errorf("%w (unknown fields %s)", errCRDsTooOld(what), strings.Join(fields, ", "))
}

// unknownField is a field that a strict decoding error names; maxUnknownFields bounds how many the error keeps.
var unknownField = regexp.MustCompile(`unknown field "([A-Za-z0-9_.\[\]-]{1,128})"`)

const maxUnknownFields = 8

// ErrCRDsTooOld is matched by the error of a strict write that the CRDs of the API server refuse.
var ErrCRDsTooOld = errors.New("the CustomResourceDefinitions are older than the operator")

// realmLook tells the realms of a deleted Suite that are followed from the ones that are only a look (C2 of lsn-security's R11
// re-check): a realm that only the spec names (FromSpec: the left path saves that guess, and fallbackRecord makes it) is a look,
// whatever its stored Verified or Kept bits, unless a live read of this pass showed it tagged with this Suite exactly (followShown;
// M1 of round 4, design (a)). The team chose its name, so a look that fails or is refused is a Warning, never an entry of the
// platform, and never holds the Suite, but for the identity sync client of Messages (waitForAdmin).
type realmLook struct {
	fromSpec, verified map[string]bool
}

// held are the realms of names that are recorded, or verified as the Suite's.
func (l realmLook) held(names []string) []string {
	var out []string
	for _, name := range names {
		if !l.fromSpec[name] || l.verified[name] {
			out = append(out, name)
		}
	}
	return out
}

// leaveOrLook releases the Suite with the entries reason for the realms of names that are followed, after the entries done of the
// pass so far, and a Warning for the others.
func (r *SuiteReconciler) leaveOrLook(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, look realmLook,
	names []string, reason, why string, done ...residual) error {
	held := look.held(names)
	r.notCheckedFor(ctx, s, slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(held, n) }), why,
		reason)
	entries := append(slices.Clone(done), allBecause(held, reason)...)
	if len(entries) == 0 {
		return nil
	}
	return r.leaveResiduals(ctx, s, sp, entries, why)
}

// notChecked is the Warning for the realms that only the spec of a deleted Suite names and that the operator could not look at.
func (r *SuiteReconciler) notChecked(ctx context.Context, s *lasuitev1alpha1.Suite, names []string, why string) {
	r.notCheckedFor(ctx, s, names, why, "")
}

// residualElsewhere is what the Warnings of a deleted Suite say of realms recorded on another Keycloak: a residual for the owner of
// that Keycloak, never a step through a former URL (the user's decision of 2026-12-26; SH2 of lsn-security's addendum 1 on 7fb78708).
const residualElsewhere = "their clients there are a residual for the owner of that Keycloak, nothing through a former URL " +
	"(identity.md, Cleaning up by hand)"

// notCheckedFor is notChecked for the realms of a residual of reason: on another Keycloak (RecordMismatch) it names the residual,
// never a revoke by hand.
func (r *SuiteReconciler) notCheckedFor(ctx context.Context, s *lasuitev1alpha1.Suite, names []string, why, reason string) {
	if len(names) == 0 {
		return
	}
	logf.FromContext(ctx).Info("a realm that only the spec of a deleted Suite names is not looked at", "realms", names, "why", why)
	// The realm may be another team's: no act there, but to ask its owner (S2 of round 4).
	act := "ask the owner of each realm about the clients of this Suite there, if any (identity.md)"
	if reason == residualRecordMismatch {
		act = residualElsewhere
	}
	r.warn(s, "IdentityNotChecked", "the operator could not look at the realms %s that only the spec of this Suite names (%s): %s",
		cappedNames(names), why, act)
}

// cleanupBounded tells whether a Suite whose namespace goes away stops waiting for Keycloak: the bound counts from the later of the
// deletion of the Suite and the one of its namespace, so that a Suite deleted long before its namespace still gets the whole wait.
func cleanupBounded(s *lasuitev1alpha1.Suite, goingSince *time.Time) bool {
	if goingSince == nil {
		return false
	}
	since := *goingSince
	if s.DeletionTimestamp != nil && s.DeletionTimestamp.After(since) {
		since = s.DeletionTimestamp.Time
	}
	return time.Since(since) > identityCleanupBound
}

// fallbackRecord is the record of a Suite that has none, on a platform that manages the realms: the realm that its spec names, from
// the spec only (never deleted), and the identity sync flag that a record with no realm may hold. Nil when there is nothing to
// look at, or when the name could not be recorded.
func fallbackRecord(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.IdentityRecord {
	name := identity.RealmName(s)
	if !identity.RealmsManaged(sp) || len(name) > maxRealmNameLength || name == keycloak.MasterRealm {
		return nil // master is Keycloak's own: never a realm of a Suite (M2 of lsn-main's review of a979a23f)
	}
	rec := syncOnlyRecord(s, sp)
	rec.Realms = []lasuitev1alpha1.RecordedRealm{{Name: name, FromSpec: true}}
	return rec
}

// sameKeycloak tells whether two records name the same Keycloak: the same platform UID and the same endpoint, the test of
// recordsThisKeycloak (identity.RecordOn) between two records.
func sameKeycloak(a, b *lasuitev1alpha1.IdentityRecord) bool {
	return a.PlatformUID == b.PlatformUID && a.Endpoint == b.Endpoint
}

// deletionRecord is the record that the deletion of live works on, and whether it is derived from the spec (fallback): the record
// as read live (written back only by persistRecord), or, when it names no realm, fallbackRecord (live: the flag of the identity
// sync client too, S7 of lsn-security's review of f684f820). A realm of the spec that is master or over its bound gives no realm to
// look at, but the identity sync client of Messages may be in the default realm of the Suite (R5-1 of round 5): a record with no
// realm keeps the hold of M2 on it. A platform that does not manage the realms stays a release with nothing said (the v0.12 item of
// the D4 finding).
func deletionRecord(live *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) (*lasuitev1alpha1.IdentityRecord, bool) {
	rec := live.Status.ManagedIdentity.DeepCopy()
	if rec != nil && len(rec.Realms) > 0 {
		return rec, false
	}
	rec = fallbackRecord(live, sp)
	if rec == nil && identity.RealmsManaged(sp) {
		rec = syncOnlyRecord(live, sp)
	}
	return rec, true
}

// nothingToCleanUp tells that a deletion has nothing left to clean up: no realm to work on, and the identity sync client of
// Messages is gone everywhere (R3-1 of round 3: a record whose realms are all revoked may still hold that client), or can be in no
// realm.
func nothingToCleanUp(s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord, work []lasuitev1alpha1.RecordedRealm) bool {
	return len(work) == 0 && (rec == nil || rec.IdentitySyncRevoked || len(syncRealms(s, rec)) == 0)
}

// syncOnlyRecord is a record with no realm on the Keycloak of sp, with the flag of the identity sync client of Messages that the
// record of s on that Keycloak holds, if any.
func syncOnlyRecord(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.IdentityRecord {
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp)}
	if old := s.Status.ManagedIdentity; old != nil && recordsThisKeycloak(old, sp) {
		rec.IdentitySyncRevoked = old.IdentitySyncRevoked
	}
	return rec
}

func allBecause(realms []string, reason string) []residual {
	out := make([]residual, 0, len(realms))
	for _, realm := range realms {
		out = append(out, residual{realm, reason})
	}
	return out
}

func residualRealms(rs []residual) []string {
	out := make([]string, 0, len(rs))
	for _, x := range rs {
		out = append(out, x.realm)
	}
	return out
}

// identityWork are the realms of a record that a deleted Suite has something to clean up in: every realm, with Delete, but the
// ones whose clients are revoked and none kept when the realm is only derived from the spec; with Retain, the realms whose clients
// are not all revoked, or that keep clients.
func identityWork(s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord) []lasuitev1alpha1.RecordedRealm {
	if rec == nil {
		return nil
	}
	var out []lasuitev1alpha1.RecordedRealm
	for _, x := range rec.Realms {
		deletes := s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete && !x.FromSpec
		if deletes || !x.Revoked || len(x.Kept) > 0 {
			out = append(out, x)
		}
	}
	return out
}

// cleanupOutcome is what the cleanup found in one realm.
type cleanupOutcome int

const (
	cleanupDone cleanupOutcome = iota
	// cleanupRefused: Keycloak refused (403).
	cleanupRefused
	// cleanupUnverified: the realm cannot be read with its owner.
	cleanupUnverified
	// cleanupKept: the realm is not deleted, since another Suite of the namespace uses it; the clients of the Suite are revoked.
	cleanupKept
	// cleanupOwnedNoRecord: the clients are revoked in a realm tagged with the Suite that only the spec named.
	cleanupOwnedNoRecord
	// cleanupUnseen: the realm answered 404 and Keycloak refused the list of the realms (keycloak.RealmListRefused): a refusal,
	// with a text of its own.
	cleanupUnseen
	// cleanupKeptLeft: the realm is a guess with no Suite UID (guessedRealm), and clients of the Suite are left there: an entry, and
	// nothing written (ruling B of the reviews of decision I, round 2).
	cleanupKeptLeft
	// cleanupGuessFailed: Keycloak gave no verdict on a guess (its read or the list of its clients failed): it holds the Suite until
	// the bound, then the Suite is released with a Warning (R3-3 of round 3).
	cleanupGuessFailed
	// cleanupNotTheSuites: the realm is tagged with the Suite and marked with another UID: a look of it is done, with no report; a
	// followed realm cannot be verified.
	cleanupNotTheSuites
	// cleanupNotBegun: the realm is tagged with the Suite and carries no Suite UID, and the platform has not begun to mark the
	// realms on its Keycloak: no verdict; the Suite waits (decision I).
	cleanupNotBegun
)

// revokeAtDeletion revokes every client of a deleted Suite in a realm, the kept ones too, and deletes their Secrets once they are
// gone. verified says that Keycloak showed the realm tagged with the Suite exactly. An error is to retry.
func (r *SuiteReconciler) revokeAtDeletion(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord, realm string) (cleanupOutcome, bool, error) {
	res := r.revokeIn(ctx, admin, s, sp, rec, realm, nil, "", true)
	switch {
	case res.guessed && res.clientsLeft:
		return cleanupKeptLeft, false, nil
	case res.guessed && res.refused:
		return cleanupRefused, false, nil // a refusal is a verdict: the Warning of a look, and the Suite goes (S4 of round 4)
	case res.guessed && res.failed:
		return cleanupGuessFailed, false, nil
	case res.guessed && (res.done || res.strange):
		return cleanupDone, false, nil // a guess that is not the Suite's, with nothing of it left there (R3-4 of round 3)
	case res.markedOther:
		return cleanupNotTheSuites, false, nil
	case res.strange:
		return cleanupUnverified, false, nil // a look gives no entry (the caller), a followed realm CannotVerify
	case res.notBegun:
		return cleanupNotBegun, false, nil
	case res.unseen:
		return cleanupUnseen, false, nil
	case res.refused:
		return cleanupRefused, res.owned, nil
	case res.unverified:
		return cleanupUnverified, res.owned, nil
	case res.done && res.owned:
		return cleanupOwnedNoRecord, true, nil
	case res.done:
		return cleanupDone, false, nil
	}
	return cleanupDone, res.owned, errors.New("Keycloak did not revoke every client of the Suite in realm " + realm)
}

// deleteRecordedRealm deletes a realm that the operator recorded for a deleted Suite with deletionPolicy Delete, when it is tagged
// with the Suite exactly (no LegacyOwner: a recorded realm was tagged with the Suite before it was recorded), read again right before
// the delete. Another Suite of the same namespace that uses the realm (as its external provider, or through client Secrets of its
// own on it) keeps it, and only the clients of this Suite go (user decision G); a Suite of the same namespace that only names it
// manages nothing there (RealmConflict) and keeps nothing. A Suite of another namespace keeps nothing either, and it is said (D1).
func (r *SuiteReconciler) deleteRecordedRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord, realm string) (cleanupOutcome, error) {
	log := logf.FromContext(ctx).WithValues("realm", realm)
	got, err := admin.GetRealm(ctx, realm)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		return cleanupDone, nil
	case keycloak.RealmListRefused(err):
		return cleanupUnseen, nil
	case errors.Is(err, keycloak.ErrForbidden):
		log.Error(err, "cannot read the realm of a deleted Suite")
		return cleanupRefused, nil
	case err != nil:
		return cleanupDone, err
	case len(got.Attributes) == 0:
		return cleanupUnverified, nil
	case got.Owner() != identity.Owner(s):
		// A recorded realm whose owner is not the Suite any more: nothing is deleted or revoked, and the cluster admin is told
		// (CannotVerify), since its clients may still be the Suite's (S8 of lsn-main's review of a979a23f).
		log.Info("the realm of a deleted Suite is not tagged with the Suite: it is left alone", "owner", capText(got.Owner()))
		return cleanupUnverified, nil
	}
	switch own, _ := realmOwnership(got, s, sp, rec); own {
	case identity.NotOwned:
		// Tagged with the Suite and marked by another Suite of this name (decision I), or kept before v0.12 once the marking is
		// complete: not the Suite's. Nothing is deleted or revoked, and the cluster admin is told, as for S8.
		log.Info("the realm of a deleted Suite is not the Suite's: it is left alone",
			"marked", got.Attributes[identity.StampAttribute] != "")
		return cleanupUnverified, nil
	case identity.MarkingNotBegun:
		return cleanupNotBegun, nil
	}
	near, far, err := r.realmUsers(ctx, s, sp, realm)
	if err != nil {
		return cleanupDone, err
	}
	if len(near) > 0 {
		log.Info("the realm of a deleted Suite is kept: other Suites of its namespace use it", "suites", near)
		r.warn(s, "RealmKept", "realm %s is not deleted: %d other Suites of this namespace use it (the operator log names them); "+
			"only the clients of this Suite are revoked", realm, len(near))
		if outcome, _, err := r.revokeAtDeletion(ctx, admin, s, sp, rec, realm); err != nil || (outcome != cleanupDone && outcome != cleanupOwnedNoRecord) {
			return outcome, err
		}
		return cleanupKept, nil
	}
	if len(far) > 0 {
		log.Info("the realm of a deleted Suite is deleted although Suites of other namespaces name it or use it", "suites", far)
		r.warn(s, "RealmSharedAcrossNamespaces", "realm %s is deleted although %d Suites of other namespaces name it or use it as "+
			"their provider (the operator log names them): a realm is never shared across namespaces (identity.md)", realm, len(far))
	}
	log.Info("deleting the realm of the Suite")
	switch err := admin.DeleteRealm(ctx, realm); {
	case err == nil, errors.Is(err, keycloak.ErrNotFound):
		return realmGoneAfterDelete(ctx, admin, realm)
	case keycloak.RealmListRefused(err):
		return cleanupUnseen, nil
	case errors.Is(err, keycloak.ErrForbidden):
		log.Error(err, "cannot delete the realm of a deleted Suite")
		return cleanupRefused, nil
	default:
		return cleanupDone, err
	}
}

// realmGoneAfterDelete tells, from a new read, whether a realm whose delete Keycloak, or something in front of it, answered with
// success or 404 is gone: the answer is no proof (F1 of lsn-security's review of d8d13f21, the class of MUST-2). A confirmed 404 is
// done; a 404 that the operator cannot confirm because it sees no realm (as after its last realm is deleted) is a refusal with an
// entry (cleanupUnseen); anything else holds the Suite.
func realmGoneAfterDelete(ctx context.Context, admin keycloak.Admin, realm string) (cleanupOutcome, error) {
	_, err := admin.GetRealm(ctx, realm)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		return cleanupDone, nil
	case keycloak.RealmListRefused(err):
		return cleanupUnseen, nil
	case err == nil:
		return cleanupDone, errors.New("realm " + realm + " is still there after its delete")
	default:
		return cleanupDone, fmt.Errorf("read realm %s again after its delete: %w", realm, err)
	}
}

// realmUsers are the other Suites, as namespace/name, that may use a realm of the Keycloak of sp: near are the Suites of the same
// namespace that sign users in through it without the operator (their external provider is this realm, or they give their own client
// Secrets for a realm of that name on this platform); far are the Suites of other namespaces that name it on the same Keycloak or use
// it as their provider. A managed Suite of the namespace that names the realm of another Suite gets RealmConflict and uses nothing.
func (r *SuiteReconciler) realmUsers(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	realm string) ([]string, []string, error) {
	claimants, err := r.realmClaimants(ctx, s, sp, realm)
	if err != nil {
		return nil, nil, err
	}
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return nil, nil, err
	}
	issuer := identity.Issuer(sp, realm)
	var near, far []string
	for _, c := range claimants {
		if !strings.HasPrefix(c, s.Namespace+"/") {
			far = append(far, c)
		}
	}
	for i := range suites.Items {
		x := &suites.Items[i]
		if x.UID == s.UID || !x.DeletionTimestamp.IsZero() {
			continue
		}
		id := x.Spec.Identity
		external := id.External != nil && strings.TrimRight(id.External.IssuerURL, "/") == issuer
		ownClients := id.External == nil && id.Clients != nil && x.Spec.PlatformRef.Name == sp.Name && identity.RealmName(x) == realm
		switch {
		case !external && !ownClients:
		case x.Namespace == s.Namespace:
			near = append(near, identity.Owner(x))
		default:
			far = append(far, identity.Owner(x))
		}
	}
	slices.Sort(near)
	slices.Sort(far)
	return slices.Compact(near), slices.Compact(far), nil
}

// leaveResiduals releases a deleted Suite whose identity the operator cannot clean up wholly: a Warning event, and the entries in
// status.identityResiduals of its platform. The entries are written before the Suite is released: a write that fails is retried, so
// that what is left is never forgotten.
func (r *SuiteReconciler) leaveResiduals(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	left []residual, why string) error {
	if !slices.ContainsFunc(left, func(x residual) bool { return x.reason != residualRecordMismatch }) {
		// The residual before the name of the platform, which the Suite names too: at the longest names, the cap of an event note
		// cuts that name, never the residual (SH2 of lsn-security's addendum 1 on 7fb78708).
		r.warn(s, "IdentityLeftInKeycloak", "the operator does not clean up all the clients of this Suite in the realms %s (%s): "+
			"%s; they are recorded in status.identityResiduals of SuitePlatform %s", cappedNames(residualRealms(left)), why,
			residualElsewhere, sp.Name)
	} else {
		r.warn(s, "IdentityLeftInKeycloak", "the operator does not clean up all the clients of this Suite in the realms %s (%s): they "+
			"are recorded in status.identityResiduals of SuitePlatform %s; revoke them by hand (identity.md)",
			cappedNames(residualRealms(left)), why, sp.Name)
	}
	return r.recordResiduals(ctx, s, sp, left)
}

// recordResiduals writes entries in status.identityResiduals of a platform, the newest first, at most maxIdentityResiduals, with a
// patch that holds only if the platform did not change since it was read. When the list is full the oldest go: the operator log
// keeps them, and a Warning on the Suite says how many (it names nothing that other Suites left).
func (r *SuiteReconciler) recordResiduals(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	left []residual) error {
	base, next := sp.DeepCopy(), sp.DeepCopy()
	now := metav1.Now()
	entries := make([]lasuitev1alpha1.IdentityResidual, 0, len(left)+len(sp.Status.IdentityResiduals))
	for i, x := range left {
		if slices.ContainsFunc(left[:i], func(y residual) bool { return y.realm == x.realm }) {
			continue // one entry per realm, the first reason (a nit of round 4: the bounded list is shared)
		}
		entries = append(entries, lasuitev1alpha1.IdentityResidual{Suite: identity.Owner(s), Realm: x.realm, Reason: x.reason, Time: now})
	}
	for _, e := range sp.Status.IdentityResiduals {
		if e.Suite == identity.Owner(s) && slices.Contains(left, residual{e.Realm, e.Reason}) {
			continue // a retry of the same release; an entry of another reason (a former Keycloak) stays (S-h)
		}
		entries = append(entries, e)
	}
	dropped := 0
	if len(entries) > maxIdentityResiduals {
		dropped = len(entries) - maxIdentityResiduals
		for _, e := range entries[maxIdentityResiduals:] {
			logf.FromContext(ctx).Info("an entry of status.identityResiduals is dropped: the list is full", "platform", sp.Name,
				"suite", e.Suite, "realm", e.Realm, "reason", e.Reason, "time", e.Time.UTC().Format(time.RFC3339))
		}
		entries = entries[:maxIdentityResiduals]
	}
	next.Status.IdentityResiduals = entries
	// It stays at its maximum rather than fail the patch (a nit of lsn-security's review of d8d13f21).
	next.Status.IdentityResidualsDropped = min(next.Status.IdentityResidualsDropped+int64(dropped), maxResidualsDropped)
	if err := r.Status().Patch(ctx, next, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}),
		strictFields); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("record what the Suite leaves in Keycloak on SuitePlatform %s: %w", sp.Name,
			crdsTooOld(err, "status.identityResiduals of SuitePlatform "+sp.Name))
	}
	if dropped > 0 {
		// Once the write held, so that a retry does not say it again (lsn-main's review of 72625407).
		r.warn(s, "IdentityResidualsFull", "status.identityResiduals of SuitePlatform %s is full: its %d oldest entries are "+
			"dropped, and the operator log has them", sp.Name, dropped)
		// On the platform too: the event of a Suite is lost with a namespace that is being deleted, and the cluster admin reads
		// the platform (S5 of lsn-main's review of 11fc4df1). The count stays in its status until the cluster admin clears it.
		if r.Recorder != nil {
			r.Recorder.Eventf(sp, nil, corev1.EventTypeWarning, "IdentityResidualsFull", "Delete", "%s", capNote(fmt.Sprintf(
				"status.identityResiduals is full: its %d oldest entries are dropped, and the operator log has them; "+
					"status.identityResidualsDropped counts them", dropped)))
		}
	}
	sp.Status.IdentityResiduals = entries
	sp.Status.IdentityResidualsDropped = next.Status.IdentityResidualsDropped
	sp.ResourceVersion = next.ResourceVersion
	return nil
}

// errCRDsTooOld is the error of a status write that the API server pruned: what holds the Suite is never lost without a word.
func errCRDsTooOld(what string) error {
	return fmt.Errorf("the API server refused to write %s: %w; install the CRDs of v0.12 before its operator (upgrading.md)",
		what, ErrCRDsTooOld)
}

// liveSuite reads s live, or gives nil when it is gone or was made again under its name (a UID of its own): the cleanup of this
// Suite is then over (the reviews of 2cfb85af).
func (r *SuiteReconciler) liveSuite(ctx context.Context, s *lasuitev1alpha1.Suite) (*lasuitev1alpha1.Suite, error) {
	live := &lasuitev1alpha1.Suite{}
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(s), live); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if live.UID != s.UID {
		return nil, nil
	}
	return live, nil
}

// residualsWhenNotEnrolled records, for a deleted Suite whose namespace is no longer enrolled for its platform, the realms of its
// record that still hold its clients: the operator does nothing on the platform side then, and the cluster admin cleans up by hand
// (R11 of lsn-security, M4). A Suite with no record, or a platform that is gone, records nothing.
func (r *SuiteReconciler) residualsWhenNotEnrolled(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp); err != nil {
		return client.IgnoreNotFound(err)
	}
	return r.residualsWhenNotEnrolledOf(ctx, s, sp)
}

// residualsWhenNotEnrolledOf is residualsWhenNotEnrolled on sp, the SuitePlatform that the caller read and checked (A1' of lsn-main's
// round-3 verdict).
func (r *SuiteReconciler) residualsWhenNotEnrolledOf(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) error {
	// Live, as cleanUpIdentity: a cache that missed the record, or its verified flag, would release the Suite with no entry
	// (lsn-main's review of 72625407).
	live, err := r.liveSuite(ctx, s)
	if live == nil { // gone, made again, or not read (err)
		return err
	}
	rec := live.Status.ManagedIdentity
	if rec == nil {
		return nil
	}
	work := identityWork(s, rec)
	realms := make([]string, 0, len(work))
	for _, x := range work {
		if !x.FromSpec { // a guess gives no entry, whatever its Verified or Kept bits (S7 of the R11 re-check, M1 of round 4)
			realms = append(realms, x.Name)
		}
	}
	if len(realms) == 0 {
		return nil
	}
	return r.recordResiduals(ctx, s, sp, allBecause(realms, residualNotEnrolled))
}
