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
// (user decision B). A Suite with no record gets the realm of its spec, revoke only (C1), and that look never holds it.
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
	rec := live.Status.ManagedIdentity.DeepCopy() // written back only by persistRecord
	fallback := rec == nil || len(rec.Realms) == 0
	if fallback {
		rec = fallbackRecord(live, sp) // live: the flag of the identity sync client too (S7 of lsn-security's review of f684f820)
	}
	work := identityWork(s, rec)
	if len(work) == 0 {
		return nil
	}
	realms := make([]string, 0, len(work))
	look := realmLook{fromSpec: map[string]bool{}, verified: map[string]bool{}}
	for _, x := range work {
		realms = append(realms, x.Name)
		look.fromSpec[x.Name] = x.FromSpec
		look.verified[x.Name] = x.FromSpec && followedRealm(x)
	}
	switch {
	case !recordsThisKeycloak(rec, sp):
		return r.leaveOrLook(ctx, s, sp, look, realms, residualRecordMismatch, "they were recorded on another Keycloak than the one "+
			"of the platform now")
	case !identity.RealmsManaged(sp):
		return r.leaveOrLook(ctx, s, sp, look, realms, residualNotManaged, "the platform no longer manages the realms")
	}
	bounded := cleanupBounded(s, goingSince)
	// wait holds the Suite for the realms of open that are recorded, or verified as the Suite's; the others are a look.
	wait := func(open []string, why string, err error) error {
		switch {
		case bounded:
			return r.leaveOrLook(ctx, s, sp, look, open, residualUnreachable, "the namespace is being deleted and "+why)
		case len(look.held(open)) == 0:
			r.notChecked(ctx, s, open, why)
			return nil
		case err == nil:
			return errors.New(why)
		}
		return err
	}
	admin, why, err := r.realmAdmin(ctx, s, sp)
	switch {
	case err != nil:
		return wait(realms, "Keycloak cannot be reached", err)
	case why != "":
		r.warn(s, "IdentityCleanupWaiting", "the clients of this Suite are not revoked yet: %s", why)
		return wait(realms, why, nil)
	}
	var left []residual
	for i, x := range work {
		open := append(residualRealms(left), realms[i:]...)
		outcome, shown, err := r.cleanRealm(ctx, admin, s, sp, x)
		if shown && x.FromSpec && !look.verified[x.Name] {
			look.verified[x.Name] = true
			// Written at once, before any return of this pass that holds the Suite (a refused write of the platform entries
			// included): the next pass may not read the realm (C2 of lsn-security's R11 re-check). A write that fails holds the
			// Suite: the status is the only place that keeps it.
			if markVerified(rec, x.Name) {
				if err := r.persistRecord(ctx, s, rec, x.Name, fallback); err != nil {
					return fmt.Errorf("record that realm %s is the Suite's: %w", x.Name, err)
				}
			}
		}
		guess := len(look.held([]string{x.Name})) == 0
		switch {
		case err != nil && guess:
			// A look never holds the Suite, nor keeps the realms after it from being asked (S6 of the R11 re-check).
			r.notChecked(ctx, s, []string{x.Name}, "Keycloak gave no verdict on it")
		case err != nil:
			return wait(open, "Keycloak did not clean up realm "+x.Name, err)
		case guess && (outcome == cleanupRefused || outcome == cleanupUnverified || outcome == cleanupUnseen):
			r.notChecked(ctx, s, []string{x.Name}, "Keycloak refused it, or does not show its owner")
		default:
			if reason := r.outcomeReason(s, x.Name, outcome); reason != "" {
				left = append(left, residual{x.Name, reason})
			}
		}
	}
	if len(left) == 0 {
		return nil
	}
	return r.leaveResiduals(ctx, s, sp, left, "Keycloak refused to clean them up, or the operator cannot read them with "+
		"their owner")
}

// cleanRealm cleans up one realm of a deleted Suite: it deletes a realm that the Suite recorded, with Delete, and revokes the
// clients of the Suite otherwise. shown says that Keycloak showed the realm tagged with the Suite exactly.
func (r *SuiteReconciler) cleanRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, x lasuitev1alpha1.RecordedRealm) (outcome cleanupOutcome, shown bool, err error) {
	if s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete && !x.FromSpec {
		outcome, err = r.deleteRecordedRealm(ctx, admin, s, sp, x.Name)
		return outcome, false, err
	}
	return r.revokeAtDeletion(ctx, admin, s, x.Name)
}

// outcomeReason is the reason of the entry that an outcome of the cleanup of a followed realm gives, or "" for none.
func (r *SuiteReconciler) outcomeReason(s *lasuitev1alpha1.Suite, realm string, outcome cleanupOutcome) string {
	switch {
	case outcome == cleanupRefused:
		return residualForbidden
	case outcome == cleanupUnverified:
		return residualCannotVerify
	case outcome == cleanupUnseen:
		r.warn(s, "IdentityRealmNotConfirmed", "realm %s answered 404 and the list of the realms was refused (the client of the "+
			"operator sees no realm): the realm is probably gone; check it, then remove its entry of status.identityResiduals; "+
			"with Delete, its users remain if it still exists (identity.md)", realm)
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
			if stored != nil {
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
// unless Keycloak showed it tagged with this Suite exactly. The team chose its name, so a look that fails or is refused is a Warning,
// never an entry of the platform, and never holds the Suite.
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

// leaveOrLook releases the Suite with the entries reason for the realms of names that are followed, and a Warning for the others.
func (r *SuiteReconciler) leaveOrLook(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, look realmLook,
	names []string, reason, why string) error {
	held := look.held(names)
	r.notCheckedFor(ctx, s, slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(held, n) }), why,
		reason)
	if len(held) == 0 {
		return nil
	}
	return r.leaveResiduals(ctx, s, sp, allBecause(held, reason), why)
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
	act := "revoke its clients there by hand, if any (identity.md)"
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
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: name, FromSpec: true}}}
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
)

// revokeAtDeletion revokes every client of a deleted Suite in a realm, the kept ones too, and deletes their Secrets once they are
// gone. verified says that Keycloak showed the realm tagged with the Suite exactly. An error is to retry.
func (r *SuiteReconciler) revokeAtDeletion(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	realm string) (cleanupOutcome, bool, error) {
	res := r.revokeIn(ctx, admin, s, realm, nil, "", true)
	switch {
	case res.strange:
		return cleanupUnverified, false, nil // a look gives no entry (the caller), a followed realm CannotVerify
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
	sp *lasuitev1alpha1.SuitePlatform, realm string) (cleanupOutcome, error) {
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
	near, far, err := r.realmUsers(ctx, s, sp, realm)
	if err != nil {
		return cleanupDone, err
	}
	if len(near) > 0 {
		log.Info("the realm of a deleted Suite is kept: other Suites of its namespace use it", "suites", near)
		r.warn(s, "RealmKept", "realm %s is not deleted: %d other Suites of this namespace use it (the operator log names them); "+
			"only the clients of this Suite are revoked", realm, len(near))
		if outcome, _, err := r.revokeAtDeletion(ctx, admin, s, realm); err != nil || (outcome != cleanupDone && outcome != cleanupOwnedNoRecord) {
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
	for _, x := range left {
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
		if followedRealm(x) { // a look gives no entry (S7 of the R11 re-check)
			realms = append(realms, x.Name)
		}
	}
	if len(realms) == 0 {
		return nil
	}
	return r.recordResiduals(ctx, s, sp, allBecause(realms, residualNotEnrolled))
}
