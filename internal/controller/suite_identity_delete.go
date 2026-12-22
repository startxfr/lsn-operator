/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	residualNotManaged     = "RealmsNotManaged"
)

// maxIdentityResiduals is the MaxItems of status.identityResiduals.
const maxIdentityResiduals = 32

// identityCleanupBound is how long a Suite whose namespace is being deleted waits for Keycloak to clean up its identity: then it is
// released, and what it leaves is recorded on its platform (user decision E). Its namespace keeps nothing, and a Keycloak that does
// not come back would hold the namespace for ever. A variable for the specs only.
var identityCleanupBound = 30 * time.Minute

// cleanUpIdentity cleans up, when a Suite is deleted, what the operator made for it in Keycloak, from its record only (M1): with
// deletionPolicy Delete it deletes the realms that it recorded, and revokes the clients of the Suite in a realm that it only derived
// from the spec; with Retain it revokes the clients of the Suite in every realm of the record and keeps the realms and their users
// (user decision B). A Suite with no record leaves Keycloak alone.
//
// What Keycloak answers decides (M7): a realm or a client that is gone is done; a refusal (403), or a realm that cannot be read with
// its owner, is a Warning and an entry of status.identityResiduals of the platform, and the Suite is released; any other error is
// retried, through the finalizer (user decision D), but for a Suite whose namespace is going away, which waits identityCleanupBound,
// then is released with an entry too (user decision E). A platform that is gone releases the Suite.
func (r *SuiteReconciler) cleanUpIdentity(ctx context.Context, s *lasuitev1alpha1.Suite, going bool) error {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp); err != nil {
		return client.IgnoreNotFound(err)
	}
	rec := s.Status.ManagedIdentity
	fallback := rec == nil
	if fallback && identity.RealmsManaged(sp) {
		// No record: a Suite that no pass of v0.12 recorded (deleted at the upgrade, or held before the identity step), or whose
		// status was lost. The realm that its spec names is looked at, and only the clients of the Suite there are revoked: it is
		// never deleted (C1 of lsn-security, the independent review).
		rec = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: identity.RealmName(s), FromSpec: true}}}
	}
	work := identityWork(s, rec)
	if len(work) == 0 {
		return nil
	}
	realms := make([]string, 0, len(work))
	for _, x := range work {
		realms = append(realms, x.Name)
	}
	switch {
	case !recordsThisKeycloak(rec, sp):
		return r.leaveResidual(ctx, s, sp, realms, residualRecordMismatch, "the realms of this Suite were recorded on another "+
			"Keycloak than the one of its platform now")
	case !identity.RealmsManaged(sp):
		return r.leaveResidual(ctx, s, sp, realms, residualNotManaged, "the platform no longer manages the realms")
	}
	// Past the bound, a Suite whose namespace goes away stops waiting for Keycloak.
	bounded := going && s.DeletionTimestamp != nil && time.Since(s.DeletionTimestamp.Time) > identityCleanupBound
	open := realms // the realms that are not done yet
	wait := func(why string, err error) error {
		if fallback {
			// Nothing is known to be left: the fallback is a look, and never holds the Suite.
			logf.FromContext(ctx).Info("the realm of the spec of a deleted Suite with no record is not looked at", "why", why,
				"error", fmt.Sprint(err))
			r.warn(s, "IdentityNotChecked", "this Suite has no record of its realms, and the operator could not look at the realm "+
				"%s that its spec names (%s): revoke its clients there by hand, if any (identity.md)", realms[0], why)
			return nil
		}
		if bounded {
			return r.leaveResidual(ctx, s, sp, open, residualUnreachable, "the namespace is being deleted and "+why)
		}
		if err == nil {
			err = errors.New(why)
		}
		return err
	}
	admin, why, err := r.realmAdmin(ctx, s, sp)
	switch {
	case err != nil:
		return wait("Keycloak cannot be reached", err)
	case why != "":
		r.warn(s, "IdentityCleanupWaiting", "the clients of this Suite are not revoked yet: %s", why)
		return wait(why, nil)
	}
	var left []string
	var refused, unverified bool
	for i, x := range work {
		open = append(slices.Clone(left), realms[i:]...)
		var outcome cleanupOutcome
		if s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete && !x.FromSpec {
			outcome, err = r.deleteRecordedRealm(ctx, admin, s, sp, x.Name)
		} else {
			outcome, err = r.revokeAtDeletion(ctx, admin, s, x.Name)
		}
		switch {
		case err != nil:
			return wait("Keycloak did not clean up realm "+x.Name, err)
		case outcome == cleanupRefused:
			left, refused = append(left, x.Name), true
		case outcome == cleanupUnverified:
			left, unverified = append(left, x.Name), true
		}
	}
	switch {
	case fallback && (refused || unverified):
		// Keycloak refuses to show a realm that the operator did not make: with no record, that is no proof that something of
		// the Suite is left there, and the platform gets no entry.
		return wait("Keycloak refused it", nil)
	case refused:
		return r.leaveResidual(ctx, s, sp, left, residualForbidden, "Keycloak refused to clean them up")
	case unverified:
		return r.leaveResidual(ctx, s, sp, left, residualCannotVerify, "the operator cannot read them with their owner")
	}
	return nil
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
)

// revokeAtDeletion revokes every client of a deleted Suite in a realm, the kept ones too, and deletes their Secrets once they are
// gone. An error is to retry.
func (r *SuiteReconciler) revokeAtDeletion(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	realm string) (cleanupOutcome, error) {
	res := r.revokeIn(ctx, admin, s, realm, nil, false, true)
	switch {
	case res.done:
		return cleanupDone, nil
	case res.refused:
		return cleanupRefused, nil
	case res.unverified:
		return cleanupUnverified, nil
	}
	return cleanupDone, errors.New("Keycloak did not revoke every client of the Suite in realm " + realm)
}

// deleteRecordedRealm deletes a realm that the operator recorded for a deleted Suite with deletionPolicy Delete, when it is tagged
// with the Suite exactly (no LegacyOwner: a recorded realm was tagged with the Suite before it was recorded). Another Suite of the
// same namespace that names the realm keeps it, and only the clients of this Suite go (user decision G); a Suite of another
// namespace does not, and it is said, as a Suite that reaches the realm as its external provider (D1).
func (r *SuiteReconciler) deleteRecordedRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, realm string) (cleanupOutcome, error) {
	log := logf.FromContext(ctx).WithValues("realm", realm)
	got, err := admin.GetRealm(ctx, realm)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		return cleanupDone, nil
	case errors.Is(err, keycloak.ErrForbidden):
		log.Error(err, "cannot read the realm of a deleted Suite")
		return cleanupRefused, nil
	case err != nil:
		return cleanupDone, err
	case len(got.Attributes) == 0:
		return cleanupUnverified, nil
	case got.Owner() != identity.Owner(s):
		log.Info("the realm of a deleted Suite is not the Suite's any more: it is left alone", "owner", got.Owner())
		return cleanupDone, nil
	}
	claimants, err := r.realmClaimants(ctx, s, sp, realm)
	if err != nil {
		return cleanupDone, err
	}
	var near, far []string
	for _, c := range claimants {
		if strings.HasPrefix(c, s.Namespace+"/") {
			near = append(near, c)
		} else {
			far = append(far, c)
		}
	}
	external, err := r.externalUsers(ctx, s, sp, realm)
	if err != nil {
		return cleanupDone, err
	}
	if len(near) > 0 {
		r.warn(s, "RealmKept", "realm %s is not deleted: the Suites %s of this namespace name it; only the clients of this Suite "+
			"are revoked", realm, cappedNames(near))
		return r.revokeAtDeletion(ctx, admin, s, realm)
	}
	if others := append(far, external...); len(others) > 0 {
		r.warn(s, "RealmSharedAcrossNamespaces", "realm %s is deleted although the Suites %s of other namespaces name it or use it "+
			"as their provider: a realm is never shared across namespaces (identity.md)", realm, cappedNames(others))
	}
	log.Info("deleting the realm of the Suite")
	switch err := admin.DeleteRealm(ctx, realm); {
	case err == nil, errors.Is(err, keycloak.ErrNotFound):
		return cleanupDone, nil
	case errors.Is(err, keycloak.ErrForbidden):
		log.Error(err, "cannot delete the realm of a deleted Suite")
		return cleanupRefused, nil
	default:
		return cleanupDone, err
	}
}

// externalUsers are the other Suites, as namespace/name, whose external provider is this realm of the Keycloak of sp.
func (r *SuiteReconciler) externalUsers(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	realm string) ([]string, error) {
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return nil, err
	}
	issuer := identity.Issuer(sp, realm)
	var out []string
	for i := range suites.Items {
		x := &suites.Items[i]
		if x.UID == s.UID || x.Spec.Identity.External == nil {
			continue
		}
		if strings.TrimRight(x.Spec.Identity.External.IssuerURL, "/") == issuer {
			out = append(out, identity.Owner(x))
		}
	}
	return out, nil
}

// leaveResidual releases a deleted Suite whose identity the operator cannot clean up: a Warning event, and an entry per realm in
// status.identityResiduals of its platform, the newest first, at most maxIdentityResiduals. The entries are written before the
// Suite is released: a write that fails is retried, so that what is left is never forgotten.
func (r *SuiteReconciler) leaveResidual(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	realms []string, reason, why string) error {
	r.warn(s, "IdentityLeftInKeycloak", "the operator does not clean up the clients of this Suite in the realms %s (%s): they are "+
		"recorded in status.identityResiduals of SuitePlatform %s; revoke them by hand (identity.md)", cappedNames(realms), why,
		sp.Name)
	base, next := sp.DeepCopy(), sp.DeepCopy()
	now := metav1.Now()
	entries := make([]lasuitev1alpha1.IdentityResidual, 0, len(realms)+len(sp.Status.IdentityResiduals))
	for _, realm := range realms {
		entries = append(entries, lasuitev1alpha1.IdentityResidual{Suite: identity.Owner(s), Realm: realm, Reason: reason, Time: now})
	}
	for _, e := range sp.Status.IdentityResiduals {
		if e.Suite == identity.Owner(s) && slices.Contains(realms, e.Realm) {
			continue // a retry of the same release
		}
		entries = append(entries, e)
	}
	if len(entries) > maxIdentityResiduals {
		// The oldest go, and the operator log keeps them: an event of this Suite does not name what other Suites left.
		for _, e := range entries[maxIdentityResiduals:] {
			logf.FromContext(ctx).Info("an entry of status.identityResiduals is dropped: the list is full", "platform", sp.Name,
				"suite", e.Suite, "realm", e.Realm, "reason", e.Reason, "time", e.Time.UTC().Format(time.RFC3339))
		}
		r.warn(s, "IdentityResidualsFull", "status.identityResiduals of SuitePlatform %s is full: its %d oldest entries are "+
			"dropped, and the operator log has them", sp.Name, len(entries)-maxIdentityResiduals)
		entries = entries[:maxIdentityResiduals]
	}
	next.Status.IdentityResiduals = entries
	if err := r.Status().Patch(ctx, next, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("record what the Suite leaves in Keycloak on SuitePlatform %s: %w", sp.Name, err)
	}
	return nil
}
