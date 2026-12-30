/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security, round 4 of decision I (its own proofs on df5b2558, M1), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// lsn-security round-4 proofs on df5b2558 (review material, not a spec): R3-3 and R3-4 on the "marking not begun" branch of a
// deletion. Each test states the ruling; a FAIL means the ruling is not met.

import (
	"context"
	"testing"
	"time"

	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestZZSecR4NotBegunGuessGetsNoEntry: R3-3, a guess (here an entry FromSpec, in each of its three shapes) never gets a platform
// entry at deletion, the "marking not begun" branch included: past the bound the Suite is released with a Warning, and no entry.
func TestZZSecR4NotBegunGuessGetsNoEntry(t *testing.T) {
	ctx := context.Background()
	for name, entry := range map[string]lasuitev1alpha1.RecordedRealm{
		"plain":    {FromSpec: true},
		"verified": {FromSpec: true, Verified: true},
		"kept":     {FromSpec: true, Revoked: true, Kept: []string{"docs"}},
	} {
		// st nil: no first start, no stamping: the marking has not begun on this Keycloak.
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), nil, map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
		realm := identity.RealmName(s)
		entry.Name = realm
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{entry}}
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		f.Calls = nil
		at := time.Now().Add(-time.Hour)
		err := r.cleanUpIdentityOf(ctx, s, sp, &at)
		if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
			t.Errorf("%s: a platform entry for a guess while the marking has not begun: %+v (err %v)", name, *e, err)
		}
		if f.ClientByClientID(realm, "docs") == nil || slicesHasPrefix(f.Calls, "delete ") || len(f.updates) != 0 {
			t.Errorf("%s: a write in a guess: %v", name, f.Calls)
		}
		_ = events.FakeRecorder{}
	}
}

// TestZZSecR4NotBegunGuessHoldsUntilTheBound: control, the same worlds before the bound: the deletion waits (no release, no entry).
func TestZZSecR4NotBegunGuessHoldsUntilTheBound(t *testing.T) {
	ctx := context.Background()
	for name, entry := range map[string]lasuitev1alpha1.RecordedRealm{
		"plain":    {FromSpec: true},
		"verified": {FromSpec: true, Verified: true},
	} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), nil, map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
		realm := identity.RealmName(s)
		entry.Name = realm
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{entry}}
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		err := r.cleanUpIdentityOf(ctx, s, sp, nil)
		if err == nil {
			t.Errorf("%s: released before the bound while the marking has not begun", name)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
			t.Errorf("%s: an entry before the bound: %+v", name, *e)
		}
	}
}
