/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Killers of round 6 of decision I (k2, k4, k5), adopted verbatim from lsn-security's reviewers C and B on 04677ce8, which observed
// each one kill its mutant (kmut-run.log of lsn-security). The only change: the comment above the 200-character fixture name of
// TestZZRev6CNoSpecOrDefaultRealmStillHoldsOnTheRecordedRealms.

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// Adopted from lsn-security's reviewer C on 04677ce8.

// TestZZRev6CNotManagedGuessIsTheFromSpecEntryNotTheSpecName: EXPECTED TO PASS on 04677ce8 (R3-R5-1). The guess of the condition
// RealmsNotManaged is a fromSpec entry of the record (guessedRealm), whatever the realm of the spec is now: an entry saved when
// spec.identity.realm was unset (the default name) stays a guess once the team sets the realm (unset to set, once). It kills the
// mutant suite_identity_left.go:950 "guessedRealm(s, sp, rec, name)" -> "guessedRealm(s, sp, nil, name)" (a guess = the realm of the
// spec), which TestR6ANotManagedConditionAsksTheOwnerOfAGuess lets survive: its guess is the realm of the spec.
func TestZZRev6CNotManagedGuessIsTheFromSpecEntryNotTheSpecName(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		connectsOnly(s)
		s.Spec.Identity.Realm = "own"
	})
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
		URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
	def := identity.DefaultRealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded"}, {Name: def, FromSpec: true}}}
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
	if c == nil || c.Reason != lasuitev1alpha1.ReasonRealmsNotManaged {
		t.Fatalf("condition %+v, want RealmsNotManaged", c)
	}
	if !strings.Contains(c.Message, "in the realms recorded; revoke them by hand in Keycloak") {
		t.Errorf("the recorded realm is not the one to revoke by hand: %q", c.Message)
	}
	if !strings.Contains(c.Message, "the realms "+def+", "+notManagedGuessText) {
		t.Errorf("the fromSpec entry %s is not asked of its owner: %q", def, c.Message)
	}
	if strings.Contains(c.Message, def+"; revoke them by hand") || strings.Contains(c.Message, "recorded, "+def) {
		t.Errorf("the fromSpec entry %s, which may be another team's realm, is to revoke by hand: %q", def, c.Message)
	}
}

// Adopted from lsn-security's reviewer C on 04677ce8.

// TestZZRev6CNoSpecOrDefaultRealmStillHoldsOnTheRecordedRealms: EXPECTED TO PASS on 04677ce8 (M3 of round 4 with R5-1c). A deleted
// Suite whose spec realm is master and whose default name is over its bound, with a record of this Keycloak whose realms are all
// revoked (Retain: no work) and no flag, is held with no Admin API client: the identity sync client may live in a revoked realm of the
// record. And the Warning names that recorded realm (D2: the admin copies the names from it). It kills two mutants that no spec of the
// fold kills:
//   - suite_identity_delete.go:674 "len(syncRealms(s, rec)) == 0" -> "len(syncRealms(s, nil)) == 0" (released at once);
//   - suite_identity_delete.go:216 "cappedNames(syncRealms(s, rec))" -> "cappedNames(syncRealms(s, nil))" (a Warning that names
//     only the realm of the spec and the default realm, never the recorded ones: no spec reads a recorded realm in that Warning).
func TestZZRev6CNoSpecOrDefaultRealmStillHoldsOnTheRecordedRealms(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		s.Namespace = strings.Repeat("n", 63)
		// fixture name over the CRD bound: reaches the no-default case
		s.Name = strings.Repeat("s", 200)
		s.Spec.Identity.Realm = keycloak.MasterRealm
		deleting(s)
	})
	if n := len(identity.DefaultRealmName(s)); n <= maxRealmNameLength {
		t.Fatalf("the fixture: the default name has %d bytes", n)
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded", Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	rev4bNoAdmin(r)
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
		t.Error("released while the identity sync client of Messages may live in a revoked realm of the record")
	}
	if evs := eventsOf(r); !slices.ContainsFunc(evs, func(e string) bool {
		return strings.HasPrefix(e, "Warning IdentityCleanupWaiting ") && strings.Contains(e, "may be left in the realms recorded, and ")
	}) {
		t.Errorf("no IdentityCleanupWaiting that names the recorded realm: %q", evs)
	}
}

// Adopted from lsn-security's reviewer B on 04677ce8.

// TestZZRev6BSpecRealmOverItsBoundKeepsTheSyncHold: R5-1c for a spec.identity.realm over 255 bytes (stored before v0.12, as
// upgrading.md says it may be): fallbackRecord gives nil, deletionRecord gives syncOnlyRecord, and the default realm keeps the
// hold of ruling (a) with no Admin API client; with one, the client of the default realm is deleted and the Suite released.
//
// Expected on 04677ce8: PASS. Mutation suite_identity_delete.go:664 "rec == nil && identity.RealmsManaged(sp)" -> "false" must
// turn the "no admin" row red (the Suite is released at nothingToCleanUp).
func TestZZRev6BSpecRealmOverItsBoundKeepsTheSyncHold(t *testing.T) {
	ctx := context.Background()
	for _, withAdmin := range []bool{false, true} {
		row := map[bool]string{false: "no admin", true: "an admin"}[withAdmin]
		r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Identity.Realm = strings.Repeat("a", maxRealmNameLength+1)
			deleting(s)
		})
		def := identity.DefaultRealmName(s)
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: def, Enabled: true, Attributes: map[string]string{
			keycloak.ManagedAttribute: identity.Owner(s), identity.StampAttribute: uidMine}}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.CreateClient(ctx, def, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
			t.Fatal(err)
		}
		if !withAdmin {
			rev4bNoAdmin(r)
			err := r.cleanUpIdentityOf(ctx, s, sp, nil)
			got := eventsOf(r)
			if err == nil {
				t.Errorf("%s: released with the identity sync client live in %s", row, def)
			}
			if !slices.ContainsFunc(got, func(e string) bool {
				return strings.Contains(e, "IdentityCleanupWaiting") && strings.Contains(e, "the realms "+def)
			}) {
				t.Errorf("%s: no IdentityCleanupWaiting that names %s: %q", row, def, got)
			}
			continue
		}
		if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
			t.Errorf("%s: %v", row, err)
		}
		if syncLeft(f, def) {
			t.Errorf("%s: the identity sync client is still in %s", row, def)
		}
	}
}
