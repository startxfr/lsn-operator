/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security, round 4 of decision I (proofs on df5b2558, R3-3, R3-4, M1), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// Reviewer A, round 4 of decision I (head df5b2558): proofs on R3-3, R3-4 and the addendum on "verified" (a guess never gives an
// entry of the platform; the Verified bit of an entry FromSpec does not lift it; an entry past the bound needs a recorded realm, or
// a realm that a live read of this pass showed Owned). NOT run by the reviewer. Each test FAILS on df5b2558 when the defect is there.
//
// The root: cleanUpIdentityOf builds realmLook from the stored bits (look.verified = FromSpec && followedRealm: Verified or Kept), and
// every branch that is not a guess verdict of revokeAtDeletion (cleanupUnseen -> outcomeReason, cleanupNotBegun -> notBegunAtDeletion,
// realmAdmin -> wait -> cleanupWait -> leaveOrLook, recordsThisKeycloak -> leaveOrLook) treats such an entry as held, and writes an
// entry; residualsWhenNotEnrolledOf does the same with followedRealm. notBegunAtDeletion gives a pure look an entry past the bound.

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRev4AFromSpecEntryGivesNoEntryAtDeletion (R3-3, R3-4, addendum (b)): an entry FromSpec of a connection-only Suite, Verified
// or with kept clients, gives no entry of the platform at deletion when its read is a 404 that the operator cannot confirm
// (cleanupUnseen -> Forbidden today), or when Keycloak cannot be reached past the bound (Unreachable today). No live read of this
// pass showed the realm Owned in either way.
func TestRev4AFromSpecEntryGivesNoEntryAtDeletion(t *testing.T) {
	ctx := context.Background()
	for name, entry := range map[string]lasuitev1alpha1.RecordedRealm{
		"verified": {FromSpec: true, Verified: true},
		"kept":     {FromSpec: true, Revoked: true, Kept: []string{"docs"}},
	} {
		for _, way := range []string{"a 404 that the operator cannot confirm", "Keycloak not reached, past the bound"} {
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
				func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
			realm := identity.RealmName(s)
			x := entry
			x.Name = realm
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{x}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			var since *time.Time
			if way == "a 404 that the operator cannot confirm" {
				failOnOp(f.Fake, "read realm "+realm, &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
					ProbeForbidden: true})
			} else {
				r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
					return nil, errors.New("Keycloak cannot be reached")
				}
				at := time.Now().Add(-time.Hour)
				since = &at
			}
			if err := r.cleanUpIdentityOf(ctx, s, sp, since); err != nil {
				t.Fatalf("%s, %s: %v", name, way, err)
			}
			if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
				t.Errorf("%s, %s: an entry of the platform for an entry FromSpec (a guess): %+v", name, way, e)
			}
		}
	}
}

// TestRev4AGuessWithNoMarkingStartGivesNoEntryPastTheBound (R3-3; conflicts with condition 3 / M5 of round 1, to be settled): a
// deleted connection-only Suite whose platform has not begun the marking, past the bound, is released with an entry MarkingNotBegun
// (text: "revoke them by hand") for the realm that only its spec names: a pure look (notBegunAtDeletion, guess && bounded), and an
// entry FromSpec Verified (waitAs -> cleanupWait -> leaveOrLook). R3-3: a guess, FromSpec or a look at deletion, never gets an entry.
func TestRev4AGuessWithNoMarkingStartGivesNoEntryPastTheBound(t *testing.T) {
	ctx := context.Background()
	for _, row := range []string{"a look (no record)", "an entry FromSpec, verified"} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), nil, map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
		realm := identity.RealmName(s)
		if row == "an entry FromSpec, verified" {
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true, Verified: true}}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		at := time.Now().Add(-time.Hour)
		if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
			t.Fatalf("%s: %v", row, err)
		}
		if f.ClientByClientID(realm, "docs") == nil || len(f.updates) != 0 {
			t.Errorf("%s: a write in a guess: %v", row, f.Calls)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
			t.Errorf("%s: past the bound, a guess whose platform has not begun the marking got an entry of the platform: %+v", row,
				e)
		}
	}
}

// TestRev4AFromSpecEntryOfAnotherKeycloakOrNotEnrolledGivesNoEntry (R3-3, R3-4; lower stakes): an entry FromSpec Verified gives an
// entry RecordMismatch when the record names another Keycloak (leaveOrLook holds it), and an entry NotEnrolled when the namespace is
// no longer enrolled (residualsWhenNotEnrolledOf keeps followedRealm). Neither has a live read of this pass.
func TestRev4AFromSpecEntryOfAnotherKeycloakOrNotEnrolledGivesNoEntry(t *testing.T) {
	ctx := context.Background()
	for _, way := range []string{"a record of another Keycloak", "a namespace no longer enrolled"} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil,
			func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
		realm := identity.RealmName(s)
		endpoint := identity.KeycloakKey(sp)
		if way == "a record of another Keycloak" {
			endpoint = "https://sso.example.org"
		}
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: endpoint,
			IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true, Verified: true}}}
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		var err error
		if way == "a record of another Keycloak" {
			err = r.cleanUpIdentityOf(ctx, s, sp, nil)
		} else {
			err = r.residualsWhenNotEnrolledOf(ctx, s, sp)
		}
		if err != nil {
			t.Fatalf("%s: %v", way, err)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
			t.Errorf("%s: an entry of the platform for an entry FromSpec (a guess): %+v", way, e)
		}
	}
}
