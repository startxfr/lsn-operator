/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security, round 4 of decision I (proofs on df5b2558, R3-1, R3-2, M2, M3), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// Reviewer A, round 4 of decision I (head df5b2558): proofs on R3-1 and R3-2 (the identity sync client of Messages). NOT run by the
// reviewer: the coordinator compiles and runs them. Each test FAILS on df5b2558 when the defect it names is there.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRev4AKeycloakNotReachedAtDeletionHoldsWhileTheSyncClientMayLive (R3-1, MUST): a deleted Suite whose record does not say that
// the identity sync client is gone, and whose realms of work are none (all revoked) or only looks (a connection-only Suite with no
// record), is released at once, with no Warning in the first row, when realmAdmin cannot give a client (Keycloak not reached, the
// client of the operator not bootstrapped, the HTTPS hold): cleanUpIdentityOf -> wait -> cleanupWait -> "no held realm" -> nil.
// revokeSyncAtDeletion never ran. The ruling: a failed or unsure realm holds the Suite until the bound.
func TestRev4AKeycloakNotReachedAtDeletionHoldsWhileTheSyncClientMayLive(t *testing.T) {
	ctx := context.Background()
	for _, row := range []string{"a record whose realms are all revoked", "a connection-only Suite with no record"} {
		edit := deleting
		if row == "a connection-only Suite with no record" {
			edit = func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) }
		}
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			edit)
		realm := identity.RealmName(s)
		if row == "a record whose realms are all revoked" {
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return nil, errors.New("Keycloak cannot be reached")
		}
		err := r.cleanUpIdentityOf(ctx, s, sp, nil)
		if !syncLeft(f, realm) {
			t.Fatalf("%s: the premise fails: the identity sync client went", row)
		}
		if err == nil {
			t.Errorf("%s: released at once, before the bound, while the identity sync client of Messages was never asked for "+
				"(record flag unset)", row)
		}
	}
}

// TestRev4AKeycloakNotReachedPastTheBoundNamesTheSyncRealms (R3-1, MUST with the test above): past the bound, the same Suite (a
// record whose realms are all revoked, flag unset) is released with no entry for its recorded realm and no Warning
// IdentitySyncNotRevoked: leaveOrLook only sees the realms of work.
func TestRev4AKeycloakNotReachedPastTheBoundNamesTheSyncRealms(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		deleting)
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return nil, errors.New("Keycloak cannot be reached")
	}
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	said := warned(r.Recorder.(*events.FakeRecorder), "IdentitySyncNotRevoked")
	if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e == nil && !said {
		t.Error("past the bound, a recorded realm where the identity sync client was never asked for is released with no entry " +
			"and no Warning")
	}
}

// TestRev4AUnsureSyncRealmPastTheBoundIsSaid (R3-1, SHOULD): past the bound, revokeSyncAtDeletion releases a Suite whose identity
// sync client got no verdict in a recorded realm (a 404 that the operator cannot confirm: syncUnsure) with no entry and no Warning:
// only failed realms are sorted into entries and the Warning, the unsure ones are dropped.
func TestRev4AUnsureSyncRealmPastTheBoundIsSaid(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, deleting)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded", Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	failOnOp(f.Fake, "list the clients of realm recorded", &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
		ProbeForbidden: true})
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	said := warned(r.Recorder.(*events.FakeRecorder), "IdentitySyncNotRevoked")
	if e := residualOf(t, r.Client, sp, identity.Owner(s), "recorded"); e == nil && !said {
		t.Error("past the bound, a recorded realm where the identity sync client got no verdict is released with no entry and " +
			"no Warning")
	}
}

// TestRev4AFullRecordDropsARealmWhileTheSyncClientLivesThere (R3-2, SHOULD): recordRealm makes room in a full record by dropping a
// realm whose clients are revoked, whatever the identity sync flag. A realm whose identity sync client could not be deleted (a guess
// is done with that client left, guessedClients leaves it out) is then no record realm any more, syncRealms forgets it, and the next
// pass sets IdentitySyncRevoked while the client lives there.
func TestRev4AFullRecordDropsARealmWhileTheSyncClientLivesThere(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
	if err := f.CreateRealm(ctx, keycloak.Realm{Name: "old-0", Attributes: map[string]string{
		keycloak.ManagedAttribute: "ns/other"}}); err != nil {
		t.Fatal(err)
	}
	id, err := f.CreateClient(ctx, "old-0", keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID,
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
	if err != nil {
		t.Fatal(err)
	}
	realms := []lasuitev1alpha1.RecordedRealm{{Name: "old-0", FromSpec: true, Revoked: true}}
	for i := 1; i < maxRecordedRealms; i++ {
		realms = append(realms, lasuitev1alpha1.RecordedRealm{Name: fmt.Sprintf("old-%d", i), Revoked: true})
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: realms}
	// Pass N: Keycloak refuses the delete of that client in old-0, so the flag stays unset; the Suite then records a new realm.
	failOnOp(f.Fake, "delete client "+id+" in realm old-0", &keycloak.Error{Status: http.StatusForbidden})
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if s.Status.ManagedIdentity.IdentitySyncRevoked || !syncLeft(f, "old-0") {
		t.Fatal("the premise fails: the flag is set, or the client went, after a refused delete")
	}
	if err := r.recordRealm(ctx, s, sp, "new", false); err != nil {
		t.Fatal(err)
	}
	// Pass N+1: Keycloak deletes again.
	f.Fail = nil
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if syncLeft(f, "old-0") && s.Status.ManagedIdentity.IdentitySyncRevoked {
		t.Error("IdentitySyncRevoked is set while the identity sync client of Messages lives in a realm that the full record " +
			"dropped (recordRealm makes room with a revoked realm while the flag is unset)")
	}
}
