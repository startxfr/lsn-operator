/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of R5-1 (lsn-main's interim list on 8ef07dc4, from its reviewer R1): spec.identity.realm can be set once, on a deleting
// Suite too, and the identity sync client of Messages of the default realm <namespace>-<name> must stay asked (syncRealms).
//
// Adopted from R1's probes TestR5ProbeEscapeTheSyncHoldByMaster and TestR5ProbeEscapeTheSyncHoldByAnotherName (lsn-main's tree, as
// replayed there), as assertions. Adapted anchors: the fixtures of this package (syncWorldOf, deleting, syncLeft, failOnOp).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// eventsOf reads every event of the recorder of r once.
func eventsOf(r *SuiteReconciler) []string {
	var out []string
	for fr := r.Recorder.(*events.FakeRecorder); len(fr.Events) > 0; {
		out = append(out, <-fr.Events)
	}
	return out
}

// setRealmOnTheLiveSuite is the one update of spec.identity.realm that the CRD allows (unset to set), here on a deleting Suite.
func setRealmOnTheLiveSuite(t *testing.T, r *SuiteReconciler, s *lasuitev1alpha1.Suite, realm string) *lasuitev1alpha1.Suite {
	t.Helper()
	live := &lasuitev1alpha1.Suite{}
	if err := r.Get(context.Background(), client.ObjectKeyFromObject(s), live); err != nil {
		t.Fatal(err)
	}
	live.Spec.Identity.Realm = realm
	if err := r.Update(context.Background(), live); err != nil {
		t.Fatal(err)
	}
	return live
}

// TestR6ARealmSetToMasterKeepsTheSyncHold holds R5-1 (R1's first probe): a deleted Suite with no record, held because Keycloak
// cannot be reached (M2), stays held when the team sets spec.identity.realm to master, and the Warning names its default realm.
func TestR6ARealmSetToMasterKeepsTheSyncHold(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: uidOther}, deleting)
	def := identity.DefaultRealmName(s)
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return nil, errors.New("dial tcp: connection refused")
	}
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
		t.Fatal("pass 1: released with the identity sync client live")
	}
	_ = eventsOf(r)
	live := setRealmOnTheLiveSuite(t, r, s, keycloak.MasterRealm)
	err := r.cleanUpIdentityOf(ctx, live, sp, nil)
	got := eventsOf(r)
	if err == nil {
		t.Errorf("pass 2 (realm=master): released, events %q", got)
	}
	if !slices.ContainsFunc(got, func(e string) bool {
		return strings.Contains(e, "IdentityCleanupWaiting") && strings.Contains(e, "the realms "+def)
	}) {
		t.Errorf("pass 2 (realm=master): no IdentityCleanupWaiting that names %s: %q", def, got)
	}
	if slices.ContainsFunc(got, func(e string) bool { return strings.Contains(e, keycloak.MasterRealm) }) {
		t.Errorf("pass 2: master is named: %q", got)
	}
	if !syncLeft(f, def) {
		t.Fatal("the fixture: the identity sync client is not in the default realm")
	}
	// Past the bound (S4 of round 4): released, the default realm, which the record does not name, gets the Warning
	// IdentitySyncNotRevoked and no entry.
	if err := r.cleanUpIdentityOf(ctx, live, sp, pastTheBound()); err != nil {
		t.Errorf("pass 3, past the bound: %v", err)
	}
	got = eventsOf(r)
	if !slices.ContainsFunc(got, func(e string) bool {
		return strings.Contains(e, "IdentitySyncNotRevoked") && strings.Contains(e, def)
	}) {
		t.Errorf("pass 3: no IdentitySyncNotRevoked that names %s: %q", def, got)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), def); e != nil {
		t.Errorf("pass 3: an entry for the default realm: %+v", e)
	}
}

// TestR6ARealmSetToAnotherNameKeepsTheSyncHold holds R5-1 (R1's second probe): the revoke in the default realm fails (503) and
// holds; the team sets spec.identity.realm to a realm that is not there; the next pass still asks the default realm and holds, and
// once Keycloak answers, the client of the default realm is deleted.
func TestR6ARealmSetToAnotherNameKeepsTheSyncHold(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: uidOther}, deleting)
	def := identity.DefaultRealmName(s)
	failOnOp(f.Fake, "list the clients of realm "+def, &keycloak.Error{Status: http.StatusServiceUnavailable})
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
		t.Fatal("pass 1: released with the identity sync client live")
	}
	_ = eventsOf(r)
	live := setRealmOnTheLiveSuite(t, r, s, "nowhere")
	if err := r.cleanUpIdentityOf(ctx, live, sp, nil); err == nil || !strings.Contains(err.Error(), "not revoked yet") {
		t.Errorf("pass 2 (realm=nowhere): %v, want the hold of the identity sync client", err)
	}
	if got := eventsOf(r); !slices.ContainsFunc(got, func(e string) bool {
		return strings.Contains(e, "IdentityCleanupWaiting") && strings.Contains(e, "the realms "+def+", and "+keycloakFailedClass)
	}) {
		t.Errorf("pass 2: no IdentityCleanupWaiting that names %s and the class: %q", def, got)
	}
	if !syncLeft(f, def) {
		t.Fatal("the fixture: the identity sync client is not in the default realm")
	}
	f.Fail = nil
	if err := r.cleanUpIdentityOf(ctx, live, sp, nil); err != nil {
		t.Errorf("pass 3, Keycloak answers: %v", err)
	}
	if syncLeft(f, def) {
		t.Errorf("pass 3: the identity sync client is still in %s", def)
	}
}

// TestR6ALiveSuiteAsksItsDefaultRealmBeforeTheFlag holds the live path of R5-1 (pre-existing on c48cee0d): a live Suite with no
// record whose spec.identity.realm was set (to master, or to a realm that is not there) asks its default realm before
// status.managedIdentity.identitySyncRevoked says the client is gone, and a failure there sets no flag. Before, the flag was set
// after asking no realm (master) or the new name only, with the client of the default realm live.
func TestR6ALiveSuiteAsksItsDefaultRealmBeforeTheFlag(t *testing.T) {
	ctx := context.Background()
	for _, realm := range []string{keycloak.MasterRealm, "nowhere"} {
		for _, fails := range []bool{false, true} {
			name := realm + map[bool]string{false: "", true: ", 503 in the default realm"}[fails]
			r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
				identity.StampAttribute: uidOther}, nil)
			def := identity.DefaultRealmName(s)
			if fails {
				failOnOp(f.Fake, "list the clients of realm "+def, &keycloak.Error{Status: http.StatusServiceUnavailable})
			}
			s.Spec.Identity.Realm = realm
			if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			flag := s.Status.ManagedIdentity != nil && s.Status.ManagedIdentity.IdentitySyncRevoked
			switch {
			case fails && flag:
				t.Errorf("%s: the flag is set while the default realm failed", name)
			case fails && !syncLeft(f, def):
				t.Errorf("%s: the fixture: the client is gone", name)
			case !fails && (!flag || syncLeft(f, def)):
				t.Errorf("%s: flag %v, client left in %s: %v; want it revoked there, then the flag", name, flag, def, syncLeft(f, def))
			}
		}
	}
}

// TestR6ADefaultRealmOfAnotherSuiteKeepsItsClient holds the guard of R5-1: the default realm of a Suite whose spec names another
// realm may be the realm of another Suite; the revoke asks it, and deletes there only serviceaccount-messages tagged with this
// Suite exactly (ruling A of round 2): the one of the other Suite stays, and nothing else is written there.
func TestR6ADefaultRealmOfAnotherSuiteKeepsItsClient(t *testing.T) {
	ctx := context.Background()
	for _, deleted := range []bool{false, true} {
		name := map[bool]string{false: "live", true: "deleted"}[deleted]
		r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
			identity.StampAttribute: uidOther}, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Identity.Realm = "own"
			if deleted {
				deleting(s)
			}
		})
		def := identity.DefaultRealmName(s)
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: def, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: "ns/other"}}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.CreateClient(ctx, def, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: "ns/other"}}); err != nil {
			t.Fatal(err)
		}
		f.Calls = nil
		if deleted {
			if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		} else if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !syncLeft(f, def) {
			t.Errorf("%s: the identity sync client of the other Suite is deleted in %s", name, def)
		}
		if syncLeft(f, "own") {
			t.Errorf("%s: the identity sync client of this Suite is still in its realm", name)
		}
		if !slices.ContainsFunc(f.Calls, func(c string) bool { return strings.Contains(c, "realm "+def) }) {
			t.Errorf("%s: the default realm is not asked: %q", name, f.Calls)
		}
		for _, c := range f.Calls {
			if strings.Contains(c, "realm "+def) && !strings.HasPrefix(c, "list ") && !strings.HasPrefix(c, "get ") {
				t.Errorf("%s: a write in the realm of the other Suite: %s", name, c)
			}
		}
	}
}

// TestR6ANotManagedConditionAsksTheOwnerOfAGuess holds R3-R5-1 of round 5: on a platform that no longer manages the realms, the
// condition IdentityLeftover of a live Suite that left the managed identity says "revoke them by hand" only for its recorded
// realms; a fromSpec entry (a guess) may be another team's realm, and gets the act "ask the owner of each realm" (guessedLeftText).
// With no guess, the text is the one before, byte for byte.
func TestR6ANotManagedConditionAsksTheOwnerOfAGuess(t *testing.T) {
	ctx := context.Background()
	for _, row := range []string{"recorded only", "a guess only", "both"} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			connectsOnly)
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		guess := identity.RealmName(s)
		rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp), IdentitySyncRevoked: true}
		if row != "a guess only" {
			rec.Realms = append(rec.Realms, lasuitev1alpha1.RecordedRealm{Name: "recorded"})
		}
		if row != "recorded only" {
			rec.Realms = append(rec.Realms, lasuitev1alpha1.RecordedRealm{Name: guess, FromSpec: true})
		}
		s.Status.ManagedIdentity = rec
		if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
			t.Fatalf("%s: %v", row, err)
		}
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
		if c == nil || c.Reason != lasuitev1alpha1.ReasonRealmsNotManaged {
			t.Fatalf("%s: condition %+v, want RealmsNotManaged", row, c)
		}
		byHand := strings.Contains(c.Message, "in the realms recorded; revoke them by hand in Keycloak")
		asks := strings.Contains(c.Message, "the realms "+guess+", "+notManagedGuessText)
		switch row {
		case "recorded only":
			want := "SuitePlatform " + sp.Name + " no longer manages the realms: the operator cannot revoke the clients of this " +
				"Suite in the realms recorded; revoke them by hand in Keycloak (identity.md)"
			if c.Message != want {
				t.Errorf("%s: %q, want the text before R3-R5-1 %q", row, c.Message, want)
			}
		case "a guess only":
			if !asks || strings.Contains(c.Message, "by hand") {
				t.Errorf("%s: %q, want the act of asking the owner, and no revoke by hand", row, c.Message)
			}
		default:
			if !byHand || !asks || strings.Contains(c.Message, guess+"; revoke them by hand") {
				t.Errorf("%s: %q, want the recorded realm by hand and the guess asked of its owner", row, c.Message)
			}
		}
	}
}

// TestR6AHeldSyncPassWithAnAdminGivesTheFixedWarning holds R2-N1 of round 5: a sync revoke held by a failure (500) or by no
// answer (504) with an Admin API client that works gives, as a pass with no client, the fixed IdentityCleanupWaiting that names the
// realms and the class, and no other Warning: never IdentitySyncRevokeFailed at deletion, never an error text.
func TestR6AHeldSyncPassWithAnAdminGivesTheFixedWarning(t *testing.T) {
	ctx := context.Background()
	for _, status := range []int{http.StatusInternalServerError, http.StatusGatewayTimeout} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
			identity.StampAttribute: uidOther}, deleting)
		realm := identity.RealmName(s)
		failOnOp(f.Fake, "list the clients of realm "+realm, &keycloak.Error{Status: status, Message: "a body of 192.0.2.1"})
		err := r.cleanUpIdentityOf(ctx, s, sp, nil)
		if err == nil || !strings.Contains(err.Error(), "not revoked yet") {
			t.Errorf("%d: %v, want the hold of the identity sync client", status, err)
		}
		want := "Warning IdentityCleanupWaiting " + fmt.Sprintf(syncWaitText, realm, keycloakFailedClass+" there")
		if got := eventsOf(r); !slices.Equal(got, []string{want}) {
			t.Errorf("%d: events %q, want exactly %q", status, got, want)
		}
	}
}

// TestR6AFlagOfAnotherKeycloakNeverComesBack holds R2-R5-1 of round 5: the flag of the identity sync client counts only from a
// record of this Keycloak (the same PlatformUID and Endpoint). persistRecord keeps the stored flag of this Keycloak in a derived
// record (it kills the mutant persist-no-or), and drops the flag of a former platform or endpoint (R2's probe
// TestR2R5FlagOfAnotherKeycloakComesBackThroughPersistRecord); a deleted Suite whose only record is a flag of another Keycloak is held
// on the sync client here (it kills the mutant fallback-any of fallbackRecord).
func TestR6AFlagOfAnotherKeycloakNeverComesBack(t *testing.T) {
	ctx := context.Background()
	for _, row := range []string{"this Keycloak", "another platform", "another endpoint"} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
			identity.StampAttribute: uidOther}, deleting)
		stored := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp), IdentitySyncRevoked: true}
		switch row {
		case "another platform":
			stored.PlatformUID = "former-platform"
		case "another endpoint":
			stored.Endpoint = "https://former.example.org"
		}
		s.Status.ManagedIdentity = stored
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		derived := fallbackRecord(s, sp)
		if row != "this Keycloak" && derived.IdentitySyncRevoked {
			t.Errorf("%s: fallbackRecord took the flag of another Keycloak", row)
		}
		derived.IdentitySyncRevoked = false // a derived record that did not measure it in this pass
		if err := r.persistRecord(ctx, s, derived, identity.RealmName(s), true); err != nil {
			t.Fatalf("%s: %v", row, err)
		}
		live := &lasuitev1alpha1.Suite{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(s), live); err != nil {
			t.Fatal(err)
		}
		got := live.Status.ManagedIdentity
		if got == nil || got.PlatformUID != sp.UID || got.Endpoint != identity.KeycloakKey(sp) {
			t.Fatalf("%s: the written record %+v is not on this Keycloak", row, got)
		}
		if want := row == "this Keycloak"; got.IdentitySyncRevoked != want {
			t.Errorf("%s: the written flag is %v, want %v", row, got.IdentitySyncRevoked, want)
		}
	}
	// fallback-any: a flag-only record of another Keycloak, Keycloak not reached: the deletion holds on the sync client here.
	r, s, sp, _ := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: uidOther}, deleting)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "former-platform", Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return nil, errors.New("dial tcp: connection refused")
	}
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
		t.Error("a flag of another Keycloak released the deletion with the identity sync client of this one unasked")
	}
}

// TestR6ANoFlagOnNoRealm holds R5-1b of round 6: with no realm to ask (the realm of the spec is master, and the default name
// <namespace>-<name> is over its bound of 255 bytes), no list shows the identity sync client gone, so the live path never sets
// status.managedIdentity.identitySyncRevoked.
func TestR6ANoFlagOnNoRealm(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		s.Namespace = strings.Repeat("n", 63)
		s.Name = strings.Repeat("s", 200)
		s.Spec.Identity.Realm = keycloak.MasterRealm
	})
	if n := len(identity.DefaultRealmName(s)); n <= maxRealmNameLength {
		t.Fatalf("the fixture: the default name has %d bytes", n)
	}
	if got := syncRealms(s, nil); len(got) != 0 {
		t.Fatalf("the fixture: realms %q to ask", got)
	}
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if rec := s.Status.ManagedIdentity; rec != nil && rec.IdentitySyncRevoked {
		t.Error("the flag is set while no realm was asked")
	}
}

// TestR6ADeletionWithNoRealmToAskIsReleased holds the clause of nothingToCleanUp that R5-1c adds: a deleted Suite with no record
// whose realm of the spec is master and whose default name is over its bound can hold the identity sync client in no realm, so it
// is released at once, with no Admin API client too, and with no Warning.
func TestR6ADeletionWithNoRealmToAskIsReleased(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		s.Namespace = strings.Repeat("n", 63)
		s.Name = strings.Repeat("s", 200)
		s.Spec.Identity.Realm = keycloak.MasterRealm
		deleting(s)
	})
	if got := syncRealms(s, nil); len(got) != 0 {
		t.Fatalf("the fixture: realms %q to ask", got)
	}
	rev4bNoAdmin(r)
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
		t.Errorf("held with no realm where the identity sync client can be: %v", err)
	}
	if got := eventsOf(r); len(got) != 0 {
		t.Errorf("Warnings %q, want none", got)
	}
}

// TestR6AFlagSetWithNoRealmIsReleasedSilently holds the flag clause of nothingToCleanUp: a deleted Suite whose record on this
// Keycloak names no realm and says that the identity sync client is gone is released at once, before any Admin API client is
// asked for: with no Secret of the operator client, no Warning "not revoked yet".
func TestR6AFlagSetWithNoRealmIsReleasedSilently(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		s.Spec.Identity.Realm = keycloak.MasterRealm
		deleting(s)
	})
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "plat", Name: identity.OperatorClientSecretName(sp.Name)}}
	if err := r.Delete(ctx, sec); err != nil {
		t.Fatal(err)
	}
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
		t.Errorf("held with the flag set and no realm: %v", err)
	}
	if got := eventsOf(r); len(got) != 0 {
		t.Errorf("Warnings %q, want none", got)
	}
}
