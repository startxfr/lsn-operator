/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Specs of round 5 of decision I: the classes of the revoke of the identity sync client of Messages at deletion (S4), the Warning on
// every pass that it holds (never a silent stall), a full record that forgets no realm of that client (M3), and design (a) on the
// live replace of a record of another Keycloak (M1).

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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r5Events drains the events of r.
func r5Events(r *SuiteReconciler) []string {
	rec := r.Recorder.(*events.FakeRecorder)
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	return out
}

// TestR5ARefusedOrUnsureSyncRealmReleasesAtOnce holds S4: a refusal (403) or a 404 that the operator cannot confirm, on the list of
// the clients where the identity sync client of Messages may be, releases the deleted Suite in the same pass, with no bound: an
// entry Forbidden for a recorded realm (with IdentityRealmNotConfirmed for the unsure one), and the Warning IdentitySyncNotRevoked,
// with no entry, for a realm that the record does not name.
func TestR5ARefusedOrUnsureSyncRealmReleasesAtOnce(t *testing.T) {
	ctx := context.Background()
	answers := map[string]*keycloak.Error{
		"403":    {Status: http.StatusForbidden, JSONBody: true},
		"unsure": {Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true},
		// R2-N2 of round 5: a list that Keycloak filters for this token is a refusal too (NoView).
		"NoView": {Status: http.StatusOK, NoView: true, Message: "a list of all the clients without realm-management: not the " +
			"whole list"},
	}
	for name, answer := range answers {
		for _, target := range []string{"recorded", "another realm"} {
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, deleting)
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded", Revoked: true}}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			realm := "recorded"
			if target != "recorded" {
				realm = identity.RealmName(s)
			}
			e := *answer
			failOnOp(f.Fake, "list the clients of realm "+realm, &e)
			if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
				t.Errorf("%s on %s: held, with no bound: %v", name, target, err)
				continue
			}
			got := residualOf(t, r.Client, sp, identity.Owner(s), realm)
			evs := r5Events(r)
			has := func(reason string) bool {
				return slices.ContainsFunc(evs, func(e string) bool { return strings.Contains(e, " "+reason+" ") })
			}
			switch {
			case target == "recorded" && (got == nil || got.Reason != residualForbidden):
				t.Errorf("%s on a recorded realm: entry %+v, want Forbidden", name, got)
			case target == "recorded" && name == "unsure" && !has("IdentityRealmNotConfirmed"):
				t.Errorf("unsure on a recorded realm: no Warning IdentityRealmNotConfirmed: %q", evs)
			case target != "recorded" && got != nil:
				t.Errorf("%s on %s: an entry %+v for a realm that the record does not name", name, target, got)
			case target != "recorded" && !has("IdentitySyncNotRevoked"):
				t.Errorf("%s on %s: no Warning IdentitySyncNotRevoked: %q", name, target, evs)
			}
		}
	}
}

// TestR5ASpecRealmThatNeverExistedIsReleased holds S4 for a connection-only Suite whose realm of the spec was never made, on a
// Keycloak where the client of the operator sees no realm: the realm answers 404, the list of the realms is refused, and the
// deletion is released in one pass, with the Warning and no entry.
func TestR5ASpecRealmThatNeverExistedIsReleased(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		connectsOnly(s)
		deleting(s)
	})
	realm := identity.RealmName(s)
	f.Fail = func(op string) error {
		if op == "list the clients of realm "+realm || op == "read realm "+realm {
			return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
		}
		return nil
	}
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
		t.Fatalf("held: %v", err)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
		t.Errorf("an entry for a guess: %+v", e)
	}
	if !warned(r.Recorder.(*events.FakeRecorder), "IdentitySyncNotRevoked") {
		t.Error("released with no Warning on the identity sync client of Messages")
	}
}

// TestR5ASyncHoldLetsTheCleanupRun holds S4: a failed revoke of the identity sync client in one realm holds the Suite once the
// cleanup of the pass is over; the other realms are cleaned up in that same pass.
func TestR5ASyncHoldLetsTheCleanupRun(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: uidMine}, deleting)
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}, {Name: "former", Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	failOnOp(f.Fake, "list the clients of realm former", &keycloak.Error{Status: http.StatusServiceUnavailable})
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
		t.Fatal("released while the identity sync client of Messages may live in realm former")
	}
	if f.ClientByClientID(realm, "docs") != nil {
		t.Errorf("the sync hold kept the cleanup of realm %s from running in the same pass (calls %v)", realm, f.Calls)
	}
}

// TestR5AHeldSyncPassesAlwaysWarn holds "never a silent stall": each pass that the identity sync client of Messages holds, for want
// of an Admin API client, gives the fixed Warning IdentityCleanupWaiting that names that client and the class of the reason, and no
// value of an error.
func TestR5AHeldSyncPassesAlwaysWarn(t *testing.T) {
	ctx := context.Background()
	for class, setup := range map[string]func(r *SuiteReconciler, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform){
		"Keycloak cannot be reached": func(r *SuiteReconciler, _ *lasuitev1alpha1.Suite, _ *lasuitev1alpha1.SuitePlatform) {
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return nil, errors.New("dial tcp 192.0.2.1:443: secret-ish detail")
			}
		},
		"the operator client is not bootstrapped": func(r *SuiteReconciler, _ *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) {
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "plat", Name: identity.OperatorClientSecretName(sp.Name)}}
			if err := r.Delete(ctx, sec); err != nil {
				t.Fatal(err)
			}
		},
		"the HTTPS check holds": func(_ *SuiteReconciler, s *lasuitev1alpha1.Suite, _ *lasuitev1alpha1.SuitePlatform) {
			s.Status.IdentityTransport = identity.TransportHTTPS
		},
	} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, deleting)
		setup(r, s, sp)
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		for pass := 0; pass < 2; pass++ {
			if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
				t.Fatalf("%s: released while the identity sync client of Messages may be left", class)
			}
			evs := r5Events(r)
			want := slices.ContainsFunc(evs, func(e string) bool {
				return strings.HasPrefix(e, "Warning IdentityCleanupWaiting ") && strings.Contains(e, "identity sync client of Messages") &&
					strings.Contains(e, class)
			})
			if !want {
				t.Errorf("%s, pass %d: no fixed Warning that names the identity sync client and the class: %q", class, pass, evs)
			}
			for _, e := range evs {
				if strings.Contains(e, "192.0.2.1") || strings.Contains(e, "secret-ish") {
					t.Errorf("%s: a Warning carries the text of an error: %q", class, e)
				}
			}
		}
	}
}

// TestR5AFullRecordForgetsNoSyncRealm holds M3: while the identity sync client of Messages is not shown gone everywhere, a full
// record makes no room, so that no realm where that client may live leaves syncRealms; the new realm is recorded once the flag is set.
func TestR5AFullRecordForgetsNoSyncRealm(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
	realms := []lasuitev1alpha1.RecordedRealm{{Name: "old-0", Revoked: true}}
	for i := 1; len(realms) < maxRecordedRealms; i++ {
		realms = append(realms, lasuitev1alpha1.RecordedRealm{Name: fmt.Sprintf("old-%d", i)})
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: realms}
	if err := r.recordRealm(ctx, s, sp, "new", true); err != nil {
		t.Fatal(err)
	}
	got := s.Status.ManagedIdentity.Realms
	if !slices.ContainsFunc(got, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == "old-0" }) {
		t.Errorf("the flag is unset and the revoked realm old-0 left the record: %+v", got)
	}
	if !warned(r.Recorder.(*events.FakeRecorder), "IdentityRecordFull") {
		t.Error("the new realm waits with no Warning")
	}
	s.Status.ManagedIdentity.IdentitySyncRevoked = true
	if err := r.recordRealm(ctx, s, sp, "new", true); err != nil {
		t.Fatal(err)
	}
	got = s.Status.ManagedIdentity.Realms
	if !slices.ContainsFunc(got, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == "new" }) ||
		slices.ContainsFunc(got, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == "old-0" }) {
		t.Errorf("once the flag is set, the revoked realm makes room: %+v", got)
	}
}

// TestR5AGuessGetsNoEntryWhenTheRecordIsReplaced holds M1 (design (a)) on the live path: a record of another Keycloak is replaced,
// and only its recorded realms get an entry RecordMismatch; an entry FromSpec, plain, Verified or Kept, gets none.
func TestR5AGuessGetsNoEntryWhenTheRecordIsReplaced(t *testing.T) {
	ctx := context.Background()
	for name, x := range map[string]lasuitev1alpha1.RecordedRealm{
		"plain":    {Name: "guess", FromSpec: true},
		"verified": {Name: "guess", FromSpec: true, Verified: true},
		"kept":     {Name: "guess", FromSpec: true, Revoked: true, Kept: []string{"docs"}},
	} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "another-platform",
			Endpoint: "https://sso.other.example.org", Realms: []lasuitev1alpha1.RecordedRealm{x, {Name: "recorded"}}}
		if err := r.recordRealm(ctx, s, sp, identity.RealmName(s), false); err != nil {
			t.Fatal(err)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), "guess"); e != nil {
			t.Errorf("%s entry FromSpec: an entry of the platform %+v", name, e)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), "recorded"); e == nil || e.Reason != residualRecordMismatch {
			t.Errorf("%s: the recorded realm %+v, want RecordMismatch", name, e)
		}
	}
}
