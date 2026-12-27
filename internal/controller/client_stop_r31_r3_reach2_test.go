/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-main's R3 on 11809675 (zz_r3reach2_test.go). Adapted to the fold of that verdict (F4): the reason of the first
// refused pass now says that an admin of the operator enables the client again, and how to take it out (in full on an external
// Keycloak; on a Keycloak that the operator runs, the pointer to identity.md, A refused client, of lsn-main's ruling, form 2). The
// spec checks that text, replays a reader who takes the admin out (external: this platform's Secret of adminSecretRef deleted;
// managed: the temporary initial admin disabled, as step d says for temp-admin), and fails if the next pass enables the client.

// Reviewer R3 (read-only copy): the first refused pass with an admin login with no answer. Fake data only.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestR3FirstRefusedPassNoAnswerRevives: the client of the operator is disabled in Keycloak (maybe a revocation), the admin login of the
// first refused pass gets no answer; the reason says "keep it as it is ... stop there"; a reader who does so changes nothing; the next
// pass that answers enables the client again with the clientSecret of the Secret.
func TestR3FirstRefusedPassNoAnswerRevives(t *testing.T) {
	for _, external := range []bool{false, true} {
		var r *SuitePlatformReconciler
		var f *keycloak.Fake
		var run func() (string, string)
		var takeOut func()
		if external {
			rr, sp, target, ff, cl := r3External(t)
			r, f = rr, ff
			takeOut = func() {
				if err := cl.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
					Name: "fake-admin-ref"}}); err != nil {
					t.Fatal(err)
				}
			}
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return ff, nil }
			run = func() (string, string) {
				why, note, err := r.bootstrapOperatorClient(context.Background(), sp, target)
				if err != nil {
					t.Fatal(err)
				}
				return why, note
			}
		} else {
			d := newD3(t)
			d.pass() // bootstrapped; the initial admin is retired here, so give it a mark of this target to keep one enabled
			s := mustCreds(t, d)
			s.Annotations[annotationLegacyPending] = "kc-uid"
			delete(s.Annotations, annotationAdminRetired)
			if err := d.c.Update(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			legacyClientOfV05(t, d)
			if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil { // kept enabled under the mark
				t.Fatal(err)
			}
			r, f = d.r, d.fake
			run = d.pass
			takeOut = func() {
				if err := d.fake.DisableUser(context.Background(), keycloak.MasterRealm, "temp-admin"); err != nil {
					t.Fatal(err)
				}
				d.initial = true // Keycloak refuses the disabled initial admin from now on (the d3 fixture)
			}
		}
		c := f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID("dev"))
		c.Enabled = false // an admin of Keycloak disabled it (maybe a revocation)
		if err := f.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
			t.Fatal(err)
		}
		down := true
		inner := r.NewKeycloakAdmin
		r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			a, err := inner(cfg, cr)
			if err != nil {
				return nil, err
			}
			if _, ok := cr.(keycloak.ClientCredentials); ok {
				if kc := f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID("dev")); kc == nil || !kc.Enabled {
					return refusing{Admin: a, refuse: func() bool { return true }, err: &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized,
						Login: true, Message: "invalid_client", LoginError: "invalid_client"}}, nil
				}
				return a, nil
			}
			if down {
				return refusing{Admin: a, refuse: func() bool { return true }, err: keycloak.TransportError("log in", context.DeadlineExceeded)}, nil
			}
			return a, nil
		}
		why, _ := run()
		t.Logf("external %v, pass 1: %q", external, why)
		// Adapted (E and lsn-main's short managed form, M3 of its verdict on 6270e979): the operator never enables a disabled client;
		// on an external Keycloak the whole rule, then F4's take-out.
		want := "the operator never enables a disabled client (identity.md, A refused client)"
		if external {
			want = stoppedNever + ": take it out first (delete this platform's Secret <adminSecretRef>"
		}
		if !strings.Contains(why, want) {
			t.Fatalf("external %v: the reason does not say what the operator does with a stopped client (E, F4): %q", external, why)
		}
		takeOut() // the reader takes that admin out, as the text says
		down = false
		why, note := run()
		kc := f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID("dev"))
		t.Logf("external %v, pass 2: client enabled %v secret %q; lsn-operator gone %v; why %.200q note %.200q", external, kc.Enabled, kc.Secret,
			f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil, why, note)
		if kc.Enabled {
			t.Errorf("external %v: REACHED: the admin taken out as the text says, the next pass still enabled the client", external)
		}
	}
}
