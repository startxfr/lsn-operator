/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-main's R3 on 11809675 (zz_r3reach_test.go). Adapted to the fold of that verdict: each spec replayed a reader who
// follows the text of 11809675 and showed the step reached; it now checks that the text names the action of F1, F2 or B1, replays a
// reader who follows that text, and fails if the step is still reached:
//   - TestR3ExternalNoAnswerThenStep: the lever of F1 is in the text (setup anchor), the reader deletes this platform's Secret of
//     adminSecretRef, and the next answered pass must not delete lsn-operator;
//   - TestR3ToStopKeptInitialAdminThenDelete: To stop holds the sentence of F2, the reader does not delete the Secret of the client,
//     and the passes after it must not run the step;
//   - TestR3UntaggedRemoveWithoutStrip: the gate of B1 comes right before "remove it", the reader strips first (lsn-operator made
//     again without the roles of the former realm: the fake has no remove of a client role), and the step must not copy them.
// Changed for lint: err is declared by := (staticcheck ST1023).

// Reviewer R3 (read-only copy): reachability of three literal readings. Fake data only (example.org, fake-* names).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r3External: an external Keycloak with the mark of this target, a tagged lsn-operator of v0.5 holding another realm's roles.
func r3External(t *testing.T) (*SuitePlatformReconciler, *lasuitev1alpha1.SuitePlatform, bootstrapTarget, *keycloak.Fake, client.Client) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	own := identity.OperatorClientID("dev")
	objs := []client.Object{sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationBootstrapped: target.marker, annotationLegacyPending: target.marker}},
			Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-admin-ref"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}},
	}
	ctx := context.Background()
	f := keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(f, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	return &SuitePlatformReconciler{Client: c, Scheme: scheme}, sp, target, f, c
}

// TestR3ExternalNoAnswerThenStep: the client login gets no answer; the reason says "give the operator no admin back"; a reader who keeps
// lsn-operator and stops leaves the admin of adminSecretRef in place; the next pass that answers deletes lsn-operator.
func TestR3ExternalNoAnswerThenStep(t *testing.T) {
	for _, where := range []string{"client login", "admin login (pendingWhy)", "admin login, gateway 401 (pendingWhy)"} {
		r, sp, target, f, c := r3External(t)
		down := true
		r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			_, isAdmin := cr.(keycloak.AdminPassword)
			err := keycloak.TransportError("log in", context.DeadlineExceeded)
			if where == "admin login, gateway 401 (pendingWhy)" {
				err = &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true}
			}
			if down && (isAdmin == (where != "client login")) {
				return refusing{Admin: f, refuse: func() bool { return true }, err: err}, nil
			}
			return f, nil
		}
		why, note, err := r.bootstrapOperatorClient(context.Background(), sp, target)
		if err != nil {
			t.Fatal(err)
		}
		text := why + note
		t.Logf("%s, pass 1: %q", where, text)
		if !strings.Contains(text, "delete this platform's Secret <adminSecretRef> if it is there") {
			t.Fatalf("%s: the text names no lever (F1): %q", where, text)
		}
		// The reader follows the lever: this platform's Secret of adminSecretRef goes (never the admin itself).
		if err := c.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: "fake-admin-ref"}}); err != nil {
			t.Fatalf("%s: the admin Secret is not there: %v", where, err)
		}
		down = false
		why, note, err = r.bootstrapOperatorClient(context.Background(), sp, target)
		if err != nil {
			t.Fatal(err)
		}
		gone := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		t.Logf("%s, pass 2: lsn-operator gone %v; why %q; note %.300q", where, gone, why, note)
		if gone {
			t.Errorf("%s: REACHED: the reader followed the lever, and the next pass still deleted lsn-operator", where)
		}
	}
}

// TestR3ToStopKeptInitialAdminThenDelete: managed, a foreign mark (initial admin kept enabled), lsn-operator there; To stop with the
// initial admin kept (M1: not is_temporary_admin), regenerate the secret, then "delete the Secret only after that, if at all".
func TestR3ToStopKeptInitialAdminThenDelete(t *testing.T) {
	ctx := context.Background()
	d := newD3(t)
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Enabled: true,
		Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Annotations: map[string]string{annotationBootstrapped: "kc-uid",
			annotationLegacyPending: "url:https://old.example.org"}},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake")}}); err != nil {
		t.Fatal(err)
	}
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := cr.(keycloak.ClientCredentials); ok {
			if kc := d.fake.ClientByClientID(keycloak.MasterRealm, cc.ClientID); kc != nil && kc.Secret != cc.Secret {
				a, _ := inner(cfg, cr)
				return refusing{Admin: a, refuse: func() bool { return true }}, nil // unauthorized_client
			}
		}
		return inner(cfg, cr)
	}
	why, note := d.pass()
	t.Logf("pass 1 (foreign mark): why %q note %.200q", why, note)
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatal("setup: the step ran with a foreign mark")
	}
	// To stop: the initial admin is kept (M1); regenerate the secret of the client in Keycloak.
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	c.Secret = "fake-regenerated"
	if err := d.fake.UpdateClient(ctx, keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
	why, _ = d.pass()
	t.Logf("pass 2 (after the regenerate): why %.200q", why)
	// F2: while an admin that could not be disabled may log in, To stop says never to delete the Secret of the client.
	const f2 = "while an admin that you could not disable may log in (the residual of step d), or under the doubt of step d, never " +
		"delete the Secret `<name>-keycloak-operator-client` (a pass would bootstrap with it and run the step)"
	if !strings.Contains(tag23Doc(t), f2) {
		t.Fatalf("To stop has no sentence of F2: %q", f2)
	}
	_ = mustCreds(t, d) // the Secret of the client is still there
	for i := 3; i <= 4; i++ {
		why, note = d.pass()
		t.Logf("pass %d (the Secret kept, as F2 says): why %.200q note %.300q", i, why, note)
	}
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-cluster-realm")
	if gone || took {
		t.Errorf("REACHED: after To stop as F2 says it, the step still ran: lsn-operator gone %v, other realm's roles taken %v", gone, took)
	}
}

// TestR3UntaggedRemoveWithoutStrip: managed, an untagged client of the same name, the gate of d passed ("otherwise remove it"), no
// strip: the next pass copies the roles of a realm that this platform's Suites do not name.
func TestR3UntaggedRemoveWithoutStrip(t *testing.T) {
	ctx := context.Background()
	d := newD3(t)
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Enabled: true,
		Secret: "fake-untagged", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-former-platform-realm")
	why, _ := d.pass()
	t.Logf("pass 1: %q", why)
	low := strings.ToLower(why)
	if !strings.Contains(low, "otherwise, after the strip of step d, remove it") {
		t.Fatalf("the untagged text names no strip of step d right before \"remove it\" (B1): %q", why)
	}
	// The reader strips first: lsn-operator made again without the roles of the former realm (the fake removes no client role).
	d.fake.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	legacyClientOfV05(t, d)
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if err := d.fake.DeleteClient(ctx, keycloak.MasterRealm, c.ID); err != nil {
		t.Fatal(err)
	}
	d.pass()
	if holdsRealm(heldRoles(t, d), "fake-former-platform-realm") {
		t.Errorf("REACHED: the remove after the strip still let the step copy the roles of a realm that no record of this platform names")
	}
}
