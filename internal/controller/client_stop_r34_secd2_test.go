/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's read-only tree of its M3 break (round 33), file zz_secd2_test.go. Adapted anchors: secd2Pass
// also returns the client after the pass (secd2After); TestSecD2TheOtherStops reads the stop on it, not the why: the move puts a
// failed bootstrap in a note, so its why is empty with no write.
// lsn-security, round 33, break of lsn-main's D2-now (no write to the client while the refused record holds): the passes that never
// reach that record. Fake data only.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// secd2Own logs in with client credentials against the fake: a client that is gone or disabled is invalid_client, a secret that
// differs is unauthorized_client.
type secd2Own struct {
	keycloak.Admin
	f  *keycloak.Fake
	cr keycloak.ClientCredentials
}

func (a secd2Own) Login(context.Context) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, a.cr.ClientID)
	switch {
	case c == nil || !c.Enabled:
		return invalidClient()
	case c.Secret != a.cr.Secret:
		return unauthorizedClient()
	}
	return nil
}

type secd2Case struct {
	name     string
	external bool
	ann      map[string]string // on the Secret of the client; "<marker>" is replaced by the marker of the target
	secretID string            // the client id that the Secret names
	kcState  string            // "disabled", "deleted", "rotated": the client lsn-operator-dev in Keycloak
	legacy   bool              // an lsn-operator of v0.5 that works, with the secret of the Secret (the move path)
	given    bool              // managed: an admin given in the bootstrap-admin Secret, the initial admin refused
}

var secd2Dump strings.Builder

// secd2After is the client lsn-operator-dev after the last pass of secd2Pass, nil when it is gone (added on adoption).
var secd2After *keycloak.OIDCClient

func secd2Pass(t *testing.T, c secd2Case) (why string, enabled bool, secret string, ann map[string]string) {
	t.Helper()
	name, ns := "dev", "lasuite-dev"
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid-new")
	target := managedTarget(sp, kc)
	if c.external {
		target = externalTarget(keycloak.Config{URL: "https://kc-new.example.org"}, "fake-admin-ref")
	}
	ann = map[string]string{}
	for k, v := range c.ann {
		ann[k] = strings.ReplaceAll(v, "<marker>", target.marker)
	}
	own := identity.OperatorClientID(name)
	secretID := own
	if c.secretID != "" {
		secretID = c.secretID
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns,
		Name: identity.OperatorClientSecretName(name), Annotations: ann, ResourceVersion: ""},
		Data: map[string][]byte{keyClientID: []byte(secretID), keyClientSecret: []byte("fake-old")}}}
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-admin")
	if c.given {
		f.AddUser(keycloak.MasterRealm, "fake-given")
		objs = append(objs,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.givenSecret},
				Data: map[string][]byte{"username": []byte("fake-given"), "password": []byte("fake")}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret},
				Data: map[string][]byte{"username": []byte("fake-initial-refused"), "password": []byte("fake")}})
	} else {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}})
	}
	ctx := context.Background()
	kcSecret := "fake-old"
	if c.kcState == "rotated" {
		kcSecret = "fake-rotated-by-owner"
	}
	id, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: c.kcState != "disabled",
		Secret: kcSecret, ServiceAccountsEnabled: c.kcState != "sa-off", Public: c.kcState == "public",
		Attributes: map[string]string{keycloak.ManagedAttribute: name}})
	if err != nil {
		t.Fatal(err)
	}
	if c.kcState == "deleted" {
		if err := f.DeleteClient(ctx, keycloak.MasterRealm, id); err != nil {
			t.Fatal(err)
		}
	}
	if c.legacy {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake-old", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		switch v := cr.(type) {
		case keycloak.AdminPassword:
			if v.Username == "fake-initial-refused" {
				return revb27Admin{Admin: f, loginErr: &keycloak.Error{Op: "login", Status: 401, Login: true, LoginError: "invalid_grant",
					Message: "invalid_grant"}}, nil
			}
			return revb27Admin{Admin: f}, nil
		case keycloak.ClientCredentials:
			return secd2Own{Admin: f, f: f, cr: v}, nil
		}
		return nil, fmt.Errorf("unexpected credentials %T", cr)
	}
	why, _, err = r.bootstrapOperatorClient(ctx, sp, target)
	if err != nil {
		why = "ERROR: " + err.Error()
	}
	s := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: ns, Name: identity.OperatorClientSecretName(name)}, s); err != nil {
		t.Fatal(err)
	}
	secd2After = f.ClientByClientID(keycloak.MasterRealm, own)
	if cl := secd2After; cl != nil {
		return why, cl.Enabled, cl.Secret, s.Annotations
	}
	return why, false, "", s.Annotations
}

// TestSecD2TheRecordIsNotReached: each pass below writes the client lsn-operator-dev while no refused record of this target is there,
// so a gate on client-refused (any value of this target) or on recorded+errRefused never sees it.
func TestSecD2TheRecordIsNotReached(t *testing.T) {
	cases := []secd2Case{
		{name: "external, a new URL (bootstrapped on the former URL), client disabled", external: true,
			ann: map[string]string{annotationBootstrapped: "url:https://kc-old.example.org"}, kcState: "disabled"},
		{name: "external, a new URL, refused on the former URL (client-refused of another marker), client disabled", external: true,
			ann: map[string]string{annotationBootstrapped: "url:https://kc-old.example.org",
				annotationClientRefused: "url:https://kc-old.example.org"}, kcState: "disabled"},
		{name: "external, no record (Secret made again by a maker or a restore without annotations), client disabled", external: true,
			kcState: "disabled"},
		{name: "external, no record, client deleted", external: true, kcState: "deleted"},
		{name: "external, a new URL, client secret regenerated by its owner", external: true,
			ann: map[string]string{annotationBootstrapped: "url:https://kc-old.example.org"}, kcState: "rotated"},
		{name: "managed, Keycloak resource made again over a kept database, given admin, client disabled", given: true,
			ann: map[string]string{annotationBootstrapped: "kc-uid-old"}, kcState: "disabled"},
		{name: "managed, Keycloak resource made again, given admin, client deleted", given: true,
			ann: map[string]string{annotationBootstrapped: "kc-uid-old"}, kcState: "deleted"},
		{name: "external, this target's legacy mark, no record, client disabled", external: true,
			ann: map[string]string{annotationLegacyPending: "<marker>"}, kcState: "disabled"},
		{name: "external, a foreign legacy mark, no record, client disabled", external: true,
			ann: map[string]string{annotationLegacyPending: "url:https://kc-old.example.org"}, kcState: "disabled"},
		{name: "move: Secret names lsn-operator (works), lsn-operator-dev disabled", external: true,
			secretID: identity.LegacyOperatorClientID, legacy: true, kcState: "disabled"},
		{name: "move, managed with a given admin: lsn-operator-dev disabled", given: true,
			secretID: identity.LegacyOperatorClientID, legacy: true, kcState: "disabled"},
	}
	for _, c := range cases {
		why, en, sec, ann := secd2Pass(t, c)
		old := sec == "fake-old"
		fmt.Fprintf(&secd2Dump, "=== %s\nafter: enabled %v secret-is-old %v secret-is-owner's %v ann %v\nwhy %q\n\n", c.name, en, old,
			sec == "fake-rotated-by-owner", ann, why)
		switch {
		case en && old && c.kcState != "rotated":
			t.Errorf("%s: REACHED: revoked client written back with the old secret, with no refused record of this target", c.name)
		case en && old && c.kcState == "rotated":
			t.Errorf("%s: REACHED: the secret that the owner regenerated is replaced by the old one", c.name)
		case en && c.kcState == "disabled":
			t.Errorf("%s: REACHED: a client that someone disabled is enabled again (secret now old %v)", c.name, old)
		}
	}
}

// TestSecD2TheOtherStops: a person's stop that is not a disable (service accounts off, a public client), on unrecorded paths and on
// the move: the recorded path reads these as unauthorized_client and never writes (bs:400); here the write undoes them.
func TestSecD2TheOtherStops(t *testing.T) {
	for _, st := range []string{"sa-off", "public"} {
		for _, c := range []secd2Case{
			{name: st + ", external, a new URL", external: true,
				ann: map[string]string{annotationBootstrapped: "url:https://kc-old.example.org"}, kcState: st},
			{name: st + ", managed, Keycloak resource made again, given admin", given: true,
				ann: map[string]string{annotationBootstrapped: "kc-uid-old"}, kcState: st},
			{name: st + ", move on external", external: true, secretID: identity.LegacyOperatorClientID, legacy: true, kcState: st},
		} {
			why, en, sec, ann := secd2Pass(t, c)
			fmt.Fprintf(&secd2Dump, "=== stop %s\nafter: enabled %v secret-is-old %v ann %v\nwhy %q\n\n", c.name, en, sec == "fake-old", ann, why)
			if cl := secd2After; cl == nil || st == "sa-off" && cl.ServiceAccountsEnabled || st == "public" && !cl.Public ||
				sec != "fake-old" {
				t.Errorf("%s: REACHED: the stop is undone by a write, why %q (secret now old %v)", c.name, why, sec == "fake-old")
			}
		}
	}
}

func TestSecD2Dump(t *testing.T) {
	if p := os.Getenv("SECD2_DUMP"); p != "" {
		_ = os.WriteFile(p, []byte(secd2Dump.String()), 0o600)
	}
}
