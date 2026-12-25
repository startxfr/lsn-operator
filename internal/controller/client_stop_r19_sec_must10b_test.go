/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's R11 on 6d5953e3 (zz_sec19_*), renamed.

// lsn-security R11 on 6d5953e3, check of lsn-main's MUST 10b: a Secret that names another client than lsn-operator but carries a
// v0.5 mark equal to this target (restored from another platform on the same URL whose step is still to do) moves with no mark
// written, but the mark that is already there stays, and finishBootstrap's step then copies from and deletes the fixed lsn-operator.

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestR19SecAnEqualMarkOnASecretOfAnotherClientNeverRunsTheStep(t *testing.T) {
	const url = "https://kc.example.org"
	for _, c := range []struct {
		name, id, secret string
		exists, control  bool
	}{
		{"the client of another platform, which logs in", "lsn-operator-other", "fake-x", true, false},
		{"a client id with a newline, gone", "lsn-operator\n", "shared", false, false},
		{"control: lsn-operator that logs in", identity.LegacyOperatorClientID, "shared", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			ctx := context.Background()
			legacyClientOfV05(t, d) // tagged true, secret "shared"
			grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
			if c.exists {
				if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: c.id, Enabled: true,
					Secret: c.secret, ServiceAccountsEnabled: true}); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
				Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev"),
				Annotations: map[string]string{annotationLegacyPending: "url:" + url}},
				Data: map[string][]byte{keyClientID: []byte(c.id), keyClientSecret: []byte(c.secret)}}); err != nil {
				t.Fatal(err)
			}
			tg := externalTarget(keycloak.Config{URL: url}, identity.InitialAdminSecretName("dev"))
			if tg.marker != "url:"+url {
				t.Fatalf("setup: marker %q", tg.marker)
			}
			var whys, notes []string
			for i := 0; i < 3; i++ {
				why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
				if err != nil {
					t.Fatal(err)
				}
				whys, notes = append(whys, why), append(notes, note)
			}
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			if c.control {
				if !gone {
					t.Errorf("control: lsn-operator was not taken over: whys %q notes %q", whys, notes)
				}
				return
			}
			if gone {
				t.Errorf("Secret naming %q with a mark of this target: lsn-operator, never proven, was copied and deleted "+
					"(whys %q, notes %q, mark now %q)", c.id, whys, notes, d.annotations()[annotationLegacyPending])
			}
		})
	}
}
