/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-main's R2 on 55ee97a5 (zz_r2proof_test.go), as given unless said below.

// Changed: the licence header; this line said "R2 reviewer proof only (not for the repo)": M7 of lsn-main's verdict on 55ee97a5
// adopts it. R2's proof: a mark of another target that has this target's marker as a prefix never runs the step.

import (
	"context"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestR2APrefixForeignMarkNeverRunsTheStep(t *testing.T) {
	for _, suffix := range []string{"/auth", "-old"} {
		d := newD3(t)
		withKeycloak26(d)
		ctx := context.Background()
		tg := testTarget()
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		foreign := tg.marker + suffix
		markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", foreign)
		s := mustCreds(t, d)
		s.Annotations[annotationBootstrapped] = tg.marker
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
		gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		t.Logf("external, mark %q: why %.80q err %v gone %v note %.120q", foreign, why, err, gone, note)
		if gone {
			t.Errorf("external: a mark of another target (%q) ran the step: lsn-operator deleted", foreign)
		}
	}
	// Managed: a mark of another Keycloak resource whose value starts with this UID.
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	legacyClientOfV05(t, d)
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid-former"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	d.give()
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	t.Logf("managed, mark kc-uid-former: why %.80q gone %v note %.120q", why, gone, note)
	if gone {
		t.Error("managed: a mark of another Keycloak resource (kc-uid-former) ran the step: lsn-operator deleted")
	}
}
