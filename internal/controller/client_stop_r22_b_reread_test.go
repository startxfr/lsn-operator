/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on d11615fd (zz_revb22_reread_test.go), unchanged but this line.

// Reviewer B (RBAC and failure modes) of the gate on d11615fd: clearOwnMark when its re-read fails. Fake data only.

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// N-6: a conflict at the clear, then a re-read that fails: clearOwnMark gives the conflict back, so the pass ends there, with the mark
// of this target, and no admin goes in it (managed Keycloak, outside a move). Expected: PASS on d11615fd (kills the mutant that returns
// nil on a failed re-read: the pass then retires the initial admin with the mark still set).
func TestRevB22AFailedReReadAtTheClearEndsThePassBeforeAnAdminGoes(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	tg := managedTarget(d.sp, d.kc)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired) // an admin is about to go again: the check runs
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	touched, readFails := false, false
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		sec, ok := obj.(*corev1.Secret)
		if !ok || touched || sec.Name != identity.OperatorClientSecretName("dev") || sec.Annotations[annotationLegacyPending] != "" ||
			mustCreds(t, d).Annotations[annotationLegacyPending] != tg.marker {
			return
		}
		touched = true // the clear after the step
		cur := mustCreds(t, d)
		cur.Annotations["example.org/touched"] = "fake"
		if err := d.c.Update(ctx, cur); err != nil {
			t.Fatal(err)
		}
		readFails = true
	}}
	d.r.APIReader = revb22Reader{Reader: d.c, fail: func(key client.ObjectKey) bool {
		return readFails && key.Name == identity.OperatorClientSecretName("dev")
	}}
	_, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	deleted := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	if !touched || !deleted {
		t.Fatalf("setup: no conflict at the clear (%v), or no delete (%v): err %v", touched, deleted, err)
	}
	if err == nil || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationLegacyPending] != tg.marker {
		t.Errorf("a failed re-read at the clear: err %v, initial admin disabled %v, mark %q", err,
			d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"), d.annotations()[annotationLegacyPending])
	}
}
