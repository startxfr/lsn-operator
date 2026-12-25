/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on d11615fd (zz_revb22_found_test.go), unchanged but this line.

// Reviewer B (RBAC and failure modes) of the gate on d11615fd: found when the step of D3 has no admin. Fake data only.

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
)

// N-5: managed Keycloak, a move from lsn-operator that Keycloak says is gone; the check of D3 then finds a tagged lsn-operator, and the
// step has no admin (the Secret of the initial admin is gone by then). The pass says "not deleted yet", so it must never say that
// lsn-operator "is not on this Keycloak". Expected: PASS on d11615fd (kills the mutant that sets found only once an admin works).
func TestRevB22AGoneMoveWhoseStepHasNoAdminNeverSaysNotHere(t *testing.T) {
	d := newD3(t)
	lookups, deletes := 0, 0
	revB21Wire(d, revB21Admin{f: d.fake, lookups: &lookups, deletes: &deletes, before: func(n int) {
		if n != 3 { // the lookup of the check of D3, after the two lookups of the move (legacyGone, giveLegacyRoles)
			return
		}
		revB21Appear(d)
		if err := d.c.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.InitialAdminSecretName("dev")}}); err != nil {
			t.Fatal(err)
		}
	}})
	v05Secret(t, d, "shared") // lsn-operator is not in Keycloak: invalid_client, then not found
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" || lookups != 3 || deletes != 0 {
		t.Fatalf("setup: why %q err %v lookups %d deletes %d", why, err, lookups, deletes)
	}
	if !strings.Contains(note, "is not deleted yet") || strings.Contains(note, "of the operator v0.5 is not on this Keycloak") ||
		!strings.Contains(note, goneLegacyClauses) {
		t.Errorf("a step of D3 with no admin after a gone move: %q", note)
	}
}
