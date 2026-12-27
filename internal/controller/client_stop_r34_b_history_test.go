/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security (round 34), file zz_revb34_history_test.go. Adapted anchors (lint, on adoption):
// x.pass(t) returns two values (unparam on revb34Run.pass, client_stop_r34_b_flow_test.go).
// Reviewer B of lsn-security, round 33: case (iii) of refusedPassWhy reached from a refused history. Fake data only (example.org
// hosts, fake-* names and values).

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevB34CaseIIIFromARefusedHistory: an external Keycloak with the mark of this target; someone replaced the client of the platform
// by an untagged one of the same id (the own client is refused: invalid_client); the admin of adminSecretRef works. Pass 1 (first
// refused pass) and pass 2 (second) put "remove it" after "; otherwise, " (the branch where no other platform may log in with
// lsn-operator). A person then removes client-refused, which identity.md calls safe: pass 3 is case (iii), and "remove it" comes first.
// The reader removes the untagged client: pass 4 runs the step on lsn-operator. Expected: FAILS on 6270e979 (pass 3).
// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the refused passes write nothing and give the gate's text, which
// holds no "remove it"; the record of the bootstrap stays, so a person who removes client-refused gets the gate again at pass 3 (the
// pass is still recorded and refused), never case (iii); nothing reaches lsn-operator.
func TestRevB34CaseIIIFromARefusedHistory(t *testing.T) {
	w := revb34World{external: true, mark: "own", bootstrapped: true, untagged: true, clientErr: invalidClient()}
	x := revb34New(t, &w)
	ctx := context.Background()
	for pass := 1; pass <= 2; pass++ {
		why, ran := x.pass(t)
		if ran || !strings.Contains(why, refusedGateWhy) || strings.Contains(why, "remove it") {
			t.Fatalf("setup, pass %d: ran %v, why %q", pass, ran, why)
		}
		r33CheckA(t, fmt.Sprintf("pass %d", pass), why)
	}
	creds := &corev1.Secret{}
	key := client.ObjectKey{Namespace: x.sp.Spec.Namespace, Name: identity.OperatorClientSecretName(x.sp.Name)}
	if err := x.r.Get(ctx, key, creds); err != nil {
		t.Fatal(err)
	}
	if creds.Annotations[annotationClientRefused] == "" || creds.Annotations[annotationBootstrapped] == "" {
		t.Fatalf("setup: not the record of a refused client, with its bootstrap record kept: %v", creds.Annotations)
	}
	delete(creds.Annotations, annotationClientRefused) // the person removes client-refused
	if err := x.r.Update(ctx, creds); err != nil {
		t.Fatal(err)
	}
	why3, ran3 := x.pass(t)
	t.Logf("pass 3: %q", why3)
	if ran3 || !strings.Contains(why3, refusedGateWhy) || strings.Contains(why3, "remove it") {
		t.Errorf("pass 3, client-refused removed: not the gate (ran %v): %q", ran3, why3)
	}
	r33CheckA(t, "pass 3", why3)
	u := x.f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID(x.sp.Name))
	if u == nil || u.Owner() != "" {
		t.Errorf("the untagged client was touched: %+v", u)
	}
}
