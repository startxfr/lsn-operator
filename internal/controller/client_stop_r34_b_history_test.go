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
func TestRevB34CaseIIIFromARefusedHistory(t *testing.T) {
	w := revb34World{external: true, mark: "own", bootstrapped: true, untagged: true, clientErr: invalidClient()}
	x := revb34New(t, &w)
	ctx := context.Background()
	inBranch := func(why string) bool {
		b := strings.Index(why, legacyDeleteOnceStop+"; otherwise, ")
		a := strings.Index(why, "otherwise remove it")
		return b >= 0 && a > b
	}
	for pass := 1; pass <= 2; pass++ {
		why, ran := x.pass(t)
		if ran || !strings.Contains(why, "otherwise remove it") {
			t.Fatalf("setup, pass %d: ran %v, why %q", pass, ran, why)
		}
		if !inBranch(why) {
			t.Errorf("pass %d: \"remove it\" outside the otherwise branch of the mark: %q", pass, why)
		}
	}
	creds := &corev1.Secret{}
	key := client.ObjectKey{Namespace: x.sp.Spec.Namespace, Name: identity.OperatorClientSecretName(x.sp.Name)}
	if err := x.r.Get(ctx, key, creds); err != nil {
		t.Fatal(err)
	}
	if creds.Annotations[annotationClientRefused] == "" || creds.Annotations[annotationBootstrapped] != "" {
		t.Fatalf("setup: not the record of a refused client whose bootstrap record was dropped: %v", creds.Annotations)
	}
	delete(creds.Annotations, annotationClientRefused) // the person removes client-refused (identity.md: safe)
	if err := x.r.Update(ctx, creds); err != nil {
		t.Fatal(err)
	}
	why3, ran3 := x.pass(t)
	t.Logf("pass 3: %q", why3)
	if ran3 || !strings.Contains(why3, "otherwise remove it") {
		t.Fatalf("setup, pass 3: ran %v, why %q", ran3, why3)
	}
	u := x.f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID(x.sp.Name))
	if err := x.f.DeleteClient(ctx, keycloak.MasterRealm, u.ID); err != nil { // the reader follows "otherwise remove it"
		t.Fatal(err)
	}
	x.w.clientErr = nil
	why4, ran4 := x.pass(t)
	t.Logf("pass 4: the step ran (lsn-operator deleted): %v; why %q", ran4, why4)
	if !inBranch(why3) {
		t.Errorf("pass 3 (case iii): \"remove it\" before the lever of F1 and outside the otherwise branch of the mark; after it, pass 4 "+
			"ran the step on lsn-operator: %v", ran4)
	}
}
