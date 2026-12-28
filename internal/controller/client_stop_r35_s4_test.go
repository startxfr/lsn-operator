/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The early finding of lsn-main's round 35 (class 4 on a Keycloak that the operator runs, class 1 on an external one with the mark of
// this target): the S-4 sentence of identity.md, A refused client, ordered the enable and the way out with no gate of step d and no
// lever. Its fix gates it: on a Keycloak that the operator runs, only after the strip of step d; on an external one whose step of v0.5
// is still to do, the lever first. Fake data only.
//
// Adopted from lsn-main's R3 (zz_r3r35_s4_test.go: TestR3R35S4TheWayOutHasNoGate, TestR3R35S4TheEnableWithNoGate,
// TestR3R35EveryOrderOfTheWayOutIsGated). Adapted anchors: the "REACHED" asserts are inverted. The text halves require the gate before
// the enable and the way out. The effect halves follow the fixed sentence in the state that it guards (a tagged lsn-operator that
// another platform may use): on a Keycloak that the operator runs the reader stops at the gate; on an external one the reader applies
// the lever first; the next pass runs no step. R3's ungated order is kept as the control: it runs the step, so the gate is what holds.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r35S4Head is the head of the S-4 sentence of identity.md, A refused client.
const r35S4Head = "(if the revocation was for a leaked secret: "

// r35Doc is identity.md, whitespace folded.
func r35Doc(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "identity.md"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(raw)), " ")
}

// TestR35S4TheWayOutIsGated (R3's TestR3R35S4TheWayOutHasNoGate, inverted): the S-4 sentence names the strip of step d (a Keycloak
// that the operator runs) and the lever (an external one with the step of v0.5 to do) before the enable and the way out. The effect,
// on a Keycloak that the operator runs with a tagged lsn-operator of v0.5 and a client recorded as refused (disabled): the reader who
// stops at the gate changes nothing, and the next pass runs no step; the control, the order with no gate (regenerate, enable, then the
// way out), runs it.
func TestR35S4TheWayOutIsGated(t *testing.T) {
	doc := r35Doc(t)
	i := strings.Index(doc, r35S4Head)
	if i < 0 {
		t.Fatal("no S-4 sentence")
	}
	s := doc[i : i+strings.Index(doc[i:], "then the way out)")+len("then the way out)")]
	strip, lever := strings.Index(s, "only after the strip of step d"), strings.Index(s, "delete this platform's Secret `<adminSecretRef>`")
	enable := strings.Index(s, "before you enable the client")
	if strip < 0 || lever < 0 || enable < 0 || strip > enable || lever > enable {
		t.Errorf("the S-4 sentence does not gate the enable and the way out (strip %d, lever %d, enable %d): %q", strip, lever, enable, s)
	}
	ctx := context.Background()
	for _, gated := range []bool{true, false} {
		x := r34m3New(t, r34m3World{stop: "disabled", ann: map[string]string{annotationBootstrapped: "<marker>"}})
		r35Legacy(t, x.f)
		if why, _, err := x.pass(t); err != nil || x.writes() != 0 {
			t.Fatalf("pass 1: err %v, %d writes, why %q", err, x.writes(), why)
		}
		if !gated { // the control: the order with no gate
			c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			c.Secret, c.Enabled = "fake-regenerated", true
			if err := x.f.UpdateClient(ctx, keycloak.MasterRealm, *c); err != nil {
				t.Fatal(err)
			}
			if err := x.c.Delete(ctx, x.creds(t)); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := x.pass(t)
		gone := x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		if err != nil || gone == gated {
			t.Errorf("gated %v: err %v, lsn-operator deleted %v (want %v)", gated, err, gone, !gated)
		}
	}
}

// TestR35S4TheEnableIsGated (R3's TestR3R35S4TheEnableWithNoGate, inverted): the state that stoppedText names (the client stopped,
// never bootstrapped on this target, an admin that works, a tagged lsn-operator of v0.5 there). Following the fixed sentence: on a
// Keycloak that the operator runs, the reader stops at the gate of step d; on an external one with the mark of this target, the reader
// first deletes this platform's Secret of adminSecretRef, then regenerates and enables the client. The next pass runs no step. The
// control: the regenerate and the enable with no gate run it, on both.
func TestR35S4TheEnableIsGated(t *testing.T) {
	ctx := context.Background()
	for _, external := range []bool{false, true} {
		for _, gated := range []bool{true, false} {
			ann := map[string]string{}
			if external {
				ann[annotationLegacyPending] = "<marker>"
			}
			x := r34m3New(t, r34m3World{external: external, stop: "disabled", ann: ann})
			r35Legacy(t, x.f)
			if why, _, err := x.pass(t); err != nil || x.writes() != 0 || !strings.Contains(why, "is disabled in Keycloak") {
				t.Fatalf("external %v, pass 1: err %v, %d writes, why %.200q", external, err, x.writes(), why)
			}
			if gated && external {
				if err := x.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: x.sp.Spec.Namespace,
					Name: x.target.adminSecret}}); err != nil {
					t.Fatal(err)
				}
			}
			if !gated || external {
				c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
				c.Secret, c.Enabled = "fake-regenerated", true
				if err := x.f.UpdateClient(ctx, keycloak.MasterRealm, *c); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := x.pass(t)
			gone := x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			if err != nil || gone == gated {
				t.Errorf("external %v, gated %v: err %v, lsn-operator deleted %v (want %v)", external, gated, err, gone, !gated)
			}
		}
	}
}

// TestR35EveryOrderOfTheWayOutIsGated (R3's spec, the rule of TestTheTag31DocSentences widened from "first the way out (" to every
// order of the way out): each "then the way out", "then use the way out" and "first the way out" of identity.md has the strip of step
// d, or "under its gate", in the 600 bytes before it.
func TestR35EveryOrderOfTheWayOutIsGated(t *testing.T) {
	doc := r35Doc(t)
	n := 0
	for _, order := range []string{"then the way out", "then use the way out", "first the way out"} {
		for i := 0; ; {
			k := strings.Index(doc[i:], order)
			if k < 0 {
				break
			}
			at := i + k
			i = at + len(order)
			n++
			window := doc[max(0, at-600):at]
			if !strings.Contains(window, "after the strip of step d") && !strings.Contains(window, "under its gate") {
				t.Errorf("UNGATED: %q at %d: ...%s", order, at, doc[max(0, at-400):min(len(doc), at+40)])
			}
		}
	}
	if n < 4 {
		t.Errorf("setup: %d orders of the way out found", n)
	}
}
