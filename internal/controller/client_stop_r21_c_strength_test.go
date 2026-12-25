/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R12 on 4c1b6cdb (zz_revc21_strength_test.go), unchanged but this line and "Scratch specs." taken out of its
// header.

// Reviewer C (test strength) of the gate on 4c1b6cdb: two call sites of the fold that no spec of the commit pins (mutants that survive
// the whole package): the lock of the mark written by the check of D3, and the condition of d3RanNote. Fake data only.

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevC21TheCheckWritesItsMarkUnderTheLock: the check of D3 writes the mark of this Keycloak with the resourceVersion of the pass. A
// foreign mark written in the window (a person, a restore) gives a conflict and stays; it is never overwritten, and the step does not
// run in that pass. Survives on 4c1b6cdb with setAnnotation in place of setLegacyPending at the check (mutant M2).
func TestRevC21TheCheckWritesItsMarkUnderTheLock(t *testing.T) {
	d := newD3(t)
	d.pass() // bootstraps lsn-operator-dev, retires the initial admin
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired) // an admin is about to go again: the check runs
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	const foreign = "url:https://other.example.org"
	tg := managedTarget(d.sp, d.kc)
	raced := false
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		sec, ok := obj.(*corev1.Secret)
		if !ok || raced || sec.Annotations[annotationLegacyPending] != tg.marker {
			return
		}
		raced = true
		r19SetLegacyMark(t, d, foreign)
	}}
	_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	if !raced {
		t.Fatalf("the check wrote no mark: %v", err)
	}
	if got := d.annotations()[annotationLegacyPending]; got != foreign {
		t.Errorf("the foreign mark written during the pass is overwritten: %q (err %v)", got, err)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("the step ran in the pass of a conflicting mark (err %v)", err)
	}
}

// TestRevC21ANormalMoveSaysNoStepOfD3: a move from lsn-operator that logs in (external Keycloak) copies its roles and runs the step
// through its own mark: the note never says "the move copied no role ... the check of the operator found ... which it runs". Survives on
// 4c1b6cdb with "case f.ran:" in moveNotes (mutant M6).
func TestRevC21ANormalMoveSaysNoStepOfD3(t *testing.T) {
	for _, tg := range []bootstrapTarget{testTarget(), {}} {
		d := newD3(t)
		withKeycloak26(d)
		if tg.marker == "" {
			tg = managedTarget(d.sp, d.kc)
		}
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		v05Secret(t, d, "shared")
		whys, notes := passes(t, d, tg, 1)
		if whys[0] != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" ||
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil || !holdsRealm(heldRoles(t, d), "other-realm") {
			t.Fatalf("%s: no move with its step: %q %q", tg.marker, whys, notes)
		}
		if strings.Contains(notes[0], d3RanNote) {
			t.Errorf("%s: a normal move says that it copied no role and that the check of D3 ran: %q", tg.marker, notes[0])
		}
	}
}
