/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 7fb78708 (zz_revb24_gw_test.go), with TestRevB24ADeleteAnsweredWith504FailsClosed (a residual, the operator cannot tell; its note since lsn-main's NIT on 5442041a) and TestRevB24APlainMoveSaysTheStepInItsEventOnly (N4: the doc says so) adapted.

// Reviewer B of the gate on 7fb78708, Q5: a delete of lsn-operator that takes effect while its answer is a 504 of a gateway. Fake data
// only.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb24DeleteThen504 deletes lsn-operator, then answers 504, as a gateway that timed out after Keycloak did the delete.
type revb24DeleteThen504 struct {
	keycloak.Admin
	f *keycloak.Fake
}

func (a revb24DeleteThen504) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		if err := a.Admin.DeleteClient(ctx, realm, id); err != nil {
			return err
		}
		return &keycloak.Error{Op: "delete client", Status: http.StatusGatewayTimeout, Message: "fake gateway timeout"}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// Q5 (S-9 class): the step copied the roles of lsn-operator to lsn-operator-dev and its delete took effect, but the answer was a 504.
// deleted is false: pass 1 says "not deleted yet"; pass 2 finds it gone and says nothing. Neither an event nor a note ever says that
// the roles were copied or the client deleted. Expected: FAIL on 7fb78708 (NIT, the operator cannot tell; the mark and the admins are
// kept in pass 1, so it fails closed).
// Adapted: a residual, accepted by lsn-main on 5442041a (the operator cannot tell its own delete from another writer's behind a 504):
// pass 1 fails closed (the mark and the admins stay), no event claims a delete, and its note says that the delete got no verdict and
// may have taken effect.
func TestRevB24ADeleteAnsweredWith504FailsClosed(t *testing.T) {
	d := revb23StepSetup(t)
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return revb24DeleteThen504{Admin: a, f: d.fake}, nil
		}
		return a, err
	}
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	tg := managedTarget(d.sp, d.kc)
	_, note1 := d.pass()
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil || !holdsRealm(heldRoles(t, d), "acme-realm") {
		t.Fatal("setup: the delete did not take effect")
	}
	if a := d.annotations(); a[annotationLegacyPending] != tg.marker || a[annotationAdminRetired] != "" {
		t.Errorf("pass 1 is not fail closed: %v", a)
	}
	_, note2 := d.pass()
	e, o := revb24Drain(rec)
	t.Logf("pass 1 note %.300q; pass 2 note %.200q; events %d/%d", note1, note2, e, o)
	// Pass 2, which only finds lsn-operator gone, never claims a delete (lsn-main's addendum 1 on 2d669478: the note2 side back).
	if e+o != 0 || !strings.Contains(note1, "the delete of the client lsn-operator of the operator v0.5 got no verdict: it may have "+
		"taken effect; the roles it may take over were copied; the mark stays, so the operator keeps the admins of the master realm "+
		"that it holds") || note2 != "" {
		t.Errorf("a 504 at the delete: events %d/%d; pass 1 %q; pass 2 %q", e, o, note1, note2)
	}
}

// Q5 (the doc of the event): identity.md says "When a pass of the step of the client of v0.5 deletes lsn-operator, the operator says it
// in the message of IdentityReady and in a Normal event". In the pass of a plain move from lsn-operator (the Secret names it, it logs
// in), the step copies and deletes it, the event says so, and the message of IdentityReady says nothing of it (moveNotes adds no
// clause for a move that is not gone). Expected: FAIL on 7fb78708 (NIT: the event and the log hold it).
// Adapted (N4 of lsn-security's addendum 1): the doc says that the message of a plain move has no note of it, only the event.
func TestRevB24APlainMoveSaysTheStepInItsEventOnly(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "")
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	why, note := d.pass()
	e, _ := revb24Drain(rec)
	if why != "" || e != 1 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: why %q events %d", why, e)
	}
	if note != "" {
		t.Errorf("the pass of a plain move has a note, which the doc says it has not: %q", note)
	}
	if !strings.Contains(tag23Doc(t), "except in the pass of a plain move from `lsn-operator` (its Secret named it), whose message "+
		"has no note of it: only the event says it.") {
		t.Error("identity.md does not say that a plain move says the step in its event only")
	}
}
