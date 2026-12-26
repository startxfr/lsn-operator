/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 7fb78708 (zz_revb24_step_test.go), as given.

// Reviewer B (RBAC and failure modes) of the gate on 7fb78708, Q5: step.ran right after removeLegacyClient, the event in the move pass
// (once, never twice in a pass, nil recorder), the new returns of removeLegacyClient (deleted with an error after the check, the 404).
// Fake data only.

import (
	"context"
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb24Drain counts the events LegacyClientStepRan with the text of the step of lsn-operator-dev, and the other ones of that reason.
func revb24Drain(rec *events.FakeRecorder) (exact, other int) {
	want := "Normal LegacyClientStepRan " + stepRanNote("lsn-operator-dev")
	for len(rec.Events) > 0 {
		switch e := <-rec.Events; {
		case e == want:
			exact++
		case strings.Contains(e, "LegacyClientStepRan"):
			other++
		}
	}
	return exact, other
}

// revb24CheckFails makes the lookup that checks the delete of lsn-operator get a 500 once (revb23LookupAfterDelete).
func revb24CheckFails(d *d3) (deleted, failed *bool) {
	deleted, failed = new(bool), new(bool)
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return revb23LookupAfterDelete{Admin: a, f: d.fake, deleted: deleted, failed: failed}, nil
		}
		return a, err
	}
	return deleted, failed
}

// Q5 (fail closed after a delete whose check fails): the delete answered, the lookup that checks it did not. The pass keeps the mark,
// keeps the initial admin enabled and unrecorded, says the step once in an event; the next pass finds lsn-operator gone, clears the
// mark, retires the admin, and sends no second event. Expected: PASS on 7fb78708.
func TestRevB24ACheckThatFailsAfterTheDeleteFailsClosedAndSaysItOnce(t *testing.T) {
	d := revb23StepSetup(t)
	tg := managedTarget(d.sp, d.kc)
	deleted, failed := revb24CheckFails(d)
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	why1, note1 := d.pass()
	if !*deleted || !*failed || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: deleted %v, failed lookup %v, why %q", *deleted, *failed, why1)
	}
	e1, o1 := revb24Drain(rec)
	a := d.annotations()
	if a[annotationLegacyPending] != tg.marker || a[annotationAdminRetired] != "" || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Errorf("pass 1 (check failed): mark %q, retired %q, initial admin disabled %v: not fail closed", a[annotationLegacyPending],
			a[annotationAdminRetired], d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
	}
	why2, note2 := d.pass()
	e2, o2 := revb24Drain(rec)
	a = d.annotations()
	t.Logf("pass 1: why %q events %d/%d note %q", why1, e1, o1, note1)
	t.Logf("pass 2: why %q events %d/%d note %.300q", why2, e2, o2, note2)
	if e1 != 1 || e2 != 0 || o1+o2 != 0 {
		t.Errorf("events LegacyClientStepRan: pass 1 %d, pass 2 %d, other %d; want 1, 0, 0", e1, e2, o1+o2)
	}
	if a[annotationLegacyPending] != "" || a[annotationAdminRetired] != tg.marker || strings.Contains(note2, stepRanNote("lsn-operator-dev")) {
		t.Errorf("pass 2: mark %q, retired %q", a[annotationLegacyPending], a[annotationAdminRetired])
	}
}

// Q5 (the note of that pass): stepRanNote ("then deleted that client, in this pass") and legacyNote ("is not deleted yet") side by side
// in one message of IdentityReady. Expected: FAIL on 7fb78708 (NIT: the two clauses read as a contradiction; the admins are kept).
func TestRevB24ACheckThatFailsAfterTheDeleteSaysOneThing(t *testing.T) {
	d := revb23StepSetup(t)
	revb24CheckFails(d)
	_, note := d.pass()
	ran := strings.Contains(note, "then deleted that client, in this pass")
	notYet := strings.Contains(note, "of the operator v0.5 is not deleted yet")
	if ran && notYet {
		t.Errorf("the note says both that the step deleted lsn-operator and that it is not deleted yet: %q", note)
	}
}

// Q5 (the move pass): the Secret names lsn-operator, which logs in; the move marks the step, which copies, deletes, and its check
// fails. done.ran is true: one event in the move pass, none in the next pass. The note of the move says only "not deleted yet".
// Expected: PASS on 7fb78708 for the counts; the note is logged.
func TestRevB24AMoveWhoseCheckFailsAfterTheDeleteSaysItOnce(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "")
	deleted, failed := revb24CheckFails(d)
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	why1, note1 := d.pass()
	if !*deleted || !*failed || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("setup: deleted %v, failed %v, why %q, note %q", *deleted, *failed, why1, note1)
	}
	e1, o1 := revb24Drain(rec)
	why2, note2 := d.pass()
	e2, o2 := revb24Drain(rec)
	t.Logf("move pass: why %q events %d/%d note %q", why1, e1, o1, note1)
	t.Logf("next pass: why %q events %d/%d note %.200q", why2, e2, o2, note2)
	if e1 != 1 || e2 != 0 || o1+o2 != 0 {
		t.Errorf("events: move pass %d, next pass %d, other %d; want 1, 0, 0", e1, e2, o1+o2)
	}
}

// Q5 (once per pass, nil recorder): a plain move from lsn-operator on a Keycloak that the operator runs, whose step runs to its end.
// One event in the move pass, none in the two passes after; finishBootstrap does not run in a move pass. With no recorder, the same
// passes run. A 404 at the delete in a move pass: no event. Expected: PASS on 7fb78708.
func TestRevB24TheEventOfAMoveIsSentOnceAndNeverWithoutARecorder(t *testing.T) {
	for _, c := range []struct {
		name     string
		recorder bool
		notFound bool
	}{{"recorder", true, false}, {"no recorder", false, false}, {"404 at the delete", true, true}} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "")
			if c.notFound {
				revb23NotFoundAdmin(d)
			}
			rec := events.NewFakeRecorder(32)
			if c.recorder {
				d.r.Recorder = rec
			}
			why, note := d.pass()
			if why != "" || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
				string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
				t.Fatalf("setup: why %q note %q", why, note)
			}
			e1, o1 := revb24Drain(rec)
			for range 2 {
				if why, _ := d.pass(); why != "" {
					t.Fatalf("a pass after: %q", why)
				}
			}
			e2, o2 := revb24Drain(rec)
			want := 1
			if !c.recorder || c.notFound {
				want = 0
			}
			t.Logf("move pass note %.300q; events %d/%d, after %d/%d", note, e1, o1, e2, o2)
			if e1 != want || e2 != 0 || o1+o2 != 0 {
				t.Errorf("events: move pass %d (want %d), after %d, other %d", e1, want, e2, o1+o2)
			}
			if c.notFound && (!strings.Contains(note, "another writer deleted that client first") ||
				strings.Contains(note, stepRanNote("lsn-operator-dev")) || strings.Contains(note, d3RanNote)) {
				t.Errorf("404 in a move: %q", note)
			}
		})
	}
}

// Q5 (the 404 note): lsn-operator holds a role outside the list (view-users of master-realm); a 404 at the delete. The note of the
// 404 drops the count of the roles not taken over, which a delete of this call says ("1 of its roles were not taken over"); only the
// log has it. Expected: FAIL on 7fb78708 (NIT).
func TestRevB24TheNoteOfA404CountsTheRolesNotTakenOver(t *testing.T) {
	d := revb23StepSetup(t)
	ctx := context.Background()
	old := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.fake.AddClientRoles(ctx, keycloak.MasterRealm, user, keycloak.MasterRealmClient, "view-users"); err != nil {
		t.Fatal(err)
	}
	revb23NotFoundAdmin(d)
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "another writer deleted that client first") {
		t.Fatalf("setup: why %q note %q", why, note)
	}
	if !strings.Contains(note, "not taken over") {
		t.Errorf("the note of a 404 does not count the role of lsn-operator that lsn-operator-dev did not take over: %q", note)
	}
}
