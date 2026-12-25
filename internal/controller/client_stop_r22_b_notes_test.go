/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on d11615fd (zz_revb22_notes_test.go), with its matrix split for gocyclo (lint only).

// Reviewer B (RBAC and failure modes) of the gate on d11615fd: stepFacts, stepRanNote and moveNotes. Fake data only.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb22FailingClient fails the patches that fail() names, as an API server that does not answer.
type revb22FailingClient struct {
	client.Client
	fail func(obj client.Object) error
}

func (c revb22FailingClient) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	if c.fail != nil {
		if err := c.fail(obj); err != nil {
			return err
		}
	}
	return c.Client.Patch(ctx, obj, p, opts...)
}

// H4 ii: outside a move, a step of D3 that ran says so (stepRanNote). On a managed Keycloak the check finds a tagged lsn-operator, the
// step copies its roles and deletes it, then the record of the retire fails (an API error): the pass ends with that error, its note is
// dropped, and the next pass, which finds lsn-operator gone, never says that the operator copied its roles and deleted it. With a real
// Keycloak (the initial admin, disabled in that pass, is refused as disabled), the next pass even asks to check by hand that lsn-operator
// is gone. Expected: FAIL on d11615fd (a note lost on an error path; the log line "deleted the client of the operator v0.5" stays).
func TestRevB22AStepThatRanIsSaidAlsoWhenALaterWriteOfItsPassFails(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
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
	failed := false
	d.r.Client = revb22FailingClient{Client: d.c, fail: func(obj client.Object) error {
		sec, ok := obj.(*corev1.Secret)
		if !ok || failed || sec.Annotations[annotationAdminRetired] == "" {
			return nil
		}
		failed = true // the record of the retire
		return errors.New("fake: the API server is not answering")
	}}
	_, note2, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	if !failed || err == nil || !gone || !holdsRealm(heldRoles(t, d), "acme-realm") {
		t.Fatalf("setup: retire write failed %v, err %v, lsn-operator deleted %v", failed, err, gone)
	}
	d.r.Client = d.c
	d.initial = true // Keycloak refuses the initial admin, which that pass disabled, as a disabled account
	why3, note3 := d.pass()
	t.Logf("the pass of the step: err %v, note %q; the next pass: why %q, note %q", err, note2, why3, note3)
	ran := stepRanNote("lsn-operator-dev")
	if !strings.Contains(note2, ran) && !strings.Contains(note3, ran) {
		t.Errorf("the operator copied the roles of lsn-operator and deleted it, and no pass says so (the next pass asks to check it "+
			"by hand: %v)", strings.Contains(note3, "check it by hand"))
	}
}

// revb22GoneAtDelete is an admin whose delete of lsn-operator finds it gone: another writer (a person, another cluster's v0.5) deleted it
// between the check of the roles and the delete; Keycloak answers 404.
type revb22GoneAtDelete struct {
	keycloak.Admin
	f *keycloak.Fake
}

func (a revb22GoneAtDelete) DeleteClient(_ context.Context, _, _ string) error {
	a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	return &keycloak.Error{Op: "delete client", Status: http.StatusNotFound, Message: "fake: could not find client"}
}

// ran = deleted (R2's NIT): removeLegacyClient says deleted also when its delete answered 404, the client deleted by another writer
// first; stepRanNote then says "then deleted that client" and d3RanNote "ran its step". Expected: FAIL on d11615fd (NIT: the roles
// were copied from that very client and it is gone; only who deleted it is wrong).
func TestRevB22ADeleteThatAnswersNotFoundIsNoDeleteOfTheStep(t *testing.T) {
	d := newD3(t)
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, Secret: "fake-own", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	_, shared, deleted, err := d.r.removeLegacyClient(context.Background(), d.sp, revb22GoneAtDelete{Admin: d.fake, f: d.fake},
		"lsn-operator-dev")
	if err != nil || shared || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: shared %v err %v", shared, err)
	}
	if deleted {
		t.Errorf("the delete of the step answered 404 (another writer deleted lsn-operator first), and deleted is true")
	}
}

// moveNotes over the FEASIBLE facts of a pass: ran implies found (ran is set only inside the step, after found); a kept foreign mark
// means no check and no step (found false); on an external Keycloak the step is found only through the mark of a move from an
// lsn-operator that logs in (isLegacy, not gone); and such a move, with no kept mark, always finds its step. The adopted matrix
// (TestRevB21TheMoveNotesMatrix) never sets found, and TestTheMoveNotesFollowEachFactOfThePass sets ran without found: neither
// holds the order of the cases "ran, gone, lsn-operator" and "found, gone, lsn-operator". Expected: PASS on d11615fd.
func TestRevB22TheFeasibleMoveNotesMatrix(t *testing.T) {
	targets := map[string]bootstrapTarget{"external": testTarget(), "managed": {givenSecret: identity.BootstrapAdminSecretName("dev"),
		retireAdmin: true, marker: "kc-uid"}}
	bools := []bool{false, true}
	n := 0
	for tn, tg := range targets {
		managed := tg.givenSecret != ""
		for _, id := range []string{identity.LegacyOperatorClientID, "fake-other", identity.LegacyOperatorClientID + "\n", ""} {
			isLegacy := id == identity.LegacyOperatorClientID
			legacy := keycloak.ClientCredentials{ClientID: id, Secret: "fake"}
			for _, kept := range bools {
				for _, gone := range bools {
					for _, found := range bools {
						for _, ran := range bools {
							normal := isLegacy && !gone
							if ran && !found || kept && found || !managed && found && !normal || normal && !kept && !found {
								continue
							}
							n++
							revb22FeasibleCase(t, tn, tg, id, legacy, isLegacy, kept, gone, found, ran)
						}
					}
				}
			}
		}
	}
	t.Logf("%d feasible cases", n)
}

// revb22FeasibleCase is one case of TestRevB22TheFeasibleMoveNotesMatrix, taken out of its loops for gocyclo (lint only: no condition
// changed; De Morgan in an argument of Errorf).
func revb22FeasibleCase(t *testing.T, tn string, tg bootstrapTarget, id string, legacy keycloak.ClientCredentials, isLegacy, kept,
	gone, found, ran bool) {
	t.Helper()
	const gonePrefix = "of the operator v0.5 is not on this Keycloak"
	label := tn + "/" + strings.ReplaceAll(id, "\n", `\n`)
	note := moveNotes(tg, legacy, "fake-pass-note", moveFacts{keptForeign: kept, gone: gone, isLegacy: isLegacy,
		found: found, ran: ran})
	has := func(s string) bool { return strings.Contains(note, s) }
	d3 := ran && (gone || !isLegacy)
	switch {
	case !has("fake-pass-note"):
		t.Errorf("%s kept %v gone %v found %v ran %v: the note of the pass is lost: %q", label, kept, gone, found, ran, note)
	case has(d3RanNote) != d3:
		t.Errorf("%s kept %v gone %v found %v ran %v: d3RanNote %v: %q", label, kept, gone, found, ran, !d3, note)
	case found && has(gonePrefix):
		t.Errorf("%s gone %v found %v ran %v: the step was due here, and the note says lsn-operator is not here: %q",
			label, gone, found, ran, note)
	case ran && (has(otherLegacyNote) || has(otherLegacyNoteFor(tg))):
		t.Errorf("%s gone %v: a step that ran, and a check by hand or the rule of the check: %q", label, gone, note)
	case has(goneLegacyClauses) != (gone && isLegacy):
		// Only a gone lsn-operator (its credentials refused here) points to a former Keycloak, with a step of D3 or not.
		t.Errorf("%s kept %v gone %v found %v ran %v: the pointer to the former Keycloak %v: %q", label, kept, gone,
			found, ran, !gone || !isLegacy, note)
	case gone && isLegacy && !found && !has(goneLegacyNote(legacy)):
		t.Errorf("%s kept %v: gone, no step: no backstop: %q", label, kept, note)
	}
}
