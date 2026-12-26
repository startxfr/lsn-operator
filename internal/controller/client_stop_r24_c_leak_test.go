/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 7fb78708 (zz_revc24_leak_test.go), as given.

// Reviewer C (secrets, manual commands, test strength) of lsn-security's gate on 7fb78708: the new code texts and the event of the
// move pass, the 404 note and log, the foreign texts with a hostile mark, and the note of a delete whose check fails. Fake data only
// (example.org, "fake" values); no body over a few KiB.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revc24MoveSetup is a platform still on lsn-operator (its Secret names it, with the legacy secret), on a Keycloak that the operator
// runs: the move proves the login, sets the mark of this target, and its finishBootstrapStep runs the step in the same pass.
func revc24MoveSetup(t *testing.T) (*d3, *revc20Capture) {
	t.Helper()
	d := newD3(t)
	withKeycloak26(d)
	c := revc20New(t, d)
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
		ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, revc20LegacySecret)
	return d, c
}

// TestRevC24TheMovePassSaysTheStepOnceWithNoSecret (Q5): the event LegacyClientStepRan in a move pass whose step ran comes exactly
// once in that pass (also when a later write fails), none in the next passes, and no text, log line or event of those passes holds a
// secret, a part of a mark, or a raw control byte. A nil recorder never panics.
func TestRevC24TheMovePassSaysTheStepOnceWithNoSecret(t *testing.T) {
	for _, failing := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean pass", true: "later write fails"}[failing], func(t *testing.T) {
			d, c := revc24MoveSetup(t)
			tg := managedTarget(d.sp, d.kc)
			fired := false
			if failing {
				d.r.Client = revc23Hook{Client: d.c, d: d, marker: tg.marker, at: "retire", fired: &fired,
					failErr: errors.New("fake: the API server is not answering")}
			}
			why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, tg)
			texts := []string{why, note}
			if err != nil {
				texts = append(texts, err.Error())
			}
			moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			if !moved || !gone || (err != nil) != failing || fired != failing {
				t.Fatalf("setup: moved %v gone %v err %v fired %v why %q", moved, gone, err, fired, why)
			}
			first := revc23Drain(c.rec)
			d.r.Client = d.c
			texts = append(texts, revc20Passes(t, d, c, tg, 2)...)
			later := revc23Drain(c.rec)
			want := revc23Event + stepRanNote("lsn-operator-dev")
			if n, m := revc23Count(first, want), revc23Count(later, want); n != 1 || m != 0 {
				t.Errorf("LegacyClientStepRan in the move pass: %d (want 1), in the next two: %d (want 0): %q %q", n, m, first, later)
			}
			for _, e := range append(append([]string{}, first...), later...) {
				if strings.Contains(e, "LegacyClientStepRan") && e != want {
					t.Errorf("an event of the step with another text: %q", e)
				}
				c.rec.Events <- e
			}
			revc20Check(t, "the move pass", c, texts, revc20OwnInKeycloak(d), string(mustCreds(t, d).Data[keyClientSecret]))
		})
	}
	t.Run("nil recorder", func(t *testing.T) {
		d, c := revc24MoveSetup(t)
		d.r.Recorder = nil
		if _, _, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, managedTarget(d.sp, d.kc)); err != nil {
			t.Fatal(err)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
			t.Error("setup: the step did not run")
		}
	})
}

// TestRevC24AMovePassWithA404SendsNoEvent (Q5, test strength): in a move pass, the step found lsn-operator, copied its roles, and the
// delete answered 404 (another writer): no event LegacyClientStepRan, the note says the copy and the other writer, and the log has no
// "deleted the client of the operator v0.5" line. The commit's TestNoEventForAStepThatDeletedNothing covers the pass outside a move only.
func TestRevC24AMovePassWithA404SendsNoEvent(t *testing.T) {
	d, c := revc24MoveSetup(t)
	revb23NotFoundAdmin(d)
	why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, managedTarget(d.sp, d.kc))
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("setup: why %q err %v", why, err)
	}
	evs := revc23Drain(c.rec)
	for _, e := range evs {
		if strings.Contains(e, "LegacyClientStepRan") {
			t.Errorf("an event for a step that deleted nothing (404) in a move pass: %q", e)
		}
	}
	if !strings.Contains(note, "another writer deleted that client first") || strings.Contains(note, d3RanNote) {
		t.Errorf("the note of the move pass with a 404: %.400q", note)
	}
	c.mu.Lock()
	logged := c.logs.String()
	c.mu.Unlock()
	if strings.Contains(logged, "deleted the client of the operator v0.5") || !strings.Contains(logged, "another writer deleted it first") {
		t.Errorf("the log of a 404 at the delete: %q", logged)
	}
	for _, e := range evs {
		c.rec.Events <- e
	}
	revc20Check(t, "a move pass with a 404", c, []string{why, note}, revc20OwnInKeycloak(d), string(mustCreds(t, d).Data[keyClientSecret]))
}

// TestRevC24The404NoteAndLogHoldNoSecret (Q5): outside a move, a 404 at the delete: the note and the log line name the fixed client ids
// and a count only; no secret, no event.
func TestRevC24The404NoteAndLogHoldNoSecret(t *testing.T) {
	d := newD3(t)
	c := revc20New(t, d)
	revc23D3Ready(t, d, revc20LegacySecret)
	_ = revc23Drain(c.rec)
	revb23NotFoundAdmin(d)
	texts := revc20Passes(t, d, c, managedTarget(d.sp, d.kc), 2)
	joined := strings.Join(texts, " ")
	if !strings.Contains(joined, "the operator copied the roles of the client lsn-operator of the operator v0.5 that it may take over "+
		"to lsn-operator-dev; another writer deleted that client first") {
		t.Errorf("no 404 note: %.400q", joined)
	}
	revc20Check(t, "a 404 at the delete", c, texts, revc20OwnInKeycloak(d), string(mustCreds(t, d).Data[keyClientSecret]))
}

// TestRevC24TheForeignTextsNeverEchoTheMark (Q5): the new foreign texts with a mark that is a URL with user information, a query token
// and control bytes: only its kind, safe text, none of its parts.
func TestRevC24TheForeignTextsNeverEchoTheMark(t *testing.T) {
	hostile := revc20ForeignMark + "\n\x1b]52;c;ZmFrZQ==\x07"
	for name, s := range map[string]string{
		"foreignLegacyNote":     foreignLegacyNote(hostile, tag32Managed()),
		"legacyClauseOf named":  legacyClauseOf(testTarget(), markedCreds(hostile), true),
		"legacyClauseOf":        legacyClauseOf(testTarget(), markedCreds(hostile), false),
		"foreignLegacyNote uid": foreignLegacyNote("fake-uid\x1b[2J", tag32Managed()),
	} {
		for _, part := range append(append([]string{}, revc20MarkParts...), "ZmFrZQ", "\x1b", "\x07", "fake-uid") {
			if strings.Contains(s, part) {
				t.Errorf("%s holds %q", name, part)
			}
		}
		if keycloak.SafeText(s) != s {
			t.Errorf("%s is not safe text", name)
		}
	}
}

// TestRevC24ADeleteWhoseCheckFailsHasOneStory (Q5): the delete answered, its check did not (a lookup with no answer once): the step
// ran, so the note says it; the same note must not also say that lsn-operator "is not deleted yet". Expected: FAIL on 7fb78708 (a NIT:
// the pass says both "then deleted that client, in this pass" and "is not deleted yet").
func TestRevC24ADeleteWhoseCheckFailsHasOneStory(t *testing.T) {
	d := revb23StepSetup(t)
	deleted, failed := false, false
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return revb23LookupAfterDelete{Admin: a, f: d.fake, deleted: &deleted, failed: &failed}, nil
		}
		return a, err
	}
	rec := events.NewFakeRecorder(8)
	d.r.Recorder = rec
	why, note := d.pass()
	if !deleted || !failed {
		t.Fatalf("setup: deleted %v failed %v why %q", deleted, failed, why)
	}
	t.Logf("note: %q", note)
	if strings.Contains(note, "then deleted that client, in this pass") && strings.Contains(note, "is not deleted yet") {
		t.Errorf("the note says the step deleted lsn-operator and that it is not deleted yet: %.600q", note)
	}
}
