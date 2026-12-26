/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on 4c1b6cdb (H1-H4, S1-S9 and the nits). Fake data only (example.org, "fake" values).

// TestTheMoveNotesFollowEachFactOfThePass (R2's nits of lsn-main's verdict on 4c1b6cdb): each case of moveNotes, so that every
// disjunct, and the condition of the kept foreign note, is held.
func TestTheMoveNotesFollowEachFactOfThePass(t *testing.T) {
	tg := testTarget()
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	const notHere = "is not on this Keycloak"
	for name, c := range map[string]struct {
		f        moveFacts
		want     []string
		never    []string
		wantNone bool
	}{
		"ran, gone, lsn-operator": {f: moveFacts{ran: true, gone: true, isLegacy: true},
			want: []string{d3RanNote, goneLegacyClauses}, never: []string{notHere, otherLegacyNote}},
		"ran, not gone, lsn-operator": {f: moveFacts{ran: true, isLegacy: true}, wantNone: true},
		"ran, gone, other": {f: moveFacts{ran: true, gone: true}, want: []string{d3RanNote},
			never: []string{goneLegacyClauses, notHere, otherLegacyNote}},
		"ran, other":             {f: moveFacts{ran: true}, want: []string{d3RanNote}, never: []string{goneLegacyClauses, otherLegacyNote}},
		"gone, lsn-operator":     {f: moveFacts{gone: true, isLegacy: true}, want: []string{goneLegacyNote(legacy)}, never: []string{d3RanNote}},
		"other":                  {f: moveFacts{}, want: []string{otherLegacyNoteFor(tg)}, never: []string{d3RanNote, goneLegacyClauses}},
		"not gone, lsn-operator": {f: moveFacts{isLegacy: true}, wantNone: true},
		// The check of D3 found an lsn-operator and its step did not run to its end (N-5 of lsn-main's addendum 1).
		"found, gone, lsn-operator": {f: moveFacts{found: true, gone: true, isLegacy: true}, want: []string{goneLegacyClauses},
			never: []string{notHere, d3RanNote}},
		"found, other": {f: moveFacts{found: true}, want: []string{otherLegacyNoteFor(tg)}, never: []string{d3RanNote, goneLegacyClauses}},
		"kept, gone, lsn-operator": {f: moveFacts{keptForeign: true, gone: true, isLegacy: true},
			want: []string{keptForeignNote(tg, true), goneLegacyNote(legacy)}, never: []string{"once you remove that mark"}},
		"kept, gone, other": {f: moveFacts{keptForeign: true, gone: true},
			want: []string{keptForeignNote(tg, false), otherLegacyNoteFor(tg)}, never: []string{"is gone (above)"}},
	} {
		note := moveNotes(tg, legacy, "", c.f)
		if c.wantNone && note != "" {
			t.Errorf("%s: a note: %q", name, note)
		}
		for _, w := range c.want {
			if !strings.Contains(note, w) {
				t.Errorf("%s: no %q in %q", name, w, note)
			}
		}
		for _, n := range c.never {
			if strings.Contains(note, n) {
				t.Errorf("%s: %q in %q", name, n, note)
			}
		}
	}
	if note := moveNotes(tg, legacy, "fake-pass-note", moveFacts{ran: true, gone: true, isLegacy: true}); !strings.HasPrefix(note,
		d3RanNote+"; "+goneLegacyClauses+"; fake-pass-note") {
		t.Errorf("the clauses of the gone note are not next to the note of D3: %q", note)
	}
}

// TestTheTextsOfTheStepOfD3AreFixed (R2's nit): literal pins of the note of D3 and of the note of another client.
func TestTheTextsOfTheStepOfD3AreFixed(t *testing.T) {
	if want := "the move copied no role from the client of the Secret; then the check of the operator found the client " +
		"lsn-operator of the operator v0.5 on this Keycloak, which it runs, and ran its step in this pass"; d3RanNote != want {
		t.Errorf("d3RanNote: %q", d3RanNote)
	}
	if want := "the Secret of the client of the operator named another client than lsn-operator (its client id differs, if only " +
		"by a blank or a control character): the move copies no role and deletes nothing; check the client lsn-operator of the " +
		"operator v0.5 on this Keycloak by hand (identity.md, The client of v0.5 by hand)"; otherLegacyNoteFor(testTarget()) != want {
		t.Errorf("otherLegacyNoteFor external: %q", otherLegacyNoteFor(testTarget()))
	}
	managed := bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin", marker: "kc-uid"}
	if want := "the Secret of the client of the operator named another client than lsn-operator (its client id differs, if only " +
		"by a blank or a control character): the move copies no role and deletes nothing; on this Keycloak, which the operator " +
		"runs, its check runs the step for the lsn-operator of the operator v0.5 only on one that v0.5 made (tagged), at a pass " +
		"where an admin is about to go, with no mark of another Keycloak, with an admin that works, and unless another platform " +
		"of this cluster names the same Admin URL (identity.md, The client of v0.5 by hand)"; otherLegacyNoteFor(managed) != want {
		t.Errorf("otherLegacyNoteFor managed: %q", otherLegacyNoteFor(managed))
	}
	if want := "if this platform used another Keycloak before, what it holds there is a residual for its owner, nothing through a " +
		"former URL (identity.md, The step of v0.5 on a former Keycloak); if another platform of this Keycloak deleted the client lsn-operator first, the realms of this " +
		"platform from v0.5 lost their admin roles with it: give them back by hand (identity.md, The client of v0.5 by hand)"; goneLegacyClauses != want {
		t.Errorf("goneLegacyClauses: %q", goneLegacyClauses)
	}
}

// TestTheStepSaysThatItDeletedOnlyWhenItDid (R2's nit: ran = deleted): removeLegacyClient says that it deleted only when it deleted
// an lsn-operator in this call.
func TestTheStepSaysThatItDeletedOnlyWhenItDid(t *testing.T) {
	for name, c := range map[string]struct {
		make    func(t *testing.T, d *d3)
		deleted bool
	}{
		"none": {make: func(*testing.T, *d3) {}},
		"untagged": {make: func(t *testing.T, d *d3) {
			if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
				ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: "fake-untagged", ServiceAccountsEnabled: true}); err != nil {
				t.Fatal(err)
			}
		}},
		"tagged": {make: func(t *testing.T, d *d3) {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		}, deleted: true},
	} {
		d := newD3(t)
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
			Enabled: true, Secret: "fake-own", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		c.make(t, d)
		_, shared, deleted, err := d.r.removeLegacyClient(context.Background(), d.sp, d.fake, "lsn-operator-dev")
		if err != nil || shared || deleted != c.deleted {
			t.Errorf("%s: shared %v deleted %v err %v", name, shared, deleted, err)
		}
	}
}

// tag24Vanishing removes lsn-operator at every lookup of an admin after the first: the check of D3 sees it, the step then does not.
type tag24Vanishing struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
}

func (a tag24Vanishing) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.lookups++
		if *a.lookups > 1 {
			a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestAMoveNeverSaysThatTheStepRanWhenItDeletedNothing (R2's nit: ran = deleted): on a Keycloak that the operator runs, the check of
// D3 sees a tagged lsn-operator, which is gone by the lookup of the step: the step deletes nothing, and the note of the move never says
// that it ran.
func TestAMoveNeverSaysThatTheStepRanWhenItDeletedNothing(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	lookups := 0
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.ClientCredentials); ok || err != nil {
			return a, err
		}
		return tag24Vanishing{Admin: a, f: d.fake, lookups: &lookups}, nil
	}
	legacyClientOfV05(t, d)
	markedOperatorSecret(t, d, "fake-other", "fake-x", "")
	why, note := d.pass()
	if why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: %q %q", why, note)
	}
	if lookups < 2 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: the step did not find lsn-operator gone (lookups %d)", lookups)
	}
	if strings.Contains(note, d3RanNote) {
		t.Errorf("the note says that the step ran, with nothing deleted: %q", note)
	}
}

// TestTheRecordOfTheMoveLogsAConflictOnce (R2's nit): markBootstrapped writes under the optimistic lock, and a conflict is logged once,
// with the concurrent mark kept.
func TestTheRecordOfTheMoveLogsAConflictOnce(t *testing.T) {
	d := newD3(t)
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", "")
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations[annotationLegacyPending] = "url:https://other.example.org"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
	err := d.r.markBootstrapped(ctx, stale, keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake-own"},
		testTarget().marker, false, setLegacyMark)
	if !apierrors.IsConflict(err) {
		t.Errorf("a write over a concurrent mark: %v", err)
	}
	if got := d.annotations()[annotationLegacyPending]; got != "url:https://other.example.org" {
		t.Errorf("the concurrent mark is lost: %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(logs.String(), "changed during the pass"); n != 1 {
		t.Errorf("the conflict is logged %d times: %q", n, logs.String())
	}
}

// TestAStepOfD3OutsideAMoveSaysItRan (H4 ii of lsn-main's addendum 1 on 4c1b6cdb): on a Keycloak that the operator runs, a pass that is
// not a move, where the check of D3 finds a tagged lsn-operator and runs the step, says that it copied its roles and deleted it; a
// pass with no lsn-operator says nothing of it.
func TestAStepOfD3OutsideAMoveSaysItRan(t *testing.T) {
	for _, present := range []bool{true, false} {
		d := newD3(t)
		if why, _ := d.pass(); why != "" {
			t.Fatalf("first bootstrap: %q", why)
		}
		s := mustCreds(t, d)
		delete(s.Annotations, annotationAdminRetired) // an admin is about to go again: the check runs
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
		if present {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		}
		why, note := d.pass()
		if why != "" {
			t.Fatalf("present %v: %q %q", present, why, note)
		}
		said := strings.Contains(note, stepRanNote("lsn-operator-dev"))
		gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		if said != present || present && (!gone || !holdsRealm(heldRoles(t, d), "acme-realm")) {
			t.Errorf("present %v: said %v, lsn-operator gone %v, note %q", present, said, gone, note)
		}
	}
	if want := "the operator copied the roles of the client lsn-operator of the operator v0.5 that it may take over to " +
		"lsn-operator-dev, then deleted that client, in this pass (identity.md, The initial admin of a managed Keycloak, whose step " +
		"of the client of v0.5 holds for an external Keycloak too)"; stepRanNote("lsn-operator-dev") != want {
		t.Errorf("stepRanNote: %q", stepRanNote("lsn-operator-dev"))
	}
}

// TestAFailedStepOfD3OutsideAMoveSaysNothingRan (H4 ii): the check of D3 finds a tagged lsn-operator outside a move, and its delete is
// refused: the step did not run to its end, so the pass never says that it ran.
func TestAFailedStepOfD3OutsideAMoveSaysNothingRan(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	lookups, deletes := 0, 0
	revB21Wire(d, revB21Admin{f: d.fake, lookups: &lookups, deletes: &deletes, failDel: true})
	why, note := d.pass()
	if why != "" || deletes != 1 {
		t.Fatalf("no refused delete: why %q deletes %d note %q", why, deletes, note)
	}
	if strings.Contains(note, stepRanNote("lsn-operator-dev")) || !strings.Contains(note, "is not deleted yet") {
		t.Errorf("a failed step outside a move: %q", note)
	}
}

// TestTheClearAfterAConflictLeavesTheFreshSecret (N-6): once clearOwnMark cleared the mark through a fresh read, the Secret of the pass
// holds that fresh state (its resourceVersion, no mark), so that a later write of the pass never starts from the stale one.
func TestTheClearAfterAConflictLeavesTheFreshSecret(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	if err := d.r.clearOwnMark(context.Background(), stale, tg); err != nil {
		t.Fatalf("the clear after a conflict: %v", err)
	}
	now := mustCreds(t, d)
	if now.Annotations[annotationLegacyPending] != "" || stale.ResourceVersion != now.ResourceVersion ||
		stale.Annotations[annotationLegacyPending] != "" || stale.Annotations["example.org/touched"] != "fake" {
		t.Errorf("the Secret of the pass after the clear: rv %q (server %q), annotations %v", stale.ResourceVersion,
			now.ResourceVersion, stale.Annotations)
	}
	// A mark of another Keycloak written meanwhile stays, and the conflict goes back to the pass.
	other := mustCreds(t, d)
	other.Annotations[annotationLegacyPending] = "url:https://other.example.org"
	if err := d.c.Update(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	old := now.DeepCopy()
	old.Annotations[annotationLegacyPending] = tg.marker
	if err := d.r.clearOwnMark(context.Background(), old, tg); !apierrors.IsConflict(err) ||
		mustCreds(t, d).Annotations[annotationLegacyPending] != "url:https://other.example.org" {
		t.Errorf("a foreign mark after the conflict: err %v, mark %q", err, mustCreds(t, d).Annotations[annotationLegacyPending])
	}
}
