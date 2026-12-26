/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's R12 on 4c1b6cdb (zz_revb21_b_test.go), TestRevB21TheGoneNoteCarriesTheGuardToo adapted to the
// user's decision of 2026-12-26, with the anchors and one setup adapted where said,
// the matrix split for gocyclo (lint only), and a found dimension added to the matrix (lsn-security's interim on d11615fd).

// Reviewer B (RBAC and failure modes) of the gate on 4c1b6cdb: S-A (goneNow), finishBootstrapStep's ran, moveNotes/moveFacts, and
// setLegacyPending under the optimistic lock at each call site. Fake data only (example.org, "fake" values).

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revB21Admin wraps the admin of the master realm: it counts the lookups of lsn-operator (calling before(n) right before the n-th),
// counts the deletes of lsn-operator, and can refuse that delete.
type revB21Admin struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
	deletes *int
	before  func(n int)
	failDel bool
}

func (a revB21Admin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.lookups++
		if a.before != nil {
			a.before(*a.lookups)
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

func (a revB21Admin) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		*a.deletes++
		if a.failDel {
			return &keycloak.Error{Op: "delete client", Status: http.StatusForbidden, Message: "fake forbidden"}
		}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// revB21Wire answers the clients as Keycloak 26 does, and wraps every admin of the master realm with a.
func revB21Wire(d *d3, a revB21Admin) {
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		in, err := inner(cfg, creds)
		a.Admin = in
		return a, err
	}
}

// revB21Appear makes a tagged lsn-operator (as a v0.5 of another cluster makes it) with the roles of fake-oc-realm.
func revB21Appear(d *d3) {
	_, _ = d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake-other-cluster", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-oc-realm")
}

// Q4, the check's set at its call site: the mark of the check of D3 is written under the lock in finishBootstrapStep itself, not only
// in setLegacyPending (TestAMarkWriteNeverOverwritesAConcurrentOne calls the helper directly). A mark of another Keycloak written
// between the check and its write gives a conflict; it stays; nothing is copied, deleted or retired; the next pass reads it and acts
// on nothing.
func TestRevB21TheCheckSetsTheMarkUnderTheLockAtItsCallSite(t *testing.T) {
	const foreign = "url:https://old.example.org"
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	tg := managedTarget(d.sp, d.kc)
	d.pass() // bootstrap; the check finds no lsn-operator; the initial admin is retired
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	written := false
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		sec, ok := obj.(*corev1.Secret)
		if !ok || written || sec.Name != identity.OperatorClientSecretName("dev") ||
			sec.Annotations[annotationLegacyPending] != tg.marker || mustCreds(t, d).Annotations[annotationLegacyPending] != "" {
			return
		}
		written = true // the write of the mark by the check, on a Secret that holds no mark
		cur := mustCreds(t, d)
		cur.Annotations[annotationLegacyPending] = foreign
		if err := d.c.Update(ctx, cur); err != nil {
			t.Fatal(err)
		}
	}}
	_, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	if !written {
		t.Fatal("the check wrote no mark")
	}
	there := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
	if !apierrors.IsConflict(err) || d.annotations()[annotationLegacyPending] != foreign || !there ||
		d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Errorf("a mark written during the check: err %v, mark %q, lsn-operator there %v, initial admin disabled %v", err,
			d.annotations()[annotationLegacyPending], there, d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
	}
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	there = d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
	if err != nil || why != "" || !there || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
		!strings.Contains(note, foreignLegacyNote(foreign, tag32Managed())) {
		t.Errorf("the next pass: why %q err %v, lsn-operator there %v, initial admin disabled %v, note %.200q", why, err, there,
			d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"), note)
	}
}

// Q4, the step's clear: the step deleted lsn-operator, then an unrelated write (a label or an annotation of a tool) makes the clear a
// conflict, so the mark of this target stays, though the pass itself deleted the client. Before the next pass another tagged
// lsn-operator appears (another cluster's v0.5): the next pass copies its roles and deletes it. The same window as a crash between the
// delete and the clear (by design), now reached by any write in the window of a pass, with no crash. Safe expectation: the pass that
// saw the delete clears its own mark once more (a re-read, then the clear under the lock), and never acts on a later client.
func TestRevB21AConflictAtTheClearNeverActsOnAClientThatAppearsAfter(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	tg := testTarget()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	touched := false
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		sec, ok := obj.(*corev1.Secret)
		if !ok || touched || string(sec.Data[keyClientID]) != "lsn-operator-dev" || sec.Annotations[annotationLegacyPending] != "" ||
			mustCreds(t, d).Annotations[annotationLegacyPending] != tg.marker {
			return
		}
		touched = true // the clear after the step
		cur := mustCreds(t, d)
		cur.Annotations["example.org/touched"] = "fake"
		if err := d.c.Update(ctx, cur); err != nil {
			t.Fatal(err)
		}
	}}
	_, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	// Setup adapted to the fix (N-6 of lsn-main's addendum 1 on 4c1b6cdb): the pass reads the Secret again after the conflict at the
	// clear and clears its own mark, so the pass ends with no error and no mark; on 4c1b6cdb it ended with the conflict and the mark.
	// The assertion on the next pass below is unchanged.
	if !touched || err != nil {
		t.Fatalf("no conflict at the clear, or the pass failed: touched %v, err %v", touched, err)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		d.annotations()[annotationLegacyPending] != "" || d.annotations()["example.org/touched"] != "fake" ||
		!holdsRealm(heldRoles(t, d), "acme-realm") {
		t.Fatalf("setup: lsn-operator deleted by the step, the mark cleared, the other write kept: mark %q",
			d.annotations()[annotationLegacyPending])
	}
	revB21Appear(d)
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	copied := holdsRealm(heldRoles(t, d), "fake-oc-realm")
	deleted := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	t.Logf("the next pass: why %q err %v, mark %q, the later lsn-operator deleted %v, its roles copied %v, note %.120q", why, err,
		d.annotations()[annotationLegacyPending], deleted, copied, note)
	if deleted || copied {
		t.Errorf("after a conflict at the clear, the next pass acts on an lsn-operator that appeared after the pass that deleted "+
			"the former one: deleted %v, roles of another cluster's realm copied %v", deleted, copied)
	}
}

// S-A: the gone verdict of the second login (lookup not found, then invalid_client) moves with the backstop note of a gone
// lsn-operator (MUST 12), on both targets, with no mark and no delete.
func TestRevB21TheGoneVerdictOfTheSecondLoginSaysTheBackstop(t *testing.T) {
	for _, managed := range []bool{false, true} {
		d := newD3(t)
		lookups, deletes := 0, 0
		revB21Wire(d, revB21Admin{f: d.fake, lookups: &lookups, deletes: &deletes, before: func(n int) {
			if n == 1 {
				d.fake.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
			}
		}})
		legacyClientOfV05(t, d)
		v05Secret(t, d, "shared")
		tg := testTarget()
		if managed {
			tg = managedTarget(d.sp, d.kc)
		}
		why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
		legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "shared"}
		if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("managed %v: no move: why %q err %v", managed, why, err)
		}
		if mark := d.annotations()[annotationLegacyPending]; mark != "" || deletes != 0 ||
			!strings.Contains(note, goneLegacyNote(legacy)) || strings.Contains(note, d3RanNote) {
			t.Errorf("managed %v: mark %q, deletes %d, note %q", managed, mark, deletes, note)
		}
	}
}

// ran (managed, a Secret that names another client): the check of D3 finds a tagged lsn-operator and the step fails at its delete.
// The step did not run to its end: never d3RanNote, the mark stays, no admin goes.
func TestRevB21AStepOfD3ThatFailsNeverSaysItRan(t *testing.T) {
	d := newD3(t)
	lookups, deletes := 0, 0
	revB21Wire(d, revB21Admin{f: d.fake, lookups: &lookups, deletes: &deletes, failDel: true})
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	markedOperatorSecret(t, d, "fake-other", "fake-x", "")
	tg := managedTarget(d.sp, d.kc)
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" || deletes != 1 {
		t.Fatalf("no move, or no delete tried: why %q err %v deletes %d", why, err, deletes)
	}
	if strings.Contains(note, d3RanNote) || !strings.Contains(note, "is not deleted yet") ||
		d.annotations()[annotationLegacyPending] != tg.marker || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Errorf("a failed step of D3: mark %q, initial admin disabled %v, note %q", d.annotations()[annotationLegacyPending],
			d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"), note)
	}
}

// FINDING (NIT, moveNotes vs ran): managed, the Secret names lsn-operator, refused (invalid_client) and not found twice: gone. The
// check of D3 then finds a tagged lsn-operator (made by another cluster's v0.5 within the pass, or two views that disagree), and:
// (a) its delete fails: the pass says both "lsn-operator is not deleted yet" (legacyNote) and "lsn-operator is not on this Keycloak"
//
//	(goneLegacyNote), since ran is false;
//
// (b) its delete works: d3RanNote replaces goneLegacyNote, and the pointer to the former Keycloak (the Secret's credentials were
//
//	refused here, MUST 12) is gone;
//
// (c) the step's own lookup finds it gone: nothing copied, nothing deleted, yet ran is true and d3RanNote says that the step ran (and
//
//	the "give the admin roles back by hand" of goneLegacyNote is lost).
func TestRevB21TheNotesOfAGoneMoveFollowWhatTheStepDid(t *testing.T) {
	for _, c := range []struct {
		name            string
		failDel, vanish bool
	}{
		{"(a) the delete fails", true, false},
		{"(b) the delete works", false, false},
		{"(c) gone at the step's lookup", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			lookups, deletes := 0, 0
			revB21Wire(d, revB21Admin{f: d.fake, lookups: &lookups, deletes: &deletes, failDel: c.failDel, before: func(n int) {
				switch {
				case n == 3: // the lookup of the check of D3, after the two lookups of the move (legacyGone, giveLegacyRoles)
					revB21Appear(d)
				case n == 4 && c.vanish: // the lookup of the step
					d.fake.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
				}
			}})
			v05Secret(t, d, "shared") // lsn-operator is not in Keycloak: invalid_client, then not found
			why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
			if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" || lookups < 4 {
				t.Fatalf("no move, or no step of D3: why %q err %v lookups %d", why, err, lookups)
			}
			t.Logf("deletes %d, note %q", deletes, note)
			notDeleted := strings.Contains(note, "is not deleted yet")
			notHere := strings.Contains(note, "of the operator v0.5 is not on this Keycloak")
			ranNote := strings.Contains(note, d3RanNote)
			if notDeleted && (notHere || ranNote) {
				t.Errorf("the note says that lsn-operator is not deleted yet, and that it is not on this Keycloak (%v) or that its step "+
					"ran (%v)", notHere, ranNote)
			}
			if ranNote && deletes == 0 {
				t.Error("d3RanNote, with nothing deleted in the pass")
			}
			if !strings.Contains(note, "The step of v0.5 on a former Keycloak") {
				t.Error("a gone lsn-operator (the credentials of the Secret refused here) with no pointer to the former Keycloak")
			}
		})
	}
}

// The matrix of moveNotes, for every feasible fact of a pass of a move: the target (external, managed), the client id of the Secret
// (lsn-operator, another, with a control byte, empty), a kept mark of another Keycloak, gone, and a step of D3 that ran. No note
// contradicts another, and each says what the pass did. Infeasible: a step with a kept foreign mark (no check, no step), and a step
// of D3 on an external Keycloak after a move that left no mark (no check there).
func TestRevB21TheMoveNotesMatrix(t *testing.T) {
	targets := map[string]bootstrapTarget{"external": testTarget(), "managed": {givenSecret: identity.BootstrapAdminSecretName("dev"),
		retireAdmin: true, marker: "kc-uid"}}
	for tn, tg := range targets {
		for _, id := range []string{identity.LegacyOperatorClientID, "fake-other", identity.LegacyOperatorClientID + "\n", ""} {
			for _, kept := range []bool{false, true} {
				for _, gone := range []bool{false, true} {
					for _, ran := range []bool{false, true} {
						// The found dimension (lsn-security's interim on d11615fd): ran implies found.
						for _, found := range []bool{false, true} {
							if ran && !found {
								continue
							}
							revB21MatrixCase(t, tn, tg, id, kept, gone, ran, found)
						}
					}
				}
			}
		}
	}
}

// revB21MatrixCase is one case of TestRevB21TheMoveNotesMatrix, taken out of its loops for gocyclo only (lint only: no condition
// changed).
func revB21MatrixCase(t *testing.T, tn string, tg bootstrapTarget, id string, kept, gone, ran, found bool) {
	t.Helper()
	legacy := keycloak.ClientCredentials{ClientID: id, Secret: "fake"}
	isLegacy := id == identity.LegacyOperatorClientID
	d3 := ran && (gone || !isLegacy)
	if kept && found || d3 && tg.givenSecret == "" {
		return // a kept foreign mark: no check, no step
	}
	label := tn + "/" + strings.ReplaceAll(id, "\n", `\n`)
	note := moveNotes(tg, legacy, "fake-pass-note", moveFacts{keptForeign: kept, gone: gone, isLegacy: isLegacy, found: found,
		ran: ran})
	has := func(s string) bool { return strings.Contains(note, s) }
	if !has("fake-pass-note") {
		t.Errorf("%s kept %v gone %v ran %v: the note of the pass is lost: %q", label, kept, gone, ran, note)
	}
	revB21MatrixVerdict(t, label, tg, legacy, note, isLegacy, kept, gone, ran, found, d3)
	revB21MatrixKept(t, label, tg, note, kept, gone, ran, isLegacy)
}

// revB21MatrixVerdict is the part of revB21MatrixCase on the notes of the step (split for gocyclo, lint only).
func revB21MatrixVerdict(t *testing.T, label string, tg bootstrapTarget, legacy keycloak.ClientCredentials, note string, isLegacy,
	kept, gone, ran, found, d3 bool) {
	t.Helper()
	const gonePrefix = "of the operator v0.5 is not on this Keycloak"
	has := func(s string) bool { return strings.Contains(note, s) }
	switch {
	case d3:
		if !has(d3RanNote) || has(gonePrefix) || has(otherLegacyNote) || has(otherLegacyNoteFor(tg)) {
			t.Errorf("%s gone %v: a step of D3: %q", label, gone, note)
		}
	case gone && isLegacy && found:
		// The check of D3 found an lsn-operator and the step did not run to its end: the clauses of the gone note, never "it is
		// not on this Keycloak" (N-5 of lsn-main's addendum 1 on 4c1b6cdb).
		if !has(goneLegacyClauses) || has(gonePrefix) || has(d3RanNote) {
			t.Errorf("%s found, gone: %q", label, note)
		}
	case gone && isLegacy:
		if !has(goneLegacyNote(legacy)) || has(d3RanNote) {
			t.Errorf("%s kept %v: gone: %q", label, kept, note)
		}
	case !isLegacy:
		if !has(otherLegacyNoteFor(tg)) || has(d3RanNote) || has(gonePrefix) ||
			tg.givenSecret != "" && has(otherLegacyNote) {
			t.Errorf("%s kept %v gone %v: another client: %q", label, kept, gone, note)
		}
	default:
		if has(d3RanNote) || has(gonePrefix) || has("named another client") {
			t.Errorf("%s kept %v ran %v: a move from lsn-operator that logs in: %q", label, kept, ran, note)
		}
	}
}

// revB21MatrixKept is the part of revB21MatrixCase on a kept foreign mark (split for gocyclo, lint only).
func revB21MatrixKept(t *testing.T, label string, tg bootstrapTarget, note string, kept, gone, ran, isLegacy bool) {
	t.Helper()
	has := func(s string) bool { return strings.Contains(note, s) }
	if kept {
		goneHere := gone && isLegacy
		// Anchor adapted: "is gone (above)" (R2's NIT of lsn-main's verdict on 4c1b6cdb).
		if !has(keptForeignNote(tg, goneHere)) || has("is gone (above)") != goneHere ||
			tg.givenSecret != "" && !goneHere && !has("only on one that v0.5 made (tagged)") ||
			tg.givenSecret == "" && !goneHere && !has("nothing deletes the") {
			t.Errorf("%s gone %v: a kept foreign mark: %q", label, gone, note)
		}
	} else if has("keeps the mark of another Keycloak") {
		t.Errorf("%s gone %v ran %v: a foreign mark said with none kept: %q", label, gone, ran, note)
	}
}

// logConflict at markBootstrapped: a conflict of the record is logged once, with the name of the Secret only.
func TestRevB21TheRecordConflictIsLoggedOnce(t *testing.T) {
	d := newD3(t)
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "fake-shared-secret", "")
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
	err := d.r.markBootstrapped(ctx, stale, keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake-own-secret"},
		testTarget().marker, false, setLegacyMark)
	mu.Lock()
	defer mu.Unlock()
	if !apierrors.IsConflict(err) || strings.Count(logs.String(), "changed during the pass") != 1 ||
		strings.Contains(logs.String(), "fake-own-secret") || strings.Contains(logs.String(), "fake-shared-secret") {
		t.Errorf("err %v, logs %q", err, logs.String())
	}
}

// Q1 (NIT, consistency): the commit adds "nothing deleted through an address before it is shown not to reach this Keycloak" to the
// foreign-mark texts (legacyClauseOf, foreignLegacyNote); goneLegacyNote, the other code text that sends a person to clean up a former
// Keycloak by hand, still routes there with no such clause.
func TestRevB21TheGoneNoteCarriesTheGuardToo(t *testing.T) {
	// Adapted to the user's decision of 2026-12-26: no clean-up of a former Keycloak is left, and the guard of every such text is now
	// "nothing through a former URL"; the condition on the gone note is unchanged in kind (a pointer to the former Keycloak carries it).
	const guard = "nothing through a former URL"
	foreign := foreignLegacyNote("url:https://old.example.org", tag32Managed())
	clause := legacyClauseOf(testTarget(), markedCreds("url:https://old.example.org"), false)
	gone := goneLegacyNote(keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID})
	if !strings.Contains(clause, guard) || !strings.Contains(foreign, guard) {
		t.Fatalf("the control: %q / %q", clause, foreign)
	}
	if strings.Contains(gone, "if this platform used another Keycloak before") && !strings.Contains(gone, guard) {
		t.Errorf("goneLegacyNote sends to a clean-up of the former Keycloak with no guard clause: %q", gone)
	}
}

// goneNow needs the full proof: an lsn-operator that logs in but that v0.5 did not make (no tag) is no gone verdict. The move never
// says that lsn-operator is not on this Keycloak, and deletes nothing (kills the mutant goneNow = true on that branch).
func TestRevB21AnUntaggedLsnOperatorIsNeverGone(t *testing.T) {
	for _, managed := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
			ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: "shared", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		v05Secret(t, d, "shared")
		tg := testTarget()
		if managed {
			tg = managedTarget(d.sp, d.kc)
		}
		why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
		if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("managed %v: no move: why %q err %v", managed, why, err)
		}
		if strings.Contains(note, "of the operator v0.5 is not on this Keycloak") ||
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("managed %v: an untagged lsn-operator that logs in: note %q", managed, note)
		}
	}
}
