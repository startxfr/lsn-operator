/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 85ea908a (zz_revc23_code_test.go), unchanged but this line, "Scratch specs." taken out of its header,
// and two selectors of an embedded client made short (lint only).

// Reviewer C (secrets, manual commands, test strength) of the gate on 85ea908a: the event LegacyClientStepRan (N-4), where it lands,
// what it holds, when it comes, and the paths where a step that deleted lsn-operator is said nowhere. Fake data only
// (example.org, "fake" values).

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

const revc23Event = "Normal LegacyClientStepRan "

// revc23Hook is the client of the reconciler with one write of the Secret of the client of the operator made to fail, once: at the
// clear of the mark of this target (the patch that removes it while the stored Secret still holds it), or at the record of the
// retire of the initial admin. At the clear it either fails with an API error, or lets another writer put a mark of another Keycloak
// right before it (a conflict whose re-read finds that foreign mark).
type revc23Hook struct {
	client.Client
	d       *d3
	marker  string
	at      string // "clear" or "retire"
	inject  string // at the clear: a mark written right before it ("" = fail with an API error)
	fired   *bool
	failErr error
}

func (c revc23Hook) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	sec, ok := obj.(*corev1.Secret)
	if ok && !*c.fired && sec.Name == identity.OperatorClientSecretName("dev") {
		stored := c.d.annotations()
		switch {
		case c.at == "clear" && sec.Annotations[annotationLegacyPending] == "" && stored[annotationLegacyPending] == c.marker:
			*c.fired = true
			if c.inject == "" {
				return c.failErr
			}
			cur := &corev1.Secret{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(sec), cur); err != nil {
				return err
			}
			cur.Annotations[annotationLegacyPending] = c.inject
			if err := c.Update(ctx, cur); err != nil {
				return err
			}
		case c.at == "retire" && sec.Annotations[annotationAdminRetired] == c.marker && stored[annotationAdminRetired] == "":
			*c.fired = true
			return c.failErr
		}
	}
	return c.Client.Patch(ctx, obj, p, opts...)
}

// revc23D3Ready is a platform on a Keycloak that the operator runs, bootstrapped, whose initial admin is to retire again, with a
// tagged lsn-operator of v0.5 in master: the next pass runs the check of D3, finds it, and runs its step (outside a move).
func revc23D3Ready(t *testing.T, d *d3, legacySecret string) {
	t.Helper()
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
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
		ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: legacySecret, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
}

func revc23Drain(rec *events.FakeRecorder) []string {
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	return out
}

func revc23Count(evs []string, want string) int {
	n := 0
	for _, e := range evs {
		if e == want {
			n++
		}
	}
	return n
}

// Q3 / N-4 (SHOULD): finishBootstrapStep sets step.ran only after clearOwnMark returns; a clear that fails (a conflict whose re-read
// finds a mark of another Keycloak, or another error at the first clear) returns step{found, !ran} although removeLegacyClient
// deleted lsn-operator in this call. finishBootstrap then neither says the step in its note nor records LegacyClientStepRan, and the
// condition of a failed pass is not written: the copy of the roles and the delete of lsn-operator are said nowhere (the log line of
// removeLegacyClient only). The next pass finds lsn-operator gone and says nothing either. Expected: FAIL on 85ea908a.
func TestRevC23AStepWhoseClearFailsStillSaysItRan(t *testing.T) {
	for _, c := range []struct{ name, inject string }{
		{"a foreign mark right before the clear", "url:https://other.example.org"},
		{"an API error at the first clear", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			revc23D3Ready(t, d, "fake-legacy")
			tg := managedTarget(d.sp, d.kc)
			rec := events.NewFakeRecorder(16)
			d.r.Recorder = rec
			fired := false
			d.r.Client = revc23Hook{Client: d.c, d: d, marker: tg.marker, at: "clear", inject: c.inject, fired: &fired,
				failErr: errors.New("fake: the API server is not answering")}
			why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			deleted := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			evs := revc23Drain(rec)
			t.Logf("the pass: fired %v, why %q, err %v, lsn-operator deleted %v, mark %q, events %q, note %.120q", fired, why, err,
				deleted, d.annotations()[annotationLegacyPending], evs, note)
			if !fired || err == nil || !deleted || c.inject != "" && !apierrors.IsConflict(err) {
				t.Fatalf("setup: fired %v err %v deleted %v", fired, err, deleted)
			}
			d.r.Client = d.c
			why2, note2, err2 := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			evs = append(evs, revc23Drain(rec)...)
			said := revc23Count(evs, revc23Event+stepRanNote("lsn-operator-dev")) > 0 ||
				strings.Contains(note2, stepRanNote("lsn-operator-dev"))
			t.Logf("the next pass: why %.120q, err %v, note %.160q", why2, err2, note2)
			if !said {
				t.Errorf("%s: the step copied the roles of lsn-operator and deleted it in this pass, and no event and no text of this "+
					"pass or the next says so", c.name)
			}
		})
	}
}

// Q3 / N-4 in a move pass (SHOULD, for lsn-main to rule): moveOperatorClient calls finishBootstrapStep directly; a step that ran in
// the pass of a move on a Keycloak that the operator runs, followed by a later write that fails (here the record of the retire of the
// initial admin), returns its notes with the error, which finishKeycloak drops (return 0, err), and records no event. The next pass
// is no move (the record names lsn-operator-dev) and finds lsn-operator gone. Expected: FAIL on 85ea908a.
func TestRevC23AMoveWhoseLaterWriteFailsSaysTheStep(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	tg := managedTarget(d.sp, d.kc)
	rec := events.NewFakeRecorder(16)
	d.r.Recorder = rec
	fired := false
	d.r.Client = revc23Hook{Client: d.c, d: d, marker: tg.marker, at: "retire", fired: &fired,
		failErr: errors.New("fake: the API server is not answering")}
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"
	deleted := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	evs := revc23Drain(rec)
	t.Logf("the move: fired %v, why %q, err %v, moved %v, lsn-operator deleted %v, events %q, note dropped by the caller %.200q",
		fired, why, err, moved, deleted, evs, note)
	if !fired || err == nil || !moved || !deleted || !holdsRealm(heldRoles(t, d), "acme-realm") {
		t.Fatalf("setup: fired %v err %v moved %v deleted %v", fired, err, moved, deleted)
	}
	d.r.Client = d.c
	why2, note2, err2 := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	evs = append(evs, revc23Drain(rec)...)
	t.Logf("the next pass: why %.120q, err %v, note %.200q, events %q", why2, err2, note2, evs)
	said := len(evs) > 0 || strings.Contains(note2, identity.LegacyOperatorClientID+" of the operator v0.5 is deleted") ||
		strings.Contains(note2, "then deleted")
	if !said {
		t.Errorf("a move pass whose step deleted lsn-operator, then failed at a later write: no event, and the next pass says nothing")
	}
}

// Q3 (secrets, once, error path): outside a move, a step that ran followed by a later write that fails (the record of the retire)
// records LegacyClientStepRan once, with the own client id only; the next pass records none. The texts of both passes, the log and
// the events hold no fake secret (revc20Check: windows, base64, decimal bytes, whole object, mark parts, control bytes). Kills the
// mutant that records the event only when err == nil, which the commit's TestAStepOfD3SaysItInAnEvent (a pass with no error) does not.
// Expected: PASS on 85ea908a.
func TestRevC23TheStepEventOnAFailedPassHoldsNoSecretAndComesOnce(t *testing.T) {
	d := newD3(t)
	c := revc20New(t, d)
	revc23D3Ready(t, d, revc20LegacySecret)
	_ = revc23Drain(c.rec) // the first bootstrap
	tg := managedTarget(d.sp, d.kc)
	fired := false
	d.r.Client = revc23Hook{Client: d.c, d: d, marker: tg.marker, at: "retire", fired: &fired,
		failErr: errors.New("fake: the API server is not answering")}
	why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, tg)
	texts := []string{why, note}
	if err != nil {
		texts = append(texts, err.Error())
	}
	if !fired || err == nil || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: fired %v err %v", fired, err)
	}
	first := revc23Drain(c.rec)
	d.r.Client = d.c
	texts = append(texts, revc20Passes(t, d, c, tg, 2)...)
	later := revc23Drain(c.rec)
	want := revc23Event + stepRanNote("lsn-operator-dev")
	if n, m := revc23Count(first, want), revc23Count(later, want); n != 1 || m != 0 {
		t.Errorf("LegacyClientStepRan: %d in the failed pass (want 1), %d in the next two (want 0): %q %q", n, m, first, later)
	}
	for _, e := range append(append([]string{}, first...), later...) {
		c.rec.Events <- e // back, for the leak check
	}
	revc20Check(t, "LegacyClientStepRan on a failed pass", c, texts, revc20OwnInKeycloak(d),
		string(mustCreds(t, d).Data[keyClientSecret]))
}

// Q2 (NIT, evidence): "Whatever the case, under a doubt too, give lsn-operator-<platform> of this Keycloak a new secret ... delete
// the Secret" names no exception for a Secret that still names lsn-operator (a move that waits: its login is refused on the new
// Keycloak). Deleting that Secret makes operatorClientSecret write a new one for lsn-operator-<platform>: the next pass is a plain
// bootstrap, no move: no role of lsn-operator is copied (the admin roles of the realms of v0.5 are lost to the operator until given by
// hand), and lsn-operator stays. Expected: PASS on 85ea908a (it shows the mechanism).
func TestRevC23DeletingAV05SecretUnderADoubtSkipsTheMove(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "fake-not-its-secret") // lsn-operator of this Keycloak refuses it: the move waits for a person
	tg := testTarget()
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	if err != nil || why == "" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Fatalf("setup: a move that waits: why %.160q err %v note %.80q", why, err, note)
	}
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	why, note, err = d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	made := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil
	t.Logf("after the delete: why %.120q err %v made %v note %.200q", why, err, made, note)
	if err != nil || why != "" || !made || holdsRealm(heldRoles(t, d), "acme-realm") ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("the delete of a Secret of v0.5: why %q err %v made %v", why, err, made)
	}
}

// NIT (the 404 delete of the fold): removeLegacyClient now says deleted=false when the delete answers 404 (another writer deleted
// lsn-operator first), but its Info log still says "deleted the client of the operator v0.5" on that path: the audit log claims a
// delete that this call did not do. Expected: FAIL on 85ea908a.
func TestRevC23ADeleteThatFoundNothingIsNotLoggedAsADelete(t *testing.T) {
	d := newD3(t)
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, Secret: "fake-own", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
	_, _, deleted, err := d.r.removeLegacyClient(ctx, d.sp, notFoundDelete{Admin: d.fake, f: d.fake}, "lsn-operator-dev")
	mu.Lock()
	defer mu.Unlock()
	if err != nil || deleted || strings.Contains(logs.String(), "deleted the client of the operator v0.5") {
		t.Errorf("a 404 at the delete: deleted %v err %v, log %q", deleted, err, logs.String())
	}
}

// revc23Sink is the events.k8s.io API server as the recorder of the manager writes to it: it keeps every event, or refuses them all.
type revc23Sink struct {
	mu   sync.Mutex
	got  []*eventsv1.Event
	fail bool
}

func (s *revc23Sink) write(e *eventsv1.Event) (*eventsv1.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return nil, errors.New("fake: the API server refuses the event")
	}
	s.got = append(s.got, e.DeepCopy())
	return e, nil
}

func (s *revc23Sink) Create(_ context.Context, e *eventsv1.Event) (*eventsv1.Event, error) {
	return s.write(e)
}
func (s *revc23Sink) Update(_ context.Context, e *eventsv1.Event) (*eventsv1.Event, error) {
	return s.write(e)
}
func (s *revc23Sink) Patch(_ context.Context, e *eventsv1.Event, _ []byte) (*eventsv1.Event, error) {
	return s.write(e)
}

// Q3 (where the event lands): through the recorder of client-go (events.k8s.io, as mgr.GetEventRecorder), LegacyClientStepRan on the
// cluster-scoped SuitePlatform is written in the namespace "default", regarding the SuitePlatform (no namespace), type Normal, action
// Reconcile, reporting controller lsn-operator, with the note stepRanNote of the own client id. With an API server that refuses every
// event, the pass is the same (the recorder writes in the background). Expected: PASS on 85ea908a.
func TestRevC23TheStepEventLandsInDefaultRegardingThePlatform(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "an API server that takes the event", true: "an API server that refuses it"}[fail], func(t *testing.T) {
			d := newD3(t)
			revc23D3Ready(t, d, "fake-legacy")
			sink := &revc23Sink{fail: fail}
			b := events.NewBroadcaster(sink)
			stop := make(chan struct{})
			b.StartRecordingToSink(stop)
			defer func() { close(stop); b.Shutdown() }()
			d.r.Recorder = b.NewRecorder(d.r.Scheme, "lsn-operator")
			start := time.Now()
			why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
			if err != nil || why != "" || !strings.Contains(note, stepRanNote("lsn-operator-dev")) || time.Since(start) > 5*time.Second {
				t.Fatalf("the pass of the step: why %q err %v after %v, note %.120q", why, err, time.Since(start), note)
			}
			if fail {
				return
			}
			var e *eventsv1.Event
			for deadline := time.Now().Add(5 * time.Second); e == nil && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				sink.mu.Lock()
				for _, x := range sink.got {
					if x.Reason == "LegacyClientStepRan" {
						e = x
					}
				}
				sink.mu.Unlock()
			}
			if e == nil {
				t.Fatal("no event LegacyClientStepRan reached the API server")
			}
			t.Logf("event: ns %q regarding %s/%s ns %q type %s action %s controller %s note %q", e.Namespace, e.Regarding.Kind,
				e.Regarding.Name, e.Regarding.Namespace, e.Type, e.Action, e.ReportingController, e.Note)
			if e.Namespace != "default" || e.Regarding.Kind != "SuitePlatform" || e.Regarding.Name != "dev" || e.Regarding.Namespace != "" ||
				e.Type != corev1.EventTypeNormal || e.Action != "Reconcile" || e.ReportingController != "lsn-operator" ||
				e.Note != stepRanNote("lsn-operator-dev") || e.Related != nil {
				t.Errorf("the event: %+v", e)
			}
		})
	}
}
