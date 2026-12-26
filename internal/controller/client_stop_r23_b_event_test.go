/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 85ea908a (zz_revb23_event_test.go), with TestRevB23TheRecordReplacedWarningAtEveryLength and TestRevB23TheKeptElsewhereTextHasTheGuardToo adapted where said.

// Reviewer B (RBAC and failure modes) of the gate on 85ea908a: the event LegacyClientStepRan (Q3), the Warning IdentityRecordReplaced
// and the RecordMismatch condition (Q4), the 404 at the delete. Fake data only (example.org, "fake" values).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb23Sink is an events.k8s.io sink that keeps what it is asked to create, and answers err.
type revb23Sink struct {
	mu      sync.Mutex
	created []*eventsv1.Event
	err     error
}

func (s *revb23Sink) Create(_ context.Context, e *eventsv1.Event) (*eventsv1.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created = append(s.created, e.DeepCopy())
	if s.err != nil {
		return nil, s.err
	}
	return e, nil
}

func (s *revb23Sink) Update(_ context.Context, e *eventsv1.Event) (*eventsv1.Event, error) {
	return e, s.err
}

func (s *revb23Sink) Patch(_ context.Context, e *eventsv1.Event, _ []byte) (*eventsv1.Event, error) {
	return e, s.err
}

func (s *revb23Sink) events() []*eventsv1.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*eventsv1.Event(nil), s.created...)
}

// revb23FailClient fails the patches that fail() names, as an API server that does not take that write.
type revb23FailClient struct {
	client.Client
	fail func(obj client.Object) error
}

func (c revb23FailClient) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	if c.fail != nil {
		if err := c.fail(obj); err != nil {
			return err
		}
	}
	return c.Client.Patch(ctx, obj, p, opts...)
}

// revb23StepSetup is the setup of TestAStepOfD3SaysItInAnEvent: a managed Keycloak, bootstrapped; an admin about to go again (the
// retire forgotten, the initial admin enabled); a tagged lsn-operator with the roles of acme-realm. The next pass runs the step of D3.
func revb23StepSetup(t *testing.T) *d3 {
	t.Helper()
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
	return d
}

func revb23IsOperatorSecret(obj client.Object) (*corev1.Secret, bool) {
	sec, ok := obj.(*corev1.Secret)
	return sec, ok && sec.Name == identity.OperatorClientSecretName("dev")
}

// revb23RetireWrite fails the write of the retire of the initial admin (the last write of the pass, after the step).
func revb23RetireWrite(obj client.Object) error {
	if sec, ok := revb23IsOperatorSecret(obj); ok && sec.Annotations[annotationAdminRetired] != "" {
		return errors.New("fake: the API server is not answering")
	}
	return nil
}

func revb23Count(rec *events.FakeRecorder, want string) int {
	n := 0
	for len(rec.Events) > 0 {
		if <-rec.Events == want {
			n++
		}
	}
	return n
}

// Q3: the event of a SuitePlatform, through the recorder of client-go events.k8s.io that controller-runtime's GetEventRecorder uses:
// the platform is cluster-scoped, so the event lands in the namespace "default" (client-go makeEvent), with the platform as regarding
// and the note of the step only. A sink that refuses the event (no right, as a Forbidden) changes nothing in the pass: the recorder
// sends from its own goroutine, and a StatusError is not retried. Expected: PASS on 85ea908a (it documents where the event is).
func TestRevB23TheEventOfThePlatformLandsInDefault(t *testing.T) {
	for _, failing := range []bool{false, true} {
		t.Run(fmt.Sprintf("failing sink %v", failing), func(t *testing.T) {
			d := revb23StepSetup(t)
			sink := &revb23Sink{}
			if failing {
				sink.err = apierrors.NewForbidden(schema.GroupResource{Group: "events.k8s.io", Resource: "events"}, "fake",
					errors.New("fake: no right in default"))
			}
			b := events.NewBroadcaster(sink)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if err := b.StartRecordingToSinkWithContext(ctx); err != nil {
				t.Fatal(err)
			}
			defer b.Shutdown()
			d.r.Recorder = b.NewRecorder(d.c.Scheme(), "lsn-operator")
			why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
			if err != nil || why != "" || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
				t.Fatalf("the pass of the step: why %q err %v", why, err)
			}
			for deadline := time.Now().Add(5 * time.Second); len(sink.events()) == 0 && time.Now().Before(deadline); {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(100 * time.Millisecond) // a retry, if any, would show here
			got := sink.events()
			if len(got) != 1 {
				t.Fatalf("events sent to the sink: %d", len(got))
			}
			e := got[0]
			t.Logf("namespace %q, regarding %s/%s %q, type %s, reason %s, action %s, controller %s", e.Namespace,
				e.Regarding.APIVersion, e.Regarding.Kind, e.Regarding.Name, e.Type, e.Reason, e.Action, e.ReportingController)
			if e.Namespace != "default" || e.Regarding.Kind != "SuitePlatform" || e.Regarding.Namespace != "" ||
				e.Regarding.Name != "dev" || e.Type != corev1.EventTypeNormal || e.Reason != "LegacyClientStepRan" ||
				e.Note != stepRanNote("lsn-operator-dev") || e.ReportingController != "lsn-operator" {
				t.Errorf("the event: %+v", e)
			}
		})
	}
}

// Q3 (N-4): the event says the step even when a later write of the pass fails (here the record of the retire of the initial admin):
// the pass gives the error, its condition is not written, and the event is the only trace. The next pass finds lsn-operator gone and
// says nothing more: once per step. Expected: PASS on 85ea908a; it kills the mutant that keeps the guard of d11615fd (err == nil).
func TestRevB23AStepWhoseLaterWriteFailsSaysItInAnEvent(t *testing.T) {
	d := revb23StepSetup(t)
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	d.r.Client = revb23FailClient{Client: d.c, fail: revb23RetireWrite}
	_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
	if err == nil || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: the step did not run, or the retire write did not fail: err %v", err)
	}
	want := "Normal LegacyClientStepRan " + stepRanNote("lsn-operator-dev")
	if n := revb23Count(rec, want); n != 1 {
		t.Errorf("a step that ran, then a later write that failed: %d events LegacyClientStepRan", n)
	}
	d.r.Client = d.c
	for i := range 2 {
		why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
		if err != nil || why != "" {
			t.Fatalf("pass %d after: why %q err %v", i, why, err)
		}
		if n := revb23Count(rec, want); n != 0 || strings.Contains(note, stepRanNote("lsn-operator-dev")) {
			t.Errorf("pass %d after the step: %d more events, note %.200q", i, n, note)
		}
	}
}

// Q3 (N-4, the clear): the step copies the roles of lsn-operator and deletes it, then the clear of its mark fails (an API server that
// does not answer that write; or a second conflict, a failed re-read, a mark of another Keycloak at the re-read). finishBootstrapStep
// sets ran only after clearOwnMark, so the pass gives the error with ran false: no event, and the note (dropped with the error anyway)
// does not say it. The next pass finds the mark of this target, looks lsn-operator up, finds it gone (deleted false), and says nothing
// either. The step that copied roles and deleted a client is never said. Expected: FAIL on 85ea908a.
func TestRevB23AStepWhoseClearFailsSaysItRan(t *testing.T) {
	d := revb23StepSetup(t)
	tg := managedTarget(d.sp, d.kc)
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	failed := false
	d.r.Client = revb23FailClient{Client: d.c, fail: func(obj client.Object) error {
		sec, ok := revb23IsOperatorSecret(obj)
		if !ok || failed || sec.Annotations[annotationLegacyPending] != "" || mustCreds(t, d).Annotations[annotationLegacyPending] != tg.marker {
			return nil
		}
		failed = true // the clear after the step
		return errors.New("fake: the API server is not answering")
	}}
	_, note1, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	deleted := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	copied := holdsRealm(heldRoles(t, d), "acme-realm")
	if !failed || err == nil || !deleted || !copied {
		t.Fatalf("setup: clear failed %v, err %v, deleted %v, copied %v", failed, err, deleted, copied)
	}
	want := "Normal LegacyClientStepRan " + stepRanNote("lsn-operator-dev")
	first := revb23Count(rec, want)
	d.r.Client = d.c
	why, note2, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	if err != nil || why != "" {
		t.Fatalf("the next pass: why %q err %v", why, err)
	}
	second := revb23Count(rec, want)
	said := first + second
	for _, n := range []string{note1, note2} {
		if strings.Contains(n, stepRanNote("lsn-operator-dev")) {
			said++
		}
	}
	t.Logf("events in the pass of the step %d, in the next pass %d; mark after %q; note of the next pass %.200q", first, second,
		d.annotations()[annotationLegacyPending], note2)
	if said == 0 {
		t.Error("lsn-operator was deleted (its roles copied) in a pass whose clear failed, and no event or note ever says that the " +
			"step ran")
	}
}

// Q3 (the move): on a Keycloak that the operator runs, a move from another client (the Secret names fake-other, gone): the check of
// D3 finds the tagged lsn-operator in the pass of the move and runs its step (d3RanNote on success). Then the record of the retire
// of the initial admin fails: moveOperatorClient calls finishBootstrapStep directly, so no event; its note goes back with the error,
// which the callers drop. The next pass finds lsn-operator gone and says nothing. Expected: FAIL on 85ea908a (the N-4 class, not a
// regression: d11615fd said nothing there either).
func TestRevB23AMoveWhoseStepOfD3RanSaysItWhenALaterWriteFails(t *testing.T) {
	for _, failing := range []bool{false, true} {
		t.Run(fmt.Sprintf("later write fails %v", failing), func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			markedOperatorSecret(t, d, "fake-other", "fake-x", "")
			rec := events.NewFakeRecorder(32)
			d.r.Recorder = rec
			if failing {
				d.r.Client = revb23FailClient{Client: d.c, fail: revb23RetireWrite}
			}
			tg := managedTarget(d.sp, d.kc)
			why, note1, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			deleted := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			if why != "" || !deleted || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" || (err != nil) != failing {
				t.Fatalf("setup: why %q err %v deleted %v", why, err, deleted)
			}
			if !failing {
				if !strings.Contains(note1, d3RanNote) {
					t.Errorf("control: no d3RanNote in the pass of the move: %.300q", note1)
				}
				return
			}
			want := "Normal LegacyClientStepRan " + stepRanNote("lsn-operator-dev")
			said := revb23Count(rec, want)
			d.r.Client = d.c
			why, note2, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			if err != nil || why != "" {
				t.Fatalf("the next pass: why %q err %v", why, err)
			}
			said += revb23Count(rec, want)
			if strings.Contains(note2, d3RanNote) || strings.Contains(note2, stepRanNote("lsn-operator-dev")) {
				said++
			}
			if said == 0 {
				t.Errorf("a step of D3 ran in the pass of a move whose later write failed, and nothing says it (note of the next pass "+
					"%.200q)", note2)
			}
		})
	}
}

// Q3: once per step. The pass of the step says it once; the passes after it say nothing. Expected: PASS on 85ea908a (it kills a
// mutant that sends the event at every pass, which TestAStepOfD3SaysItInAnEvent, draining every event, does not).
func TestRevB23TheEventIsSaidOncePerStep(t *testing.T) {
	d := revb23StepSetup(t)
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	for range 3 {
		if why, _ := d.pass(); why != "" {
			t.Fatalf("a pass: %q", why)
		}
	}
	n, other := 0, 0
	for len(rec.Events) > 0 {
		e := <-rec.Events
		switch {
		case e == "Normal LegacyClientStepRan "+stepRanNote("lsn-operator-dev"):
			n++
		case strings.Contains(e, "LegacyClientStepRan"):
			other++
		}
	}
	if n != 1 || other != 0 {
		t.Errorf("events LegacyClientStepRan over three passes: %d (and %d other)", n, other)
	}
}

// revb23NotFoundAdmin wraps every admin of the master realm with notFoundDelete of client_stop_tag25_test.go.
func revb23NotFoundAdmin(d *d3) {
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return notFoundDelete{Admin: a, f: d.fake}, nil
		}
		return a, err
	}
}

// The 404 at the delete (R2's nit on d11615fd, deleted = false): the step copied every role of lsn-operator that it may take over to
// lsn-operator-dev (holdsRolesOf checked them), then another writer deleted lsn-operator first. ran is false: no event, no note. The
// copy, a change of the rights of the client of the platform, is never said. Expected: FAIL on 85ea908a (on d11615fd the note and
// nothing else said "copied ..., then deleted that client").
func TestRevB23ARaceAtTheDeleteStillSaysTheCopy(t *testing.T) {
	d := revb23StepSetup(t)
	revb23NotFoundAdmin(d)
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	why, note := d.pass()
	if why != "" || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		!holdsRealm(heldRoles(t, d), "acme-realm") {
		t.Fatalf("setup: why %q", why)
	}
	said := 0
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "LegacyClientStepRan") {
			said++
		}
	}
	if said == 0 && !strings.Contains(note, "copied the roles") {
		t.Errorf("the roles of lsn-operator were copied to lsn-operator-dev in this pass, and neither an event nor the note says it: "+
			"%.300q", note)
	}
}

// Q4: the Warning IdentityRecordReplaced at every length that the API lets the operator record (1 to 8 realms, names of 1 to 255
// bytes, ASCII as the pattern of spec.identity.realm has them; a platform name of 1, 63 or 253 bytes) fits the 1024 bytes of a note:
// capNote never cuts it. And at ANY cut (names that the pattern does not bound, written into the status by another writer), the guard
// comes before the order: a prefix that holds "remove the clients" holds "at the address of your records, under the guard of
// identity.md" before it. The RecordMismatch condition is not capped (32768 bytes in the API): its bound is shown too. Expected: PASS.
func TestRevB23TheRecordReplacedWarningAtEveryLength(t *testing.T) {
	// Adapted to the user's decision of 2026-12-26: the Warning gives no order any more, only the residual; the guard became "nothing
	// through a former URL", and the RecordMismatch text is the constant recordMismatchText (T5).
	const guard = "a residual for the owner of that Keycloak, nothing through a former URL"
	const order = "remove the clients"
	mismatch := recordMismatchText
	longest, longestCond := 0, 0
	for _, p := range []int{1, 63, 253} {
		platform := strings.Repeat("p", p)
		for n := 1; n <= maxRecordedRealms; n++ {
			for l := 1; l <= 255; l++ {
				names := make([]string, n)
				for i := range names {
					names[i] = strings.Repeat(string(rune('a'+i)), l)
				}
				full := fmt.Sprintf(recordReplacedWarning, cappedNames(names), platform)
				longest = max(longest, len(full))
				if len(full) > eventNoteMax || !strings.Contains(full, guard) {
					t.Fatalf("n %d, l %d, platform %d: %d bytes, guard %v", n, l, p, len(full), strings.Contains(full, guard))
				}
				longestCond = max(longestCond, len(fmt.Sprintf(mismatch, cappedNames(names), platform)))
			}
		}
	}
	t.Logf("longest Warning %d bytes (cap %d), longest RecordMismatch message %d bytes", longest, eventNoteMax, longestCond)
	// Any cut: names of 255 runes of 4 bytes (1020 bytes each), which only a forged status holds.
	names := []string{strings.Repeat("\U0001F600", 255), strings.Repeat("\U0001F601", 255)}
	full := fmt.Sprintf(recordReplacedWarning, cappedNames(names), strings.Repeat("p", 253))
	cut := capNote(full)
	t.Logf("forged names: %d bytes, cut to %d", len(full), len(cut))
	for k := 0; k <= len(full); k++ {
		if strings.Contains(full[:k], order) {
			t.Fatalf("a cut at %d holds an order to remove the clients", k)
		}
	}
	if strings.Contains(cut, order) {
		t.Errorf("the cut Warning: %q", cut[max(0, len(cut)-120):])
	}
}

// Q3: the note of the event is the step of the own client only, never the rest of the note of the pass (Secret names, the texts of
// Keycloak, a count of roles). With a role outside the list on lsn-operator, the note of the pass has a second part; the event has
// none of it. Expected: PASS on 85ea908a (it kills a mutant that sends capNote(note), which the commit's spec, whose pass has no
// other note, does not).
func TestRevB23TheEventNamesTheOwnClientOnly(t *testing.T) {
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
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "1 of its roles were not taken over") {
		t.Fatalf("setup: why %q note %q", why, note)
	}
	var got []string
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "LegacyClientStepRan") {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0] != "Normal LegacyClientStepRan "+stepRanNote("lsn-operator-dev") {
		t.Errorf("the event of the step: %q", got)
	}
}

// revb23LookupAfterDelete answers 500 to the first lookup of lsn-operator after its delete worked, as an API that does not answer once.
type revb23LookupAfterDelete struct {
	keycloak.Admin
	f               *keycloak.Fake
	deleted, failed *bool
}

func (a revb23LookupAfterDelete) DeleteClient(ctx context.Context, realm, id string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	err := a.Admin.DeleteClient(ctx, realm, id)
	if err == nil && c != nil && c.ID == id {
		*a.deleted = true
	}
	return err
}

func (a revb23LookupAfterDelete) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID && *a.deleted && !*a.failed {
		*a.failed = true
		return nil, &keycloak.Error{Op: "find client", Status: http.StatusInternalServerError, Message: "fake: no answer"}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// Q3 (N-4 class, pre-existing): the step copies and deletes lsn-operator, then the lookup that checks the delete gets no answer once:
// removeLegacyClient gives an error with deleted false, the pass says "not deleted yet" (legacyNote), and the next pass finds it gone
// with ran false. The step that ran is never said. Expected: FAIL on 85ea908a (and on d11615fd).
func TestRevB23AStepWhoseCheckOfTheDeleteFailsSaysItRan(t *testing.T) {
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
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	why1, note1 := d.pass()
	if !deleted || !failed || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: deleted %v, failed lookup %v, why %q note %.200q", deleted, failed, why1, note1)
	}
	why2, note2 := d.pass()
	said := 0
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "LegacyClientStepRan") {
			said++
		}
	}
	for _, n := range []string{note1, note2} {
		if strings.Contains(n, stepRanNote("lsn-operator-dev")) {
			said++
		}
	}
	t.Logf("pass 1: why %q note %.240q; pass 2: why %q note %.120q", why1, note1, why2, note2)
	if said == 0 {
		t.Error("lsn-operator was copied and deleted, and no event or note ever says that the step ran")
	}
}

// The foreign note first (R1's nit on d11615fd: "the cap of the message of IdentityReady never cuts it"): in the pass of a move on an
// external Keycloak whose Secret names lsn-operator, with a kept mark of another Keycloak and lsn-operator gone, moveNotes puts
// keptForeignNote and goneLegacyNote before the note of the pass, which starts with the foreign note; the message of IdentityReady
// starts with the URL of the Keycloak (2048 bytes at most in the CRD). Measured at the longest URL; the next pass (no move) has the
// foreign note right after the URL. Expected: a measurement (FAIL means a cut of the foreign note in that one pass).
func TestRevB23TheForeignNoteOfAMovePassUnderTheCap(t *testing.T) {
	const mark = "url:https://old.example.org"
	url := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	tg := externalTarget(keycloak.Config{URL: url}, identity.InitialAdminSecretName("dev"))
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "fake"}
	note := moveNotes(tg, legacy, joinNotes(foreignLegacyNote(mark, tag32Managed())), moveFacts{keptForeign: true, gone: true, isLegacy: true})
	msg := fmt.Sprintf("external Keycloak %s: the lsn-operator client works%s", url, withNote(note))
	capped := capCondition(msg)
	t.Logf("message %d bytes (cap %d); keptForeignNote %d, goneLegacyNote %d, foreignLegacyNote %d", len(msg), maxConditionMessage,
		len(keptForeignNote(tg, true)), len(goneLegacyNote(legacy)), len(foreignLegacyNote(mark, tag32Managed())))
	next := capCondition(fmt.Sprintf("external Keycloak %s: the lsn-operator client works%s", url, withNote(foreignLegacyNote(mark, tag32Managed()))))
	if !strings.Contains(next, foreignLegacyNote(mark, tag32Managed())) {
		t.Errorf("the next pass cuts the foreign note too")
	}
	if !strings.Contains(capped, foreignLegacyNote(mark, tag32Managed())) {
		t.Errorf("the pass of the move cuts the foreign note: it ends with %q", capped[max(0, len(capped)-200):])
	}
}

// S5 (RecordMismatch under the guard): the Warning IdentityRecordReplaced and the RecordMismatch condition put the place and the guard
// before the order; the text of kept clients on a Keycloak that the platform no longer names (keptElsewhere) still says "an entry
// RecordMismatch of the platform, to revoke by hand (identity.md)", with neither. Outside the delta. Expected: FAIL on 85ea908a (NIT).
func TestRevB23TheKeptElsewhereTextHasTheGuardToo(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app in realm fake-realm are kept: the Secrets that the " +
			"Suite gives use them; they are revoked when the Suite is deleted"}}
	sp := &lasuitev1alpha1.SuitePlatform{}
	sp.Name = "dev"
	keptElsewhere(s, sp)
	msg := s.Status.Conditions[0].Message
	// Adapted to the user's decision of 2026-12-26: the words "under the guard" are banned; the text names the residual and "nothing
	// through a former URL", and gives no order to revoke by hand.
	if strings.Contains(msg, "to revoke by hand") || strings.Contains(msg, "under the guard") || !strings.Contains(msg, "residual") ||
		!strings.Contains(msg, "nothing through a former URL") {
		t.Errorf("keptElsewhere: %q", msg)
	}
}
