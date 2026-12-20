/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// Review of 399d8b1 by lsn-security (reviewers A and B, 2026-12-20): the stored verdict, the window bound under lost and conflicting writes, the restart note, the cache of the former checks, the tail of
// a rollout and the live state of a pass that stops early. Built on the tests of the reviewers.

// M-A1: a team member writes the Grist before every status write of the operator. The writes of the operator carry no optimistic lock: the window start, the refusal and the bound are stored.
func TestGristTheVerdictAndTheWindowAreStoredWhileATeamWritesTheGrist(t *testing.T) {
	t.Run("the bound holds (reviewer A, attack 1)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.churn = true
		applied := f.clock
		f.want("rolling", f.pass("b", "a"), wantRolling)
		if start := f.g.Status.RenderRecords[rolloutHome].WindowStart; start == nil || !start.Time.Equal(applied) {
			t.Fatalf("the stored start is not the apply: %v", start)
		}
		f.clock = applied.Add(14 * time.Minute)
		f.want("14 minutes after the apply", f.pass("b", "a"), wantRolling)
		f.clock = applied.Add(15 * time.Minute)
		f.want("15 minutes after the apply", f.pass("b", "a"), wantRefused)
		if f.writes == 0 || f.g.GetAnnotations()["team.example.com/touch"] == "" {
			t.Fatal("the team writer did not run")
		}
	})
	t.Run("a refusal is stored (reviewer A, attack 2)", func(t *testing.T) {
		f := newRolloutFixture(t, false)
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.churn = true
		f.set("home-1", rolloutHome, "a", "evil", rolloutHome, "x")
		f.want("a foreign Pod", f.pass("a", "a"), wantRefused)
		f.reload()
		if f.g.Status.LiveState != lasuitev1alpha1.LiveRefused {
			t.Fatalf("stored state %q, want Refused", f.g.Status.LiveState)
		}
	})
}

// B1: the final status write of every pass is lost; the window start has its own write, and a start is never later than applyAllowance after the record.
func TestGristALostStatusWriteDoesNotMoveTheBound(t *testing.T) {
	t.Run("the final write of every pass is lost (reviewer B)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.loseFinal = true
		applied := f.clock
		f.want("change to b", f.pass("b", "a"), wantRolling)
		f.clock = applied.Add(14 * time.Minute)
		f.want("14 minutes after the apply", f.pass("b", "a"), wantRolling)
		for i := 2; i <= 8; i++ {
			f.clock = applied.Add(time.Duration(14*i) * time.Minute)
			f.want(fmt.Sprintf("%d minutes after the apply", 14*i), f.pass("b", "a"), wantRefused)
		}
	})
	t.Run("the window write fails for ten minutes: the start is the record plus the allowance", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		recorded := f.clock
		writes := 0
		f.failOn = func() error {
			writes++
			if writes == 1 {
				return nil // the record is stored
			}
			return errors.New("the API server is gone")
		}
		f.want("the window is not stored: no window", f.pass("b", "a"), wantRefused)
		f.clock = recorded.Add(10 * time.Minute)
		f.failOn = nil
		f.want("the writes work again", f.pass("b", "a"), wantRolling)
		if start := f.g.Status.RenderRecords[rolloutHome].WindowStart; start == nil || !start.Time.Equal(recorded.Add(applyAllowance)) {
			t.Fatalf("the start is not capped at the record plus the allowance: %v", start)
		}
		f.clock = recorded.Add(applyAllowance + rolloutBound)
		f.want("at the bound from the cap", f.pass("b", "a"), wantRefused)
	})
}

// B2: a drift with no change of the render and no window is no restart.
func TestGristADriftIsNotExplainedAsARestart(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "x")
	f.want("drift", f.pass("a", "a"), wantRefused)
	if msg := f.refusalMessage("a", "a"); strings.Contains(msg, "restarted") {
		t.Errorf("a drift with no render change and no restart is explained as a restart: %q", msg)
	}
}

// B3: the cache of the former checks is LRU, holds at most formerChecksPerNamespace apps of one namespace, and forgets a deleted app.
func TestGristFormerChecksAreLRUAndBoundedPerNamespace(t *testing.T) {
	check := func([]*unstructured.Unstructured, podFacts) liveFindings { return liveFindings{} }
	app := func(ns, uid string) *lasuitev1alpha1.Grist {
		return &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist-" + uid, Namespace: ns, UID: types.UID(uid)}}
	}
	rec := func(h string) map[string]lasuitev1alpha1.RenderRecord {
		return map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: h}}
	}
	t.Run("one team churns its Grists: the other teams keep theirs", func(t *testing.T) {
		f := &formerChecks{}
		victim := app("team-a", "victim")
		f.keep(victim, rec("a"), check)
		for i := range 3 * formerCheckLimit {
			f.keep(app("team-b", fmt.Sprintf("b%d", i)), rec("a"), check)
		}
		if f.lookup(victim, rec("b")) == nil {
			t.Error("one namespace evicted the former check of another")
		}
		n := 0
		for _, e := range f.entries {
			if e.namespace == "team-b" {
				n++
			}
		}
		if n != formerChecksPerNamespace {
			t.Errorf("team-b holds %d entries, want %d", n, formerChecksPerNamespace)
		}
	})
	t.Run("a kept app moves to the end (reviewer B)", func(t *testing.T) {
		f := &formerChecks{}
		victim := app("team-a", "victim")
		f.keep(victim, rec("a"), check)
		for i := range formerCheckLimit - 1 {
			f.keep(app(fmt.Sprintf("team-%d", i), fmt.Sprintf("o%d", i)), rec("a"), check)
		}
		f.keep(victim, rec("a2"), check)
		f.keep(app("team-x", "one-more"), rec("a"), check)
		if f.lookup(victim, rec("b")) == nil {
			t.Error("the most recently kept app was evicted (FIFO, not LRU)")
		}
		if len(f.entries) != formerCheckLimit || len(f.order) != formerCheckLimit {
			t.Errorf("%d entries, %d in order", len(f.entries), len(f.order))
		}
	})
	t.Run("a deleted app is forgotten", func(t *testing.T) {
		f := &formerChecks{}
		gone := app("team-a", "gone")
		f.keep(gone, rec("a"), check)
		f.forget("team-a", "grist-gone")
		if f.lookup(gone, rec("b")) != nil || len(f.order) != 0 {
			t.Error("a deleted app keeps its former check")
		}
	})
	t.Run("the reconciler forgets an app that is gone or being deleted", func(t *testing.T) {
		fx := newRolloutFixture(t, false)
		fx.r.formerChecks.keep(fx.g, rec("a"), check)
		if _, err := fx.r.reconcile(context.Background(), ctrlRequest(fx.g.Namespace, "missing")); err != nil {
			t.Fatal(err)
		}
		if fx.r.formerChecks.lookup(fx.g, rec("b")) == nil {
			t.Fatal("another app was forgotten")
		}
		// Being deleted: a finalizer of another writer holds the object, with a deletion timestamp.
		fx.reload()
		fx.g.Finalizers = []string{"example.com/hold"}
		if err := fx.cl.Update(context.Background(), fx.g); err != nil {
			t.Fatal(err)
		}
		if err := fx.cl.Delete(context.Background(), fx.g); err != nil {
			t.Fatal(err)
		}
		fx.reload()
		if fx.g.DeletionTimestamp == nil {
			t.Fatal("the fixture is not being deleted")
		}
		if _, err := fx.r.reconcile(context.Background(), ctrlRequest(fx.g.Namespace, fx.g.Name)); err != nil {
			t.Fatal(err)
		}
		if fx.r.formerChecks.lookup(fx.g, rec("b")) != nil {
			t.Error("an app being deleted keeps its former check")
		}
		fx.r.formerChecks.keep(fx.g, rec("a"), check)
		fx.g.Finalizers = nil
		if err := fx.cl.Update(context.Background(), fx.g); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.r.reconcile(context.Background(), ctrlRequest(fx.g.Namespace, fx.g.Name)); err != nil {
			t.Fatal(err)
		}
		if fx.r.formerChecks.lookup(fx.g, rec("b")) != nil {
			t.Error("a deleted app keeps its former check")
		}
	})
}

// B5: a pass that stops before the live check leaves the live state unknown, so that a later change opens no window from an old Equal.
func TestGristAPassThatStopsEarlyLeavesNoEqual(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	// reconcile() on this fixture stops before the release (the Grist has no hostname): the status is written with an unknown live state.
	if _, err := f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name)); err != nil {
		t.Fatal(err)
	}
	f.reload()
	if f.g.Status.LiveState != "" {
		t.Fatalf("a pass that stopped early kept the live state %q", f.g.Status.LiveState)
	}
	f.want("a change after a pass that stopped early", f.pass("b", "a"), wantRefused)
}

// B4: at the end of a Deployment rollout the last Pod of the revision before is terminating and no longer counted in the replicas: the workload is still rolling, and the Pod passes only as a Pod
// of the render before, inside the window.
func TestGristATerminatingPodIsStillARollout(t *testing.T) {
	now := metav1.Now()
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", DeletionTimestamp: &now}}
	facts := podFacts{rolling: map[string]bool{}}
	markTerminating(&facts, pod, rolloutHome)
	if !facts.rolling[rolloutHome] {
		t.Error("a terminating Pod of the workload does not keep it rolling")
	}
	live := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "q"}}
	facts = podFacts{rolling: map[string]bool{}}
	markTerminating(&facts, live, rolloutHome)
	if facts.rolling[rolloutHome] {
		t.Error("a Pod that is not terminating makes its workload rolling")
	}
}

// SZ (round 9): the final write fails; the stored Equal is withdrawn by a write that only shrinks (unknown live state, Available False), and a Warning event says that the verdict is not
// stored; when the withdrawal fails too, the event says that the stored status still says Equal. The size itself is simulated in ra9_review_test.go.
func TestGristAStatusThatCannotBeWrittenWithdrawsTheStoredVerdict(t *testing.T) {
	tooLarge := errors.New("etcdserver: request is too large")
	eventsOf := func(rec *events.FakeRecorder) string {
		var out []string
		for len(rec.Events) > 0 {
			out = append(out, <-rec.Events)
		}
		return strings.Join(out, "\n")
	}
	t.Run("the stored verdict is withdrawn", func(t *testing.T) {
		f := newRolloutFixture(t, false)
		rec := events.NewFakeRecorder(10)
		f.r.recorder = rec
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.set("home-1", rolloutHome, "a", "evil", rolloutHome, "x")
		failed := false
		f.failOn = func() error {
			if f.final && !failed {
				failed = true
				return tooLarge
			}
			return nil
		}
		f.want("a foreign Pod", f.pass("a", "a"), wantRefused)
		f.reload()
		if !failed || f.g.Status.LiveState != "" || meta.IsStatusConditionTrue(f.g.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
			t.Fatalf("the stored verdict is not withdrawn (write failed: %v): %q", failed, f.g.Status.LiveState)
		}
		if got := eventsOf(rec); !strings.Contains(got, "VerdictNotStored") || !strings.Contains(got, "no longer says") {
			t.Errorf("events: %s", got)
		}
	})
	t.Run("nothing can be written: an event of its own reason says that the stored status is stale (review L2)", func(t *testing.T) {
		f := newRolloutFixture(t, false)
		rec := events.NewFakeRecorder(10)
		f.r.recorder = rec
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.set("home-1", rolloutHome, "a", "evil", rolloutHome, "x")
		f.failOn = func() error {
			if f.final {
				return tooLarge
			}
			return nil
		}
		f.want("a foreign Pod", f.pass("a", "a"), wantRefused)
		if got := eventsOf(rec); !strings.Contains(got, "StaleVerdictKept") {
			t.Errorf("events: %s", got)
		}
	})
}

// withdrawVerdict only removes (reviews F1, C-F2, C-F3): the live state and the three state conditions go, and every other field stays byte for byte, the records and the inventory included (prune
// reads the inventory). Also with an empty live state and Available True (a kind with no live check).
func TestGristTheWithdrawalOfAVerdictOnlyRemoves(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC))
	for name, live := range map[string]string{"Equal": lasuitev1alpha1.LiveEqual, "RollingOut": lasuitev1alpha1.LiveRollingOut, "no live state": ""} {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "g", Namespace: "acme", UID: "u"}}
		st := &g.Status
		st.LiveState, st.URL, st.ChartVersion, st.ObservedGeneration = live, "https://grist.example.com", "0.1.0", 4
		st.Inventory = []lasuitev1alpha1.InventoryEntry{{Kind: "Deployment", Namespace: "acme", Name: "grist-home"}, {Kind: "Route", Namespace: "acme", Name: "grist"}}
		st.RenderRecords = map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: "h", WindowStart: &at}, rolloutDoc: {Hash: "d", WindowPending: true, WindowStart: &at}}
		setState(&st.Conditions, 4, stateAvailable, lasuitev1alpha1.ReasonReconciled, "all good")
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionReleaseResolved, Status: metav1.ConditionTrue, Reason: "Resolved", Message: "a release"})
		want := g.Status.DeepCopy()
		want.LiveState = ""
		for _, c := range []string{lasuitev1alpha1.ConditionAvailable, lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ConditionDegraded} {
			meta.RemoveStatusCondition(&want.Conditions, c)
		}
		before, _ := statusJSON(g)
		w := withdrawVerdict(g)
		after, _ := statusJSON(w)
		if got := w.GetAppStatus(); !equality.Semantic.DeepEqual(got, want) {
			t.Errorf("%s: the withdrawal changed more than the verdict:\n got %+v\nwant %+v", name, got, want)
		}
		if len(after) >= len(before) {
			t.Errorf("%s: the withdrawal does not shrink the status: %d >= %d bytes", name, len(after), len(before))
		}
		if g.Status.LiveState != live || !meta.IsStatusConditionTrue(g.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
			t.Errorf("%s: the withdrawal changed the object it was given", name)
		}
	}
}

// staleVerdict (review C-F4): each branch, the Available-only one (a kind with no live check) and a stored RollingOut included.
func TestGristAStaleVerdictIsOneThatSaysMoreThanThePass(t *testing.T) {
	app := func(live string, availableNow bool) *lasuitev1alpha1.Grist {
		g := &lasuitev1alpha1.Grist{}
		g.Status.LiveState = live
		s := stateDegraded
		if availableNow {
			s = stateAvailable
		}
		setState(&g.Status.Conditions, 1, s, "R", "")
		return g
	}
	for name, c := range map[string]struct {
		stored, pass *lasuitev1alpha1.Grist
		want         bool
	}{
		"stored Equal, pass Refused":                           {app(lasuitev1alpha1.LiveEqual, true), app(lasuitev1alpha1.LiveRefused, false), true},
		"stored RollingOut, pass unknown":                      {app(lasuitev1alpha1.LiveRollingOut, false), app("", false), true},
		"no live check: stored Available, pass not available":  {app("", true), app("", false), true},
		"stored Equal, pass Equal":                             {app(lasuitev1alpha1.LiveEqual, true), app(lasuitev1alpha1.LiveEqual, true), false},
		"stored Refused, pass unknown":                         {app(lasuitev1alpha1.LiveRefused, false), app("", false), false},
		"no live check: stored not available, pass not either": {app("", false), app("", false), false},
	} {
		if got := staleVerdict(c.stored, c.pass); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// storeStatus (reviews C-F1 and C-F4): the event of each case, and no withdrawal on an app made again during the pass.
func TestGristTheEventsOfAStatusThatCannotBeWritten(t *testing.T) {
	tooLarge := errors.New("etcdserver: request is too large")
	drain := func(rec *events.FakeRecorder) string {
		var out []string
		for len(rec.Events) > 0 {
			out = append(out, <-rec.Events)
		}
		return strings.Join(out, "\n")
	}
	t.Run("the stored status already refuses: VerdictNotStored, nothing withdrawn", func(t *testing.T) {
		f := newRolloutFixture(t, false)
		f.set("home-1", rolloutHome, "a", "evil", rolloutHome, "x")
		f.want("a foreign Pod", f.pass("a", "a"), wantRefused)
		rec := events.NewFakeRecorder(10)
		f.r.recorder = rec
		f.reload()
		f.g.Status.URL = "https://changed.example.com" // a status that differs from the stored one, and still refuses
		f.failOn = func() error { return tooLarge }
		if err := f.r.storeStatus(context.Background(), f.g); err == nil {
			t.Fatal("the failed write is not returned")
		}
		f.failOn = nil
		f.reload()
		if f.g.Status.LiveState != lasuitev1alpha1.LiveRefused {
			t.Errorf("a stored refusal was withdrawn: %q", f.g.Status.LiveState)
		}
		if got := drain(rec); !strings.Contains(got, "VerdictNotStored the status of the pass could not be written; the status that is stored does not say") {
			t.Errorf("events: %s", got)
		}
	})
	t.Run("the stored status cannot be read again: StaleVerdictKept", func(t *testing.T) {
		f := newRolloutFixture(t, false)
		f.set("home-1", rolloutHome, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		rec := events.NewFakeRecorder(10)
		f.r.recorder = rec
		reads := 0
		f.r.apiReader = interceptor.NewClient(f.cl.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*lasuitev1alpha1.Grist); ok && f.final {
					reads++
					if reads > 1 {
						return errors.New("the API server is gone")
					}
				}
				return c.Get(ctx, key, obj, opts...)
			}})
		f.failOn = func() error {
			if f.final {
				return tooLarge
			}
			return nil
		}
		f.set("home-1", rolloutHome, "a", "evil", rolloutHome, "x")
		f.want("a foreign Pod", f.pass("a", "a"), wantRefused)
		if got := drain(rec); !strings.Contains(got, "StaleVerdictKept the status could not be written nor read again") {
			t.Errorf("events: %s", got)
		}
	})
	t.Run("an app made again during the pass: nothing withdrawn, no event", func(t *testing.T) {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "new"}}
		g.Status.LiveState = lasuitev1alpha1.LiveEqual
		cl := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(g).WithStatusSubresource(g).Build()
		stored := &lasuitev1alpha1.Grist{}
		if err := cl.Get(context.Background(), client.ObjectKeyFromObject(g), stored); err != nil {
			t.Fatal(err)
		}
		stored.Status.LiveState = lasuitev1alpha1.LiveEqual
		if err := cl.Status().Update(context.Background(), stored); err != nil {
			t.Fatal(err)
		}
		rec := events.NewFakeRecorder(10)
		r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}, recorder: rec}
		old := stored.DeepCopy()
		old.UID = "old"
		old.Status.LiveState = lasuitev1alpha1.LiveRefused
		if err := r.storeStatus(context.Background(), old); err != nil {
			t.Fatalf("the pass of a deleted app returns an error: %v", err)
		}
		if err := cl.Get(context.Background(), client.ObjectKeyFromObject(g), stored); err != nil {
			t.Fatal(err)
		}
		if stored.Status.LiveState != lasuitev1alpha1.LiveEqual || len(rec.Events) != 0 {
			t.Errorf("the status of the new app was changed (%q) or an event was sent (%d)", stored.Status.LiveState, len(rec.Events))
		}
	})
}

// C-F3: nothing is written when the status of the pass is the stored one.
func TestGristNoStatusWriteWhenNothingChanged(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	writes := f.writes
	if err := f.r.patchStatus(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	if f.writes != writes {
		t.Errorf("an unchanged status was written (%d writes)", f.writes-writes)
	}
}

// R8-1 (reviewer A): the answer of a status write never replaces what the pass holds in memory: a team that writes the Grist during the pass (its metadata, or its spec, which moves the generation)
// is not taken into the object of the pass, so the observed generation names the spec that the pass rendered.
func TestGristAStatusWriteKeepsTheObjectOfThePass(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	read := f.g.DeepCopy()
	f.churn = true
	f.g.Status.LiveState = ""
	f.g.Status.URL = "https://set.in.memory.example.com"
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(map[string]string{rolloutHome: "b", rolloutDoc: "a"})}
	tmpl := func(h string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": map[string]any{"h": h}}}
	}
	rendered := []*unstructured.Unstructured{
		{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "grist-home"}, "spec": map[string]any{"template": tmpl("b")}}},
		{Object: map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "grist-doc"}, "spec": map[string]any{"template": tmpl("a")}}},
	}
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rendered, true, func(string, bool, string, string) {}); s != nil {
		t.Fatal(s.reason)
	}
	if f.g.GetAnnotations()["team.example.com/touch"] != "" || f.g.Generation != read.Generation {
		t.Errorf("the write of the record took the object of the server into the pass: annotations %v, generation %d (read %d)", f.g.GetAnnotations(), f.g.Generation, read.Generation)
	}
	if f.g.Status.URL != "https://set.in.memory.example.com" || f.g.Status.LiveState != "" {
		t.Errorf("the write of the record replaced the status of the pass: %q %q", f.g.Status.URL, f.g.Status.LiveState)
	}
}

// A5: the body of a status write names the UID of the app it was computed for.
func TestGristAStatusWriteNamesTheUIDOfTheApp(t *testing.T) {
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "uid-1"}}
	var body string
	cl := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(g).WithStatusSubresource(g).WithInterceptorFuncs(interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			data, err := patch.Data(obj)
			body = string(data)
			if err != nil {
				return err
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}}).Build()
	r := &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(g), g); err != nil {
		t.Fatal(err)
	}
	g.Status.URL = "https://grist.example.com"
	if err := r.patchStatus(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, `"uid":"uid-1"`) || strings.Contains(body, "resourceVersion") {
		t.Errorf("the body does not name the UID, or carries a resource version: %s", body)
	}
}

// F2 (reviewer A, round 10): a team adds its own finalizer and deletes the app: no pass runs while it is being deleted, so the verdict that it is Available and Equal is withdrawn once, by removals
// only, with an event.
func TestGristAVerdictIsWithdrawnWhileTheAppIsBeingDeleted(t *testing.T) {
	f := newRolloutFixture(t, false)
	rec := events.NewFakeRecorder(10)
	f.r.recorder = rec
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	setState(&f.g.Status.Conditions, f.g.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled, "")
	f.persist()
	f.reload()
	f.g.Finalizers = []string{"team.example.com/hold"}
	if err := f.cl.Update(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	if err := f.cl.Delete(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name)); err != nil {
			t.Fatal(err)
		}
	}
	f.reload()
	if f.g.Status.LiveState != "" || meta.FindStatusCondition(f.g.Status.Conditions, lasuitev1alpha1.ConditionAvailable) != nil {
		t.Errorf("an app being deleted keeps its verdict: %q %+v", f.g.Status.LiveState, f.g.Status.Conditions)
	}
	n := 0
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "VerdictWithdrawn") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d VerdictWithdrawn events, want one", n)
	}
}
