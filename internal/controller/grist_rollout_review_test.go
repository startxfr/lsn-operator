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
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"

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

// SZ: a team pads its Grist up to the size limit, and the status write of a refusal fails (not a conflict). The refusal is written again in a compact form; when that fails too, a Warning event says
// that the verdict is not stored.
func TestGristARefusalIsStoredWhenTheStatusWriteIsTooLarge(t *testing.T) {
	tooLarge := errors.New("etcdserver: request is too large")
	t.Run("the compact refusal is stored", func(t *testing.T) {
		f := newRolloutFixture(t, false)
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
		if !failed || f.g.Status.LiveState != lasuitev1alpha1.LiveRefused {
			t.Fatalf("the refusal is not stored (write failed: %v): %q", failed, f.g.Status.LiveState)
		}
		if c := meta.FindStatusCondition(f.g.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil || c.Reason != lasuitev1alpha1.ReasonPolicyRefused {
			t.Errorf("the compact status does not say PolicyRefused: %+v", c)
		}
	})
	t.Run("nothing can be stored: a Warning event says so", func(t *testing.T) {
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
		found := false
		for len(rec.Events) > 0 {
			if e := <-rec.Events; strings.Contains(e, "VerdictNotStored") {
				found = true
			}
		}
		if !found {
			t.Error("no VerdictNotStored event")
		}
	})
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
