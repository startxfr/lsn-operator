/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Tests of reviewer B (lsn-security, review of af81613, round 8), taken as written but for the signature of patchStatus and R5, which runs reconcile().

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// rb8Rendered is the render of the fixture for the home and doc templates.
func rb8Rendered(home, doc string) []*unstructured.Unstructured {
	tmpl := func(h string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": map[string]any{"h": h}}}
	}
	return []*unstructured.Unstructured{
		{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "grist-home"}, "spec": map[string]any{"template": tmpl(home)}}},
		{Object: map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "grist-doc"}, "spec": map[string]any{"template": tmpl(doc)}}},
	}
}

// R1: a record write (merge patch) decodes the server's status into the object, which drops the changes that run()
// made in memory before it: the cleared live state (B5), and the conditions set before the record.
func TestRb8RecordWriteRevivesStaleEqualAndDropsInMemoryStatus(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	if f.g.Status.LiveState != lasuitev1alpha1.LiveEqual {
		t.Fatalf("setup: %q", f.g.Status.LiveState)
	}
	renders := map[string]string{rolloutHome: "b", rolloutDoc: "a"}
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(renders)}
	// As run(): clear the live state, set a condition, change the chart version, then record.
	wasEqual := f.g.Status.LiveState == lasuitev1alpha1.LiveEqual
	f.g.Status.LiveState = ""
	f.g.Status.ChartVersion = "9.9.9"
	meta.SetStatusCondition(&f.g.Status.Conditions, metav1.Condition{Type: "RB8", Status: metav1.ConditionTrue, Reason: "Set", Message: "set before the record"})
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rb8Rendered("b", "a"), wasEqual, func(string, bool, string, string) {}); s != nil {
		t.Fatalf("record: %v", s)
	}
	var problems []string
	if f.g.Status.LiveState != "" {
		problems = append(problems, fmt.Sprintf("live state after the record is %q, not unknown", f.g.Status.LiveState))
	}
	if f.g.Status.ChartVersion != "9.9.9" {
		problems = append(problems, fmt.Sprintf("chart version after the record is %q", f.g.Status.ChartVersion))
	}
	if meta.FindStatusCondition(f.g.Status.Conditions, "RB8") == nil {
		problems = append(problems, "the condition set before the record is gone")
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// R1b: after a record write, an apply that fails leaves the stored live state Equal (B5 intends unknown); the next change
// of another workload then opens a window from that stale Equal.
func TestRb8FailedApplyAfterRecordKeepsEqual(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.want("change home, the apply fails", f.pass("b", "a", true), lasuitev1alpha1.ReasonApplyFailed)
	f.reload()
	if f.g.Status.LiveState == lasuitev1alpha1.LiveEqual {
		t.Errorf("stored live state after a failed apply is %q (B5: unknown)", f.g.Status.LiveState)
	}
	if rec := f.g.Status.RenderRecords[rolloutDoc]; rec.WindowPending || rec.WindowStart != nil {
		t.Fatalf("setup: doc has a window already: %+v", rec)
	}
	// Change doc in the next pass; doc Pods still of the render a.
	got := f.pass("b", "c")
	f.reload()
	if rec := f.g.Status.RenderRecords[rolloutDoc]; rec.WindowStart != nil || rec.WindowPending {
		t.Errorf("doc got a window from a stale Equal (pass %q): %+v", got, rec)
	}
}

// R1c: after a record write, a list error of the pods leaves the stored live state Equal.
func TestRb8ListErrorAfterRecordKeepsEqual(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.r.apiReader = interceptor.NewClient(f.cl.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			return errors.New("rb8: list fails")
		}})
	got := f.pass("b", "a")
	f.reload()
	if f.g.Status.LiveState == lasuitev1alpha1.LiveEqual {
		t.Errorf("pass %q: the pods could not be listed, the stored live state is %q (B5: unknown)", got, f.g.Status.LiveState)
	}
}

// R2: the window start write (merge patch) decodes the server's status into the object: the inventory that the apply
// just computed is replaced by the stored one, and the final write (diff from the snapshot before the pass) does not store it.
func TestRb8WindowWriteDropsTheNewInventory(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	renders := map[string]string{rolloutHome: "b", rolloutDoc: "a"}
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(renders)}
	wasEqual := f.g.Status.LiveState == lasuitev1alpha1.LiveEqual
	f.g.Status.LiveState = ""
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rb8Rendered("b", "a"), wasEqual, func(string, bool, string, string) {}); s != nil {
		t.Fatalf("record: %v", s)
	}
	// As applyAndCheck(): the apply created a new object X.
	x := lasuitev1alpha1.InventoryEntry{Kind: "ConfigMap", Namespace: "acme", Name: "rb8-new"}
	f.g.Status.Inventory = append(f.g.Status.Inventory, x)
	f.r.startWindows(context.Background(), f.g)
	inMemory := len(f.g.Status.Inventory) > 0
	f.r.liveEffect(context.Background(), f.g, "Grist.acme.grist", vals, workloadKeys(rb8Rendered("b", "a")), true, func(string, bool, string, string) {})
	if err := f.r.patchStatus(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	f.reload()
	if !inMemory {
		t.Error("the inventory of the apply is gone from memory after the window write")
	}
	if len(f.g.Status.Inventory) == 0 {
		t.Error("the inventory of the apply is not stored by the pass (the object it created is not tracked for prune)")
	}
}

// R3: the window opens and the pods are the new render in the same pass (Equal): the final write is a diff from the
// snapshot before the pass, in which the record had no window, so the clear of the window is not sent and the stored
// window stays open after Equal.
func TestRb8EqualInTheSamePassLeavesTheWindowStored(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "b") // the Pods roll at once
	f.want("Equal on b in one pass", f.pass("b", "a"), wantEqual)
	f.reload()
	if f.g.Status.LiveState != lasuitev1alpha1.LiveEqual {
		t.Fatalf("setup: %q", f.g.Status.LiveState)
	}
	if rec := f.g.Status.RenderRecords[rolloutHome]; rec.WindowStart != nil || rec.WindowPending {
		t.Errorf("Equal stored, and the window too: %+v", rec)
	}
}

// R4: with the cache full of other namespaces, a team that deletes and creates its Grists evicts the others (the
// per-namespace cap bounds what a team holds, not what it evicts).
func TestRb8FullCacheChurnEvictsOtherTeams(t *testing.T) {
	check := func([]*unstructured.Unstructured, podFacts) liveFindings { return liveFindings{} }
	app := func(ns, uid string) *lasuitev1alpha1.Grist {
		return &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist-" + uid, Namespace: ns, UID: types.UID(uid)}}
	}
	rec := func(h string) map[string]lasuitev1alpha1.RenderRecord {
		return map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: h}}
	}
	f := &formerChecks{}
	victims := make([]*lasuitev1alpha1.Grist, 0, formerCheckLimit)
	for i := range formerCheckLimit {
		v := app(fmt.Sprintf("team-%d", i), fmt.Sprintf("v%d", i))
		victims = append(victims, v)
		f.keep(v, rec("a"), check)
	}
	// The attacker: one namespace, at most 8 at a time; each cycle deletes (forget) and creates (keep) 8 Grists.
	n := 0
	for cycle := range 4 {
		for i := range formerChecksPerNamespace {
			f.keep(app("attacker", fmt.Sprintf("x%d-%d", cycle, i)), rec("a"), check)
			n++
		}
		for i := range formerChecksPerNamespace {
			f.forget("attacker", fmt.Sprintf("grist-x%d-%d", cycle, i))
		}
	}
	evicted := 0
	for _, v := range victims {
		if f.lookup(v, rec("b")) == nil {
			evicted++
		}
	}
	t.Logf("one namespace, %d keeps (never more than %d at a time), evicted %d other teams' entries", n, formerChecksPerNamespace, evicted)
	if evicted > formerChecksPerNamespace {
		t.Errorf("one namespace evicted %d entries of other namespaces", evicted)
	}
}

// staleCache serves the Grist of the fixture as a cache that has not seen the last writes: the object given.
type staleCache struct {
	client.Client
	stale *lasuitev1alpha1.Grist
}

func (c staleCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if g, ok := obj.(*lasuitev1alpha1.Grist); ok && key.Name == c.stale.Name {
		c.stale.DeepCopyInto(g)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// R5 (F4): with no optimistic lock, a pass that started from a stale cache would write its records over the stored window. A kind whose pods are checked starts its pass from the API reader: the
// stored window is kept. (Adapted: the pass is reconcile() itself, which stops early on this fixture and writes its status.)
func TestRb8StaleCachePassRestartsTheWindow(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	stale := f.g.DeepCopy() // the status before the record
	applied := f.clock
	f.want("change to b", f.pass("b", "a"), wantRolling)
	f.clock = applied.Add(5 * time.Minute)
	f.r.Client = staleCache{Client: f.cl, stale: stale}
	if _, err := f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name)); err != nil {
		t.Fatal(err)
	}
	f.r.Client = f.cl
	f.reload()
	if start := f.g.Status.RenderRecords[rolloutHome].WindowStart; start == nil || !start.Time.Equal(applied) {
		t.Errorf("a pass with a stale cache changed the stored window: %v (apply at %v)", start, applied)
	}
}

// R3b: the consequence of R3 when the next pass is the next change: the stale start is kept as "a window already
// open", so the operator's own next rollout gets an expired window and is refused.
func TestRb8StaleWindowRefusesTheNextRollout(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "b")
	f.want("Equal on b in one pass", f.pass("b", "a"), wantEqual)
	f.clock = f.clock.Add(20 * time.Minute)
	got := f.pass("c", "a") // the operator changes home again; Pods of b still run
	t.Logf("next change 20 minutes later: %q, records %+v", got, f.g.Status.RenderRecords[rolloutHome])
	if got != wantRolling {
		t.Errorf("the operator's own rollout after an Equal pass: %q, want RollingOut", got)
	}
}

// Q1: the body of the merge patch for a cleared bool (omitempty), a cleared start and a removed map key.
func TestRb8MergePatchBody(t *testing.T) {
	at := metav1.NewTime(time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC))
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "g", Namespace: "n", ResourceVersion: "7"}}
	g.Status.RenderRecords = map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: "h", WindowPending: true, WindowStart: &at}, rolloutDoc: {Hash: "d"}}
	g.Status.LiveState = lasuitev1alpha1.LiveEqual
	base := g.DeepCopy()
	g.Status.RenderRecords = map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: "h"}}
	g.Status.LiveState = ""
	g.ResourceVersion = "9"
	base.SetResourceVersion(g.GetResourceVersion())
	data, err := client.MergeFrom(base).Data(g)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("patch: %s", data)
}
