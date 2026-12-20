/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Tests of reviewer A (lsn-security, review of af81613, round 8), taken as written but for the signature of patchStatus.

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func ra8Rendered(home, doc string) []*unstructured.Unstructured {
	tmpl := func(h string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": map[string]any{"h": h}}}
	}
	return []*unstructured.Unstructured{
		{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "grist-home"}, "spec": map[string]any{"template": tmpl(home)}}},
		{Object: map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "grist-doc"}, "spec": map[string]any{"template": tmpl(doc)}}},
	}
}

func (f *rolloutFixture) ra8Vals(home, doc string) appValues {
	return appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(map[string]string{rolloutHome: home, rolloutDoc: doc})}
}

// R8-1: the response of the record patch is decoded into the in-memory app: the live state that run() cleared (B5) comes back as the stored Equal.
func TestRa8RecordPatchRestoresTheClearedLiveState(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	f.g.Status.LiveState = ""
	if s := f.r.recordRenderChange(context.Background(), f.g, f.ra8Vals("b", "a"), ra8Rendered("b", "a"), true, func(string, bool, string, string) {}); s != nil {
		t.Fatal(s.reason)
	}
	t.Logf("in-memory live state after the record patch: %q (run() had cleared it)", f.g.Status.LiveState)
	if f.g.Status.LiveState != "" {
		t.Errorf("the record patch restored the in-memory live state to %q", f.g.Status.LiveState)
	}
}

// R8-1b: consequence: a pass that records a change and whose apply fails (no state but Refused is written on that path) stores Equal; the next pass takes it as wasEqual and opens a window for
// another workload's change.
func TestRa8StaleEqualAfterARecordingPassOpensAWindow(t *testing.T) {
	run := func(clearLikeB5 bool) string {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.want("change of home, apply fails", f.pass("b", "a", true), lasuitev1alpha1.ReasonApplyFailed)
		f.reload()
		t.Logf("clearLikeB5=%v: stored live state after the failed-apply pass: %q", clearLikeB5, f.g.Status.LiveState)
		if clearLikeB5 {
			f.g.Status.LiveState = ""
			f.persist()
		}
		f.clock = f.clock.Add(30 * time.Second)
		return f.pass("b", "c")
	}
	got, control := run(false), run(true)
	t.Logf("doc change after the failed-apply pass: %q; with the state B5 intends: %q", got, control)
	if got != control {
		t.Errorf("the stale Equal changed the verdict: %q, B5 intends %q", got, control)
	}
}

// R8-2: the response of the window-start patch is decoded into the in-memory app: the inventory of the apply (set before startWindows) and the conditions set before the record are dropped,
// and the final patch, diffed from the pre-run base, does not store them.
func TestRa8MidPassPatchesDropInMemoryInventoryAndConditions(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	f.g.Status.LiveState = ""
	meta.SetStatusCondition(&f.g.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionSupported, Status: metav1.ConditionFalse, Reason: "NotApplied", Message: "set before the record"})
	if s := f.r.recordRenderChange(context.Background(), f.g, f.ra8Vals("b", "a"), ra8Rendered("b", "a"), true, func(string, bool, string, string) {}); s != nil {
		t.Fatal(s.reason)
	}
	if meta.FindStatusCondition(f.g.Status.Conditions, lasuitev1alpha1.ConditionSupported) == nil {
		t.Error("the Supported condition set before the record is gone from memory after the record patch")
	}
	f.g.Status.Inventory = []lasuitev1alpha1.InventoryEntry{{Kind: "Route", Namespace: "acme", Name: "grist-new"}}
	f.r.startWindows(context.Background(), f.g)
	if len(f.g.Status.Inventory) == 0 {
		t.Error("the inventory of the apply is gone from memory after the window-start patch")
	}
	if err := f.r.patchStatus(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	f.reload()
	if len(f.g.Status.Inventory) == 0 {
		t.Error("the inventory of the apply is not stored by the final write")
	}
}

// R8-3: a pass that records a change, starts its window and ends Equal: the final patch is diffed from the pre-run base (no window), so it does not null the window that the mid-pass patch stored.
func TestRa8EqualInTheRecordingPassLeavesTheWindowStored(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "b", "doc-0", rolloutDoc, "a")
	f.want("Equal in the recording pass", f.pass("b", "a"), wantEqual)
	f.reload()
	rec := f.g.Status.RenderRecords[rolloutHome]
	t.Logf("stored home record after an Equal pass: %+v", rec)
	if rec.WindowPending || rec.WindowStart != nil {
		t.Errorf("an Equal pass left a window stored: %+v", rec)
	}
	f.clock = f.clock.Add(20 * time.Minute)
	got := f.pass("c", "a")
	t.Logf("a legitimate change from Equal 20 min later, Pods of the render before: %q (want RollingOut)", got)
	if got != wantRolling {
		t.Errorf("a rollout started from Equal is %q, want RollingOut", got)
	}
}

// ra8Keeping is the reviewer's simulation of the fix of R8-1/R8-2 (a status patch that does not decode the answer over the in-memory status); with the fix in patchStatus it changes nothing.
type ra8Keeping struct{ client.Client }

func (c ra8Keeping) Status() client.SubResourceWriter { return ra8KeepingWriter{c.Client.Status()} }

type ra8KeepingWriter struct{ client.SubResourceWriter }

func (w ra8KeepingWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	g, ok := obj.(*lasuitev1alpha1.Grist)
	if !ok {
		return w.SubResourceWriter.Patch(ctx, obj, patch, opts...)
	}
	keep := g.Status.DeepCopy()
	if err := w.SubResourceWriter.Patch(ctx, obj, patch, opts...); err != nil {
		return err
	}
	g.Status = *keep
	return nil
}

func TestRa8FixKeepsInMemoryStatus(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.r.Client = ra8Keeping{f.cl}
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.want("change of home, apply fails", f.pass("b", "a", true), lasuitev1alpha1.ReasonApplyFailed)
	f.reload()
	if f.g.Status.LiveState != "" {
		t.Errorf("with the in-memory status kept, the stored state is still %q", f.g.Status.LiveState)
	}
	f.clock = f.clock.Add(30 * time.Second)
	if got := f.pass("b", "c"); got != wantRefused {
		t.Errorf("doc change: %q", got)
	}
}

// ra8PassFrom runs one pass from the object given (a stale read), and its final write as reconcile() does it.
func (f *rolloutFixture) ra8PassFrom(start *lasuitev1alpha1.Grist, home, doc string) string {
	f.t.Helper()
	f.g = start.DeepCopy()
	vals := f.ra8Vals(home, doc)
	rendered := ra8Rendered(home, doc)
	wasEqual := f.g.Status.LiveState == lasuitev1alpha1.LiveEqual
	f.g.Status.LiveState = ""
	reason := ""
	setCond := func(string, bool, string, string) {}
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rendered, wasEqual, setCond); s != nil {
		reason = s.reason
	} else {
		f.r.startWindows(context.Background(), f.g)
		if s := f.r.liveEffect(context.Background(), f.g, "Grist.acme.grist", vals, workloadKeys(rendered), true, setCond); s != nil {
			reason = s.reason
		}
	}
	if err := f.r.patchStatus(context.Background(), f.g); err != nil {
		f.t.Fatal(err)
	}
	return reason
}

// R8-4: a pass that starts from a stale cache (it has not seen the Equal that the pass before stored) finds a foreign Pod: its verdict equals its stale base, so the lockless merge patch sends nothing
// and the stored state stays Equal while the foreign Pod runs, until the next pass.
func TestRa8StaleBaseLosesARefusal(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	f.want("foreign Pod", f.pass("a", "a"), wantRefused)
	f.reload()
	stale := f.g.DeepCopy() // what the cache still holds when the next-but-one pass starts
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("foreign Pod removed", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	f.want("foreign Pod again, from a stale read", f.ra8PassFrom(stale, "a", "a"), wantRefused)
	f.reload()
	t.Logf("stored live state after the pass that found the foreign Pod: %q", f.g.Status.LiveState)
	if f.g.Status.LiveState != lasuitev1alpha1.LiveRefused {
		t.Errorf("the refusal of the pass is not stored: %q", f.g.Status.LiveState)
	}
}
