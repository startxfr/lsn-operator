/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Tests of reviewer A (lsn-security, review of dd56b0c, round 9), with its size simulator. Taken as written; A3 and the size checks of the fallback write are asserted here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

var errRa9TooLarge = errors.New("etcdserver: request is too large")

// ra9SizeLimited simulates a Grist padded by its team (spec.suiteValues, annotations, managedFields) up to the size limit of etcd: a status
// write whose resulting object is larger than *limit bytes fails, as the API server answers it.
type ra9SizeLimited struct {
	client.Client
	limit *int
	log   *[]string
}

func (c ra9SizeLimited) Status() client.SubResourceWriter {
	return ra9SizeWriter{c.Client.Status(), c}
}

type ra9SizeWriter struct {
	client.SubResourceWriter
	c ra9SizeLimited
}

func (w ra9SizeWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	if g, ok := obj.(*lasuitev1alpha1.Grist); ok && *w.c.limit > 0 {
		cur := &lasuitev1alpha1.Grist{}
		if err := w.c.Get(ctx, client.ObjectKeyFromObject(g), cur); err != nil {
			return err
		}
		curJSON, _ := json.Marshal(cur)
		data, err := patch.Data(obj)
		if err != nil {
			return err
		}
		merged, err := jsonpatch.MergePatch(curJSON, data)
		if err != nil {
			return err
		}
		*w.c.log = append(*w.c.log, fmt.Sprintf("write: stored %d -> %d bytes (limit %d)", len(curJSON), len(merged), *w.c.limit))
		if len(merged) > *w.c.limit {
			return errRa9TooLarge
		}
	}
	return w.SubResourceWriter.Patch(ctx, obj, patch, opts...)
}

func ra9Size(t *testing.T, g *lasuitev1alpha1.Grist) int {
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// ra9Pass runs one pass as reconcile() and run() do on the live path, with the conditions that run() writes on that path (ReleaseResolved with
// the message of run(), Supported) and the final setState, settleConditions and storeStatus of reconcile().
func (f *rolloutFixture) ra9Pass(home string) (string, error) {
	const doc = "a" // the doc template does not change in these tests
	f.t.Helper()
	renders := map[string]string{rolloutHome: home, rolloutDoc: doc}
	tmpl := func(h string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": map[string]any{"h": h}}}
	}
	rendered := []*unstructured.Unstructured{
		{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "grist-home"}, "spec": map[string]any{"template": tmpl(home)}}},
		{Object: map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "grist-doc"}, "spec": map[string]any{"template": tmpl(doc)}}},
	}
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(renders)}
	f.reload()
	a := f.g
	st := a.GetAppStatus()
	gen := a.GetGeneration()
	setCond := func(t string, ok bool, reason, message string) {
		s := metav1.ConditionFalse
		if ok {
			s = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{Type: t, Status: s, ObservedGeneration: gen, Reason: reason, Message: message})
	}
	beforeConditions := slices.Clone(st.Conditions)
	s := func() step {
		wasEqual := st.LiveState == lasuitev1alpha1.LiveEqual
		st.LiveState = ""
		st.URL = "https://grist.acme.example.com"
		setCond(lasuitev1alpha1.ConditionReleaseResolved, true, lasuitev1alpha1.ReasonResolved,
			fmt.Sprintf("suite release %s (%s), chart %s %s", "0.11.0", "sha256:"+strings.Repeat("ab", 32), "grist", "1.4.2"))
		st.ChartVersion = "1.4.2"
		setCond(lasuitev1alpha1.ConditionSupported, true, lasuitev1alpha1.ReasonSupported, "")
		if stop := f.r.recordRenderChange(context.Background(), a, vals, rendered, wasEqual, setCond); stop != nil {
			return *stop
		}
		st.Inventory = []lasuitev1alpha1.InventoryEntry{{Kind: "Deployment", Namespace: "acme", Name: "grist-home"}, {Kind: "StatefulSet", Namespace: "acme", Name: "grist-doc"}}
		f.r.startWindows(context.Background(), a)
		if stop := f.r.liveEffect(context.Background(), a, "Grist.acme.grist", vals, workloadKeys(rendered), true, setCond); stop != nil {
			return *stop
		}
		return step{stateAvailable, lasuitev1alpha1.ReasonReconciled, "", resyncDelay}
	}()
	st.ObservedGeneration = gen
	setState(&st.Conditions, gen, s.state, s.reason, s.message)
	st.Conditions = settleConditions(beforeConditions, st.Conditions)
	return s.reason, f.r.storeStatus(context.Background(), a)
}

func ra9Events(rec *events.FakeRecorder) []string {
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	return out
}

func ra9Available(g *lasuitev1alpha1.Grist) string {
	if c := meta.FindStatusCondition(g.Status.Conditions, lasuitev1alpha1.ConditionAvailable); c != nil {
		return string(c.Status) + "/" + c.Reason
	}
	return "none"
}

func (f *rolloutFixture) ra9Limited(slack int) *[]string {
	f.t.Helper()
	f.reload()
	limit := ra9Size(f.t, f.g) + slack
	log := &[]string{}
	f.r.Client = ra9SizeLimited{Client: f.cl, limit: &limit, log: log}
	return log
}

// A1: the team pads its Grist to a few bytes under the limit, changes a value that goes into a pod template (the record write grows by the
// window fields) and runs a foreign Pod. The record write fails: nothing is applied, and the pass is a PolicyRefused step with an unknown live
// state. Since round 9 (d5e05ec) the final write fails too and the stored Equal is withdrawn: no live state, no Available, a VerdictNotStored event.
func TestRa9RecordWriteTooLargeLeavesEqualStored(t *testing.T) {
	f := newRolloutFixture(t, true)
	rec := events.NewFakeRecorder(100)
	f.r.recorder = rec
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	if r, err := f.ra9Pass("a"); r != lasuitev1alpha1.ReasonReconciled || err != nil {
		t.Fatalf("setup Equal: %q %v", r, err)
	}
	_ = ra9Events(rec)
	log := f.ra9Limited(10)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	for i := range 3 {
		f.clock = f.clock.Add(time.Duration(i+1) * time.Minute)
		r, err := f.ra9Pass("b")
		t.Logf("pass %d: reason %q, err %v", i, r, err)
	}
	for _, l := range *log {
		t.Log(l)
	}
	evs := ra9Events(rec)
	t.Logf("events: %v", evs)
	f.reload()
	t.Logf("stored: liveState %q, Available %s", f.g.Status.LiveState, ra9Available(f.g))
	if f.g.Status.LiveState != "" || ra9Available(f.g) != "none" || !strings.Contains(strings.Join(evs, " "), "VerdictNotStored") {
		t.Errorf("a foreign Pod runs, the pods are never checked: stored %q, Available %s, events %v (want no live state, no Available, VerdictNotStored)", f.g.Status.LiveState, ra9Available(f.g), evs)
	}
}

// A2: the team pads its Grist and makes the pass stop before the live check (here spec.hostname, the stop that reconcile() reaches on this
// fixture; any early stop works). reconcile() is run for real. The final write grows (the message, three times) and fails; since round 9 the
// stored Equal is withdrawn (no live state, no Available) and a VerdictNotStored event is sent.
func TestRa9EarlyStopTooLargeLeavesEqualStored(t *testing.T) {
	f := newRolloutFixture(t, true)
	rec := events.NewFakeRecorder(100)
	f.r.recorder = rec
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	if r, err := f.ra9Pass("a"); r != lasuitev1alpha1.ReasonReconciled || err != nil {
		t.Fatalf("setup Equal: %q %v", r, err)
	}
	_ = ra9Events(rec)
	log := f.ra9Limited(10)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	_, err := f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name))
	t.Logf("reconcile: %v", err)
	for _, l := range *log {
		t.Log(l)
	}
	evs := ra9Events(rec)
	f.reload()
	t.Logf("stored: liveState %q, Available %s; events %v", f.g.Status.LiveState, ra9Available(f.g), evs)
	if f.g.Status.LiveState != "" || ra9Available(f.g) != "none" || !strings.Contains(strings.Join(evs, " "), "VerdictNotStored") {
		t.Errorf("the pass stopped before the live check and could not write: stored %q, Available %s, events %v (want no live state, no Available, VerdictNotStored)", f.g.Status.LiveState, ra9Available(f.g), evs)
	}
}

// A3: no template change, a foreign Pod, the team pads to `slack` bytes over the stored object. The full write fails; how large is the compact
// refusal compared with the stored Equal (realistic messages, nothing chosen by the team)?
func TestRa9CompactAgainstStoredEqual(t *testing.T) {
	for _, slack := range []int{0, 10, 40, 200} {
		t.Run(fmt.Sprint(slack), func(t *testing.T) {
			f := newRolloutFixture(t, false)
			rec := events.NewFakeRecorder(100)
			f.r.recorder = rec
			f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
			if r, err := f.ra9Pass("a"); r != lasuitev1alpha1.ReasonReconciled || err != nil {
				t.Fatalf("setup Equal: %q %v", r, err)
			}
			_ = ra9Events(rec)
			log := f.ra9Limited(slack)
			f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
			r, err := f.ra9Pass("a")
			for _, l := range *log {
				t.Log(l)
			}
			evs := ra9Events(rec)
			notStored := false
			for _, e := range evs {
				if strings.Contains(e, "VerdictNotStored") {
					notStored = true
				}
			}
			f.reload()
			t.Logf("slack %d: pass %q err %v; stored %q Available %s; VerdictNotStored %v", slack, r, err, f.g.Status.LiveState, ra9Available(f.g), notStored)
			if f.g.Status.LiveState == lasuitev1alpha1.LiveEqual || ra9Available(f.g) == "True/Reconciled" {
				t.Errorf("slack %d: a foreign Pod runs and the stored verdict is still %q, Available %s", slack, f.g.Status.LiveState, ra9Available(f.g))
			}
			if err != nil && !notStored {
				t.Errorf("slack %d: the write failed and no VerdictNotStored event was sent", slack)
			}
		})
	}
}

// A4: the head's adapted R5 (reconcile() with a stale cache), against a mutant that reads the Grist from the cache: does the test see the
// mutant? Run with RA9_MUTANT applied by hand in app_reconciler.go.
type ra9StaleCache struct {
	client.Client
	stale *lasuitev1alpha1.Grist
}

func (c ra9StaleCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if g, ok := obj.(*lasuitev1alpha1.Grist); ok && key.Name == c.stale.Name {
		c.stale.DeepCopyInto(g)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func TestRa9HeadR5(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	stale := f.g.DeepCopy()
	applied := f.clock
	f.want("change to b", f.pass("b", "a"), wantRolling)
	f.clock = applied.Add(5 * time.Minute)
	f.r.Client = ra9StaleCache{Client: f.cl, stale: stale}
	if _, err := f.r.reconcile(context.Background(), ctrlRequest(f.g.Namespace, f.g.Name)); err != nil {
		t.Fatal(err)
	}
	f.r.Client = f.cl
	f.reload()
	if start := f.g.Status.RenderRecords[rolloutHome].WindowStart; start == nil || !start.Time.Equal(applied) {
		t.Errorf("a pass with a stale cache changed the stored window: %v (apply at %v)", start, applied)
	}
}

// A5: the head's adapted TestRa8StaleBaseLosesARefusal (the final write as reconcile() does it now, no before/after gate).
func TestRa9HeadStaleRefusal(t *testing.T) {
	f := newRolloutFixture(t, false)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	f.want("foreign Pod", f.pass("a", "a"), wantRefused)
	f.reload()
	stale := f.g.DeepCopy()
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("foreign Pod removed", f.pass("a", "a"), wantEqual)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	f.g = stale.DeepCopy()
	vals := f.ra8Vals("a", "a")
	rendered := ra8Rendered("a", "a")
	wasEqual := f.g.Status.LiveState == lasuitev1alpha1.LiveEqual
	f.g.Status.LiveState = ""
	setCond := func(string, bool, string, string) {}
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rendered, wasEqual, setCond); s == nil {
		f.r.startWindows(context.Background(), f.g)
		f.r.liveEffect(context.Background(), f.g, "Grist.acme.grist", vals, workloadKeys(rendered), true, setCond)
	}
	if err := f.r.storeStatus(context.Background(), f.g); err != nil {
		t.Fatal(err)
	}
	f.reload()
	if f.g.Status.LiveState != lasuitev1alpha1.LiveRefused {
		t.Errorf("the refusal of the pass is not stored: %q", f.g.Status.LiveState)
	}
}

// A6 (TestRa9StaleStartDropsStoredInventory) called patchStatus with a stale object directly: patchStatus writes the status of the pass over the stored one by design, and since B9-1 no pass
// starts from a stale object (every kind is read with the API reader). Through reconcile(): TestRb9DocsReconcileFromStaleCache.
