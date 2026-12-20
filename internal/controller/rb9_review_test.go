/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Reviewer B9 (lsn-security, round 9 of grist-t4, head dd56b0c): read-only probes of the status writes.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// rb9Log wraps the client of the reconciler: it logs each status patch body, numbers the writes, and fails the write numbered failAt.
type rb9Log struct {
	t      *testing.T
	n      int
	failAt int
	err    error
	bodies []string
}

func (l *rb9Log) wrap(f *rolloutFixture) {
	f.r.Client = interceptor.NewClient(f.cl.(client.WithWatch), interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			l.n++
			data, _ := patch.Data(obj)
			l.bodies = append(l.bodies, string(data))
			stage := "mid"
			if f.final {
				stage = "final"
			}
			l.t.Logf("write %d (%s, %d bytes): %s", l.n, stage, len(data), data)
			if l.n == l.failAt {
				return l.err
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}})
}

func rb9State(f *rolloutFixture) string {
	f.reload()
	rec := f.g.Status.RenderRecords[rolloutHome]
	start := "nil"
	if rec.WindowStart != nil {
		start = rec.WindowStart.UTC().Format("15:04:05")
	}
	c := meta.FindStatusCondition(f.g.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
	deg := "none"
	if c != nil {
		deg = string(c.Status) + "/" + c.Reason
	}
	return fmt.Sprintf("live=%q home{pending=%v start=%s} degraded=%s inv=%d", f.g.Status.LiveState, rec.WindowPending, start, deg, len(f.g.Status.Inventory))
}

// (2) The order of the writes in one pass and what each one sends.
func TestRb9PatchBodiesOfAPass(t *testing.T) {
	f := newRolloutFixture(t, true)
	l := &rb9Log{t: t}
	l.wrap(f)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	t.Log("--- pass 1: first record, Equal")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	t.Log("--- pass 2: same render, Equal (expect no write)")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	t.Log("--- pass 3: change home to b, Pods of a: record, window, final")
	f.want("rolling", f.pass("b", "a"), wantRolling)
	t.Log("--- pass 4: Pods of b: Equal, window cleared")
	f.set("home-1", rolloutHome, "b", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("b", "a"), wantEqual)
	t.Log("--- pass 5: foreign Pod: Refused")
	f.set("home-1", rolloutHome, "b", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	f.want("refused", f.pass("b", "a"), wantRefused)
	t.Log(rb9State(f))
	for i, b := range l.bodies {
		if strings.Contains(b, `"metadata"`) || strings.Contains(b, `"spec"`) {
			t.Errorf("write %d sends more than the status: %s", i+1, b)
		}
	}
}

// (3) Each write of a recording pass fails, with each kind of error: what the pass returns and what is stored.
func TestRb9EachWriteFails(t *testing.T) {
	gr := schema.GroupResource{Group: "lasuite.startx.fr", Resource: "grists"}
	errs := map[string]error{
		"forbidden": apierrors.NewForbidden(gr, "grist", errors.New("no")),
		"invalid":   apierrors.NewInvalid(schema.GroupKind{Group: "lasuite.startx.fr", Kind: "Grist"}, "grist", field.ErrorList{field.Invalid(field.NewPath("status"), "x", "bad")}),
		"too large": apierrors.NewRequestEntityTooLargeError("etcdserver: request is too large"),
		"timeout":   apierrors.NewTimeoutError("slow", 1),
		"notfound":  apierrors.NewNotFound(gr, "grist"),
		"conflict":  apierrors.NewConflict(gr, "grist", errors.New("changed")),
	}
	for _, stage := range []int{1, 2, 3} {
		for name, err := range errs {
			t.Run(fmt.Sprintf("write %d %s", stage, name), func(t *testing.T) {
				f := newRolloutFixture(t, true)
				f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
				f.want("Equal", f.pass("a", "a"), wantEqual)
				l := &rb9Log{t: t, failAt: stage, err: err}
				l.wrap(f)
				got := f.pass("b", "a")
				t.Logf("pass: %q; stored: %s", got, rb9State(f))
				// Fail closed: the Pods of a are a rollout only when the window is stored.
				f.reload()
				rec := f.g.Status.RenderRecords[rolloutHome]
				if got == wantRolling && (rec.WindowStart == nil || rec.WindowPending) {
					t.Errorf("RollingOut with no stored open window: %+v", rec)
				}
				l.failAt = 0
				f.clock = f.clock.Add(17*time.Minute + time.Second)
				got2 := f.pass("b", "a")
				t.Logf("17 min 1 s after the record: %q; stored: %s", got2, rb9State(f))
				if got2 != wantRefused {
					t.Errorf("17 min 1 s after the record (2 min allowance + 15 min bound) the Pods of a are %q", got2)
				}
			})
		}
	}
}

// (3b) The read of the stored object in patchStatus fails.
func TestRb9StoredReadFails(t *testing.T) {
	for _, at := range []int{1, 2, 3} {
		t.Run(fmt.Sprint("read ", at), func(t *testing.T) {
			f := newRolloutFixture(t, true)
			f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
			f.want("Equal", f.pass("a", "a"), wantEqual)
			n := 0
			f.r.apiReader = interceptor.NewClient(f.cl.(client.WithWatch), interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*lasuitev1alpha1.Grist); ok {
						n++
						if n == at {
							return apierrors.NewTimeoutError("slow", 1)
						}
					}
					return c.Get(ctx, key, obj, opts...)
				}})
			got := f.pass("b", "a")
			t.Logf("read %d fails: pass %q; stored: %s", at, got, rb9State(f))
		})
	}
}

// (4) The fallback write (round 9: it withdraws the stored verdict instead of a compact refusal): what it keeps, and its size against the stored status. Adapted.
func TestRb9CompactRefusal(t *testing.T) {
	f := newRolloutFixture(t, true)
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
	f.want("Equal", f.pass("a", "a"), wantEqual)
	f.reload()
	f.g.Status.Inventory = []lasuitev1alpha1.InventoryEntry{{Kind: "Route", Namespace: "acme", Name: "grist"}}
	f.persist()
	rec := events.NewFakeRecorder(10)
	f.r.recorder = rec
	l := &rb9Log{t: t, err: apierrors.NewRequestEntityTooLargeError("too large")}
	l.wrap(f)
	// pass 1 change b (record write 1, which already clears the live state, window write 2), foreign pod: final 3 fails. The stored live state is already unknown, and no condition says
	// Available in this fixture: nothing stale to withdraw.
	l.failAt = 3
	f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a", "evil", rolloutHome, "x")
	got := f.pass("b", "a")
	t.Logf("pass: %q; stored: %s", got, rb9State(f))
	f.reload()
	if len(l.bodies) < 3 {
		t.Fatalf("writes: %d", len(l.bodies))
	}
	if f.g.Status.LiveState != "" || len(f.g.Status.Inventory) != 1 || f.g.Status.RenderRecords[rolloutHome].WindowStart == nil {
		t.Errorf("the withdrawal lost something or kept the verdict: %s", rb9State(f))
	}
	for len(rec.Events) > 0 {
		t.Logf("event: %s", <-rec.Events)
	}
}

// (1)/(5) TestRb9CacheKindStalePassOverwritesNewerStatus of the reviewer called patchStatus with a stale object directly: patchStatus writes the status of the pass over the stored one by design,
// and a pass never starts from a stale object since every kind is read with the API reader (B9-1). The same case through reconcile() is TestRb9DocsReconcileFromStaleCache below.

// rb9StaleDocs serves a Docs from a cache that has not seen the last status write.
type rb9StaleDocs struct {
	client.Client
	stale *lasuitev1alpha1.Docs
}

func (c rb9StaleDocs) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if d, ok := obj.(*lasuitev1alpha1.Docs); ok && key.Name == c.stale.Name {
		c.stale.DeepCopyInto(d)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// The same through reconcile(): a Docs pass from a stale cache that stops early (here: no hostname) writes the stale inventory and release pin over the stored ones.
func TestRb9DocsReconcileFromStaleCache(t *testing.T) {
	scheme := rolloutScheme(t)
	d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme"}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(d).WithStatusSubresource(d).Build()
	ctx := context.Background()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(d), d); err != nil {
		t.Fatal(err)
	}
	d.Status.ReleaseVersion, d.Status.ReleaseDigest = "v1", "sha256:old"
	d.Status.Inventory = []lasuitev1alpha1.InventoryEntry{{Kind: "Deployment", Namespace: "acme", Name: "docs-backend"}}
	if err := cl.Status().Update(ctx, d); err != nil {
		t.Fatal(err)
	}
	stale := d.DeepCopy()
	d.Status.ReleaseVersion, d.Status.ReleaseDigest = "v2", "sha256:new"
	d.Status.Inventory = append(d.Status.Inventory, lasuitev1alpha1.InventoryEntry{Kind: "Route", Namespace: "acme", Name: "docs-new"})
	if err := cl.Status().Update(ctx, d); err != nil {
		t.Fatal(err)
	}
	r := &appReconciler{Client: rb9StaleDocs{Client: cl, stale: stale}, apiReader: cl, app: docsApp{}, fetch: noRelease}
	if _, err := r.reconcile(ctx, ctrlRequest("acme", "docs")); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.Docs{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(d), got); err != nil {
		t.Fatal(err)
	}
	t.Logf("stored after the stale pass: release %s %s, inventory %v", got.Status.ReleaseVersion, got.Status.ReleaseDigest, got.Status.Inventory)
	if len(got.Status.Inventory) != 2 || got.Status.ReleaseDigest != "sha256:new" {
		t.Errorf("reconcile() of Docs from a stale cache wrote the stale inventory or release pin over the stored one")
	}
}
