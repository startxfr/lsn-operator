/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

const (
	rolloutHome = "Deployment/grist-home"
	rolloutDoc  = "StatefulSet/grist-doc"
)

// simPod is a Pod of the fixture: the workload that controls it, and the render that it equals in full ("x" is foreign content, equal to no render).
type simPod struct{ workload, render string }

// rolloutFixture is a Grist, its two workloads as the cluster holds them (rolling out or not), a fake clock, and a check that compares each Pod with one render: a Pod passes the check of render R only
// when it equals R. The former check that the reconciler keeps is then the check of the render of the last Equal pass, as in production.
type rolloutFixture struct {
	t      *testing.T
	r      *appReconciler
	cl     client.Client
	g      *lasuitev1alpha1.Grist
	clock  time.Time
	pods   map[string]simPod
	other  []string
	failOn func() error // the error of the status write, nil for none
	// churn is a team member who writes the Grist (an annotation) before every status write of the operator (review M-A1): a write with an optimistic lock would conflict each time.
	churn  bool
	writes int
	// loseFinal fails the final status write of each pass (reviewer B): what the next pass reads is the object as the earlier writes left it.
	loseFinal bool
	final     bool
}

func rolloutScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{appsv1.AddToScheme, corev1.AddToScheme, lasuitev1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func newRolloutFixture(t *testing.T, rolling bool) *rolloutFixture {
	t.Helper()
	two := int32(2)
	labels := map[string]string{lasuitev1alpha1.LabelApp: "Grist.acme.grist"}
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "grist-home", Namespace: "acme", UID: "d1", Generation: 1, Labels: labels},
		Spec: appsv1.DeploymentSpec{Replicas: &two}, Status: appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 2, UpdatedReplicas: 2}}
	st := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "grist-doc", Namespace: "acme", UID: "s1", Generation: 1, Labels: labels},
		Spec: appsv1.StatefulSetSpec{Replicas: &two}, Status: appsv1.StatefulSetStatus{ObservedGeneration: 1, UpdatedReplicas: 2, CurrentRevision: "r1", UpdateRevision: "r1"}}
	if rolling {
		d.Status.Replicas = 3
		st.Status.UpdateRevision = "r2"
	}
	f := &rolloutFixture{t: t, clock: time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC), pods: map[string]simPod{}}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
	f.cl = fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(d, st, g).WithStatusSubresource(g).WithInterceptorFuncs(interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if err := f.beforeWrite(ctx, c); err != nil {
				return err
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if err := f.beforeWrite(ctx, c); err != nil {
				return err
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}}).Build()
	f.r = &appReconciler{Client: f.cl, apiReader: f.cl, app: gristApp{enabled: true}, clock: func() time.Time { return f.clock }, formerChecks: &formerChecks{},
		// No release in this fixture: a reconcile() stops early, in the release step (since P4 it comes before the check of the host).
		fetch: noRelease}
	f.g = g
	if err := f.cl.Get(context.Background(), client.ObjectKeyFromObject(g), g); err != nil {
		t.Fatal(err)
	}
	return f
}

// beforeWrite runs before each status write: the injected error, and the writer of the team.
func (f *rolloutFixture) beforeWrite(ctx context.Context, c client.Client) error {
	f.writes++
	if f.loseFinal && f.final {
		return errors.New("the final write is lost")
	}
	if f.failOn != nil {
		if err := f.failOn(); err != nil {
			return err
		}
	}
	if f.churn {
		g := &lasuitev1alpha1.Grist{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(f.g), g); err != nil {
			return err
		}
		g.SetAnnotations(map[string]string{"team.example.com/touch": fmt.Sprint(f.writes)})
		if err := c.Update(ctx, g); err != nil {
			return err
		}
	}
	return nil
}

// reload reads the app as the API server stores it: what the next pass reads.
func (f *rolloutFixture) reload() {
	f.t.Helper()
	g := &lasuitev1alpha1.Grist{}
	if err := f.cl.Get(context.Background(), client.ObjectKeyFromObject(f.g), g); err != nil {
		f.t.Fatal(err)
	}
	f.g = g
}

// noRelease is the release fetcher of the fixtures that hold no suite release: a reconcile() stops early, in the release step (since P4 it comes before
// the check of the host).
func noRelease(context.Context, release.Source, string) (*release.Resolved, error) {
	return nil, errors.New("no suite release in this fixture")
}

// ctrlRequest is the request of a reconcile.
func ctrlRequest(namespace, name string) ctrl.Request {
	return ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}
}

// persist stores a status that a test wrote by hand.
func (f *rolloutFixture) persist() {
	f.t.Helper()
	if err := f.cl.Status().Update(context.Background(), f.g); err != nil {
		f.t.Fatal(err)
	}
}

// check is the live check of the render of each workload.
func (f *rolloutFixture) check(renders map[string]string) func([]*unstructured.Unstructured, podFacts) liveFindings {
	return func([]*unstructured.Unstructured, podFacts) liveFindings {
		out := liveFindings{objects: map[string]objectFindings{}, other: slices.Clone(f.other)}
		for name, p := range f.pods {
			if p.render != renders[p.workload] {
				out.objects["Pod/"+name] = objectFindings{workload: p.workload, violations: []string{"Pod/" + name + ": the variable X is not what the operator renders for it"}}
			}
		}
		return out
	}
}

// pass runs the live part of one reconcile for the renders of the home and doc workloads: the record, the apply (it succeeds unless applyFails), the live check. It returns the reason of the step, ""
// when the app is Equal.
func (f *rolloutFixture) pass(home, doc string, applyFails ...bool) string {
	f.t.Helper()
	renders := map[string]string{rolloutHome: home, rolloutDoc: doc}
	tmpl := func(h string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": map[string]any{"h": h}}}
	}
	rendered := []*unstructured.Unstructured{
		{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "grist-home"}, "spec": map[string]any{"template": tmpl(home)}}},
		{Object: map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "grist-doc"}, "spec": map[string]any{"template": tmpl(doc)}}},
	}
	setCond := func(string, bool, string, string) {}
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(renders)}
	// As reconcile() does: the pass starts from the object as stored, and its status is written at the end; a failed final write leaves the stored object as it was.
	f.reload()
	defer func() {
		f.final = true
		defer func() { f.final = false }()
		if err := f.r.storeStatus(context.Background(), f.g); err != nil {
			f.reload()
		}
	}()
	// As run() does: the live state of the pass before decides the window, and the pass starts with an unknown state.
	wasEqual := f.g.Status.LiveState == lasuitev1alpha1.LiveEqual
	f.g.Status.LiveState = ""
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rendered, wasEqual, setCond); s != nil {
		return s.reason
	}
	applied := len(applyFails) == 0 || !applyFails[0]
	if applied {
		f.r.startWindows(context.Background(), f.g)
	}
	s := f.r.liveEffect(context.Background(), f.g, "Grist.acme.grist", vals, workloadKeys(rendered), applied, setCond)
	if !applied {
		if s != nil && s.reason == lasuitev1alpha1.ReasonPolicyRefused {
			return s.reason
		}
		return lasuitev1alpha1.ReasonApplyFailed
	}
	if s != nil {
		return s.reason
	}
	return ""
}

// lastMessage is the message of the last refusal, read again for its words.
func (f *rolloutFixture) refusalMessage(home, doc string) string {
	f.t.Helper()
	msg := ""
	renders := map[string]string{rolloutHome: home, rolloutDoc: doc}
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil }, liveCheck: f.check(renders)}
	rendered := map[string]bool{rolloutHome: true, rolloutDoc: true}
	if s := f.r.liveEffect(context.Background(), f.g, "Grist.acme.grist", vals, rendered, true, func(_ string, _ bool, _, m string) { msg = m }); s == nil {
		return ""
	}
	return msg
}

func (f *rolloutFixture) set(pods ...string) {
	f.pods = map[string]simPod{}
	for i := 0; i+2 < len(pods); i += 3 {
		f.pods[pods[i]] = simPod{workload: pods[i+1], render: pods[i+2]}
	}
}

func (f *rolloutFixture) want(step, got, wantReason string) {
	f.t.Helper()
	if got != wantReason {
		f.t.Fatalf("%s: %q, want %q (state %q, records %+v)", step, got, wantReason, f.g.Status.LiveState, f.g.Status.RenderRecords)
	}
}

const wantRefused, wantRolling, wantEqual = lasuitev1alpha1.ReasonPolicyRefused, lasuitev1alpha1.ReasonRollingOut, ""

// TestGristARolloutIsBoundedFromTheOperatorsOwnChange (design note v2 S1; reviews M1 to M4, S1, S4 and D1 conditions 1 to 8 of lsn-security): Pods that differ from the render pass only inside a window
// that the operator's own change of a template opened while the app was Equal, for that workload, for 15 minutes from the apply, and only when they equal in full the render of the last Equal pass.
func TestGristARolloutIsBoundedFromTheOperatorsOwnChange(t *testing.T) {
	t.Run("the first record opens no window (M2): a new app, an upgrade, a restore", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "old")
		f.want("a Pod that is not the render, at the first pass", f.pass("a", "a"), wantRefused)
		if rec := f.g.Status.RenderRecords[rolloutHome]; rec.WindowPending || rec.WindowStart != nil {
			t.Errorf("the first record opened a window: %+v", rec)
		}
	})
	t.Run("Equal, then the operator's change: the Pods of the render before pass, until 15 minutes after the apply", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
		f.want("Equal", f.pass("a", "a"), wantEqual)
		f.want("the Pods of a after the change to b", f.pass("b", "a"), wantRolling)
		f.clock = f.clock.Add(14*time.Minute + 59*time.Second)
		f.want("inside the bound", f.pass("b", "a"), wantRolling)
		f.clock = f.clock.Add(time.Second)
		f.want("at the bound (condition 6)", f.pass("b", "a"), wantRefused)
		f.set("home-1", rolloutHome, "b", "doc-0", rolloutDoc, "a")
		f.want("the rollout ends", f.pass("b", "a"), wantEqual)
	})
	t.Run("inside a window, a Pod that equals neither render is refused at once (condition 1)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.set("home-1", rolloutHome, "x")
		f.want("foreign content in the window", f.pass("b", "a"), wantRefused)
	})
	t.Run("20 cycles of a foreign Pod with a render change each time: refused at the first pass of every cycle (condition 6)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "r0")
		f.want("Equal", f.pass("r0", "a"), wantEqual)
		for i := range 20 {
			cur, next := fmt.Sprintf("r%d", i), fmt.Sprintf("r%d", i+1)
			f.set("home-1", rolloutHome, cur, "evil", rolloutHome, "x")
			f.want(fmt.Sprintf("cycle %d", i), f.pass(next, "a"), wantRefused)
			f.clock = f.clock.Add(14*time.Minute + 59*time.Second)
			f.set("home-1", rolloutHome, next)
			f.want(fmt.Sprintf("cycle %d, removed", i), f.pass(next, "a"), wantEqual)
		}
	})
	t.Run("the former check is the render of the last Equal pass: changes a, b, c while rolling (condition 2)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.want("a while b rolls out", f.pass("b", "a"), wantRolling)
		f.want("a while c rolls out", f.pass("c", "a"), wantRolling)
		f.set("home-1", rolloutHome, "b")
		f.want("a Pod of b, which was never Equal", f.pass("c", "a"), wantRefused)
	})
	t.Run("a second change while rolling out does not move the bound", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.want("a while b rolls out", f.pass("b", "a"), wantRolling)
		start := f.g.Status.RenderRecords[rolloutHome].WindowStart.Time
		f.clock = f.clock.Add(10 * time.Minute)
		f.want("a while c rolls out", f.pass("c", "a"), wantRolling)
		if got := f.g.Status.RenderRecords[rolloutHome].WindowStart; got == nil || !got.Time.Equal(start) {
			t.Fatalf("the window start moved from %v to %v", start, got)
		}
		f.clock = f.clock.Add(5 * time.Minute)
		f.want("15 minutes after the first apply", f.pass("c", "a"), wantRefused)
	})
	t.Run("a change while the app is Refused opens no window (M1)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.other = []string{"Pod/forged: no workload of the app controls it"}
		f.want("an uncontrolled Pod", f.pass("a", "a"), wantRefused)
		f.other = nil
		f.want("the Pods of a after a change while Refused", f.pass("b", "a"), wantRefused)
	})
	t.Run("an unknown state is not Equal (condition 7)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.g.Status.LiveState = "something"
		f.persist()
		f.want("a change from an unknown state", f.pass("b", "a"), wantRefused)
	})
	t.Run("a window start in the future is no window (M3)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.want("rolling", f.pass("b", "a"), wantRolling)
		rec := f.g.Status.RenderRecords[rolloutHome]
		future := metav1.NewTime(f.clock.Add(6 * time.Hour))
		rec.WindowStart = &future
		f.g.Status.RenderRecords[rolloutHome] = rec
		f.persist()
		f.want("a start six hours ahead", f.pass("b", "a"), wantRefused)
	})
	t.Run("a window is per workload (M4)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a", "doc-0", rolloutDoc, "a")
		f.pass("a", "a")
		f.want("only the doc template changes", f.pass("a", "b"), wantRolling)
		if rec := f.g.Status.RenderRecords[rolloutHome]; rec.WindowPending || rec.WindowStart != nil {
			t.Errorf("the home workload got a window: %+v", rec)
		}
		if f.g.Status.RenderRecords[rolloutDoc].WindowStart == nil {
			t.Errorf("the doc workload got no window")
		}
		// a home object that equals the former check, with no window of its own: refused
		former := func([]*unstructured.Unstructured, podFacts) liveFindings {
			return liveFindings{objects: map[string]objectFindings{}}
		}
		f.r.formerChecks.keep(f.g, map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: "old"}}, former)
		found := liveFindings{objects: map[string]objectFindings{"Pod/home-1": {workload: rolloutHome, violations: []string{"x"}}}}
		facts := podFacts{rolling: map[string]bool{rolloutHome: true, rolloutDoc: true}}
		if s, _ := f.r.rollingOut(f.g, &f.g.Status, found, facts, nil); s != nil {
			t.Errorf("a Pod of a workload with no window rides the window of another: %+v", s)
		}
	})
	t.Run("the bound counts from the apply (S4); a failed apply starts and clears no window (S1, condition 8)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		recorded := f.clock
		f.want("the apply of b fails", f.pass("b", "a", true), lasuitev1alpha1.ReasonApplyFailed)
		if rec := f.g.Status.RenderRecords[rolloutHome]; !rec.WindowPending || rec.WindowStart == nil || !rec.WindowStart.Time.Equal(recorded) {
			t.Fatalf("after a failed apply: the record is not pending with the time of the record: %+v", rec)
		}
		f.clock = recorded.Add(time.Minute)
		f.want("the apply succeeds a minute later: the window starts at the apply", f.pass("b", "a"), wantRolling)
		if start := f.g.Status.RenderRecords[rolloutHome].WindowStart; start == nil || !start.Time.Equal(recorded.Add(time.Minute)) {
			t.Fatalf("the window does not start at the apply: %v", start)
		}
		f.clock = recorded.Add(15*time.Minute + 59*time.Second)
		f.want("inside the bound from the apply", f.pass("b", "a"), wantRolling)
		f.set("home-1", rolloutHome, "b")
		f.want("the apply fails again, the Pods are the render", f.pass("b", "a", true), lasuitev1alpha1.ReasonApplyFailed)
		if f.g.Status.RenderRecords[rolloutHome].WindowStart == nil || f.g.Status.LiveState == lasuitev1alpha1.LiveEqual {
			t.Errorf("the failed apply cleared the window or wrote Equal: %+v %q", f.g.Status.RenderRecords[rolloutHome], f.g.Status.LiveState)
		}
		f.set("home-1", rolloutHome, "x")
		f.want("a foreign Pod while the apply fails", f.pass("b", "a", true), wantRefused)
	})
	t.Run("an operator restart during a rollout: refused with the cause, then cleared when the rollout ends", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.want("rolling", f.pass("b", "a"), wantRolling)
		f.r.formerChecks = &formerChecks{} // a new process: nothing kept
		f.want("after the restart", f.pass("b", "a"), wantRefused)
		if msg := f.refusalMessage("b", "a"); !strings.Contains(msg, "restarted") || !strings.Contains(msg, "clears when the rollout ends") {
			t.Errorf("the refusal does not say the cause: %q", msg)
		}
		f.set("home-1", rolloutHome, "b")
		f.want("the rollout ends", f.pass("b", "a"), wantEqual)
	})
	t.Run("a resource deleted and made again (new UID, empty status) gets no window (M2)", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.want("rolling", f.pass("b", "a"), wantRolling)
		if err := f.cl.Delete(context.Background(), f.g); err != nil {
			t.Fatal(err)
		}
		again := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: f.g.Name, Namespace: f.g.Namespace, UID: types.UID("another")}}
		if err := f.cl.Create(context.Background(), again); err != nil {
			t.Fatal(err)
		}
		f.g = again
		f.want("the same Pods under the new resource", f.pass("b", "a"), wantRefused)
	})
	t.Run("an uncontrolled Pod inside a window is refused; a workload that finished gives no window", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.other = []string{"Pod/forged: no workload of the app controls it"}
		f.want("uncontrolled", f.pass("b", "a"), wantRefused)
		g := newRolloutFixture(t, false)
		g.set("home-1", rolloutHome, "a")
		g.pass("a", "a")
		g.want("not rolling", g.pass("b", "a"), wantRefused)
	})
	t.Run("the status write of the record fails: nothing is applied, and the pass refuses", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.set("home-1", rolloutHome, "a")
		f.pass("a", "a")
		f.failOn = func() error { return errors.New("the API server is gone") }
		f.want("another error", f.pass("c", "a"), wantRefused)
	})
}

// TestGristFormerChecksAreBoundedAndKeyed (D1 condition 3): the former check is found only for the same UID and the same name, and only when it was built from another render; the cache holds 256 apps.
func TestGristFormerChecksAreBoundedAndKeyed(t *testing.T) {
	check := func([]*unstructured.Unstructured, podFacts) liveFindings { return liveFindings{} }
	app := func(uid, name string) *lasuitev1alpha1.Grist {
		return &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "acme", UID: types.UID(uid)}}
	}
	rec := func(h string) map[string]lasuitev1alpha1.RenderRecord {
		return map[string]lasuitev1alpha1.RenderRecord{rolloutHome: {Hash: h}}
	}
	f := &formerChecks{}
	f.keep(app("u1", "grist"), rec("a"), check)
	switch {
	case f.lookup(app("u1", "grist"), rec("b")) == nil:
		t.Error("the former check is not found")
	case f.lookup(app("u1", "grist"), rec("a")) != nil:
		t.Error("the check of the current render is given as the former one")
	case f.lookup(app("u2", "grist"), rec("b")) != nil:
		t.Error("another UID finds it")
	case f.lookup(app("u1", "other"), rec("b")) != nil:
		t.Error("another name finds it")
	}
	for i := range formerCheckLimit {
		other := app(fmt.Sprintf("n%d", i), "grist")
		other.Namespace = fmt.Sprintf("team-%d", i) // one app per namespace: the bound of the whole cache, not the one of a namespace
		f.keep(other, rec("a"), check)
	}
	if len(f.entries) != formerCheckLimit || len(f.order) != formerCheckLimit || f.lookup(app("u1", "grist"), rec("b")) != nil {
		t.Errorf("the cache holds %d entries, the first one still found: %v", len(f.entries), f.lookup(app("u1", "grist"), rec("b")) != nil)
	}
	var none *formerChecks
	if none.lookup(app("u1", "grist"), rec("b")) != nil {
		t.Error("a reconciler with no cache finds a former check")
	}
}

// TestGristRenderHashesAreTheOperatorsOwnRender: the hash of a workload is the one of the pod template of the render, so that a change of a field outside the template (the replicas) is no render change,
// and a change of the template is one.
func TestGristRenderHashesAreTheOperatorsOwnRender(t *testing.T) {
	obj := func(replicas int64, image string) []*unstructured.Unstructured {
		return []*unstructured.Unstructured{{Object: map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "grist-doc"},
			"spec": map[string]any{"replicas": replicas, "template": map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"image": image}}}}}}}}
	}
	h1, err := podTemplateHashes(obj(1, "a"))
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := podTemplateHashes(obj(3, "a"))
	h3, _ := podTemplateHashes(obj(1, "b"))
	if h1[rolloutDoc] == "" || h1[rolloutDoc] != h2[rolloutDoc] || h1[rolloutDoc] == h3[rolloutDoc] {
		t.Errorf("hashes: %v %v %v", h1, h2, h3)
	}
}

// TestGristRefusalsAreShownFirst: the violations that are a refusal whatever the rollout come before those of the controlled objects, so that names that sort first cannot push them out of the few shown.
func TestGristRefusalsAreShownFirst(t *testing.T) {
	f := liveFindings{other: []string{"Pod/zz: no workload of the app controls it"}, objects: map[string]objectFindings{
		"Pod/aa": {workload: rolloutHome, violations: []string{"Pod/aa: x", "Pod/aa: y"}}}}
	if got := f.all(); len(got) != 3 || got[0] != "Pod/zz: no workload of the app controls it" {
		t.Errorf("order: %v", got)
	}
}
