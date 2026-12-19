/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// rolloutFixture is a Grist, its Deployment as the cluster holds it (rolling out or not), a fake clock, and a live check whose findings the test sets.
type rolloutFixture struct {
	t     *testing.T
	r     *appReconciler
	g     *lasuitev1alpha1.Grist
	clock time.Time
	found liveFindings
}

const rolloutHome = "Deployment/grist-home"

func newRolloutFixture(t *testing.T, rolling bool) *rolloutFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{appsv1.AddToScheme, corev1.AddToScheme, lasuitev1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	two := int32(2)
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "grist-home", Namespace: "acme", UID: "d1", Generation: 1,
		Labels: map[string]string{lasuitev1alpha1.LabelApp: "Grist.acme.grist"}}, Spec: appsv1.DeploymentSpec{Replicas: &two},
		Status: appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 2, UpdatedReplicas: 2}}
	if rolling {
		d.Status.Replicas = 3
	}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme"}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(d, g).WithStatusSubresource(g).Build()
	f := &rolloutFixture{t: t, g: g, clock: time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC)}
	f.r = &appReconciler{Client: cl, apiReader: cl, app: gristApp{enabled: true}, clock: func() time.Time { return f.clock }}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(g), g); err != nil {
		t.Fatal(err)
	}
	return f
}

// pass runs the live part of one reconcile: the record of the render change (hash given), then the live check. It returns the reason of the step, "" when the app is Equal.
func (f *rolloutFixture) pass(hash string) string {
	f.t.Helper()
	tmpl := map[string]any{"metadata": map[string]any{"labels": map[string]any{"h": hash}}}
	rendered := []*unstructured.Unstructured{{Object: map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "grist-home"},
		"spec": map[string]any{"template": tmpl}}}}
	setCond := func(string, bool, string, string) {}
	vals := appValues{check: func([]*unstructured.Unstructured) []string { return nil },
		liveCheck: func([]*unstructured.Unstructured, podFacts) liveFindings { return f.found }}
	if s := f.r.recordRenderChange(context.Background(), f.g, vals, rendered, setCond); s != nil {
		return s.reason
	}
	if s := f.r.liveEffect(context.Background(), f.g, "Grist.acme.grist", vals, workloadKeys(rendered), setCond); s != nil {
		return s.reason
	}
	return ""
}

func (f *rolloutFixture) foreignPodOnHome() {
	f.found = liveFindings{controlled: map[string][]string{rolloutHome: {"Pod/grist-home-x: the variable X is not what the operator renders for it"}}}
}

func (f *rolloutFixture) equal() { f.found = liveFindings{} }

// TestGristARolloutIsBoundedFromTheOperatorsOwnChange (design note v2, S1 of lsn-security): Pods that differ from the render are a rollout only after the operator itself changed a pod template, and for
// 15 minutes from that change; without a change they are refused at once, whatever the namespace admin does in between.
func TestGristARolloutIsBoundedFromTheOperatorsOwnChange(t *testing.T) {
	t.Run("the first render, then Equal, clears the time", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.equal()
		if got := f.pass("a"); got != "" {
			t.Fatalf("Equal: %s", got)
		}
		if f.g.Status.RenderChangedAt != nil || f.g.Status.RenderHashes[rolloutHome] == "" {
			t.Errorf("status after Equal: %+v", f.g.Status)
		}
	})
	t.Run("a foreign Pod with no render change is refused at once, and the 14-minute cycle never becomes a rollout", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.equal()
		f.pass("a")
		for range 3 {
			f.clock = f.clock.Add(14 * time.Minute)
			f.foreignPodOnHome()
			if got := f.pass("a"); got != lasuitev1alpha1.ReasonPolicyRefused {
				t.Fatalf("a foreign Pod with no render change: %s", got)
			}
			f.equal()
			if got := f.pass("a"); got != "" {
				t.Fatalf("removed: %s", got)
			}
		}
	})
	t.Run("a render change, then a foreign Pod: RollingOut, then Refused at the bound", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.equal()
		f.pass("a")
		f.foreignPodOnHome()
		if got := f.pass("b"); got != lasuitev1alpha1.ReasonRollingOut {
			t.Fatalf("after the operator's change: %s", got)
		}
		f.clock = f.clock.Add(14*time.Minute + 59*time.Second)
		if got := f.pass("b"); got != lasuitev1alpha1.ReasonRollingOut {
			t.Fatalf("inside the bound: %s", got)
		}
		f.clock = f.clock.Add(time.Second)
		if got := f.pass("b"); got != lasuitev1alpha1.ReasonPolicyRefused {
			t.Fatalf("at the bound: %s", got)
		}
	})
	t.Run("a second change while rolling out does not move the bound", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.equal()
		f.pass("a")
		f.foreignPodOnHome()
		f.pass("b")
		start := f.g.Status.RenderChangedAt.Time
		f.clock = f.clock.Add(10 * time.Minute)
		f.pass("c")
		if !f.g.Status.RenderChangedAt.Time.Equal(start) {
			t.Errorf("the time moved from %v to %v", start, f.g.Status.RenderChangedAt.Time)
		}
		f.clock = f.clock.Add(5 * time.Minute)
		if got := f.pass("d"); got != lasuitev1alpha1.ReasonPolicyRefused {
			t.Fatalf("15 minutes after the first change: %s", got)
		}
		// Equal again, then a change: a new bound
		f.equal()
		f.pass("d")
		f.foreignPodOnHome()
		if got := f.pass("e"); got != lasuitev1alpha1.ReasonRollingOut {
			t.Fatalf("a change after Equal: %s", got)
		}
	})
	t.Run("a violation that is not on a controlled Pod is refused inside the bound", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		f.equal()
		f.pass("a")
		f.foreignPodOnHome()
		f.found.other = []string{"Pod/forged: no workload of the app controls this pod"}
		if got := f.pass("b"); got != lasuitev1alpha1.ReasonPolicyRefused {
			t.Fatalf("an uncontrolled Pod inside the bound: %s", got)
		}
	})
	t.Run("a workload that finished its rollout gives no window", func(t *testing.T) {
		f := newRolloutFixture(t, false)
		f.equal()
		f.pass("a")
		f.foreignPodOnHome()
		if got := f.pass("b"); got != lasuitev1alpha1.ReasonPolicyRefused {
			t.Fatalf("a Deployment that is not rolling out: %s", got)
		}
	})
	t.Run("a render change that cannot be recorded applies nothing and is refused", func(t *testing.T) {
		f := newRolloutFixture(t, true)
		if err := f.r.Delete(context.Background(), f.g); err != nil {
			t.Fatal(err)
		}
		msg := ""
		rendered := []*unstructured.Unstructured{{Object: map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": "grist-home"}, "spec": map[string]any{"template": map[string]any{}}}}}
		vals := appValues{liveCheck: func([]*unstructured.Unstructured, podFacts) liveFindings { return liveFindings{} }}
		s := f.r.recordRenderChange(context.Background(), f.g, vals, rendered, func(_ string, _ bool, _, m string) { msg = m })
		if s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused || !strings.Contains(msg, "nothing is applied") {
			t.Fatalf("a failed status write: %+v %q", s, msg)
		}
	})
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
	if h1["StatefulSet/grist-doc"] == "" || h1["StatefulSet/grist-doc"] != h2["StatefulSet/grist-doc"] || h1["StatefulSet/grist-doc"] == h3["StatefulSet/grist-doc"] {
		t.Errorf("hashes: %v %v %v", h1, h2, h3)
	}
}
