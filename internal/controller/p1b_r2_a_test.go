/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn security's round 2 on the v0.11.4 package (reva2_test.go), as given unless said below.
// Adapted (design (b') of lsn-main's round-2 verdict): TestRevA2SuiteDecidesOnTheLiveLabel's delete expects the release with no
// platform-side step; TestRevA2DeleteOfAPlatformInConflictWithASuite is inverted (the delete completes, condition 4).

// Reviewer A, round 2 of the v0.11.4 package (rel0114b): specs on P1b. Fake data only (example.org, fake-*).
// Each test asserts the SAFE behaviour; a FAIL on the pristine tree is a finding.

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// revA2Live is a live reader (the API reader) that holds only the taken namespace, labelled live, and records every other read in
// touches: the Suite must read nothing else live in the taken namespace before its verdict.
func revA2Live(t *testing.T, label string, touches *[]string, more ...client.Object) client.WithWatch {
	t.Helper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: p1bTaken, Labels: map[string]string{lasuitev1alpha1.LabelPlatform: label}}}
	return fake.NewClientBuilder().WithScheme(recordScheme(t)).WithObjects(append([]client.Object{ns}, more...)...).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Namespace == p1bTaken {
				*touches = append(*touches, "live get "+key.Name)
			}
			return cl.Get(ctx, key, obj, opts...)
		},
	}).Build()
}

// TestRevA2SuiteDecidesOnTheLiveLabel (role Suite, the reader): the cache still shows the namespace labelled for the Suite's platform
// and the platform Available (no NamespaceConflict yet), while the live namespace carries the label of another platform. The pass
// and the delete of the Suite must stop on the live label. Kills the mutant "the cached reader in place of APIReader" in guardrails
// and in platformNamespaceHoldsDelete, which no p1b spec kills (they give the same client as Client and APIReader).
func TestRevA2SuiteDecidesOnTheLiveLabel(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		name := "pass"
		if deleting {
			name = "delete"
		}
		t.Run(name, func(t *testing.T) {
			w := newP1bWorld(t, p1bOwn, deleting) // the cache: its own label, the platform Available
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			// Adapted: the live reader holds the Suite too, which the delete of devel reads live first (liveSuite).
			r.APIReader = revA2Live(t, "fake-owner", &w.touches, w.suite.DeepCopy())
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			_, err := r.Reconcile(context.Background(), req)
			got := &lasuitev1alpha1.Suite{}
			gerr := w.cl.Get(context.Background(), req.NamespacedName, got)
			if len(w.touches) > 0 || len(sent) > 0 || len(w.copied(t)) > 0 {
				t.Errorf("the Suite went on with a stale cached label: touched %v, sent %v (err %v)", w.touches, sent, err)
			}
			if deleting {
				// Adapted (design (b') of lsn-main's round-2 verdict): the delete on the live label of another platform releases the
				// Suite with no platform-side step; the touches above are the check that it decided on the live label.
				if !apierrors.IsNotFound(gerr) && (gerr != nil || controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer)) {
					t.Errorf("the delete on another platform's live label did not release the Suite: %v %v", gerr, got.Finalizers)
				}
				return
			}
			if gerr != nil {
				t.Fatalf("the Suite is gone (err %v): %v", err, gerr)
			}
			d := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
			if d == nil || d.Status != metav1.ConditionTrue || d.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
				t.Errorf("no Degraded NamespaceConflict: %+v", got.Status.Conditions)
			}
			if deleting != controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
				t.Errorf("finalizer %v on a Suite with deleting=%v", got.Finalizers, deleting)
			}
		})
	}
}

// revA2FirstPlatformGetNotFound wraps the world's client so that the first Get of the SuitePlatform answers NotFound and the next
// ones the truth: the platform reaches the cache between two reads of one pass (the informer adds it in between).
func revA2FirstPlatformGetNotFound(w *p1bWorld) client.WithWatch {
	first := true
	return interceptor.NewClient(w.cl, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, isSP := obj.(*lasuitev1alpha1.SuitePlatform); isSP && first {
				first = false
				return apierrors.NewNotFound(schema.GroupResource{Group: lasuitev1alpha1.GroupVersion.Group, Resource: "suiteplatforms"}, key.Name)
			}
			return cl.Get(ctx, key, obj, opts...)
		},
	})
}

// TestRevA2PlatformThatAppearsDuringThePassIsChecked (role Suite, check and use on two reads): the Suite reads its SuitePlatform once
// for guardrails (suite_controller.go:132) and again in followPlatform (called at :148, read at :490) for every step after it; the
// delete reads it once in platformNamespaceHoldsDelete (:231) and again in deleteRealm (suite_identity.go:983) and
// deleteOpenSearchAccess (opensearch.go:426). A platform in
// NamespaceConflict that reaches the cache between the first read and the second is used without the label check.
func TestRevA2PlatformThatAppearsDuringThePassIsChecked(t *testing.T) {
	conflict := p1bStops[0] // another platform's label, NamespaceConflict on the platform
	for _, deleting := range []bool{false, true} {
		name := "pass"
		if deleting {
			name = "delete"
		}
		t.Run(name, func(t *testing.T) {
			w := newP1bWorld(t, conflict, deleting)
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			r.Client = revA2FirstPlatformGetNotFound(w)
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			_, err := r.Reconcile(context.Background(), req)
			copied := w.copied(t)
			if len(w.touches) > 0 || len(sent) > 0 || len(copied) > 0 {
				t.Errorf("a platform in NamespaceConflict, seen after the check, was used: touched %v, sent %v, copied %v (err %v)",
					w.touches, sent, copied, err)
			}
		})
	}
}

// TestRevA2LiveReReadConflictClearsTheIdentity (role Platform, the live re-read): the cached namespace still carries the platform's
// own label, the live one the label of another platform. ensureNamespace stops on the live verdict
// (suiteplatform_controller.go:317-320) with NamespaceConflict, but only the cached branch (:285-294) removes conflictClears: the
// rule says that a conflict removes IdentityReady and the transport and backup conditions.
func TestRevA2LiveReReadConflictClearsTheIdentity(t *testing.T) {
	scheme := recordScheme(t)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u", Generation: 1,
		Finalizers: []string{lasuitev1alpha1.Finalizer}}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: p1bTaken}}
	for _, c := range conflictClears {
		sp.Status.Conditions = append(sp.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue,
			Reason: "FakeEarlierPass", Message: "left by an earlier pass", LastTransitionTime: metav1.Now()})
	}
	cached := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: p1bTaken, Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-taker"}}}).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
	var touches []string
	r := &SuitePlatformReconciler{Client: cached, APIReader: revA2Live(t, "fake-owner", &touches), Scheme: scheme,
		Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cached.Get(context.Background(), client.ObjectKey{Name: sp.Name}, got); err != nil {
		t.Fatal(err)
	}
	if d := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded); d == nil ||
		d.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
		t.Fatalf("setup: no NamespaceConflict from the live label: %+v", got.Status.Conditions)
	}
	for _, c := range conflictClears {
		if meta.FindStatusCondition(got.Status.Conditions, c) != nil {
			t.Errorf("%s stays on a platform that the live re-read found in NamespaceConflict", c)
		}
	}
}

// TestRevA2NoLabelWaitBecomesAvailableOnceLabelled (lsn-security's conditions on the wait; the normal path): a Suite whose platform
// has not labelled its namespace yet waits (Progressing, PlatformNotReady, a message that never invites a hand label, nothing touched);
// the platform pass labels the namespace; the next pass of the Suite goes on into the namespace (it reads there) and leaves the wait.
func TestRevA2NoLabelWaitBecomesAvailableOnceLabelled(t *testing.T) {
	w := newP1bWorld(t, p1bCase{name: "no label", waits: true}, false)
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
	ctx := context.Background()
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.Suite{}
	if err := w.cl.Get(ctx, req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	p := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProgressing)
	if p == nil || p.Status != metav1.ConditionTrue || p.Reason != lasuitev1alpha1.ReasonPlatformNotReady || len(w.touches)+len(sent) > 0 {
		t.Fatalf("first pass: not a wait that touches nothing: touched %v sent %v conditions %+v", w.touches, sent, got.Status.Conditions)
	}
	for _, invite := range []string{"kubectl label", "label it by hand", "add the label", "set the label"} {
		if strings.Contains(p.Message, invite) && !strings.Contains(p.Message, "never "+invite) {
			t.Errorf("the wait invites a hand label (%q): %s", invite, p.Message)
		}
	}
	// The platform pass labels its namespace.
	pr := &SuitePlatformReconciler{Client: w.cl, APIReader: w.cl, Scheme: w.cl.Scheme(), Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	if _, refused, err := pr.ensureNamespace(ctx, sp); refused || err != nil {
		t.Fatalf("the platform pass did not label its namespace: refused %v err %v", refused, err)
	}
	w.touches = nil
	_, err := r.Reconcile(ctx, req)
	if err := w.cl.Get(ctx, req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Status.Conditions {
		t.Logf("after the label: %s=%s %s: %.160s", c.Type, c.Status, c.Reason, c.Message)
	}
	if len(w.touches)+len(sent) == 0 {
		t.Errorf("once labelled, the Suite still touches nothing in its platform namespace (err %v)", err)
	}
	if p := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProgressing); p != nil &&
		strings.Contains(p.Message, "to label its namespace") {
		t.Errorf("once labelled, the Suite still waits for the label: %s", p.Message)
	}
	if !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
		t.Errorf("once labelled, the Suite did not take its finalizer")
	}
}

// TestRevA2DeleteOfAPlatformInConflictWithASuite (the docs, "To end the conflict"): the upgrade guide says that the cluster admin
// deletes B, its Suites first. A Suite of B in NamespaceConflict that is being deleted keeps its finalizer at every pass, and B being
// deleted waits for that Suite: neither goes. This spec PASSES when the deadlock is there; the docs must name the way out.
func TestRevA2DeleteOfAPlatformInConflictWithASuite(t *testing.T) {
	// p1bStops[0]: another platform's label (NamespaceConflict); p1bStops[5]: the platform namespace was deleted first (a teardown
	// that removes the namespace before the Suites), which v0.11.3 released.
	for _, c := range []p1bCase{p1bStops[0], p1bStops[5]} {
		t.Run(c.name, func(t *testing.T) { revA2Deadlock(t, c) })
	}
}

func revA2Deadlock(t *testing.T, c p1bCase) {
	w := newP1bWorld(t, c, true)
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	pr := &SuitePlatformReconciler{Client: w.cl, APIReader: w.cl, Scheme: w.cl.Scheme(), Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	ctx := context.Background()
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	sp.Finalizers = []string{lasuitev1alpha1.Finalizer}
	if err := w.cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := w.cl.Delete(ctx, sp); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
		_, _ = pr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "fake-taker"}})
	}
	s := &lasuitev1alpha1.Suite{}
	suiteStays := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), s) == nil
	platformStays := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp) == nil
	t.Logf("after 3 rounds: Suite still there %v (finalizers %v), platform still there %v (finalizers %v)", suiteStays, s.Finalizers,
		platformStays, sp.Finalizers)
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil {
		t.Logf("platform Degraded %s: %s", c.Reason, c.Message)
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil {
		t.Logf("Suite Degraded %s: %s", c.Reason, c.Message)
	}
	// Inverted (condition 4 of design (b'), lsn-main's round-2 verdict): deleting B with its Suites first completes.
	if suiteStays || platformStays {
		t.Errorf("a deadlock: the Suite (%v) or the platform (%v) stays after B is deleted with its Suites first", suiteStays, platformStays)
	}
}

// TestRevA2CNPGReferenceDecidesOnTheLiveLabel (role CNPG ref, the reader): the cache shows the namespace of the referenced cluster
// with no label, the live namespace carries the label of another platform. checkRefNamespace must refuse on the live label. Kills
// the mutant "the cached reader in place of APIReader" in checkRefNamespace, which no p1b spec kills.
func TestRevA2CNPGReferenceDecidesOnTheLiveLabel(t *testing.T) {
	w := newP1bWorld(t, p1bCase{name: "no label in the cache"}, false)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-fake-own"}}
	sp.Spec.Identity.Keycloak.Managed = true
	sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{
		CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "fake-pg", Namespace: p1bTaken}}
	r := &SuitePlatformReconciler{Client: w.cl, APIReader: revA2Live(t, "fake-owner", &w.touches), Scheme: w.cl.Scheme(),
		Providers: allProviders, Identity: p1bIdentity{t}}
	_, _, err := r.reconcileRefDatabase(context.Background(), sp)
	cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if err != nil || len(w.touches) > 0 {
		t.Errorf("a stale cached namespace of the cluster let the platform in: touched %v (err %v)", w.touches, err)
	}
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
		t.Errorf("IdentityReady %+v, want False NamespaceConflict", cond)
	}
}

// TestRevA2ATakenNamespaceBeingDeletedIsAConflictFirst (role Platform, the order): the namespace carries the label of another platform
// and is being deleted. The rule: the other label stops first (NamespaceConflict, with conflictClears), before the terminating check.
// Kills the mutant "terminating before the other label", which TestRevAFindingTerminatingTakenNamespace does not (it checks only
// that nothing is touched, which both orders give).
func TestRevA2ATakenNamespaceBeingDeletedIsAConflictFirst(t *testing.T) {
	scheme := recordScheme(t)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u", Generation: 1},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: p1bTaken}}
	sp.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityReady, Status: metav1.ConditionTrue,
		Reason: "FakeEarlierPass", Message: "left by an earlier pass", LastTransitionTime: metav1.Now()}}
	now := metav1.Now()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: p1bTaken, DeletionTimestamp: &now, Finalizers: []string{"kubernetes"},
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns).WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	got := sp.DeepCopy()
	_, refused, err := r.ensureNamespace(context.Background(), got)
	if !refused || err != nil {
		t.Fatalf("refused %v, err %v", refused, err)
	}
	if d := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded); d == nil ||
		d.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
		t.Errorf("a taken namespace being deleted is not reported as NamespaceConflict: %+v", got.Status.Conditions)
	}
	if meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady) != nil {
		t.Errorf("IdentityReady stays on a platform whose namespace is taken and being deleted")
	}
}
