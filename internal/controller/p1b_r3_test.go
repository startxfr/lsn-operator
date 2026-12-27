/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Round 3 of the v0.11.4 package (lsn-main's fix list, PART A): A1' (the delete reads its platform once), A2' (the SHOULD specs
// A3-S4, A3-S5, N7) and A3' (the texts). The first two tests are adopted from lsn-main's reviewer RA3 (read-only copy, scratchpad
// rel0114c-notes/ra3/ra3_test.go of lsn-main): adapted anchors are the names of the bad words, which also hold "label the namespace"
// as lsn-security's list does. Fake data only (example.org, fake-*).

import (
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/release"
)

// p1bR3BadWords are the texts that invite a relabel. "never label it by hand" and "never label <ns> for <B>" forbid one.
var p1bR3BadWords = []string{"relabel", "label it again", "carries the label of suiteplatform", "kubectl label",
	"label the namespace", "until the platform is available again"}

// p1bR3Texts runs one delete pass on w and returns its events and the messages of its true conditions.
func p1bR3Texts(t *testing.T, w *p1bWorld, r *SuiteReconciler, rec *events.FakeRecorder) (evs, conds []string) {
	t.Helper()
	ctx := context.Background()
	_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	for len(rec.Events) > 0 {
		evs = append(evs, <-rec.Events)
	}
	got := &lasuitev1alpha1.Suite{}
	switch err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got); {
	case err == nil:
		for _, c := range got.Status.Conditions {
			if c.Status == metav1.ConditionTrue {
				conds = append(conds, "condition "+c.Type+"/"+c.Reason+": "+c.Message)
			}
		}
	case !apierrors.IsNotFound(err):
		t.Fatal(err)
	}
	return evs, conds
}

// TestRA3DeleteStepsReadThePlatformAgain (A1', adopted from RA3): platformSideOfDelete decides on one read of the SuitePlatform (its
// own namespace, labelled for it); a later read returns another object of that name (UID u2) whose namespace is the taken one.
// Nothing is read or written in the taken namespace, and nothing goes out.
func TestRA3DeleteStepsReadThePlatformAgain(t *testing.T) {
	w := newP1bWorld(t, p1bStops[1], true) // stored platform: namespace p1bTaken, labelled fake-owner, platform Available
	ctx := context.Background()
	own := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lasuite-fake-own",
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-taker"}}}
	if err := w.cl.Create(ctx, own); err != nil {
		t.Fatal(err)
	}
	stored := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, stored); err != nil {
		t.Fatal(err)
	}
	first := stored.DeepCopy()
	first.UID = types.UID("u1")
	first.Spec.Namespace = "lasuite-fake-own"
	reads := 0
	cl := interceptor.NewClient(w.cl, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if sp, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok && key.Name == "fake-taker" {
				reads++
				if reads == 1 {
					first.DeepCopyInto(sp)
					return nil
				}
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	r.Client = cl
	w.touches = nil
	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	if len(w.touches) > 0 || len(sent) > 0 {
		t.Errorf("the delete decided on one platform object and acted on another, read again by name: touched %v, sent %v (err %v)",
			w.touches, sent, err)
	}
	if reads != 1 {
		t.Errorf("the delete read the SuitePlatform %d times, want 1 (A1')", reads)
	}
}

// TestP1bR3TheDeleteReadsThePlatformOnce (A1'): a delete with a platform side reads the SuitePlatform once through the client,
// whether the namespace of the Suite is enrolled (identity and OpenSearch user), not enrolled (residuals), or enrolled with no right
// left (identity from the record): every step runs on the platform that platformSideOfDelete checked.
func TestP1bR3TheDeleteReadsThePlatformOnce(t *testing.T) {
	for _, mode := range []string{"enrolled", "not enrolled", "right only"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			w := newP1bWorld(t, p1bOwn, true)
			revA3Enrich(t, w, p1bTaken)
			if mode == "not enrolled" {
				team := &corev1.Namespace{}
				if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-team"}, team); err != nil {
					t.Fatal(err)
				}
				delete(team.Labels, access.LabelTenantOf)
				if err := w.cl.Update(ctx, team); err != nil {
					t.Fatal(err)
				}
			}
			reads := 0
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			if mode == "right only" {
				r.Access.Review = func(context.Context, string) (bool, error) { return false, nil }
			}
			r.Client = interceptor.NewClient(w.cl, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok && key.Name == "fake-taker" {
						reads++
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
			if reads != 1 {
				t.Errorf("%s: the delete read the SuitePlatform %d times through the client, want 1 (err %v)", mode, reads, err)
			}
		})
	}
}

// TestRA3DeleteWarningTexts (A2', adopted from RA3, and RC3's N7): every Warning and condition of the delete, in each case of p1bStops,
// held or released, names no relabel.
func TestRA3DeleteWarningTexts(t *testing.T) {
	for _, c := range p1bStops {
		t.Run(c.name, func(t *testing.T) {
			w := newP1bWorld(t, c, true)
			rec := events.NewFakeRecorder(64)
			var sent []string
			evs, conds := p1bR3Texts(t, w, w.suiteReconciler(&sent, rec), rec)
			for _, s := range append(evs, conds...) {
				low := strings.ToLower(s)
				for _, bad := range p1bR3BadWords {
					if strings.Contains(low, bad) {
						t.Errorf("a text names a relabel (%q): %s", bad, s)
					}
				}
			}
		})
	}
}

// TestP1bR3OneWarningPerDeletePass (A3-N7): one delete pass writes one Warning, held or released, also when the namespace of the
// Suite is not enrolled any more (the Warning of the release says what is left; no second one for the enrolment).
func TestP1bR3OneWarningPerDeletePass(t *testing.T) {
	for _, notEnrolled := range []bool{false, true} {
		for _, c := range p1bStops {
			t.Run(c.name, func(t *testing.T) {
				ctx := context.Background()
				w := newP1bWorld(t, c, true)
				if notEnrolled {
					team := &corev1.Namespace{}
					if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-team"}, team); err != nil {
						t.Fatal(err)
					}
					delete(team.Labels, access.LabelTenantOf)
					if err := w.cl.Update(ctx, team); err != nil {
						t.Fatal(err)
					}
				}
				rec := events.NewFakeRecorder(64)
				var sent []string
				evs, _ := p1bR3Texts(t, w, w.suiteReconciler(&sent, rec), rec)
				warnings := 0
				for _, e := range evs {
					if strings.HasPrefix(e, corev1.EventTypeWarning+" ") {
						warnings++
					}
				}
				if warnings != 1 {
					t.Errorf("not enrolled %v: %d Warnings in one delete pass, want 1: %q", notEnrolled, warnings, evs)
				}
			})
		}
	}
}

// TestP1bR3TheTextsOfTheDelete (A3'): the NamespaceConflict text is the cluster admin's decision and names no wait for the platform;
// the release of a Suite whose platform is being deleted, with no label, does not begin with the wait text; the (c) hold writes the
// Warning PlatformCleanupHeld.
func TestP1bR3TheTextsOfTheDelete(t *testing.T) {
	ctx := context.Background()
	t.Run("NamespaceConflict", func(t *testing.T) {
		w := newP1bWorld(t, p1bStops[8], true) // its own label, NamespaceConflict on the platform
		rec := events.NewFakeRecorder(64)
		var sent []string
		evs, _ := p1bR3Texts(t, w, w.suiteReconciler(&sent, rec), rec)
		want := "reports a NamespaceConflict on namespace " + p1bTaken + ": the operator reads and writes nothing there for this " +
			"Suite; the cluster admin decides: delete SuitePlatform fake-taker to end it (upgrade guide); never label " + p1bTaken +
			" for fake-taker"
		if all := strings.Join(evs, "\n"); !strings.Contains(all, want) || strings.Contains(all, "Available again") {
			t.Errorf("the conflict text is not the cluster admin's decision: %q", evs)
		}
	})
	t.Run("no label, the platform being deleted", func(t *testing.T) {
		w := newP1bWorld(t, p1bStops[2], true)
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
		rec := events.NewFakeRecorder(64)
		var sent []string
		evs, _ := p1bR3Texts(t, w, w.suiteReconciler(&sent, rec), rec)
		all := strings.Join(evs, "\n")
		want := "namespace " + p1bTaken + " of SuitePlatform fake-taker, which is being deleted, carries no label " +
			lasuitev1alpha1.LabelPlatform + "; the operator releases this Suite"
		if !strings.Contains(all, want) || strings.Contains(all, "waiting for") {
			t.Errorf("the release text of a platform being deleted: %q", evs)
		}
	})
	t.Run("the (c) hold", func(t *testing.T) {
		w := newP1bWorld(t, p1bStops[2], true) // no label, the platform lives
		rec := events.NewFakeRecorder(64)
		var sent []string
		evs, _ := p1bR3Texts(t, w, w.suiteReconciler(&sent, rec), rec)
		if all := strings.Join(evs, "\n"); !strings.Contains(all, "PlatformCleanupHeld") ||
			!strings.Contains(all, "the deletion of this Suite waits for it, and its finalizer stays") {
			t.Errorf("the (c) hold writes no Warning PlatformCleanupHeld: %q", evs)
		}
	})
}

// TestP1bR3ConflictClearsTheFiveConditionsByName (A3-S4): the conditions that a NamespaceConflict removes, pinned by their literal
// names, and only those.
func TestP1bR3ConflictClearsTheFiveConditionsByName(t *testing.T) {
	want := []string{"IdentityReady", "KeycloakOverHTTP", "KeycloakRouteAnswers", "HTTPCloseBlocked", "BackupKeyUnverified"}
	if !slices.Equal(conflictClears, want) {
		t.Fatalf("conflictClears = %v, want %v", conflictClears, want)
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	for _, c := range append([]string{lasuitev1alpha1.ConditionDegraded}, want...) {
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: c, Status: metav1.ConditionTrue, Reason: "Fake"})
	}
	clearOnConflict(sp)
	if len(sp.Status.Conditions) != 1 || sp.Status.Conditions[0].Type != lasuitev1alpha1.ConditionDegraded {
		t.Errorf("clearOnConflict left %v, want only %s", sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
	}
}

// TestP1bR3NamespaceConflictKeepsTheDeployedApps (A3-S5): a Suite stopped by a NamespaceConflict of its platform keeps its apps as
// they are, a disabled one included: only a refused host (DomainNotAllowed) removes a disabled app. The control, the refusal of a
// host on the same world, removes it: the net sees the delete.
func TestP1bR3NamespaceConflictKeepsTheDeployedApps(t *testing.T) {
	ctx := context.Background()
	drive := func(w *p1bWorld) *lasuitev1alpha1.Drive {
		return &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Namespace: "fake-team", Name: release.AppDrive,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(w.suite,
				lasuitev1alpha1.GroupVersion.WithKind("Suite"))}}}
	}
	for _, c := range []p1bCase{p1bStops[0], p1bStops[8]} {
		t.Run(c.name, func(t *testing.T) {
			w := newP1bWorld(t, c, false)
			d := drive(w)
			if err := w.cl.Create(ctx, d); err != nil {
				t.Fatal(err)
			}
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
			if err := w.cl.Get(ctx, client.ObjectKeyFromObject(d), &lasuitev1alpha1.Drive{}); err != nil {
				t.Errorf("a NamespaceConflict removed an app of the Suite: %v", err)
			}
		})
	}
	t.Run("control: a refused host removes the disabled app", func(t *testing.T) {
		w := newP1bWorld(t, p1bOwn, false)
		d := drive(w)
		if err := w.cl.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
		s := &lasuitev1alpha1.Suite{}
		if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), s); err != nil {
			t.Fatal(err)
		}
		var sent []string
		r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
		_, _ = r.refusedByGuardrails(ctx, s, w.sp.DeepCopy(), &access.Refusal{Reason: lasuitev1alpha1.ReasonDomainNotAllowed,
			Message: "fake: refused"}, s.Status.DeepCopy())
		if err := w.cl.Get(ctx, client.ObjectKeyFromObject(d), &lasuitev1alpha1.Drive{}); !apierrors.IsNotFound(err) {
			t.Errorf("control: the refused host kept the disabled app (%v): the net sees no delete", err)
		}
	})
}

// TestP1bR3PlatformConditionForAnEmptyValue (A3'): the platform's own condition for a namespace whose label has an empty value says
// so, and names no platform as the owner.
func TestP1bR3PlatformConditionForAnEmptyValue(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: p1bTaken, Labels: map[string]string{lasuitev1alpha1.LabelPlatform: ""}}}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u", Generation: 1},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: p1bTaken}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns, sp).Build()
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme}
	if _, stopped, err := r.ensureNamespace(ctx, sp); err != nil || !stopped {
		t.Fatalf("ensureNamespace: stopped %v, err %v", stopped, err)
	}
	c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
	want := "namespace " + p1bTaken + " carries the label " + lasuitev1alpha1.LabelPlatform + " with an empty value, not the name " +
		"of this platform"
	if c == nil || c.Reason != lasuitev1alpha1.ReasonNamespaceConflict || c.Message != want {
		t.Errorf("the condition for an empty value: %+v", c)
	}
}

// TestP1bR3FreshTransportRefusesAnotherUID (A3'): the re-read of freshTransport refuses another object of that name, and copies
// nothing of it; the control, the same UID, copies the status.
func TestP1bR3FreshTransportRefusesAnotherUID(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	stored := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u2"}}
	stored.Status.DetectedPlatform = lasuitev1alpha1.PlatformKubernetes
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stored).Build()
	r := &SuiteReconciler{Client: cl, APIReader: cl, Scheme: scheme}
	for _, uid := range []types.UID{"u1", "u2"} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: uid}}
		sp.Spec.Identity.Keycloak.Managed = true
		err := r.freshTransport(ctx, sp)
		switch {
		case uid == "u1" && (err == nil || !strings.Contains(err.Error(), "another object of that name") ||
			sp.Status.DetectedPlatform != ""):
			t.Errorf("another UID: err %v, status copied %q", err, sp.Status.DetectedPlatform)
		case uid == "u2" && (err != nil || sp.Status.DetectedPlatform != lasuitev1alpha1.PlatformKubernetes):
			t.Errorf("control, the same UID: err %v, status %q", err, sp.Status.DetectedPlatform)
		}
	}
}
