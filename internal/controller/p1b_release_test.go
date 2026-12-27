/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestP1bTheReleaseInAConflictCleansUpOnlyTheTeamSide (conditions 1 and 3 of design (b'), lsn-main's round-2 verdict on the v0.11.4
// package, with lsn-security's conditions): a Suite of a platform in conflict, deletionPolicy Retain, with a data object of its own in
// its team namespace (owned by it, labelled with it). Its delete releases it with releaseInfra only: in the taken namespace nothing is
// read, listed, written, applied or deleted, and no login goes out (every interceptor of newP1bWorld, Apply and DeleteAllOf
// included). The control is the team namespace: the data object is kept, and loses the owner reference of the Suite (Retain).
func TestP1bTheReleaseInAConflictCleansUpOnlyTheTeamSide(t *testing.T) {
	// A conflict, another label, an empty value, a namespace not found.
	for _, c := range []p1bCase{p1bStops[0], p1bStops[1], p1bStops[4], p1bStops[5]} {
		t.Run(c.name, func(t *testing.T) {
			w := newP1bWorld(t, c, true)
			ctx := context.Background()
			s := &lasuitev1alpha1.Suite{}
			if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), s); err != nil {
				t.Fatal(err)
			}
			s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyRetain
			if err := w.cl.Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			data := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "fake-team", Name: "fake-suite-kept-data",
				Labels: map[string]string{infra.LabelSuite: s.Name},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
					Name: s.Name, UID: s.UID}}},
				Data: map[string][]byte{"password": []byte("fake-team-data")}}
			if err := w.cl.Create(ctx, data); err != nil {
				t.Fatal(err)
			}
			w.touches = nil
			var teamPatches []string
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			inner := r.Client
			r.Client = patchRecorder{Client: inner, ns: "fake-team", seen: &teamPatches}
			if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}); err != nil {
				t.Fatal(err)
			}
			if len(w.touches) > 0 || len(sent) > 0 {
				t.Errorf("the release touched the taken namespace %v or logged in %v", w.touches, sent)
			}
			got := &lasuitev1alpha1.Suite{}
			if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got); err == nil && len(got.Finalizers) > 0 {
				t.Errorf("the Suite was not released: %v", got.Finalizers)
			} else if err != nil && !apierrors.IsNotFound(err) {
				t.Fatal(err)
			}
			kept := &corev1.Secret{}
			if err := w.cl.Get(ctx, client.ObjectKeyFromObject(data), kept); err != nil {
				t.Fatalf("control: the data of the Suite was not kept (Retain): %v", err)
			}
			if len(kept.OwnerReferences) != 0 || !strings.Contains(strings.Join(teamPatches, " "), "fake-suite-kept-data") {
				t.Errorf("control: releaseInfra did not drop the owner reference in the team namespace (patches %v, refs %v)",
					teamPatches, kept.OwnerReferences)
			}
		})
	}
}

// patchRecorder records the patches that a client sends in the namespace ns: the control that sees the team-side cleanup.
type patchRecorder struct {
	client.Client
	ns   string
	seen *[]string
}

func (p patchRecorder) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if obj.GetNamespace() == p.ns {
		*p.seen = append(*p.seen, obj.GetName())
	}
	return p.Client.Patch(ctx, obj, patch, opts...)
}

// TestP1bNoLabelAndAPlatformBeingDeletedReleasesTheSuite (case (c) of design (b'), lsn-main's round-2 verdict): the namespace of the
// platform has no label yet, and the platform itself is being deleted, so no pass of it will label it. The delete of its Suite does
// not wait for it: the Suite is released with no platform-side step (no touch, no login) and a Warning that names what is left.
func TestP1bNoLabelAndAPlatformBeingDeletedReleasesTheSuite(t *testing.T) {
	w := newP1bWorld(t, p1bStops[2], true) // no label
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
	w.touches = nil
	var sent []string
	rec := events.NewFakeRecorder(64)
	r := w.suiteReconciler(&sent, rec)
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}); err != nil {
		t.Fatal(err)
	}
	if len(w.touches) > 0 || len(sent) > 0 {
		t.Errorf("touched %v, sent %v", w.touches, sent)
	}
	got := &lasuitev1alpha1.Suite{}
	if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got); err == nil && len(got.Finalizers) > 0 {
		t.Errorf("the Suite waits for a label that no pass of a platform being deleted will write: %v", got.Finalizers)
	}
	skipped := false
	for len(rec.Events) > 0 {
		e := <-rec.Events
		skipped = skipped || strings.Contains(e, "PlatformCleanupSkipped") && strings.Contains(e, "secrets stay valid")
	}
	if !skipped {
		t.Errorf("no Warning that names what is left")
	}
}
