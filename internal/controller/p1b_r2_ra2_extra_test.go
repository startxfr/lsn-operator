/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn main's RA2 on the v0.11.4 package (ra2_extra_test.go), as given unless said below.

import (
	"context"
	"testing"

	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// RA2: the same race with a platform that was just created (no status at all), as in a GitOps sync that applies the Suite a moment
// before its platform.
func TestRA2FreshPlatformAppearsBetweenTheTwoReads(t *testing.T) {
	w := newP1bWorld(t, p1bStops[1], false)
	ctx := context.Background()
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.sp), sp); err != nil {
		t.Fatal(err)
	}
	sp.Status = lasuitev1alpha1.SuitePlatformStatus{}
	if err := w.cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	w.touches = nil
	cl := ra2Wrap(t, w, 1)
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	r.Client, r.APIReader = cl, cl
	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	if len(w.touches) > 0 || len(sent) > 0 || len(w.copied(t)) > 0 {
		t.Errorf("FAIL-OPEN (fresh platform): touched %v, sent %v, copied %v (err %v)", w.touches, sent, w.copied(t), err)
	}
}

// RA2: the delete spec's positive control asserts only that the finalizer goes; does the net of the delete see a touch there at all?
func TestRA2DeleteControlSeesATouch(t *testing.T) {
	w := newP1bWorld(t, p1bOwn, true)
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
	_, err := r.Reconcile(context.Background(), req)
	t.Logf("delete control: touched %v, sent %v, err %v", w.touches, sent, err)
	if len(w.touches) == 0 && len(sent) == 0 {
		t.Errorf("the delete control touched nothing in its own namespace: the 'no touch' net of the delete spec is unproven")
	}
}
