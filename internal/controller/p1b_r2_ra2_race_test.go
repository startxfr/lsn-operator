/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn main's RA2 on the v0.11.4 package (ra2_race_test.go), as given unless said below.

// RA2 (round 2 review, read-only copy): the SuitePlatform is read twice in one Suite pass (reconcile -> guardrails on `named`, then
// followPlatform reads it again; reconcileDelete -> platformNamespaceHoldsDelete, then deleteRealm / deleteOpenSearchAccess read it
// again). A cache that gains the platform between the two reads (NotFound, then found) skips the P1b helper. Fake data only.

import (
	"context"
	"runtime"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func ra2Caller() string {
	pcs := make([]uintptr, 12)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var out []string
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, "internal/controller.") && !strings.Contains(f.Function, "ra2") &&
			!strings.Contains(f.Function, "p1b") {
			out = append(out, f.Function[strings.LastIndex(f.Function, ".")+1:])
		}
		if !more || len(out) >= 3 {
			break
		}
	}
	return strings.Join(out, "<")
}

// ra2Wrap returns a client over w.cl whose nth Get of the SuitePlatform fake-taker answers NotFound (0: never), and logs every Get.
func ra2Wrap(t *testing.T, w *p1bWorld, nth int) client.WithWatch {
	count := 0
	return interceptor.NewClient(w.cl, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok && key.Name == "fake-taker" {
				count++
				t.Logf("Get SuitePlatform #%d from %s", count, ra2Caller())
				if count == nth {
					return apierrors.NewNotFound(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "suiteplatforms"}, key.Name)
				}
			}
			return cl.Get(ctx, key, obj, opts...)
		},
	})
}

func TestRA2PlatformAppearsBetweenTheTwoReadsOfThePass(t *testing.T) {
	c := p1bStops[1] // another platform's label, platform Available
	for _, nth := range []int{0, 1, 2, 3} {
		t.Run("pass, NotFound at Get #"+string(rune('0'+nth)), func(t *testing.T) {
			w := newP1bWorld(t, c, false)
			cl := ra2Wrap(t, w, nth)
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			r.Client, r.APIReader = cl, cl
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			_, err := r.Reconcile(context.Background(), req)
			copied := w.copied(t)
			if len(w.touches) > 0 || len(sent) > 0 || len(copied) > 0 {
				t.Errorf("FAIL-OPEN: touched %v, sent %v, copied %v (err %v)", w.touches, sent, copied, err)
			}
		})
	}
	for _, nth := range []int{0, 1, 2} {
		t.Run("delete, NotFound at Get #"+string(rune('0'+nth)), func(t *testing.T) {
			w := newP1bWorld(t, c, true)
			cl := ra2Wrap(t, w, nth)
			var sent []string
			r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
			r.Client, r.APIReader = cl, cl
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
			_, err := r.Reconcile(context.Background(), req)
			if len(w.touches) > 0 || len(sent) > 0 {
				t.Errorf("FAIL-OPEN: touched %v, sent %v (err %v)", w.touches, sent, err)
			}
		})
	}
}
