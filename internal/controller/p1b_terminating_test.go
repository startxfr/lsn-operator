/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// TestP1bItsOwnNamespaceBeingDeletedEndsThePass (A-F2 of the v0.11.4 review, the case that the mutant B-terminating-goes-on of P1b
// left alive): the namespace of a platform carries its own label and is being deleted. The pass of the platform ends at
// NamespaceTerminating: refused, no Keycloak called, and no object of that namespace read or written past the namespace itself. The
// control, the same namespace not being deleted, goes on (it reads there).
func TestP1bItsOwnNamespaceBeingDeletedEndsThePass(t *testing.T) {
	for _, deleting := range []bool{true, false} {
		scheme := recordScheme(t)
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-own", UID: "u", Generation: 1},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: p1bTaken}}
		sp.Spec.Identity.Keycloak.Managed = true
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: p1bTaken,
			Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-own"}}}
		if deleting {
			now := metav1.Now()
			ns.DeletionTimestamp, ns.Finalizers = &now, []string{"kubernetes"}
		}
		var touched []string
		note := func(op, namespace, name string) {
			if namespace == p1bTaken {
				touched = append(touched, op+" "+name)
			}
		}
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns).
			WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				note("get", key.Namespace, key.Name)
				return c.Get(ctx, key, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				lo := &client.ListOptions{}
				lo.ApplyOptions(opts)
				note("list", lo.Namespace, "*")
				return c.List(ctx, list, opts...)
			},
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				note("create", obj.GetNamespace(), obj.GetName())
				return c.Create(ctx, obj, opts...)
			},
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				note("patch", obj.GetNamespace(), obj.GetName())
				return c.Patch(ctx, obj, patch, opts...)
			},
			// Every verb (A4 of lsn-main's round-2 verdict): updates, server-side applies and deletes too.
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				note("update", obj.GetNamespace(), obj.GetName())
				return c.Update(ctx, obj, opts...)
			},
			Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				namespace, ok := revAApplyNamespace(obj)
				if !ok {
					namespace = p1bTaken
				}
				note("apply", namespace, "?")
				return c.Apply(ctx, obj, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				note("delete", obj.GetNamespace(), obj.GetName())
				return c.Delete(ctx, obj, opts...)
			},
			DeleteAllOf: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
				lo := &client.DeleteAllOfOptions{}
				lo.ApplyOptions(opts)
				note("deleteallof", lo.Namespace, "*")
				return c.DeleteAllOf(ctx, obj, opts...)
			},
		}).Build()
		called := false
		var identity platform.KeycloakChecker = p1bIdentity{t}
		if !deleting {
			identity = keycloakChecker{} // the control: its own namespace, where the pass goes on
		}
		r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Providers: allProviders, Identity: identity,
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes),
			NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				called = true
				return keycloak.NewFake(), nil
			}}
		got := sp.DeepCopy()
		_, refused, err := r.ensureNamespace(context.Background(), got)
		if !deleting {
			if refused || err != nil {
				t.Errorf("control: the pass stops in its own namespace that is not being deleted: refused %v, err %v", refused, err)
			}
			// The control must SEE the touches of a pass that goes on, so that a spec that sees nothing cannot pass.
			touched = nil
			if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}); err != nil {
				t.Fatal(err)
			}
			if len(touched) == 0 {
				t.Errorf("control: a pass in its own namespace touched nothing there: the net cannot see a touch")
			}
			continue
		}
		if !refused || err != nil {
			t.Errorf("its own namespace being deleted: the pass goes on (refused %v, err %v)", refused, err)
		}
		if c := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil ||
			c.Reason != lasuitev1alpha1.ReasonNamespaceTerminating {
			t.Errorf("no NamespaceTerminating: %+v", got.Status.Conditions)
		}
		touched = nil
		if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}); err != nil {
			t.Fatal(err)
		}
		if called || len(touched) > 0 {
			t.Errorf("a pass in its own namespace being deleted called Keycloak (%v) or touched %v", called, touched)
		}
	}
}
