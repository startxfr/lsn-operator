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

// TestANamespaceOfAnotherPlatformEndsThePass (P1 of lsn-security, pre-existing since v0.2): a SuitePlatform whose namespace is
// labelled for another SuitePlatform gets NamespaceConflict, and its pass ends there: no Keycloak is called, and no object of the
// taken namespace is read or written (its Secrets above all, the adminSecretRef of an external Keycloak included), on a managed and
// on an external Keycloak; its delete touches nothing there either.
func TestANamespaceOfAnotherPlatformEndsThePass(t *testing.T) {
	const taken = "lasuite-fake-taken"
	for name, external := range map[string]bool{"managed": false, "external": true} {
		t.Run(name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
				if err := add(scheme); err != nil {
					t.Fatal(err)
				}
			}
			sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u"},
				Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: taken}}
			if external {
				sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: "https://kc.example.org",
					RealmManagement: lasuitev1alpha1.RealmManagementManaged,
					AdminSecretRef:  &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
			}
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: taken,
				Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}}}
			admin := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: taken, Name: "fake-admin-ref"},
				Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}
			// Any object of the taken namespace that the pass touches (the namespace object itself is the conflict check).
			touched := func(obj client.Object) {
				if obj.GetNamespace() == taken {
					t.Errorf("the pass touched %T %s/%s in the namespace of another platform", obj, obj.GetNamespace(), obj.GetName())
				}
			}
			funcs := interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if key.Namespace == taken {
						t.Errorf("the pass read %T %s in the namespace of another platform", obj, key)
					}
					return c.Get(ctx, key, obj, opts...)
				},
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					lo := &client.ListOptions{}
					lo.ApplyOptions(opts)
					if lo.Namespace == taken {
						t.Errorf("the pass listed %T in the namespace of another platform", list)
					}
					return c.List(ctx, list, opts...)
				},
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					touched(obj)
					return c.Create(ctx, obj, opts...)
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					touched(obj)
					return c.Update(ctx, obj, opts...)
				},
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					touched(obj)
					return c.Patch(ctx, obj, patch, opts...)
				},
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					touched(obj)
					return c.Delete(ctx, obj, opts...)
				},
			}
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns, admin).
				WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).WithInterceptorFuncs(funcs).Build()
			r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme,
				Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				t.Error("the pass called Keycloak for a namespace of another platform")
				return keycloak.NewFake(), nil
			}
			req := reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}
			if _, err := r.Reconcile(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			got := &lasuitev1alpha1.SuitePlatform{}
			if err := cl.Get(context.Background(), req.NamespacedName, got); err != nil {
				t.Fatal(err)
			}
			if c := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil ||
				c.Status != metav1.ConditionTrue || c.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
				t.Errorf("no NamespaceConflict: %+v", got.Status.Conditions)
			}
			if meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady) != nil {
				t.Errorf("the pass wrote IdentityReady for a namespace of another platform: %+v", got.Status.Conditions)
			}
			// Its delete touches nothing in the taken namespace either.
			if err := cl.Delete(context.Background(), got); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Reconcile(context.Background(), req); err != nil {
				t.Fatal(err)
			}
		})
	}
}
