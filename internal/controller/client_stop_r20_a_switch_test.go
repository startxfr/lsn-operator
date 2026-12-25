/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R11 on 3fbec79a (zz_reva20_switch_test.go), unchanged.

// Reviewer A (threat model) of the gate on 3fbec79a, the coordinator's item on identity.md:758. Evidence of the premise: the switch of
// a platform from its managed Keycloak to an external one leaves the Keycloak resource and its Route in place (owned by the platform,
// so deleted only with it), and the external URL may name the host of that Route. Test data: example.org only.

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

func TestRevA20TheManagedKeycloakStaysAfterASwitchToExternal(t *testing.T) {
	for _, rm := range []lasuitev1alpha1.RealmManagement{lasuitev1alpha1.RealmManagementNone, lasuitev1alpha1.RealmManagementManaged} {
		scheme := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
			if err := add(scheme); err != nil {
				t.Fatal(err)
			}
		}
		host := "kc.example.org"
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true, Hostname: host}
		kc := &unstructured.Unstructured{}
		kc.SetAPIVersion(identity.KeycloakAPIVersion)
		kc.SetKind("Keycloak")
		kc.SetNamespace("lasuite-dev")
		kc.SetName(identity.KeycloakName("dev"))
		route := identity.Route(sp, "")
		for _, o := range []*unstructured.Unstructured{kc, route} {
			if err := controllerutil.SetControllerReference(sp, o, scheme); err != nil {
				t.Fatal(err)
			}
		}
		// The switch: the same platform now names an external Keycloak, at the host of its own Route.
		ext := &lasuitev1alpha1.ExternalKeycloak{URL: "https://" + host, RealmManagement: rm}
		if rm == lasuitev1alpha1.RealmManagementManaged {
			ext.AdminSecretRef = &corev1.LocalObjectReference{Name: "fake-admin"} // not there: the pass waits for it
		}
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: ext}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, kc, route).Build()
		r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
		if _, _, err := r.checkIdentity(context.Background(), sp); err != nil {
			t.Fatal(err)
		}
		for _, o := range []*unstructured.Unstructured{kc, route} {
			got := &unstructured.Unstructured{}
			got.SetGroupVersionKind(o.GroupVersionKind())
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(o), got); err != nil {
				t.Errorf("%s: the %s of the managed Keycloak is gone after the switch: %v", rm, o.GetKind(), err)
				continue
			}
			h, _, _ := unstructured.NestedString(got.Object, "spec", "host")
			t.Logf("%s: after the switch to %s, the %s %s is still there (route host %q)", rm, ext.URL, got.GetKind(), got.GetName(), h)
		}
	}
}
