/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
)

// TestCNPGClusterRefNamespaceIsChecked checks that the operator writes in the namespace of the referenced CloudNativePG
// cluster (the role password Secret, the roles, the Database) only where it may, and says so in IdentityReady (lsn-main M1).
func TestCNPGClusterRefNamespaceIsChecked(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name       string
		namespace  string
		allowed    bool
		wantReason string
	}{
		{"a customer namespace where the operator may write", "customer-db", true, ""},
		{"a customer namespace without the RoleBinding", "customer-db", false, lasuitev1alpha1.ReasonNamespaceNotManaged},
		{"a namespace of the cluster", "kube-system", true, lasuitev1alpha1.ReasonNamespaceRefused},
	} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{}
		sp.Spec.Identity.Keycloak.Database.CNPGClusterRef = &lasuitev1alpha1.CNPGClusterReference{Name: "pg", Namespace: tc.namespace}
		writes := 0
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				writes++
				return nil
			},
			Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				writes++
				return nil
			},
		}).Build()
		r := &SuitePlatformReconciler{Client: c, Access: &access.Checker{Reader: c, OperatorNamespace: "ops", ServiceAccount: "sa",
			TTL: time.Minute, Review: func(context.Context, string) (bool, error) { return tc.allowed, nil }}}
		_, _, err := r.reconcileRefDatabase(context.Background(), sp)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		if tc.wantReason != "" && (cond == nil || cond.Reason != tc.wantReason) {
			t.Errorf("%s: condition %+v, want reason %s", tc.name, cond, tc.wantReason)
		}
		if tc.wantReason == "" && cond != nil && (cond.Reason == lasuitev1alpha1.ReasonNamespaceNotManaged ||
			cond.Reason == lasuitev1alpha1.ReasonNamespaceRefused) {
			t.Errorf("%s: refused: %+v", tc.name, cond)
		}
		if tc.wantReason != "" && writes != 0 {
			t.Errorf("%s: %d writes in a namespace that is not enrolled", tc.name, writes)
		}
	}
}
