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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/identity"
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
		// The namespace of the cluster exists, with no platform label, as a customer's does (P1b reads it live).
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tc.namespace}}).WithInterceptorFuncs(interceptor.Funcs{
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

// TestCNPGClusterRefIsNotInANamespaceOfTeams checks that the Keycloak database Secret never lands where the admins of a team
// read Secrets (lsn-security): the namespace of the referenced cluster is refused when it is enrolled for a platform, or when
// a Suite lives there.
func TestCNPGClusterRefIsNotInANamespaceOfTeams(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		labels  map[string]string
		suites  []client.Object
		refused bool
	}{
		{"a customer namespace of its own", nil, nil, false},
		{"enrolled for a platform", map[string]string{access.LabelTenantOf: "main"}, nil, true},
		{"a Suite lives there", nil, []client.Object{&lasuitev1alpha1.Suite{
			ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "customer-db"}}}, true},
		{"an app without a Suite lives there", nil, []client.Object{&lasuitev1alpha1.Docs{
			ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "customer-db"}}}, true},
		{"a file scanner lives there", nil, []client.Object{&lasuitev1alpha1.FileScanner{
			ObjectMeta: metav1.ObjectMeta{Name: "scanner", Namespace: "customer-db"}}}, true},
	} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{
			CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "pg", Namespace: "customer-db"}}
		objs := append([]client.Object{sp, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "customer-db", Labels: tc.labels}}},
			tc.suites...)
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
		r := &SuitePlatformReconciler{Client: c, Access: &access.Checker{Reader: c, OperatorNamespace: "ops", ServiceAccount: "sa",
			TTL: time.Minute, Review: func(context.Context, string) (bool, error) { return true, nil }}}
		_, _, err := r.reconcileRefDatabase(context.Background(), sp)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		got := cond != nil && cond.Reason == lasuitev1alpha1.ReasonNamespaceRefused
		if got != tc.refused {
			t.Errorf("%s: condition %+v, refused %v, want %v", tc.name, cond, got, tc.refused)
		}
	}
}

// TestTheRolePasswordSecretLeavesANamespaceOfTeams checks what happens to the Keycloak role password Secret that an earlier
// pass wrote in a namespace that turns out to be a team's: it is deleted when the operator may write there, and an event
// names it when it may not (lsn-main).
func TestTheRolePasswordSecretLeavesANamespaceOfTeams(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name      string
		allowed   bool
		wantGone  bool
		wantEvent bool
	}{
		{"the operator may write there: deleted", true, true, false},
		{"the operator may not: an event names it", false, false, true},
	} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{
			CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "pg", Namespace: "customer-db"}}
		secret := identity.RefPasswordSecret(sp, "x")
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "customer-db", Labels: map[string]string{access.LabelTenantOf: "main"}}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns, secret).Build()
		recorder := events.NewFakeRecorder(10)
		r := &SuitePlatformReconciler{Client: c, Recorder: recorder, Access: &access.Checker{Reader: c, OperatorNamespace: "ops",
			ServiceAccount: "sa", TTL: time.Minute,
			Review: func(context.Context, string) (bool, error) { return tc.allowed, nil }}}
		if _, _, err := r.reconcileRefDatabase(context.Background(), sp); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		err := c.Get(context.Background(), client.ObjectKeyFromObject(secret), &corev1.Secret{})
		if gone := apierrors.IsNotFound(err); gone != tc.wantGone {
			t.Errorf("%s: Secret gone = %v, want %v", tc.name, gone, tc.wantGone)
		}
		if got := len(recorder.Events) > 0; got != tc.wantEvent {
			t.Errorf("%s: event = %v, want %v", tc.name, got, tc.wantEvent)
		}
	}
}

// TestAPrivateNamespaceThatLostItsRoleBindingExposesNothing checks that a CloudNativePG namespace that is the customer's own, and
// only lost the RoleBinding of the tenant role, does not get the event that tells an admin to remove the role password
// Secret: removing it would break the managed role of CloudNativePG (lsn-main A1).
func TestAPrivateNamespaceThatLostItsRoleBindingExposesNothing(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
	sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{
		CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "pg", Namespace: "customer-db"}}
	secret := identity.RefPasswordSecret(sp, "x")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, secret,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "customer-db"}}).Build()
	recorder := events.NewFakeRecorder(10)
	r := &SuitePlatformReconciler{Client: c, Recorder: recorder, Access: &access.Checker{Reader: c, OperatorNamespace: "ops",
		ServiceAccount: "sa", TTL: time.Minute, Review: func(context.Context, string) (bool, error) { return false, nil }}}
	if _, _, err := r.reconcileRefDatabase(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if len(recorder.Events) != 0 {
		t.Errorf("an event told an admin to remove the Secret of a private namespace: %v", <-recorder.Events)
	}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(secret), &corev1.Secret{}); err != nil {
		t.Errorf("the Secret was touched: %v", err)
	}
}
