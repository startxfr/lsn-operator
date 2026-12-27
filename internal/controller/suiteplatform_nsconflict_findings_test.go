/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer A on the v0.11.4 package (rel0114-op-revA, reva_findings_test.go), as given unless said below.
// Changed: the build tag revafinding is dropped, so that these guard the fix in the normal run (lsn-security's note).

// Reviewer A (rel0114): harnesses of findings. Each test asserts the SAFE behaviour, so it FAILS on the pristine tree and shows
// the gap; it is behind the build tag revafinding, so that the normal run of the package is unchanged. Run with -tags revafinding.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// TestRevAFindingTerminatingTakenNamespace (F2): the namespace of another platform is being deleted. ensureNamespace checks the
// deletion before the label (suiteplatform_controller.go:275-279 before :280-287) and returns refused=false, so the pass goes on into
// the identity work in that namespace: the external case reads the adminSecretRef Secret there and calls Keycloak at the platform's
// own URL with it.
func TestRevAFindingTerminatingTakenNamespace(t *testing.T) {
	for _, tc := range revACases {
		t.Run(tc.name, func(t *testing.T) {
			rec, _ := revAPlatformPasses(t, tc.kc, revAOpts{owner: "fake-owner", terminating: true})
			if rec.any() {
				t.Errorf("a platform on the terminating namespace of another one did something there: %s", rec)
			}
		})
	}
}

// TestRevAFindingStaleLabelRead (F3): the first read of the namespace comes from a cache that has not seen the label of the other
// platform yet. ensureNamespace patches its own label with a merge patch that has no optimistic lock
// (suiteplatform_controller.go:289-296), which overwrites the label of the other platform, and the pass goes on into the identity work
// in its namespace.
func TestRevAFindingStaleLabelRead(t *testing.T) {
	for _, tc := range revACases {
		t.Run(tc.name, func(t *testing.T) {
			rec, _ := revAPlatformPasses(t, tc.kc, revAOpts{owner: "fake-owner", staleFirstRead: true})
			if len(rec.touched) > 0 || len(rec.keycloak)+len(rec.logins) > 0 || rec.label != "fake-owner" {
				t.Errorf("a stale read of the namespace of another platform took it: %s", rec)
			}
		})
	}
}

// TestRevAFindingSuiteOfAConflictingPlatform (F1): the SuitePlatform fake-taker is in NamespaceConflict (its namespace is labelled for
// fake-owner, and its status says so, as v0.11.4 writes it). A Suite of fake-taker, in a namespace that the cluster admin enrolled for
// fake-taker, still runs its infrastructure step: followPlatform only sets the conditions (suite_controller.go:461-466), and the steps
// run for any platform that is not being deleted (suite_controller.go:157-190). The PostgreSQL that fake-taker names as a platform
// default takes its credentials Secret from the platform namespace (infra.ExternalNamespace, suite_infra.go:291), which is the
// namespace of fake-owner: the Suite reads the Secret of fake-owner, logs in with it at the host that fake-taker names, and copies the
// user and password into a connection Secret of the tenant namespace.
func TestRevAFindingSuiteOfAConflictingPlatform(t *testing.T) {
	const tenant = "fake-tenant"
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme, networkingv1.AddToScheme,
		appsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	taker := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u-taker"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: revATaken, Components: []lasuitev1alpha1.Component{{
			Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false, External: &lasuitev1alpha1.ExternalComponent{
				Endpoint: "pg.fake-taker.example.org:5432", CredentialsSecretRef: corev1.LocalObjectReference{Name: "fake-owner-db"}}}}},
		Status: lasuitev1alpha1.SuitePlatformStatus{DetectedPlatform: lasuitev1alpha1.PlatformOpenShift}}
	// The fake client cannot server-side apply a typed NetworkPolicy ("expected objects with types from the same schema"): the
	// policies are off here so that the pass reaches the infrastructure step, as it does on a real API server with them on.
	off := false
	taker.Spec.Network.Policies.Enabled = &off
	setState(&taker.Status.Conditions, 0, stateDegraded, lasuitev1alpha1.ReasonNamespaceConflict,
		"namespace "+revATaken+" belongs to SuitePlatform fake-owner")
	owner := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-owner", UID: "u-owner"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: revATaken}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: tenant, UID: "u-suite"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "fake-taker"}, Version: testVersion,
			Domain: "fake-tenant.example.org", Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	objs := []client.Object{taker, owner, suite,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: revATaken, Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tenant, Labels: map[string]string{access.LabelTenantOf: "fake-taker"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: revATaken, Name: "fake-owner-db"},
			Data: map[string][]byte{"username": []byte("fake-owner-dbadmin"), "password": []byte("fake-owner-db-pw")}},
	}
	var touched, logins []string
	funcs := interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Namespace == revATaken {
				touched = append(touched, fmt.Sprintf("get %T %s", obj, key))
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&lasuitev1alpha1.Suite{}, &lasuitev1alpha1.SuitePlatform{}).WithInterceptorFuncs(funcs).Build()
	r := &SuiteReconciler{Client: cl, APIReader: cl, Scheme: scheme, Providers: allProviders, Access: access.Permissive(cl),
		PostgreSQLLogin: func(_ context.Context, target infra.PostgreSQLTarget) error {
			logins = append(logins, fmt.Sprintf("%s:%d as %s", target.Host, target.Port, target.User))
			return nil
		},
		ValkeyPing:     func(context.Context, infra.ValkeyTarget) error { return nil },
		S3Inspect:      s3Allowing,
		OpenSearchPing: func(context.Context, string, string, string) error { return nil },
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return keycloak.NewFake(), nil
		},
	}
	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(suite)})
	t.Logf("the pass returned %v", err)
	secrets := &corev1.SecretList{}
	if err := cl.List(context.Background(), secrets, client.InNamespace(tenant)); err != nil {
		t.Fatal(err)
	}
	var copied []string
	for _, s := range secrets.Items {
		for k, v := range s.Data {
			if strings.Contains(string(v), "fake-owner-db-pw") {
				copied = append(copied, s.Name+"/"+k)
			}
		}
	}
	got := &lasuitev1alpha1.Suite{}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(suite), got); err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Status.Conditions {
		t.Logf("Suite condition %s=%s %s", c.Type, c.Status, c.Reason)
	}
	if len(touched)+len(logins)+len(copied) > 0 {
		t.Errorf("a Suite of a platform in NamespaceConflict used the namespace of another platform: read %v; logins %v; "+
			"the password of the other platform copied into the tenant namespace as %v", touched, logins, copied)
	}
}

// TestRevAFindingStaleIdentityReadyAfterTheUpgrade (F4): a platform that was in conflict under v0.11.3 ran the identity work and
// may have IdentityReady True in its status. The pass of v0.11.4 ends at the conflict without removing it
// (suiteplatform_controller.go:281-287 sets only Available, Progressing and Degraded), so its Suites still see a ready Keycloak
// (suite_identity.go:168) and go on to realmAdmin, which reads the client Secret of the platform in the taken namespace
// (suite_identity.go:114).
func TestRevAFindingStaleIdentityReadyAfterTheUpgrade(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u-taker",
		Finalizers: []string{lasuitev1alpha1.Finalizer}},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: revATaken, Identity: lasuitev1alpha1.PlatformIdentity{
			Keycloak: revACases[2].kc}}}
	sp.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityReady, Status: metav1.ConditionTrue,
		Reason: lasuitev1alpha1.ReasonReconciled, Message: "left by v0.11.3", LastTransitionTime: metav1.Now()}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: revATaken,
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes)}
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(context.Background(), client.ObjectKey{Name: sp.Name}, got); err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Status.Conditions {
		t.Logf("%s=%s %s", c.Type, c.Status, c.Reason)
		if c.Type == lasuitev1alpha1.ConditionIdentityReady && c.Status == metav1.ConditionTrue {
			t.Errorf("IdentityReady True stays on a platform in NamespaceConflict: its Suites go on with the identity work")
		}
	}
}
