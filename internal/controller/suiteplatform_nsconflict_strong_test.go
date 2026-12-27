/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer A on the v0.11.4 package (rel0114-op-revA, reva_nsconflict_strong_test.go), as given unless said below.

import (
	"context"
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// Reviewer A (rel0114): a stronger form of TestANamespaceOfAnotherPlatformEndsThePass. Every case runs a real identity path
// (a managed Keycloak with its provider present, on a managed and on an external database, and an external Keycloak that manages
// realms), with non-nil Providers and stubs for every call that leaves the process, in a fixed order, and records every read,
// list, write (server-side apply included) and outside call that names the taken namespace. A control case runs the same platform
// on a namespace that it owns and must see such calls, so that a recorder that sees nothing is not taken as a proof.

const revATaken = "lasuite-fake-taken"

// revAIdentity records the namespaces that the check of the Keycloak operator is asked about.
type revAIdentity struct{ asked *[]string }

func (k revAIdentity) KeycloakMissing(_ context.Context, namespace string) (string, time.Duration, error) {
	*k.asked = append(*k.asked, namespace)
	return "", 0, nil
}

// revARecord is what one platform pass did in the taken namespace, and outside the process.
type revARecord struct {
	touched  []string // reads, lists and writes of objects of the taken namespace
	nsWrites []string // writes to the Namespace object of the taken namespace
	identity []string // namespaces that the Keycloak operator check was asked about
	keycloak []string // Admin API clients made: URL and user
	logins   []string // PostgreSQL logins: host and user
	s3       int
	probes   int
	errs     []error
	label    string // the platform label of the taken namespace after the passes
}

func (rec *revARecord) any() bool {
	return len(rec.touched)+len(rec.nsWrites)+len(rec.identity)+len(rec.keycloak)+len(rec.logins)+rec.s3+rec.probes > 0
}

func (rec *revARecord) String() string {
	return fmt.Sprintf("touched=%v namespace-writes=%v identity=%v keycloak=%v logins=%v s3=%d probes=%d errors=%v label=%q",
		rec.touched, rec.nsWrites, rec.identity, rec.keycloak, rec.logins, rec.s3, rec.probes, rec.errs, rec.label)
}

// revAApplyNamespace is the namespace of a server-side apply configuration, typed or unstructured; ok is false when it cannot
// be told (then the apply counts as touching the taken namespace: fail closed).
func revAApplyNamespace(obj runtime.ApplyConfiguration) (string, bool) {
	switch o := obj.(type) {
	case interface{ GetNamespace() string }:
		return o.GetNamespace(), true
	case interface{ GetNamespace() *string }:
		if p := o.GetNamespace(); p != nil {
			return *p, true
		}
		return "", true
	}
	return "", false
}

// revAOpts shapes the taken namespace: the platform that its label names, whether it is being deleted, and whether the first read
// of it is a cache that has not seen its label yet (with an older resourceVersion).
type revAOpts struct {
	owner          string
	terminating    bool
	staleFirstRead bool
}

// revAPlatformPasses runs two reconciles of the SuitePlatform fake-taker, whose namespace is shaped by o, and then the pass of its
// delete, and records what they did in the taken namespace.
func revAPlatformPasses(t *testing.T, kc lasuitev1alpha1.KeycloakSpec, o revAOpts) (*revARecord, *lasuitev1alpha1.SuitePlatform) {
	t.Helper()
	owner := o.owner
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	rec := &revARecord{}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u-taker"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: revATaken, Identity: lasuitev1alpha1.PlatformIdentity{Keycloak: kc}}}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: revATaken,
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: owner}}}
	if o.terminating {
		now := metav1.Now()
		ns.DeletionTimestamp, ns.Finalizers = &now, []string{"fake.example.org/hold"}
	}
	staleReads := 0
	objs := []client.Object{sp, ns,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: revATaken, Name: "fake-owner-admin"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake-admin-pw")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: revATaken, Name: "fake-owner-db"},
			Data: map[string][]byte{"username": []byte("fake-db"), "password": []byte("fake-db-pw")}},
	}
	if owner != sp.Name {
		objs = append(objs, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: owner, UID: "u-owner"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: revATaken}})
	}
	in := func(what string, namespace, name string, obj any) {
		if namespace == revATaken {
			rec.touched = append(rec.touched, fmt.Sprintf("%s %T %s/%s", what, obj, namespace, name))
		}
	}
	write := func(what string, obj client.Object) {
		in(what, obj.GetNamespace(), obj.GetName(), obj)
		if _, isNS := obj.(*corev1.Namespace); isNS && obj.GetName() == revATaken {
			rec.nsWrites = append(rec.nsWrites, what)
		}
	}
	funcs := interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			in("get", key.Namespace, key.Name, obj)
			if err := c.Get(ctx, key, obj, opts...); err != nil {
				return err
			}
			if n, isNS := obj.(*corev1.Namespace); isNS && key.Name == revATaken && o.staleFirstRead && staleReads == 0 {
				staleReads++
				delete(n.Labels, lasuitev1alpha1.LabelPlatform)
				n.ResourceVersion = "1"
			}
			return nil
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			lo := &client.ListOptions{}
			lo.ApplyOptions(opts)
			in("list", lo.Namespace, "*", list)
			return c.List(ctx, list, opts...)
		},
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			write("create", obj)
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			write("update", obj)
			return c.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			write("patch", obj)
			return c.Patch(ctx, obj, patch, opts...)
		},
		Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			namespace, ok := revAApplyNamespace(obj)
			if !ok {
				namespace = revATaken
			}
			in("apply", namespace, "?", obj)
			return c.Apply(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			write("delete", obj)
			return c.Delete(ctx, obj, opts...)
		},
		DeleteAllOf: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteAllOfOption) error {
			lo := &client.DeleteAllOfOptions{}
			lo.ApplyOptions(opts)
			in("deleteallof", lo.Namespace, "*", obj)
			return c.DeleteAllOf(ctx, obj, opts...)
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).WithInterceptorFuncs(funcs).Build()
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme,
		Detector:  platform.Static(lasuitev1alpha1.PlatformKubernetes),
		Providers: platform.StaticProviders{"cnpg": true, "opensearch-operator": true},
		Identity:  revAIdentity{asked: &rec.identity},
		NewKeycloakAdmin: func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			rec.keycloak = append(rec.keycloak, fmt.Sprintf("%s as %+v", cfg.URL, creds))
			return keycloak.NewFake(), nil
		},
		PostgreSQLLogin: func(_ context.Context, target infra.PostgreSQLTarget) error {
			rec.logins = append(rec.logins, target.Host+" as "+target.User)
			return nil
		},
		S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			rec.s3++
			return infra.S3Bucket{Exists: true}, nil
		},
		RouteProbe: func(context.Context, string, string, []byte) error {
			rec.probes++
			return nil
		},
	}
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}
	for range 2 { // the first pass and the one after it
		if _, err := r.Reconcile(ctx, req); err != nil {
			rec.errs = append(rec.errs, err)
		}
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	after := &corev1.Namespace{}
	if err := cl.Get(ctx, client.ObjectKey{Name: revATaken}, after); err != nil {
		t.Fatal(err)
	}
	rec.label = after.Labels[lasuitev1alpha1.LabelPlatform]
	// The pass of its delete.
	if err := cl.Delete(ctx, got.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		rec.errs = append(rec.errs, err)
	}
	return rec, got
}

var revACases = []struct {
	name string
	kc   lasuitev1alpha1.KeycloakSpec
}{
	{"managed Keycloak, managed database", lasuitev1alpha1.KeycloakSpec{Managed: true}},
	{"managed Keycloak, external database", lasuitev1alpha1.KeycloakSpec{Managed: true,
		Database: &lasuitev1alpha1.KeycloakDatabase{Managed: false, External: &lasuitev1alpha1.ExternalPostgreSQL{
			Host: "pg.fake-taker.example.org", Database: "keycloak",
			CredentialsSecretRef: corev1.LocalObjectReference{Name: "fake-owner-db"}}}}},
	{"external Keycloak, realms managed", lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
		URL: "https://kc.fake-taker.example.org", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
		AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-owner-admin"}}}},
}

// TestRevAConflictEndsEveryIdentityPass: on NamespaceConflict, no case reads, lists or writes anything in the taken namespace,
// writes no label on it, asks nothing about it, and calls no Keycloak, database, S3 service or route; the status says
// NamespaceConflict and no IdentityReady; the passes return no error.
func TestRevAConflictEndsEveryIdentityPass(t *testing.T) {
	for _, tc := range revACases {
		t.Run(tc.name, func(t *testing.T) {
			rec, got := revAPlatformPasses(t, tc.kc, revAOpts{owner: "fake-owner"})
			if rec.any() || len(rec.errs) > 0 || rec.label != "fake-owner" {
				t.Errorf("the passes of a platform on the namespace of another one did something: %s", rec)
			}
			if c := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil ||
				c.Status != metav1.ConditionTrue || c.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
				t.Errorf("no NamespaceConflict: %+v", got.Status.Conditions)
			}
			if c := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); c != nil {
				t.Errorf("the pass wrote IdentityReady for the namespace of another platform: %+v", c)
			}
		})
	}
}

// TestRevAControlOwnNamespaceIsTouched is the control: the same platforms on a namespace labelled for themselves do read or call
// in it, so the recorders of the test above see what a pass does.
func TestRevAControlOwnNamespaceIsTouched(t *testing.T) {
	for _, tc := range revACases {
		t.Run(tc.name, func(t *testing.T) {
			rec, _ := revAPlatformPasses(t, tc.kc, revAOpts{owner: "fake-taker"})
			if len(rec.touched) == 0 || len(rec.identity)+len(rec.keycloak)+len(rec.logins) == 0 && tc.kc.External != nil {
				t.Errorf("the control saw nothing: %s", rec)
			}
			t.Logf("control: %s", rec)
		})
	}
}
