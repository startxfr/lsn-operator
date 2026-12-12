/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery/cached/memory"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestDiscoveryProvidersCRDs checks that the provider CRDs decide before discovery, which
// still lists the API of a CRD being deleted.
func TestDiscoveryProvidersCRDs(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	crd := func(name string, deleting bool) client.Object {
		o := &apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if deleting {
			now := metav1.Now()
			o.DeletionTimestamp = &now
			o.Finalizers = []string{"customresourcecleanup.apiextensions.k8s.io"}
		}
		return o
	}
	served := &metav1.APIResourceList{GroupVersion: "postgresql.cnpg.io/v1",
		APIResources: []metav1.APIResource{{Name: "clusters"}, {Name: "databases"}}}
	cases := []struct {
		name string
		crds []client.Object
		want string
	}{
		{"both CRDs", []client.Object{crd("clusters.postgresql.cnpg.io", false), crd("databases.postgresql.cnpg.io", false)}, ""},
		{"no CRD", nil, "postgresql: CloudNativePG is not installed (API postgresql.cnpg.io/v1 is not served)"},
		{"a CRD absent", []client.Object{crd("clusters.postgresql.cnpg.io", false)},
			"postgresql: CloudNativePG does not serve databases in postgresql.cnpg.io/v1; a newer version is needed"},
		{"a CRD being deleted", []client.Object{crd("clusters.postgresql.cnpg.io", true), crd("databases.postgresql.cnpg.io", false)},
			"postgresql: CloudNativePG is being removed (CustomResourceDefinition clusters.postgresql.cnpg.io is being deleted)"},
	}
	for _, c := range cases {
		d := fakeDiscovery()
		d.Resources = []*metav1.APIResourceList{served}
		p := DiscoveryProviders{
			Discovery: memory.NewMemCacheClient(d),
			CRDs:      fake.NewClientBuilder().WithScheme(scheme).WithObjects(c.crds...).Build(),
		}
		got, err := p.Missing(ctx, lasuitev1alpha1.ComponentPostgreSQL, "cnpg")
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
	}
}

// TestDiscoveryProvidersPending checks a provider whose CRDs exist while discovery does not
// list its API yet: it is pending, and the discovery cache is cleared for the next check.
func TestDiscoveryProvidersPending(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	crds := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{
			Name: "clusters.postgresql.cnpg.io", CreationTimestamp: now}},
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{
			Name: "databases.postgresql.cnpg.io", CreationTimestamp: now}},
	).Build()
	d := fakeDiscovery()
	// Discovery lists only clusters, as right after the CRDs were created.
	d.Resources = []*metav1.APIResourceList{{GroupVersion: "postgresql.cnpg.io/v1",
		APIResources: []metav1.APIResource{{Name: "clusters"}}}}
	cached := memory.NewMemCacheClient(d)
	p := DiscoveryProviders{Discovery: cached, CRDs: crds}

	msg, err := p.Missing(ctx, lasuitev1alpha1.ComponentPostgreSQL, "cnpg")
	var pe *PendingError
	if msg != "" || !errors.As(err, &pe) ||
		pe.Message != "postgresql: CloudNativePG is being installed (API postgresql.cnpg.io/v1 is not served yet)" {
		t.Fatalf("got %q, %v; want a PendingError", msg, err)
	}
	missing, retry, err := CheckProviders(ctx, p,
		map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component{
			lasuitev1alpha1.ComponentPostgreSQL: {Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg"},
		}, []lasuitev1alpha1.ComponentKind{lasuitev1alpha1.ComponentPostgreSQL})
	if err != nil || retry != 5*time.Second || missing[lasuitev1alpha1.ComponentPostgreSQL] != pe.Message {
		t.Fatalf("CheckProviders: got %v, %v, %v; want the pending message and 5s", missing, retry, err)
	}

	// Discovery catches up: the cache was cleared, so the next check sees it.
	d.Resources[0].APIResources = append(d.Resources[0].APIResources, metav1.APIResource{Name: "databases"})
	if msg, err := p.Missing(ctx, lasuitev1alpha1.ComponentPostgreSQL, "cnpg"); msg != "" || err != nil {
		t.Fatalf("after discovery caught up: got %q, %v; want none", msg, err)
	}
}

// TestDiscoveryProvidersPendingTooLong checks that a provider whose CRDs were created long
// ago, and whose API is still not served, says so and is checked less often.
func TestDiscoveryProvidersPendingTooLong(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	old := metav1.NewTime(time.Now().Add(-10 * time.Minute))
	crds := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{
			Name: "clusters.postgresql.cnpg.io", CreationTimestamp: old}},
		&apiextensionsv1.CustomResourceDefinition{ObjectMeta: metav1.ObjectMeta{
			Name: "databases.postgresql.cnpg.io", CreationTimestamp: old}},
	).Build()
	p := DiscoveryProviders{Discovery: memory.NewMemCacheClient(fakeDiscovery()), CRDs: crds}
	_, err := p.Missing(context.Background(), lasuitev1alpha1.ComponentPostgreSQL, "cnpg")
	var pe *PendingError
	if !errors.As(err, &pe) || pe.RetryAfter != time.Minute ||
		!strings.Contains(pe.Message, "has not served postgresql.cnpg.io/v1 in the 10 minutes since its CRDs were created") {
		t.Fatalf("got %v; want a slow PendingError that names the delay", err)
	}
}

// TestBackupNeedsThePlugin checks that a managed PostgreSQL with backup settings is missing
// its provider when the Barman Cloud plugin is not there, and only then.
func TestBackupNeedsThePlugin(t *testing.T) {
	pg := func(backup *lasuitev1alpha1.DatabaseBackup) map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component {
		return map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component{lasuitev1alpha1.ComponentPostgreSQL: {
			Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: infra.ProviderCNPG, Backup: backup}}
	}
	kinds := []lasuitev1alpha1.ComponentKind{lasuitev1alpha1.ComponentPostgreSQL}
	backup := &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b/p"}
	for _, tc := range []struct {
		name      string
		providers StaticProviders
		backup    *lasuitev1alpha1.DatabaseBackup
		want      string
	}{
		{"no backup, no plugin", StaticProviders{infra.ProviderCNPG: true}, nil, ""},
		{"backup, plugin", StaticProviders{infra.ProviderCNPG: true, infra.ProviderBarmanCloud: true}, backup, ""},
		{"backup, no plugin", StaticProviders{infra.ProviderCNPG: true}, backup,
			"backup: the Barman Cloud plugin of CloudNativePG is not installed"},
		{"no CloudNativePG says it first", StaticProviders{infra.ProviderBarmanCloud: true}, backup,
			"postgresql: CloudNativePG is not installed"},
	} {
		missing, _, err := CheckProviders(context.Background(), tc.providers, pg(tc.backup), kinds)
		if err != nil || missing[lasuitev1alpha1.ComponentPostgreSQL] != tc.want {
			t.Errorf("%s: missing = %q, %v; want %q", tc.name, missing[lasuitev1alpha1.ComponentPostgreSQL], err, tc.want)
		}
	}
}
