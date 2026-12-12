/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func fakeDiscovery(groupVersions ...string) *fakediscovery.FakeDiscovery {
	d := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	for _, gv := range groupVersions {
		d.Resources = append(d.Resources, &metav1.APIResourceList{GroupVersion: gv})
	}
	return d
}

func TestDiscoveryDetector(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		groupVersions []string
		want          lasuitev1alpha1.PlatformType
	}{
		"openshift":  {[]string{"v1", RouteGroupVersion}, lasuitev1alpha1.PlatformOpenShift},
		"kubernetes": {[]string{"v1", "apps/v1"}, lasuitev1alpha1.PlatformKubernetes},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := DiscoveryDetector{Discovery: fakeDiscovery(c.groupVersions...)}.Detect(ctx)
			if err != nil {
				t.Fatalf("Detect: %v", err)
			}
			if got != c.want {
				t.Fatalf("Detect = %q, want %q", got, c.want)
			}
		})
	}
}

func TestDiscoveryDetectorError(t *testing.T) {
	d := fakeDiscovery()
	d.PrependReactor("get", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	if _, err := (DiscoveryDetector{Discovery: d}).Detect(context.Background()); err == nil {
		t.Fatal("Detect succeeded, want the discovery error")
	}
}

func TestResolve(t *testing.T) {
	ctx := context.Background()
	detector := Static(lasuitev1alpha1.PlatformOpenShift)
	for spec, want := range map[lasuitev1alpha1.PlatformType]lasuitev1alpha1.PlatformType{
		"":                                 lasuitev1alpha1.PlatformOpenShift,
		lasuitev1alpha1.PlatformAuto:       lasuitev1alpha1.PlatformOpenShift,
		lasuitev1alpha1.PlatformKubernetes: lasuitev1alpha1.PlatformKubernetes,
		lasuitev1alpha1.PlatformOpenShift:  lasuitev1alpha1.PlatformOpenShift,
	} {
		got, err := Resolve(ctx, detector, spec)
		if err != nil || got != want {
			t.Fatalf("Resolve(%q) = %q, %v; want %q", spec, got, err, want)
		}
	}
}

func TestDiscoveryProviders(t *testing.T) {
	ctx := context.Background()
	cnpg := &metav1.APIResourceList{GroupVersion: "postgresql.cnpg.io/v1",
		APIResources: []metav1.APIResource{{Name: "clusters"}, {Name: "databases"}}}
	oldCNPG := &metav1.APIResourceList{GroupVersion: "postgresql.cnpg.io/v1",
		APIResources: []metav1.APIResource{{Name: "clusters"}}}
	cases := []struct {
		name      string
		resources []*metav1.APIResourceList
		kind      lasuitev1alpha1.ComponentKind
		provider  string
		want      string
	}{
		{"cnpg served", []*metav1.APIResourceList{cnpg}, lasuitev1alpha1.ComponentPostgreSQL, "cnpg", ""},
		{"cnpg absent", nil, lasuitev1alpha1.ComponentPostgreSQL, "cnpg",
			"postgresql: CloudNativePG is not installed (API postgresql.cnpg.io/v1 is not served)"},
		{"cnpg too old", []*metav1.APIResourceList{oldCNPG}, lasuitev1alpha1.ComponentPostgreSQL, "cnpg",
			"postgresql: CloudNativePG does not serve databases in postgresql.cnpg.io/v1; a newer version is needed"},
		{"builtin valkey", nil, lasuitev1alpha1.ComponentValkey, "builtin", ""},
		{"obc", nil, lasuitev1alpha1.ComponentObjectStorage, "obc",
			"objectStorage: managed object storage (ObjectBucketClaim) is not implemented yet; set managed: false with external S3 settings"},
		{"wrong provider", nil, lasuitev1alpha1.ComponentPostgreSQL, "builtin",
			`postgresql: provider "builtin" cannot manage this kind; use "cnpg"`},
	}
	for _, c := range cases {
		d := fakeDiscovery()
		d.Resources = c.resources
		// The operator uses a memory cache over discovery, which has errors of its own.
		for _, disc := range []discovery.DiscoveryInterface{d, memory.NewMemCacheClient(d)} {
			got, err := DiscoveryProviders{Discovery: disc}.Missing(ctx, c.kind, c.provider)
			if err != nil || got != c.want {
				t.Errorf("%s (%T): got %q, %v; want %q", c.name, disc, got, err, c.want)
			}
		}
	}
}

func TestCRDNames(t *testing.T) {
	want := []string{"certificates.cert-manager.io", "clusterissuers.cert-manager.io", "clusters.postgresql.cnpg.io",
		"databases.postgresql.cnpg.io", "issuers.cert-manager.io", "keycloaks.k8s.keycloak.org",
		"objectstores.barmancloud.cnpg.io", "opensearchclusters.opensearch.org", "opensearchroles.opensearch.org",
		"opensearchuserrolebindings.opensearch.org", "opensearchusers.opensearch.org"}
	if got := CRDNames(); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
