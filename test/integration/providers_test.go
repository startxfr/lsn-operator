/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package integration runs the controllers in a manager against envtest, for what the
// reconcile-level specs of internal/controller cannot show: watches and caches.
package integration

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/controller"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// cnpgCRD is a minimal CustomResourceDefinition of the CloudNativePG API.
func cnpgCRD(plural, kind string) *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: plural + ".postgresql.cnpg.io"},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "postgresql.cnpg.io",
			Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: plural, Kind: kind},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
				Name: "v1", Served: true, Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
					Type: "object", XPreserveUnknownFields: new(true),
				}},
			}},
		},
	}
}

// TestProviderInstalledAndRemoved installs CloudNativePG after a SuitePlatform reported it
// missing: the CRD watch must clear the discovery cache and reconcile the platform again.
// It then deletes the Cluster CRD while a Cluster holds it with a finalizer: the API server
// keeps serving the API of a terminating CRD, so the platform must report CloudNativePG
// missing from the CRD itself, at once, not from discovery.
func TestProviderInstalledAndRemoved(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
		UseExistingCluster:    noExistingCluster(),
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	adds := []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme, lasuitev1alpha1.AddToScheme, apiextensionsv1.AddToScheme,
	}
	for _, add := range adds {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		t.Fatal(err)
	}
	// As in cmd/main.go: one memory-cached discovery client shared by the controllers, and
	// the CRDs read from the manager cache.
	providers := platform.DiscoveryProviders{
		Discovery: memory.NewMemCacheClient(discovery.NewDiscoveryClientForConfigOrDie(cfg)),
		CRDs:      mgr.GetClient(),
	}
	if err := (&controller.SuitePlatformReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, Providers: providers,
		Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes),
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	if err := (&controller.SuiteReconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, Providers: providers,
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = mgr.Start(ctx) }()

	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{
		ObjectMeta: metav1.ObjectMeta{Name: "later"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{
			Namespace: "lasuite-later",
			Identity: lasuitev1alpha1.PlatformIdentity{Keycloak: lasuitev1alpha1.KeycloakSpec{
				Managed: true, Hostname: "auth.example.com", Instances: 1,
			}},
		},
	}
	// The operator does not create the namespace of a platform (ADR-0028): the cluster admin does.
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace}}); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}

	// waitProviders waits until ProviderAvailable has a message that ok accepts.
	waitProviders := func(within time.Duration, ok func(string) bool) {
		t.Helper()
		var last string
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			got := &lasuitev1alpha1.SuitePlatform{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(sp), got); err != nil {
				t.Fatal(err)
			}
			if cond := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable); cond != nil {
				if last = cond.Message; ok(last) {
					return
				}
			}
		}
		t.Fatalf("ProviderAvailable did not change as expected; last message: %q", last)
	}

	waitProviders(30*time.Second, func(m string) bool { return strings.Contains(m, "CloudNativePG is not installed") })
	crds := []*apiextensionsv1.CustomResourceDefinition{cnpgCRD("clusters", "Cluster"), cnpgCRD("databases", "Database")}
	for _, crd := range crds {
		if err := c.Create(ctx, crd); err != nil {
			t.Fatal(err)
		}
	}
	// The platform defaults still lack object storage and OpenSearch; only CloudNativePG
	// must be gone from the message.
	waitProviders(30*time.Second, func(m string) bool { return m != "" && !strings.Contains(m, "CloudNativePG") })

	// A Cluster with a finalizer keeps the CRD terminating, its API still served.
	cluster := &unstructured.Unstructured{}
	cluster.SetAPIVersion("postgresql.cnpg.io/v1")
	cluster.SetKind("Cluster")
	cluster.SetNamespace("default")
	cluster.SetName("held")
	cluster.SetFinalizers([]string{"lsn.startx.fr/test-hold"})
	if err := c.Create(ctx, cluster); err != nil {
		t.Fatal(err)
	}
	// As an uninstall: both CRDs are deleted; the held one stays terminating.
	for _, crd := range crds {
		if err := c.Delete(ctx, crd); err != nil {
			t.Fatal(err)
		}
	}
	waitProviders(10*time.Second, func(m string) bool {
		return strings.Contains(m,
			"CloudNativePG is being removed (CustomResourceDefinition clusters.postgresql.cnpg.io is being deleted)")
	})
	// Once the Cluster is released, the CRD goes away. The CRD deletion also marks the
	// Cluster for deletion, so a patch without resourceVersion avoids a conflict.
	release := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))
	if err := c.Patch(ctx, cluster, release); err != nil {
		t.Fatal(err)
	}
	waitProviders(30*time.Second, func(m string) bool { return strings.Contains(m, "CloudNativePG is not installed") })
}

// noExistingCluster is UseExistingCluster false: envtest starts its own API server even when
// USE_EXISTING_CLUSTER is set, which alone would aim these specs at the cluster of the current kube
// context (S9 of lsn-main's verdict on 9caaabfb).
func noExistingCluster() *bool {
	no := false
	return &no
}
