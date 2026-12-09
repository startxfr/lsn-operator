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

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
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

// TestProviderInstalledLater installs CloudNativePG after a SuitePlatform reported it
// missing: the CRD watch must clear the discovery cache and reconcile the platform again.
func TestProviderInstalledLater(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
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
	// As in cmd/main.go: one memory-cached discovery client shared by the controllers.
	providers := platform.DiscoveryProviders{
		Discovery: memory.NewMemCacheClient(discovery.NewDiscoveryClientForConfigOrDie(cfg)),
	}
	if err := (&controller.SuitePlatformReconciler{
		Client: mgr.GetClient(), Scheme: scheme, Providers: providers,
		Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes),
	}).SetupWithManager(mgr); err != nil {
		t.Fatal(err)
	}
	if err := (&controller.SuiteReconciler{Client: mgr.GetClient(), Scheme: scheme, Providers: providers}).
		SetupWithManager(mgr); err != nil {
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
	if err := c.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}

	// waitProviders waits until ProviderAvailable has a message that ok accepts.
	waitProviders := func(ok func(string) bool) {
		t.Helper()
		var last string
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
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

	waitProviders(func(m string) bool { return strings.Contains(m, "CloudNativePG is not installed") })
	crds := []*apiextensionsv1.CustomResourceDefinition{cnpgCRD("clusters", "Cluster"), cnpgCRD("databases", "Database")}
	for _, crd := range crds {
		if err := c.Create(ctx, crd); err != nil {
			t.Fatal(err)
		}
	}
	// The platform defaults still lack object storage and OpenSearch; only CloudNativePG
	// must be gone from the message.
	waitProviders(func(m string) bool { return m != "" && !strings.Contains(m, "CloudNativePG") })
}
