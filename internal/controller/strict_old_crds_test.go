/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// strippedCRD is a CRD of config/crd/bases without some status fields, as the CRDs of v0.11 are.
func strippedCRD(t *testing.T, file string, drop ...string) *apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", file))
	if err != nil {
		t.Fatal(err)
	}
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := yaml.Unmarshal(b, crd); err != nil {
		t.Fatal(err)
	}
	for i := range crd.Spec.Versions {
		st := crd.Spec.Versions[i].Schema.OpenAPIV3Schema.Properties["status"]
		for _, d := range drop {
			delete(st.Properties, d)
		}
		crd.Spec.Versions[i].Schema.OpenAPIV3Schema.Properties["status"] = st
	}
	return crd
}

// TestStrictWritesOnOldCRDs holds F3 of lsn-security's review of d8d13f21: on CRDs that lack the fields of v0.12 (the CRDs of
// v0.11), every write that holds the Suite is refused (an update answers 400, a merge patch 422), and the error says that the CRDs
// are too old with the names of the unknown fields only: never the object that the API server puts in its message.
func TestStrictWritesOnOldCRDs(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("no envtest assets")
	}
	ctx := context.Background()
	env := &envtest.Environment{CRDs: []*apiextensionsv1.CustomResourceDefinition{
		strippedCRD(t, "lasuite.startx.fr_suites.yaml", "managedIdentity"),
		strippedCRD(t, "lasuite.startx.fr_suiteplatforms.yaml", "identityResiduals", "identityResidualsDropped"),
	}, UseExistingCluster: noExistingCluster()}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = env.Stop() }()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	cl, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := kindsSuite()
	s.Namespace, s.UID, s.Status = "default", "", lasuitev1alpha1.SuiteStatus{}
	s.Annotations = map[string]string{"example.org/marker": "a-value-of-the-object"}
	sp := newSuitePlatform("p")
	if err := cl.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := cl.Create(ctx, sp); err != nil {
		t.Fatal(err)
	}
	live := &lasuitev1alpha1.Suite{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), live); err != nil {
		t.Fatal(err)
	}
	p := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), p); err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: cl, APIReader: cl}
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: "k", Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	up := live.DeepCopy()
	up.Status.ManagedIdentity = rec.DeepCopy()
	for what, err := range map[string]error{
		"persistRecordLive": r.persistRecordLive(ctx, live.DeepCopy(), rec),
		"persistRecord":     r.persistRecord(ctx, live.DeepCopy(), rec, "a", true),
		"recordResiduals":   r.recordResiduals(ctx, live.DeepCopy(), p.DeepCopy(), []residual{{"a", residualForbidden}}),
		"a strict update":   crdsTooOld(cl.Status().Update(ctx, up.DeepCopy(), strictFields), "the status of Suite x"),
	} {
		switch {
		case !errors.Is(err, ErrCRDsTooOld):
			t.Errorf("%s: %v, want the CRDs too old", what, err)
		case len(err.Error()) > 1024 || strings.Contains(err.Error(), "a-value-of-the-object") ||
			strings.Contains(err.Error(), "managedFields") || strings.Contains(err.Error(), "example.org") ||
			strings.Contains(err.Error(), "example.com"):
			t.Errorf("%s: the error carries the object: %q", what, err)
		case !strings.Contains(err.Error(), "unknown fields"):
			t.Errorf("%s: no field named: %q", what, err)
		}
	}
}
