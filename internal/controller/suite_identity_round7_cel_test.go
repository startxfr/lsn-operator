/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of R1-R6-1 (lsn-main's R1 on 04677ce8): the rule "realm is immutable once set" of spec.identity is a transition rule,
// which runs only when spec.identity is in both the old and the new object, so spec.identity.realm changed x -> y in two updates
// through an object with no spec.identity. The rule now sits on the spec too, which every Suite has.
//
// Offline, with no API server: the validator of the API server (k8s.io/apiextensions-apiserver) on the GENERATED CRD of
// config/crd/bases, never a hand copy. In the style of lsn-main's probe zz_cel_probe_test.go of round 6.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/yaml"
)

// The rule of the spec, word for word as lsn-main wrote it (C1 of round 7).
const r7SpecRealmRule = "!has(oldSelf.identity) || !has(oldSelf.identity.realm) || (has(self.identity) && " +
	"has(self.identity.realm) && self.identity.realm == oldSelf.identity.realm)"

// The budgets of the API server (k8s.io/apiserver/pkg/apis/cel PerCallLimit and RuntimeCELCostBudget), as literals: that module
// stays an indirect dependency.
const (
	r7CELPerCallLimit = 1000000
	r7CELCostBudget   = 10000000
)

// r7SuiteCRD reads the generated CRD of the Suite: its schema, and the rules of its spec.
func r7SuiteCRD(t *testing.T) (*structuralschema.Structural, []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suites.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) != 1 {
		t.Fatalf("the CRD has %d versions, the spec reads one", len(crd.Spec.Versions))
	}
	v1 := crd.Spec.Versions[0].Schema.OpenAPIV3Schema
	rules := make([]string, 0, len(v1.Properties["spec"].XValidations))
	for _, r := range v1.Properties["spec"].XValidations {
		rules = append(rules, r.Rule)
	}
	internal := &apiextensions.JSONSchemaProps{}
	if err := apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(v1, internal, nil); err != nil {
		t.Fatal(err)
	}
	ss, err := structuralschema.NewStructural(internal)
	if err != nil {
		t.Fatal(err)
	}
	return ss, rules
}

// r7Suite is a Suite with spec.identity as given (none when nil) and the domain given.
func r7Suite(domain string, identity map[string]any) map[string]any {
	spec := map[string]any{"domain": domain, "platformRef": map[string]any{"name": "p"}, "version": "2027.1.0"}
	if identity != nil {
		spec["identity"] = identity
	}
	return map[string]any{"apiVersion": "lasuite.startx.fr/v1alpha1", "kind": "Suite",
		"metadata": map[string]any{"name": "acme", "namespace": "ns-acme"}, "spec": spec}
}

// TestR7ARealmIsImmutableThroughAnAbsentIdentity holds R1-R6-1: once spec.identity.realm is set, an update can neither change it nor
// remove it, alone or with the whole of spec.identity, so two updates through an object with no spec.identity change nothing; the
// realm can still be set where it was not, and every other change goes through.
func TestR7ARealmIsImmutableThroughAnAbsentIdentity(t *testing.T) {
	ss, rules := r7SuiteCRD(t)
	if !slices.Contains(rules, r7SpecRealmRule) {
		t.Errorf("the spec of the generated CRD lacks the realm rule; its rules: %q", rules)
	}
	v := cel.NewValidator(ss, true, r7CELPerCallLimit)
	if v == nil {
		t.Fatal("no CEL validator for the schema of the Suite")
	}
	const domain = "acme.example.org"
	x := map[string]any{"mode": "private", "realm": "x"}
	for name, tc := range map[string]struct {
		old, new map[string]any
		want     []string // the paths of the refusals "realm is immutable once set", sorted; none: no error at all
	}{
		"x -> y":                           {r7Suite(domain, x), r7Suite(domain, map[string]any{"mode": "private", "realm": "y"}), []string{"root.spec", "root.spec.identity"}},
		"x -> spec.identity with no realm": {r7Suite(domain, x), r7Suite(domain, map[string]any{"mode": "private"}), []string{"root.spec", "root.spec.identity"}},
		"x -> no spec.identity":            {r7Suite(domain, x), r7Suite(domain, nil), []string{"root.spec"}},
		"no spec.identity -> y":            {r7Suite(domain, nil), r7Suite(domain, map[string]any{"mode": "private", "realm": "y"}), nil},
		"spec.identity with no realm -> y": {r7Suite(domain, map[string]any{"mode": "private"}), r7Suite(domain, map[string]any{"mode": "private", "realm": "y"}), nil},
		"x -> x":                           {r7Suite(domain, x), r7Suite(domain, map[string]any{"mode": "private", "realm": "x"}), nil},
		"no spec.identity -> none":         {r7Suite(domain, nil), r7Suite(domain, nil), nil},
		"x -> x with another mode":         {r7Suite(domain, map[string]any{"realm": "x"}), r7Suite(domain, x), nil},
		"x, another domain":                {r7Suite(domain, x), r7Suite("other.example.org", x), nil},
	} {
		t.Run(name, func(t *testing.T) {
			errs, _ := v.Validate(context.Background(), field.NewPath("root"), ss, tc.new, tc.old, r7CELCostBudget)
			var got []string
			for _, e := range errs {
				if strings.HasPrefix(e.Detail, "realm is immutable once set") {
					got = append(got, e.Field)
				}
			}
			slices.Sort(got)
			switch {
			case tc.want == nil && len(errs) != 0:
				t.Errorf("refused: %v", errs)
			case !slices.Equal(got, tc.want):
				t.Errorf("the realm rule refused at %q, want %q (all errors: %v)", got, tc.want, errs)
			}
		})
	}
}
