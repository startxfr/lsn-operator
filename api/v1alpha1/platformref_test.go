/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package v1alpha1_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"
)

// TestThePlatformOfASuiteIsTheNameOfASuitePlatform checks that the CRD takes for spec.platformRef.name exactly the names
// that Kubernetes allows a SuitePlatform (a cluster-scoped object, a DNS-1123 subdomain): nothing more, so that a newline
// or a space never reaches a reader of the field (lsn-security, onboard-namespace on 829c388), and nothing less, so that
// no existing platform name is refused.
func TestThePlatformOfASuiteIsTheNameOfASuitePlatform(t *testing.T) {
	raw, err := os.ReadFile("../../config/crd/bases/lasuite.startx.fr_suites.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	at := func(m any, keys ...string) any {
		for _, k := range keys {
			mm, ok := m.(map[string]any)
			if !ok {
				t.Fatalf("no %s in the CRD", k)
			}
			m = mm[k]
		}
		return m
	}
	versions := at(crd, "spec", "versions").([]any)
	name := at(versions[0], "schema", "openAPIV3Schema", "properties", "spec", "properties", "platformRef", "properties", "name")
	pattern, _ := at(name, "pattern").(string)
	maxLength, _ := at(name, "maxLength").(float64)
	if pattern == "" || maxLength == 0 {
		t.Fatalf("spec.platformRef.name has no pattern or no maxLength: %v", name)
	}
	re := regexp.MustCompile(pattern)
	accepts := func(s string) bool { return re.MatchString(s) && len(s) <= int(maxLength) && len(s) >= 1 }
	label63 := strings.Repeat("a", 63)
	for _, s := range []string{
		"main", "dev", "a", "0", "lasuite-platform", "main.example-1", "a.b.c", "9-z",
		label63, label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61), strings.Repeat("a", 253), strings.Repeat("a", 254),
		"", "Main", "main\nvictim2 main x", "main victim2", "main\tx", "-main", "main-", "main.", ".main", "ma..in", "ma_in",
		"main/x", "main:x", "é", strings.Repeat("a", 64),
	} {
		want := len(validation.IsDNS1123Subdomain(s)) == 0
		if got := accepts(s); got != want {
			t.Errorf("%q: the CRD accepts %v, Kubernetes allows %v", s, got, want)
		}
	}
}
