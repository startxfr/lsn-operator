/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"
)

// TestNoPolicyOfTheOperatorRestrictsItsEgress checks that the manifests of the operator limit the traffic that comes to it, and none
// that it makes: the operator calls the Admin API of Keycloak, the public URL of Keycloak through the router (the probe that comes
// before the apps move to HTTPS, S4 of the review), the S3 services and the API server, from its own pod.
func TestNoPolicyOfTheOperatorRestrictsItsEgress(t *testing.T) {
	files, err := filepath.Glob("../../config/network-policy/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no policy found: %v", err)
	}
	found := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, doc := range bytes.Split(data, []byte("\n---")) {
			var p networkingv1.NetworkPolicy
			if err := yaml.Unmarshal(doc, &p); err != nil || p.Kind != "NetworkPolicy" {
				continue
			}
			found++
			for _, pt := range p.Spec.PolicyTypes {
				if pt == networkingv1.PolicyTypeEgress {
					t.Errorf("%s: %s restricts the egress of the operator, which the probe of the Route and the calls to Keycloak need", f, p.Name)
				}
			}
			if len(p.Spec.Egress) > 0 {
				t.Errorf("%s: %s has egress rules", f, p.Name)
			}
		}
	}
	if found == 0 {
		t.Error("no NetworkPolicy was read: the test checks nothing")
	}
}
