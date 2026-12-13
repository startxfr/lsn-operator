/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package access

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func TestDomainAllowed(t *testing.T) {
	for _, tc := range []struct {
		allowed []string
		domain  string
		want    bool
	}{
		{nil, "anything.example.org", true},
		{[]string{"example.com"}, "example.com", true},
		{[]string{"example.com"}, "acme.example.com", false},
		{[]string{"*.example.com"}, "acme.example.com", true},
		{[]string{"*.example.com"}, "a.b.example.com", true},
		{[]string{"*.example.com"}, "example.com", false},
		{[]string{"*.example.com"}, "badexample.com", false},
		{[]string{"*.example.com"}, "example.com.evil.org", false},
		{[]string{"example.org", "*.example.com"}, "Acme.Example.COM.", true},
		{[]string{"*."}, "x.", false},
	} {
		if got := DomainAllowed(tc.allowed, tc.domain); got != tc.want {
			t.Errorf("DomainAllowed(%v, %q) = %v, want %v", tc.allowed, tc.domain, got, tc.want)
		}
	}
}

func TestNamespaceAllowed(t *testing.T) {
	labels := map[string]string{"team": "a", "env": "prod"}
	for _, tc := range []struct {
		names    []string
		selector map[string]string
		ns       string
		want     bool
	}{
		{nil, nil, "acme", true},
		{[]string{"acme"}, nil, "acme", true},
		{[]string{"other"}, nil, "acme", false},
		{nil, map[string]string{"team": "a"}, "acme", true},
		{nil, map[string]string{"team": "a", "env": "prod"}, "acme", true},
		{nil, map[string]string{"team": "b"}, "acme", false},
		{nil, map[string]string{"team": "a", "env": "dev"}, "acme", false},
		{[]string{"other"}, map[string]string{"team": "a"}, "acme", true},
		{[]string{"acme"}, map[string]string{"team": "b"}, "acme", true},
	} {
		if got := NamespaceAllowed(tc.names, tc.selector, tc.ns, labels); got != tc.want {
			t.Errorf("NamespaceAllowed(%v, %v, %q) = %v, want %v", tc.names, tc.selector, tc.ns, got, tc.want)
		}
	}
}

func TestGuardrails(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "prod"}}
	if r := Guardrails(sp, "acme", nil, "acme.example.com"); r != nil {
		t.Errorf("an open platform refused: %+v", r)
	}
	sp.Spec.AllowedNamespaces = []string{"other"}
	if r := Guardrails(sp, "acme", nil, "acme.example.com"); r == nil || r.Reason != lasuitev1alpha1.ReasonNamespaceNotAllowed {
		t.Errorf("a namespace that is not allowed: %+v", r)
	}
	sp.Spec.AllowedNamespaces = []string{"acme"}
	sp.Spec.AllowedDomains = []string{"*.example.org"}
	if r := Guardrails(sp, "acme", nil, "acme.example.com"); r == nil || r.Reason != lasuitev1alpha1.ReasonDomainNotAllowed {
		t.Errorf("a domain that is not allowed: %+v", r)
	}
	if r := Guardrails(sp, "acme", nil, "acme.example.org"); r != nil {
		t.Errorf("an allowed namespace and domain: %+v", r)
	}
}
