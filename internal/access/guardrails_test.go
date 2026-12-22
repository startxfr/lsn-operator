/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package access

import (
	"strings"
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

// TestHostnameRefusal checks the hostname check of v0.11.3 (lsn-security): a lowercase DNS-1123 name with labels of at most
// 63 characters, whatever the platform allows.
func TestHostnameRefusal(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	long := strings.Repeat(label63+".", 4)[:253]
	for _, host := range []string{"docs.example.org", "xn--bcher-kva.example", "a-b.co", "0.example.org", label63 + ".example.org",
		long} {
		if !ValidHostname(host) {
			t.Errorf("%q refused", host)
		}
		if r := HostnameRefusal(host); r != nil {
			t.Errorf("%q: %+v", host, r)
		}
	}
	for _, host := range []string{"Docs.example.org", "docs.example.org.", "docs..example.org", ".docs.example.org",
		"docs.example.org/x", "docs.example.org#x", "user@docs.example.org", "docs.example.org:443", "docs.example.org?x",
		"*.example.org", " docs.example.org", "docs.example.org ", "docs.exa mple.org", "-docs.example.org", "docs-.example.org",
		"docs_x.example.org", "docs.example.org\n", label63 + "a.example.org", long + "a", "dócs.example.org",
		"a", "docs", "localhost", "10.0.0.1", "169.254.169.254", "a-b.c0", "docs.example.c", "docs.example.xn--p1ai"} {
		if ValidHostname(host) {
			t.Errorf("%q accepted", host)
		}
		r := HostnameRefusal("docs.example.org", "", host)
		if r == nil || r.Reason != lasuitev1alpha1.ReasonDomainNotAllowed {
			t.Errorf("%q: %+v", host, r)
		}
	}
	if r := HostnameRefusal("", ""); r != nil {
		t.Errorf("an empty host is the caller's: %+v", r)
	}
	r := HostnameRefusal(strings.Repeat("A", 100000))
	if r == nil || len(r.Message) > 700 {
		t.Errorf("the message quotes a bounded part of the host: %d bytes", len(r.Message))
	}
	// The message names the rule that failed, which the cut quote may hide.
	for host, rule := range map[string]string{
		strings.Repeat("a", 300) + ".org":        "more than 253 characters",
		"Docs.example.org":                       "a character other than",
		"docs..example.org":                      "an empty label",
		strings.Repeat("a", 64) + ".example.org": "more than 63 characters",
		"-docs.example.org":                      "starts or ends with -",
		"localhost":                              "a single label",
		"10.0.0.1":                               "an address is no hostname",
	} {
		if r := HostnameRefusal(host); r == nil || !strings.Contains(r.Message, rule) {
			t.Errorf("%.20s: %+v, want %q", host, r, rule)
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
	if r := DomainsRefusal(sp, strings.Repeat("x", 100000)+"\n.example.com"); r == nil || len(r.Message) > 400 ||
		strings.Contains(r.Message, "\n") {
		t.Errorf("the message quotes a bounded part of the host, on one line: %+v", r)
	}
}
