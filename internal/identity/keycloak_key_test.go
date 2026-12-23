/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"strings"
	"testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// The key of an external Keycloak goes into the status of every Suite: a URL stored before the pattern refused user information
// never gives it, not even a URL that does not parse (N24 of lsn-security's R11 re-check).
func TestKeycloakKeyNeverGivesUserInformation(t *testing.T) {
	for stored, want := range map[string]string{
		"https://u:p%zz@sso.example.org":    "invalid",
		"https://u:p@sso.example.org/auth/": "https://sso.example.org/auth",
		"https://sso.example.org/":          "https://sso.example.org",
	} {
		sp := &lasuitev1alpha1.SuitePlatform{}
		sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: stored}
		got := KeycloakKey(sp)
		if got != want {
			t.Errorf("KeycloakKey of %q = %q, want %q", stored, got, want)
		}
		if strings.Contains(got, "u:p") {
			t.Errorf("KeycloakKey of %q gives the user information: %q", stored, got)
		}
	}
}

// A URL stored before its length bound gives a key that fits the record (MaxLength 2048), and still tells two URLs apart
// (lsn-main's review of 11fc4df1).
func TestKeycloakKeyFitsTheRecord(t *testing.T) {
	key := func(url string) string {
		sp := &lasuitev1alpha1.SuitePlatform{}
		sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: url}
		return KeycloakKey(sp)
	}
	a := key("https://sso.example.org/" + strings.Repeat("a", 3000))
	b := key("https://sso.example.org/" + strings.Repeat("b", 3000))
	if len(a) > maxKeycloakKey || !strings.HasPrefix(a, "sha256:") || a == b {
		t.Errorf("keys %q and %q", a, b)
	}
	exact := "https://sso.example.org/" + strings.Repeat("c", maxKeycloakKey-len("https://sso.example.org/"))
	if got := key(exact); got != exact {
		t.Errorf("a key of exactly %d bytes is kept as it is: %q", maxKeycloakKey, got)
	}
}

// The user information goes before the digest: two URLs that differ only by it give the same key (lsn-security's review of
// 11fc4df1).
func TestKeycloakKeyDropsTheUserBeforeTheDigest(t *testing.T) {
	key := func(url string) string {
		sp := &lasuitev1alpha1.SuitePlatform{}
		sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: url}
		return KeycloakKey(sp)
	}
	path := strings.Repeat("a", 3000)
	if with, without := key("https://u:p@sso.example.org/"+path), key("https://sso.example.org/"+path); with != without {
		t.Errorf("keys %q and %q", with, without)
	}
}
