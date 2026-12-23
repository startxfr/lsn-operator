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
