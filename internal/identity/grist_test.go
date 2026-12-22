/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestAGristSignsUsersIn (L6, the Suite half of the identity precondition of --enable-grist): a Suite that enables Grist signs users in, so it gets its realm and its client from the operator
// when the platform manages the realms; a Suite that disables it, or that gives its own clients, or an external provider, does not.
func TestAGristSignsUsersIn(t *testing.T) {
	managed := &lasuitev1alpha1.SuitePlatform{}
	managed.Spec.Identity.Keycloak.Managed = true
	suite := func(edit func(*lasuitev1alpha1.Suite)) *lasuitev1alpha1.Suite {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
		if edit != nil {
			edit(s)
		}
		return s
	}
	for name, tc := range map[string]struct {
		suite          *lasuitev1alpha1.Suite
		signsIn, owned bool
	}{
		"Grist alone":                  {suite(nil), true, true},
		"Grist disabled":               {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Grist.Enabled = false }), false, false},
		"no Grist":                     {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Grist = nil }), false, false},
		"Grist and clients of its own": {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{} }), true, false},
		"Grist and an external provider": {suite(func(s *lasuitev1alpha1.Suite) {
			s.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{}
		}), true, false},
	} {
		if got := SignsIn(tc.suite); got != tc.signsIn {
			t.Errorf("%s: SignsIn = %v, want %v", name, got, tc.signsIn)
		}
		if got := UsesManagedIdentity(tc.suite, managed); got != tc.owned {
			t.Errorf("%s: UsesManagedIdentity = %v, want %v", name, got, tc.owned)
		}
	}
}

// TestTheClientOfGrist: Grist logs in through /oauth2/callback and has no back-channel logout, so the client has no back-channel URL (Keycloak would call a URL that does not exist) and is tagged
// with its owner; it never uses the callback of the Django apps.
func TestTheClientOfGrist(t *testing.T) {
	c := GristClient("grist.acme.example.com", "ns/suite")
	if c.ClientID != "grist" || !c.StandardFlowEnabled || !c.Enabled {
		t.Errorf("client %+v", c)
	}
	if len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "https://grist.acme.example.com/oauth2/callback" {
		t.Errorf("redirect URIs %v", c.RedirectURIs)
	}
	if len(c.WebOrigins) != 1 || c.WebOrigins[0] != "https://grist.acme.example.com" {
		t.Errorf("web origins %v", c.WebOrigins)
	}
	// Declared, and empty: a back-channel URL that is added in the console is drift, and the next pass clears it.
	for _, key := range []string{BackchannelLogoutURL, BackchannelLogoutSessionRequired} {
		if v, ok := c.Attributes[key]; !ok || v != "" {
			t.Errorf("the attribute %s is %q (declared: %v), want it declared and empty: Grist cannot serve a back-channel logout", key, v, ok)
		}
	}
	if c.Attributes["pkce.code.challenge.method"] != "S256" {
		t.Errorf("the client does not require PKCE with S256: %v", c.Attributes)
	}
	drifted := c
	drifted.Attributes = map[string]string{}
	for k, v := range c.Attributes {
		drifted.Attributes[k] = v
	}
	drifted.Attributes[BackchannelLogoutURL] = "https://elsewhere.example.com/logout"
	if d := ClientDrift(drifted, c); len(d) == 0 {
		t.Error("a back-channel URL added in the console is not drift")
	}
	if c.Attributes["post.logout.redirect.uris"] != "https://grist.acme.example.com/*" {
		t.Errorf("post logout redirect: %q", c.Attributes["post.logout.redirect.uris"])
	}
	if !c.Managed() || c.Owner() != "ns/suite" {
		t.Errorf("the client is not tagged with its owner: %v", c.Attributes)
	}
	if len(c.ProtocolMappers) != 0 {
		t.Errorf("the client carries mappers: %v", c.ProtocolMappers)
	}
}
