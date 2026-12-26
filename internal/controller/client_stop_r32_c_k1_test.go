/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn security's round on 11809675 (zz_revc32_k1_reach_test.go), as given unless said below.

// Reviewer C of lsn-security's round on 11809675 (Q3, M8, mutant K1): a text of internal/keycloak, outside M8, reaches the reason
// of IdentityReady through keycloakText. A Keycloak (or what answers in front of it) that answers {} to the login of the admin, on
// a Keycloak that the operator runs, at the first bootstrap: the reason carries the error of internal/keycloak whole. PASSES on
// 11809675 (the text has no ask); FAILS with mutant K1 (an ask appended to that text), which every unit spec lets through.

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestRevC32AKeycloakTextReachesTheReasonWhole(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	d := newD3(t)
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return keycloak.New(keycloak.Config{URL: srv.URL, CA: ca, OnlyCA: true}, creds)
	}
	why, note := d.pass()
	t.Logf("why %q note %q", why, note)
	if !strings.Contains(why, "cannot log in with the admin of the Secret") || !strings.Contains(why, "keycloak gave no access token") {
		t.Fatalf("setup: not the login of the admin with Keycloak's text: %q", why)
	}
	if strings.Contains(why, "give the operator a working admin") {
		t.Errorf("a text of internal/keycloak asks for an admin in the reason, with no gate of step d: %q", why)
	}
}
