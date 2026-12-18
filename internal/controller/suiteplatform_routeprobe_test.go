package controller

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The probe of the Route is what proves, before HTTPS is recorded, that the way of the users works: the public name, through the
// router, with the discovery document of Keycloak (S4). Each case below changes one thing that the probe must refuse.

func TestTheProbeOfTheRouteWantsTheIssuerOfKeycloakWithAGoodStatus(t *testing.T) {
	const issuer = "https://sso.example.com/realms/master"
	const path = "/realms/master/.well-known/openid-configuration"
	discovery := `{"issuer":"` + issuer + `"}`
	pad := `"pad":"` + strings.Repeat("a", maxProbeBody) + `",`

	cases := []struct {
		name    string
		handler http.HandlerFunc
		roots   func(*httptest.Server) []byte
		ok      bool
		text    string
	}{
		{name: "the discovery document of Keycloak, over a certificate that is trusted", ok: true,
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(discovery)) }},
		{name: "another issuer: not Keycloak, or Keycloak under another name",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"issuer":"https://other.example.com"}`))
			}},
		{name: "a server error that carries the right document",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(discovery))
			}},
		{name: "a 404 that carries the right document",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(discovery))
			}},
		{name: "a redirect to a good document is not followed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path {
					http.Redirect(w, r, "/good", http.StatusFound)
					return
				}
				_, _ = w.Write([]byte(discovery))
			}},
		{name: "an answer that is not JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>login</html>")) }},
		{name: "an empty answer",
			handler: func(http.ResponseWriter, *http.Request) {}},
		{name: "a document whose issuer comes after the bound of what is read",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("{" + pad + `"issuer":"` + issuer + `"}`))
			}},
		{name: "a certificate that is not trusted says so, and what to add",
			roots:   func(*httptest.Server) []byte { return nil },
			handler: func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(discovery)) },
			text:    "not trusted"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewTLSServer(tc.handler)
			defer ts.Close()
			roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
			if tc.roots != nil {
				roots = tc.roots(ts)
			}
			err := probeRoute(context.Background(), ts.URL+path, issuer, roots)
			if tc.ok {
				if err != nil {
					t.Fatalf("the probe refused a good answer: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("the probe accepted an answer that it must refuse")
			}
			if tc.text != "" && !strings.Contains(routeFailure(err), tc.text) {
				t.Errorf("the failure says %q, want it to say %q", routeFailure(err), tc.text)
			}
		})
	}
}

func TestTheFailureOfTheProbeIsAFixedTextThatHoldsNothingTheServerSaid(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("a secret that the server wrote"))
	}))
	defer ts.Close()
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	err := probeRoute(context.Background(), ts.URL+"/x", "https://sso.example.com/realms/master", roots)
	if err == nil {
		t.Fatal("a 418 was accepted")
	}
	if text := routeFailure(err); strings.Contains(text, "secret") || strings.Contains(text, ts.URL) {
		t.Errorf("the text of the condition holds what the server said or its address: %q", text)
	}
}
