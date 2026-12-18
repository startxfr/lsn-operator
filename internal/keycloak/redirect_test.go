package keycloak

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A Keycloak that answers with a redirect must not be followed: the password of the Admin API, or the Authorization header of the
// client of the operator, would go to the place that the redirect names, which the CA was never asked about, possibly plain HTTP.
func TestTheAdminClientFollowsNoRedirectAndSendsNoCredentialToWhereItPointsTo(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for name, creds := range map[string]Credentials{
			"the password of an admin":   AdminPassword{Username: "u", Password: "not-a-real-password"},
			"the client of the operator": ClientCredentials{ClientID: "c", Secret: "not-a-real-secret"},
		} {
			var reached atomic.Int32
			var seen atomic.Value
			seen.Store("")
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				reached.Add(1)
				seen.Store(r.Header.Get("Authorization") + string(body))
				w.WriteHeader(http.StatusInternalServerError)
			}))
			secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, plain.URL+r.URL.Path, status)
			}))
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
			a, err := New(Config{URL: secure.URL, CA: ca, OnlyCA: true}, creds)
			if err != nil {
				t.Fatal(err)
			}
			_ = a.Login(context.Background())
			if n := reached.Load(); n != 0 {
				t.Errorf("%s, status %d: the plain server was reached %d times", name, status, n)
			}
			if got := seen.Load().(string); strings.Contains(got, "not-a-real") || strings.Contains(got, "Basic") {
				t.Errorf("%s, status %d: a credential reached plain HTTP", name, status)
			}
			plain.Close()
			secure.Close()
		}
	}
}

func TestOnlyTheKeycloakCAOverAPlainURLIsRefused(t *testing.T) {
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httptest.NewTLSServer(http.NotFoundHandler()).Certificate().Raw})
	if _, err := New(Config{URL: "http://kc.example.svc:8080", CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "a", Secret: "b"}); err == nil {
		t.Error("a client that trusts only a CA was made for a plain http URL")
	}
	if _, err := New(Config{URL: "https://kc.example.svc:8443", CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "a", Secret: "b"}); err != nil {
		t.Errorf("a client that trusts only a CA over https was refused: %v", err)
	}
}
