package keycloak

import (
	"context"
	"encoding/pem"
	"fmt"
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
			if err := a.Login(context.Background()); err == nil {
				t.Errorf("%s, status %d: a redirect was taken for a login", name, status)
			}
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
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if _, err := New(Config{URL: "http://kc.example.svc:8080", CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "a", Secret: "b"}); err == nil {
		t.Error("a client that trusts only a CA was made for a plain http URL")
	}
	if _, err := New(Config{URL: "https://kc.example.svc:8443", CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "a", Secret: "b"}); err != nil {
		t.Errorf("a client that trusts only a CA over https was refused: %v", err)
	}
}

// With no redirect followed, an answer of 300 to 399 is still an answer: the library takes only 400 and above for an error, so a
// login would have no token and a client would be "made" with the id that the Location header names. Every call must fail, for each
// of the redirect statuses, and nothing the server wrote on the way may be taken for a result.
func TestARedirectIsAnErrorForEveryCallOfTheAdminClient(t *testing.T) {
	const tokenPath = "/realms/master/protocol/openid-connect/token"
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, loggedIn := range []bool{false, true} {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if loggedIn && r.URL.Path == tokenPath {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"access_token":"a-token","expires_in":300}`))
					return
				}
				w.Header().Set("Location", "https://elsewhere.example.com/admin/realms/r/clients/zz-id")
				w.WriteHeader(status)
			}))
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			a, err := New(Config{URL: srv.URL, CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "c", Secret: "not-a-real-secret"})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			calls := map[string]func() error{
				"Login": func() error { return a.Login(ctx) },
				"CreateClient": func() error {
					id, err := a.CreateClient(ctx, "r", OIDCClient{ClientID: "x"})
					if err == nil || id != "" {
						return fmt.Errorf("id %q, err %v", id, err)
					}
					return err
				},
				"UpdateClient":   func() error { return a.UpdateClient(ctx, "r", OIDCClient{ID: "i", ClientID: "x"}) },
				"DeleteClient":   func() error { return a.DeleteClient(ctx, "r", "i") },
				"FindClient":     func() error { _, err := a.FindClient(ctx, "r", "x"); return err },
				"ListClients":    func() error { _, err := a.ListClients(ctx, "r"); return err },
				"ClientSecret":   func() error { _, err := a.ClientSecret(ctx, "r", "i"); return err },
				"AddRealmRoles":  func() error { return a.AddRealmRoles(ctx, "r", "u", "role") },
				"AddClientRoles": func() error { return a.AddClientRoles(ctx, "r", "u", "realm-management", "role") },
				"DisableUser":    func() error { return a.DisableUser(ctx, "r", "u") },
			}
			for name, call := range calls {
				if name == "Login" && loggedIn {
					if err := call(); err != nil { // the token endpoint answers: it is the calls after it that are redirected
						t.Errorf("status %d: a login that Keycloak answers was refused: %v", status, err)
					}
					continue
				}
				if err := call(); err == nil {
					t.Errorf("%s, status %d, logged in %v: a redirect was taken for a success", name, status, loggedIn)
				}
			}
			srv.Close()
		}
	}
}

// A login that gives no token is no login.
func TestALoginThatGivesNoTokenIsAnError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	a, err := New(Config{URL: srv.URL, CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "c", Secret: "not-a-real-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Login(context.Background()); err == nil {
		t.Error("a login with no access token succeeded")
	}
}

// roundTrip answers every request with a status that it is given: statuses that a real server cannot be made to send are tried here.
type roundTrip int

func (r roundTrip) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: int(r), Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
}

func TestOnlyAFinalAnswerGoesThrough(t *testing.T) {
	for _, status := range []int{0, 99, 100, 101, 199} {
		if _, err := (refuseRedirects{inner: roundTrip(status)}).RoundTrip(&http.Request{}); err == nil {
			t.Errorf("%d went through", status)
		}
	}
	for _, status := range []int{300, 301, 304, 307, 308, 399} {
		if _, err := (refuseRedirects{inner: roundTrip(status)}).RoundTrip(&http.Request{}); err == nil {
			t.Errorf("%d went through", status)
		}
	}
	for _, status := range []int{200, 201, 204, 299, 400, 401, 403, 404, 409, 500, 503} {
		resp, err := (refuseRedirects{inner: roundTrip(status)}).RoundTrip(&http.Request{})
		if err != nil {
			t.Errorf("%d was refused: %v", status, err)
			continue
		}
		_ = resp.Body.Close()
	}
}

// A call that Keycloak says went well, and that gives nothing of what was asked for, is an error: an empty secret or id would be stored
// and kept.
func TestACallThatGivesNothingIsAnError(t *testing.T) {
	const tokenPath = "/realms/master/protocol/openid-connect/token"
	for name, answer := range map[string]func(w http.ResponseWriter){
		"200 with an empty object": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		},
		"204 with nothing":     func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) },
		"201 with no Location": func(w http.ResponseWriter) { w.WriteHeader(http.StatusCreated) },
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tokenPath {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"a-token","expires_in":300}`))
				return
			}
			answer(w)
		}))
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		a, err := New(Config{URL: srv.URL, CA: ca, OnlyCA: true}, ClientCredentials{ClientID: "c", Secret: "not-a-real-secret"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if id, err := a.CreateClient(ctx, "r", OIDCClient{ClientID: "x"}); err == nil || id != "" {
			t.Errorf("%s: CreateClient gave %q, %v", name, id, err)
		}
		if secret, err := a.ClientSecret(ctx, "r", "i"); err == nil || secret != "" {
			t.Errorf("%s: ClientSecret gave %q, %v", name, secret, err)
		}
		if user, err := a.ServiceAccountUserID(ctx, "r", "i"); err == nil || user != "" {
			t.Errorf("%s: ServiceAccountUserID gave %q, %v", name, user, err)
		}
		srv.Close()
	}
}
