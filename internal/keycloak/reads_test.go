package keycloak

// The reads that a write relies on (a role before its grant, the configuration of a step before its update) and the bound of an error
// body, with the real client (lsn-security's addendum 3 on 9caaabfb, R2, V30, W22 and V31).

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// routed is a real client against a server that answers the login, then calls answer for every other request, counting them.
func routed(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (*client, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
			return
		}
		calls.Add(1)
		answer(w, r)
	}))
	t.Cleanup(srv.Close)
	a, err := New(Config{URL: srv.URL, Timeout: 5 * time.Second}, ClientCredentials{ClientID: "lsn-operator", Secret: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	return a.(*client), &calls
}

// TestARoleIsGrantedOnlyAsReadFromA200 holds R2: the role read before a grant counts only as a 200 with a non-empty id and the name
// asked for; a 2xx that is not a 200 with a good body, or a 200 with an empty id, is an error, and nothing is granted.
func TestARoleIsGrantedOnlyAsReadFromA200(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		ok     bool
	}{
		"a 200 with the role":         {http.StatusOK, `{"id":"r1","name":"create-realm"}`, true},
		"a 203 with the role":         {http.StatusNonAuthoritativeInfo, `{"id":"r1","name":"create-realm"}`, false},
		"a 200 with an empty id":      {http.StatusOK, `{"id":"","name":"create-realm"}`, false},
		"a 200 with another role":     {http.StatusOK, `{"id":"r1","name":"admin"}`, false},
		"a 200 with no id":            {http.StatusOK, `{"name":"create-realm"}`, false},
		"a 200 that is not an object": {http.StatusOK, `[]`, false},
	} {
		var grants atomic.Int32
		a, _ := routed(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/admin/realms/master/roles/create-realm":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/role-mappings/realm"):
				grants.Add(1)
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		})
		err := a.AddRealmRoles(context.Background(), MasterRealm, "u1", "create-realm")
		if (err == nil) != c.ok || (grants.Load() == 1) != c.ok {
			t.Errorf("%s: %v, %d grants", name, err, grants.Load())
		}
	}
}

// TestTheConfigurationOfAStepIsTheOneAskedFor holds V30 and W22: an answer that is not the configuration asked for is unusable
// (ErrUnusable, no status of its own), and an empty id is unusable with no request sent.
func TestTheConfigurationOfAStepIsTheOneAskedFor(t *testing.T) {
	for name, body := range map[string]string{
		"another configuration": `{"id":"other","alias":"a","config":{}}`,
		"an empty object":       `{}`,
		"null":                  `null`,
	} {
		a, _ := routed(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		})
		_, err := a.AuthenticatorConfig(context.Background(), "acme", "cfg1")
		var e *Error
		if !errors.Is(err, ErrUnusable) || !errors.As(err, &e) || e.Status != 0 {
			t.Errorf("%s: %v (%+v)", name, err, e)
		}
	}
	a, calls := routed(t, func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	if _, err := a.AuthenticatorConfig(context.Background(), "acme", ""); !errors.Is(err, ErrUnusable) || calls.Load() != 0 {
		t.Errorf("an empty id: %v, %d requests", err, calls.Load())
	}
	a, _ = routed(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cfg1","alias":"a","config":{"k":"v"}}`))
	})
	if got, err := a.AuthenticatorConfig(context.Background(), "acme", "cfg1"); err != nil || got.ID != "cfg1" || got.Config["k"] != "v" {
		t.Errorf("the configuration asked for: %+v, %v", got, err)
	}
}

// TestTheErrorBodyBoundIsExact holds V31: Keycloak's error object of exactly maxErrorBody bytes is read whole, and one byte more is
// read as no error object.
func TestTheErrorBodyBoundIsExact(t *testing.T) {
	head, tail := `{"error":"invalid_client","error_description":"`, `"}`
	exact := head + strings.Repeat("x", maxErrorBody-len(head)-len(tail)) + tail
	if len(exact) != maxErrorBody {
		t.Fatalf("%d bytes", len(exact))
	}
	if msg, _ := errorFields([]byte(exact)); msg != "invalid_client" {
		t.Errorf("exactly the bound: %q", msg)
	}
	over := head + strings.Repeat("x", maxErrorBody+1-len(head)-len(tail)) + tail
	if msg, _ := errorFields([]byte(over)); msg != "" {
		t.Errorf("one byte over the bound: %q", msg)
	}
}
