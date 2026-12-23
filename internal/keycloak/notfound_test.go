/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// proxiedKeycloak answers as Keycloak, or as a proxy in front of it, for the 404 rule (lsn-main's review of 11fc4df1): a 404
// counts as gone only when the list of the realms, read with the same client, answers 200 and, for a realm, does not name it.
type proxiedKeycloak struct {
	mu sync.Mutex
	// tokenStatus, when set, answers the token endpoint with this status and an HTML page, as a proxy does.
	tokenStatus int
	// listStatus, when set, answers the list of the realms with this status and an HTML page; listBody replaces the list.
	listStatus int
	listBody   string
	// realms are the realms that the list names.
	realms []string
	// proxied answers every call on a realm with a 404 HTML page, whatever Keycloak holds.
	proxied bool
	// lists counts the reads of the list of the realms.
	lists int
	// clientsStatus, when set, answers every list of clients with this status and clientsBody (a page of a proxy, a 204).
	clientsStatus int
	clientsBody   string
}

const proxyPage = "<html><body><h1>404 Not Found</h1>nginx</body></html>"

func (k *proxiedKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	path := r.URL.Path
	switch {
	case path == "/realms/master/protocol/openid-connect/token":
		if k.tokenStatus != 0 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(k.tokenStatus)
			_, _ = io.WriteString(w, proxyPage)
			return
		}
		writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
	case path == "/admin/realms":
		k.lists++
		if r.URL.Query().Get("briefRepresentation") != "true" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if k.listStatus >= 200 && k.listStatus < 300 {
			// A 2xx that is not 200, with a list: a proxy or a cache, not the answer of Keycloak.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(k.listStatus)
			_, _ = io.WriteString(w, `[{"realm":"master"}]`)
			return
		}
		if k.listStatus != 0 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(k.listStatus)
			_, _ = io.WriteString(w, proxyPage)
			return
		}
		if k.listBody != "" {
			_, _ = io.WriteString(w, k.listBody)
			return
		}
		list := []map[string]any{}
		for _, name := range k.realms {
			list = append(list, map[string]any{"realm": name})
		}
		writeJSON(w, list)
	case k.clientsStatus != 0 && strings.HasSuffix(path, "/clients") && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(k.clientsStatus)
		_, _ = io.WriteString(w, k.clientsBody)
	case k.proxied:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, proxyPage)
	case strings.HasSuffix(path, "/clients") && r.Method == http.MethodGet &&
		slices.Contains(k.realms, strings.TrimSuffix(strings.TrimPrefix(path, "/admin/realms/"), "/clients")):
		writeJSON(w, []map[string]any{}) // no client of that clientId: Keycloak's own answer
	default:
		// Keycloak's answer for a realm, a client or a secret that is not there.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"Realm not found."}`)
	}
}

func startProxied(t *testing.T, k *proxiedKeycloak) *client {
	t.Helper()
	srv := httptest.NewTLSServer(k)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	a, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second},
		ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	if err != nil {
		t.Fatal(err)
	}
	return a.(*client)
}

// TestALoginErrorIsNeverAboutTheObject holds the first rule: a 404 or a 403 of the token endpoint (a proxy, a WAF, a wrong path)
// never matches ErrNotFound, ErrForbidden or ErrConflict, and asks nothing else of Keycloak.
func TestALoginErrorIsNeverAboutTheObject(t *testing.T) {
	ctx := context.Background()
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusConflict} {
		k := &proxiedKeycloak{tokenStatus: status}
		a := startProxied(t, k)
		calls := map[string]func() error{
			"GetRealm":     func() error { _, err := a.GetRealm(ctx, "acme"); return err },
			"DeleteRealm":  func() error { return a.DeleteRealm(ctx, "acme") },
			"FindClient":   func() error { _, err := a.FindClient(ctx, "acme", "docs"); return err },
			"DeleteClient": func() error { return a.DeleteClient(ctx, "acme", "id-1") },
			"ClientSecret": func() error { _, err := a.ClientSecret(ctx, "acme", "id-1"); return err },
		}
		for name, call := range calls {
			err := call()
			var e *Error
			if err == nil || !errors.As(err, &e) || !e.Login || e.Status != status {
				t.Fatalf("%s, login %d: %v, want a login error with that status", name, status, err)
			}
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) {
				t.Errorf("%s, login %d: %v matches a sentinel of the object", name, status, err)
			}
		}
		if k.lists != 0 {
			t.Errorf("login %d: the list of the realms was read %d times, want none", status, k.lists)
		}
	}
	// A refused login is still ErrUnauthorized, for the retry and the condition of the platform.
	a := startProxied(t, &proxiedKeycloak{tokenStatus: http.StatusUnauthorized})
	if _, err := a.GetRealm(ctx, "acme"); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("login 401: %v, want ErrUnauthorized", err)
	}
}

// TestA404CountsAsGoneOnlyOnceConfirmed holds the second rule: a 404 of the Admin API is ErrNotFound only when the list of the
// realms answers 200 with a list and, for a realm that the 404 says is gone, does not name it.
func TestA404CountsAsGoneOnlyOnceConfirmed(t *testing.T) {
	ctx := context.Background()
	realmGone := map[string]func(*client) error{
		"GetRealm":    func(a *client) error { _, err := a.GetRealm(ctx, "acme"); return err },
		"DeleteRealm": func(a *client) error { return a.DeleteRealm(ctx, "acme") },
		"FindClient":  func(a *client) error { _, err := a.FindClient(ctx, "acme", "docs"); return err },
	}
	clientGone := map[string]func(*client) error{
		"DeleteClient": func(a *client) error { return a.DeleteClient(ctx, "acme", "id-1") },
		"ClientSecret": func(a *client) error { _, err := a.ClientSecret(ctx, "acme", "id-1"); return err },
	}
	cases := []struct {
		name string
		k    func() *proxiedKeycloak
		// gone is what a realm-gone call and a client-gone call give.
		realmGone, clientGone bool
	}{
		{name: "genuine", k: func() *proxiedKeycloak { return &proxiedKeycloak{realms: []string{"master", "other"}} }, realmGone: true, clientGone: true},
		{name: "proxy, list 404", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, listStatus: http.StatusNotFound} }},
		{name: "proxy, list 502", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, listStatus: http.StatusBadGateway} }},
		{name: "proxy, list 203", k: func() *proxiedKeycloak {
			return &proxiedKeycloak{proxied: true, listStatus: http.StatusNonAuthoritativeInfo}
		}},
		{name: "proxy, list not JSON", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, listBody: proxyPage} }},
		{name: "proxy, list an object", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, listBody: `{"realm":"master"}`} }},
		{name: "proxy, list null", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, listBody: `null`} }},
		{name: "proxy, list of nameless entries", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, listBody: `[{"id":"x"}]`} }},
		// Keycloak's 404 on a realm, but a 200 HTML page for the list: confirms nothing.
		{name: "genuine, list a page", k: func() *proxiedKeycloak { return &proxiedKeycloak{listBody: proxyPage} }},
		// The list answers, and names the realm that the 404 said was gone: the 404 is not Keycloak's.
		{name: "proxy, list names the realm", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, realms: []string{"master", "acme"}} },
			clientGone: true},
	}
	for _, tc := range cases {
		for calls, want := range map[*map[string]func(*client) error]bool{&realmGone: tc.realmGone, &clientGone: tc.clientGone} {
			for name, call := range *calls {
				k := tc.k()
				err := call(startProxied(t, k))
				var e *Error
				if !errors.As(err, &e) || e.Status != http.StatusNotFound || e.Login {
					t.Fatalf("%s, %s: %v, want a 404", tc.name, name, err)
				}
				if errors.Is(err, ErrNotFound) != want || e.Unconfirmed == want {
					t.Errorf("%s, %s: ErrNotFound %v (Unconfirmed %v), want %v", tc.name, name, errors.Is(err, ErrNotFound),
						e.Unconfirmed, want)
				}
				if !want && !strings.Contains(err.Error(), "not confirmed") {
					t.Errorf("%s, %s: %q does not say that the 404 is not confirmed", tc.name, name, err)
				}
				if errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) {
					t.Errorf("%s, %s: %v", tc.name, name, err)
				}
				if k.lists != 1 {
					t.Errorf("%s, %s: the list was read %d times, want once", tc.name, name, k.lists)
				}
			}
		}
	}
}

// TestAProbeThatKeycloakRefusesIsARefusal: Keycloak answers 403 to the list of the realms when the client may see none (after the
// last realm that the operator made is gone). The 404 is then a refusal (ErrForbidden), which the reconcilers show and record, never
// ErrNotFound, and never a hold that does not end (lsn-security on 11fc4df1). A 403 at login stays a login error.
func TestAProbeThatKeycloakRefusesIsARefusal(t *testing.T) {
	ctx := context.Background()
	k := &proxiedKeycloak{listStatus: http.StatusForbidden}
	a := startProxied(t, k)
	_, err := a.GetRealm(ctx, "acme")
	var e *Error
	if !errors.As(err, &e) || !e.Unconfirmed || !e.ProbeForbidden || !errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
		t.Errorf("GetRealm with a refused list: %v (%+v), want a refusal that is not ErrNotFound", err, e)
	}
	if !strings.Contains(err.Error(), "refused the list of the realms") {
		t.Errorf("%q does not say why", err)
	}
	if err := a.DeleteClient(ctx, "acme", "id-1"); !errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteClient with a refused list: %v", err)
	}
	// The list answers 502: no refusal, no ErrNotFound.
	k.listStatus = http.StatusBadGateway
	if _, err := a.GetRealm(ctx, "acme"); errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
		t.Errorf("GetRealm with a list that fails: %v", err)
	}
}

// TestAnEmptyClientListNeedsNoProbe: FindClient answers ErrNotFound for a client that Keycloak lists no more, which is Keycloak's
// own 200 answer: no probe.
func TestAnEmptyClientListNeedsNoProbe(t *testing.T) {
	k := &proxiedKeycloak{realms: []string{"acme"}}
	a := startProxied(t, k)
	_, err := a.FindClient(context.Background(), "acme", "docs")
	if !errors.Is(err, ErrNotFound) || k.lists != 0 {
		t.Errorf("%v after %d lists, want ErrNotFound and no list", err, k.lists)
	}
}

// TestAnsweredNotFound: any 404 of the Admin API, confirmed or not, is one that a create may act on; a login 404 is not.
func TestAnsweredNotFound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&Error{Status: http.StatusNotFound}, true},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true}, true},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}, true},
		{&Error{Status: http.StatusNotFound, Login: true}, false},
		{&Error{Status: http.StatusForbidden}, false},
		{errors.New("dial tcp: i/o timeout"), false},
		{nil, false},
	} {
		if got := AnsweredNotFound(tc.err); got != tc.want {
			t.Errorf("AnsweredNotFound(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// TestAnOversizedListConfirmsNothing: every answer of Keycloak is read through maxResponseBody (lsn-security's review of 11fc4df1).
// A list of the realms over it is an error, so the 404 stays Unconfirmed; so is a list of more than maxListedRealms realms.
func TestAnOversizedListConfirmsNothing(t *testing.T) {
	ctx := context.Background()
	// Valid JSON over the bound: a list that names another realm, so that, read whole, it would confirm that acme is gone.
	huge := `[{"realm":"other"}` + strings.Repeat(" ", maxResponseBody) + "]"
	many := make([]string, 0, maxListedRealms+1)
	for i := 0; i <= maxListedRealms; i++ {
		many = append(many, fmt.Sprintf(`{"realm":"r%d"}`, i))
	}
	for name, body := range map[string]string{"oversized body": huge, "too many realms": "[" + strings.Join(many, ",") + "]"} {
		a := startProxied(t, &proxiedKeycloak{proxied: true, listBody: body})
		_, err := a.GetRealm(ctx, "acme")
		var e *Error
		if !errors.As(err, &e) || !e.Unconfirmed || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v, want an unconfirmed 404", name, err)
		}
	}
}

// TestAListOfClientsIsDecodedStrictly: a 200 that is not a JSON list (a page of a proxy) or a 204 is an error, never "no client"
// (lsn-security's review of 72625407): FindClient gives no ErrNotFound, and ListClients no empty list.
func TestAListOfClientsIsDecodedStrictly(t *testing.T) {
	ctx := context.Background()
	for name, k := range map[string]*proxiedKeycloak{
		"200 page": {realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: proxyPage},
		"204":      {realms: []string{"acme"}, clientsStatus: http.StatusNoContent},
		"200 null": {realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: "null"},
		"200 obj":  {realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: `{"clientId":"docs"}`},
	} {
		a := startProxied(t, k)
		if _, err := a.FindClient(ctx, "acme", "docs"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: FindClient %v, want an error that is not ErrNotFound", name, err)
		}
		if list, err := a.ListClients(ctx, "acme"); err == nil {
			t.Errorf("%s: ListClients %v, want an error", name, list)
		}
	}
	// Keycloak's own empty list: no client, and no error.
	a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}})
	if list, err := a.ListClients(ctx, "acme"); err != nil || len(list) != 0 {
		t.Errorf("an empty list of Keycloak: %v, %v", list, err)
	}
}

// TestAProbeThatGetsNoAnswerOrNoRealm: a list of the realms that gets no answer (a 504) makes the 404 ProbeUnanswered; an empty list,
// which Keycloak never gives (it answers 403), is taken as that refusal (ProbeForbidden). Neither is ErrNotFound.
func TestAProbeThatGetsNoAnswerOrNoRealm(t *testing.T) {
	ctx := context.Background()
	_, err := startProxied(t, &proxiedKeycloak{proxied: true, listStatus: http.StatusGatewayTimeout}).GetRealm(ctx, "acme")
	var e *Error
	if !errors.As(err, &e) || !e.ProbeUnanswered || e.ProbeForbidden || errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) {
		t.Errorf("a list with no answer: %v (%+v)", err, e)
	}
	_, err = startProxied(t, &proxiedKeycloak{listBody: "[]"}).GetRealm(ctx, "acme")
	if !errors.As(err, &e) || !e.ProbeForbidden || errors.Is(err, ErrNotFound) {
		t.Errorf("an empty list: %v (%+v)", err, e)
	}
}
