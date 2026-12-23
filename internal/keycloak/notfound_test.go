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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Nerzal/gocloak/v15"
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
	return startHandler(t, k)
}

func startHandler(t *testing.T, k http.Handler) *client {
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

// TestListedNotFound: only a 404 that the list of the realms contradicts (the realm is listed) is one; a confirmed 404, a refused or
// unanswered probe and a login 404 are not (F2 of lsn-security's review of d8d13f21).
func TestListedNotFound(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&Error{Status: http.StatusNotFound, Unconfirmed: true}, true},
		{&Error{Status: http.StatusNotFound}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnanswered: true}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, Login: true}, false},
		{&Error{Status: http.StatusForbidden}, false},
		{errors.New("dial tcp: i/o timeout"), false},
		{nil, false},
	} {
		if got := ListedNotFound(tc.err); got != tc.want {
			t.Errorf("ListedNotFound(%v) = %v, want %v", tc.err, got, tc.want)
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
		"203 list": {realms: []string{"acme"}, clientsStatus: http.StatusNonAuthoritativeInfo,
			clientsBody: `[{"id":"1","clientId":"docs"}]`},
	} {
		a := startProxied(t, k)
		if _, err := a.FindClient(ctx, "acme", "docs"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: FindClient %v, want an error that is not ErrNotFound", name, err)
		}
		if list, err := a.ListClients(ctx, "acme"); err == nil {
			t.Errorf("%s: ListClients %v, want an error", name, list)
		}
	}
	// An empty list of one clientId: that client is not there. An empty list of all the clients: the operator may not view them,
	// never "no client" (F5 of lsn-security's review of d8d13f21).
	a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}})
	if _, err := a.FindClient(ctx, "acme", "docs"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an empty list of one clientId: %v, want ErrNotFound", err)
	}
	if list, err := a.ListClients(ctx, "acme"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("an empty list of all the clients: %v, %v; want an error that is not ErrNotFound", list, err)
	}
	// Null entries, or entries without id or clientId, are no list.
	for _, body := range []string{`[null]`, `[{"clientId":"docs"}]`, `[{"id":"1"}]`, `[{"id":"1","clientId":"docs"}] []`} {
		a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: body})
		if list, err := a.ListClients(ctx, "acme"); err == nil {
			t.Errorf("%s: %v, want an error", body, list)
		}
	}
}

// TestAHugeListIsRefusedWhileItIsDecoded: an answer of a few bytes per entry ({} in a list of 1 MiB) is refused past the bound on
// the count, before it becomes a structure per entry (F4 of lsn-security's review of d8d13f21).
func TestAHugeListIsRefusedWhileItIsDecoded(t *testing.T) {
	ctx := context.Background()
	body := "[" + strings.TrimSuffix(strings.Repeat("{},", 1<<20/3), ",") + "]"
	clients := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: body})
	realms := startProxied(t, &proxiedKeycloak{proxied: true, listBody: strings.ReplaceAll(body, "{}", `{"realm":"r"}`)})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if list, err := clients.ListClients(ctx, "acme"); err == nil {
		t.Errorf("a list of %d empty clients: no error", len(list))
	}
	if _, err := clients.FindClient(ctx, "acme", "docs"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("FindClient on that list: %v", err)
	}
	if _, err := realms.GetRealm(ctx, "acme"); errors.Is(err, ErrNotFound) {
		t.Errorf("a list of too many realms confirms a 404: %v", err)
	}
	many := "[" + strings.TrimSuffix(strings.Repeat(`{"id":"1","clientId":"c"},`, maxListedClients+1), ",") + "]"
	if list, err := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK,
		clientsBody: many}).ListClients(ctx, "acme"); err == nil {
		t.Errorf("a list of %d clients: no error", len(list))
	}
	runtime.ReadMemStats(&after)
	// Each answer is read whole (1 MiB); decoding refuses it within the bound on the count, not after a structure per entry.
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 64<<20 {
		t.Errorf("decoding allocated %d MiB", grown>>20)
	}
}

// TestAnErrorMessageIsBounded: the text of an answer of Keycloak, or of something in front of it, is cut on a rune boundary (F7 of
// lsn-security's review of d8d13f21).
func TestAnErrorMessageIsBounded(t *testing.T) {
	long := strings.Repeat("é", 100000)
	got := capMessage(long)
	if len(got) > maxMessage+len("…") || !utf8.ValidString(got) {
		t.Errorf("a message of %d bytes, valid UTF-8 %v", len(got), utf8.ValidString(got))
	}
	if capMessage("short") != "short" {
		t.Error("a short message is kept")
	}
	err := wrap("read realm acme", &gocloak.APIError{Code: 500, Message: strings.Repeat("x", 100000)})
	if len(err.Error()) > 512 {
		t.Errorf("an error of %d bytes", len(err.Error()))
	}
}

// TestNewNeverPrintsTheURL: a URL stored before the pattern refused user information may hold a password; the error of New never
// prints it (nit of lsn-security's review of d8d13f21).
func TestNewNeverPrintsTheURL(t *testing.T) {
	_, err := New(Config{URL: "ftp://u:secret-password@sso.example.org"}, ClientCredentials{ClientID: "x", Secret: "y"})
	if err == nil || strings.Contains(err.Error(), "secret-password") || strings.Contains(err.Error(), "sso.example.org") {
		t.Errorf("New: %v", err)
	}
}

// TestAProbeThatGetsNoAnswerOrNoRealm: a list of the realms that gets no answer (a 504) makes the 404 ProbeUnanswered; an empty list,
// which Keycloak never gives (it answers 403), is taken as that refusal (ProbeForbidden). Neither is ErrNotFound.
func TestAProbeThatGetsNoAnswerOrNoRealm(t *testing.T) {
	ctx := context.Background()
	var e *Error
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		_, err := startProxied(t, &proxiedKeycloak{proxied: true, listStatus: status}).GetRealm(ctx, "acme")
		if !errors.As(err, &e) || !e.ProbeUnanswered || e.ProbeForbidden || errors.Is(err, ErrNotFound) ||
			errors.Is(err, ErrForbidden) {
			t.Errorf("a list with no answer (%d): %v (%+v)", status, err, e)
		}
		if RealmListRefused(err) {
			t.Errorf("a list with no answer (%d) is no refusal", status)
		}
	}
	// A plain unconfirmed 404 (the list shows the realm) is no refusal either.
	_, err := startProxied(t, &proxiedKeycloak{proxied: true, realms: []string{"acme"}}).GetRealm(ctx, "acme")
	if !errors.As(err, &e) || !e.Unconfirmed || e.ProbeForbidden || RealmListRefused(err) {
		t.Errorf("an unconfirmed 404: %v (%+v)", err, e)
	}
	_, err = startProxied(t, &proxiedKeycloak{listBody: "[]"}).GetRealm(ctx, "acme")
	if !errors.As(err, &e) || !e.ProbeForbidden || errors.Is(err, ErrNotFound) {
		t.Errorf("an empty list: %v (%+v)", err, e)
	}
}

// reloginRefused answers the list of the realms with 401, and the token endpoint with 200 the first time and 403 after: the probe
// logs in again, and that login is refused.
type reloginRefused struct {
	*proxiedKeycloak
	tokens atomic.Int32
}

func (h *reloginRefused) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/realms/master/protocol/openid-connect/token":
		if h.tokens.Add(1) > 1 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, proxyPage)
			return
		}
	case "/admin/realms":
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h.proxiedKeycloak.ServeHTTP(w, r)
}

// TestAProbeWhoseLoginIsRefusedIsNoRefusal holds T1 of lsn-security's R11 verdict on d8d13f21 (KQ9p): a 403 of the token endpoint
// when the probe logs in again says nothing of the realms. The 404 stays unconfirmed, and is neither a refusal (which would release
// a deleted Suite) nor gone.
func TestAProbeWhoseLoginIsRefusedIsNoRefusal(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(a *client) error{
		"GetRealm":     func(a *client) error { _, err := a.GetRealm(ctx, "acme"); return err },
		"DeleteClient": func(a *client) error { return a.DeleteClient(ctx, "acme", "id-1") },
	} {
		err := call(startHandler(t, &reloginRefused{proxiedKeycloak: &proxiedKeycloak{proxied: true}}))
		var e *Error
		if !errors.As(err, &e) || !e.Unconfirmed || e.ProbeForbidden || errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v (%+v), want an unconfirmed 404 that is no refusal", name, err, e)
		}
	}
}
