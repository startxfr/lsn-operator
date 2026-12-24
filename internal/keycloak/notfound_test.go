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
	"net/url"
	"runtime"
	"slices"
	"strconv"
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
	// realmBody, when set, answers GET /admin/realms/acme with 200, realmType and this body.
	realmBody, realmType string
	// clientsType and clientsEncoding, when set, are the Content-Type and the Content-Encoding of the answer of clientsStatus.
	clientsType, clientsEncoding string
	// listType and listEncoding, when set, are the Content-Type and the Content-Encoding of the list of the realms of listBody.
	listType, listEncoding string
	// listLength announces the length of listBody.
	listLength bool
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
			w.Header().Set("Content-Type", "application/json")
			if k.listType != "" {
				w.Header().Set("Content-Type", k.listType)
			}
			if k.listEncoding != "" {
				w.Header().Set("Content-Encoding", k.listEncoding)
			}
			if k.listLength {
				w.Header().Set("Content-Length", strconv.Itoa(len(k.listBody)))
			}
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
		if k.clientsType != "" {
			w.Header().Set("Content-Type", k.clientsType)
		}
		if k.clientsEncoding != "" {
			w.Header().Set("Content-Encoding", k.clientsEncoding)
		}
		w.WriteHeader(k.clientsStatus)
		_, _ = io.WriteString(w, k.clientsBody)
	case k.realmBody != "" && path == "/admin/realms/acme" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", k.realmType)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, k.realmBody)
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
		// The list answers, and names the realm that the 404 said was gone: the 404 is not Keycloak's. For a client, the read of its
		// realm answers 404 from the same proxy: not confirmed either (S1 of lsn-main's review of a979a23f).
		{name: "proxy, list names the realm", k: func() *proxiedKeycloak { return &proxiedKeycloak{proxied: true, realms: []string{"master", "acme"}} }},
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
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true}, true},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeStatus: http.StatusInternalServerError}, false},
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
	old := realmListBounds
	realmListBounds = answerBounds{body: 64 << 10, values: old.values}
	t.Cleanup(func() { realmListBounds = old })
	huge := `[{"realm":"other"}` + strings.Repeat(" ", 64<<10) + "]"
	many := make([]string, 0, maxListedRealms+1)
	for i := 0; i <= maxListedRealms; i++ {
		many = append(many, fmt.Sprintf(`{"realm":"r%d"}`, i))
	}
	for name, body := range map[string]string{"oversized body": huge, "too many realms": "[" + strings.Join(many, ",") + "]"} {
		a := startProxied(t, &proxiedKeycloak{proxied: true, listBody: body})
		_, err := a.GetRealm(ctx, "acme")
		var e *Error
		if !errors.As(err, &e) || !e.Unconfirmed || errors.Is(err, ErrNotFound) || !e.ProbeUnusable || !ProbeAnswered(err) {
			t.Errorf("%s: %v (%+v), want an unconfirmed 404 whose list answered, unusable", name, err, e)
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
		// A valid whole list of JSON with a 203: only the status refuses it (T9 of lsn-security's OK on d8d13f21).
		"203 list": {realms: []string{"acme"}, clientsStatus: http.StatusNonAuthoritativeInfo, clientsType: "application/json",
			clientsBody: `[{"id":"1","clientId":"docs","attributes":{}},{"id":"2","clientId":"realm-management","attributes":{}}]`},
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
	if list, err := a.ListClients(ctx, "acme"); err == nil || errors.Is(err, ErrNotFound) || !errors.Is(err, ErrForbidden) {
		t.Errorf("an empty list of all the clients: %v, %v; want a refusal (ErrForbidden), not ErrNotFound", list, err)
	}
	// Null entries, or entries without id or clientId, are no list.
	for _, body := range []string{`[null]`, `[{"clientId":"docs"}]`, `[{"id":"1"}]`, `[{"id":"1","clientId":"docs"}] []`} {
		a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: body,
			clientsType: "application/json"})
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
	realms := startProxied(t, &proxiedKeycloak{proxied: true, listBody: "[" + strings.TrimSuffix(strings.Repeat(`{"realm":"r"},`, 100000), ",") + "]"})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if list, err := clients.ListClients(ctx, "acme"); err == nil {
		t.Errorf("a list of %d empty clients: no error", len(list))
	}
	if _, err := clients.FindClient(ctx, "acme", "docs"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("FindClient on that list: %v", err)
	}
	if _, err := realms.GetRealm(ctx, "acme"); errors.Is(err, ErrNotFound) || !ProbeAnswered(err) {
		t.Errorf("a list of too many realms: %v, want an unconfirmed 404 whose list answered", err)
	}
	many := "[" + strings.TrimSuffix(strings.Repeat(`{"id":"1","clientId":"c"},`, maxListedClients+1), ",") + "]"
	if list, err := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK,
		clientsBody: many, clientsType: "application/json"}).ListClients(ctx, "acme"); err == nil {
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
	long := "a" + strings.Repeat("é", 100000) // byte 256 is not a rune start
	got := capMessage(long)
	if len(got) > maxMessage || !utf8.ValidString(got) {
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
	for _, u := range []string{"ftp://u:secret-password@sso.example.org", "https://u:secret-password@sso.example.org"} {
		_, err := New(Config{URL: u}, ClientCredentials{ClientID: "x", Secret: "y"})
		if err == nil || strings.Contains(err.Error(), "secret-password") || strings.Contains(err.Error(), "sso.example.org") {
			t.Errorf("New(%s): %v", strings.Split(u, ":")[0], err)
		}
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

// TestAnAnswerThatIsNotTheRealmIsAnError: a 200 that is not the realm asked for (a page of a proxy, an object of another realm, an
// empty object) is an error that is neither a 404 nor a 403, never a realm without attributes (lsn-security on decision I).
func TestAnAnswerThatIsNotTheRealmIsAnError(t *testing.T) {
	ctx := context.Background()
	for name, k := range map[string]*proxiedKeycloak{
		"200 page":      {realms: []string{"acme"}, realmType: "text/html", realmBody: proxyPage},
		"another realm": {realms: []string{"acme"}, realmType: "application/json", realmBody: `{"realm":"other","attributes":{"a":"b"}}`},
		"empty object":  {realms: []string{"acme"}, realmType: "application/json", realmBody: `{}`},
	} {
		a := startProxied(t, k)
		got, err := a.GetRealm(ctx, "acme")
		if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) || got != nil {
			t.Errorf("%s: %v, %v; want an error that is neither 404 nor 403, and no realm", name, got, err)
		}
	}
	a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{"a":"b"}}`})
	if got, err := a.GetRealm(ctx, "acme"); err != nil || got.Name != "acme" || got.Attributes["a"] != "b" {
		t.Errorf("the realm: %v, %v", got, err)
	}
}

// allocOf is what f allocates, in bytes.
func allocOf(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// emptyObjects is a JSON list of n empty objects, about 3n bytes.
func emptyObjects(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]" }

// TestNestedAnswersAreBounded holds F4 as lsn-main and lsn-security measured it on f684f820: one valid client whose protocol
// mappers, or whose authorization policies, are a long list of empty objects, and a realm whose clients are, are refused or read
// without a structure per object, within a bound on what decoding allocates. Every body is under 2 MiB (the host rule).
func TestNestedAnswersAreBounded(t *testing.T) {
	ctx := context.Background()
	nested := map[string]string{
		"protocol mappers": `[{"id":"i","clientId":"c","protocolMappers":` + emptyObjects(300000) + `}]`,
		"policies":         `[{"id":"i","clientId":"c","authorizationSettings":{"policies":` + emptyObjects(300000) + `}}]`,
	}
	for name, body := range nested {
		if len(body) > 1<<20 {
			t.Fatalf("%s: a body of %d bytes", name, len(body))
		}
		a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: body,
			clientsType: "application/json"})
		var err error
		if grown := allocOf(func() { _, err = a.ListClients(ctx, "acme") }); grown > 48<<20 {
			t.Errorf("%s: decoding allocated %d MiB", name, grown>>20)
		}
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// A realm whose clients are a long list of empty objects, over the bound on the values: refused.
	over := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{"a":"b"},"clients":` + emptyObjects(300000) + `}`})
	var err error
	if grown := allocOf(func() { _, err = over.GetRealm(ctx, "acme") }); grown > 48<<20 {
		t.Errorf("a realm of empty clients: decoding allocated %d MiB", grown>>20)
	}
	if err == nil {
		t.Error("a realm of 300000 empty clients: no error")
	}
	// Under its bound on the values, the clients that the operator does not read cost nothing of their own.
	under := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{"a":"b"},"clients":` + emptyObjects(realmBounds.values-10) + `}`})
	var got *Realm
	if grown := allocOf(func() { got, err = under.GetRealm(ctx, "acme") }); grown > 8<<20 {
		t.Errorf("a realm of %d empty clients: decoding allocated %d MiB", realmBounds.values-10, grown>>20)
	}
	if err != nil || got.Name != "acme" || got.Attributes["a"] != "b" {
		t.Errorf("a realm under the bound: %v, %v", got, err)
	}
	// A realm has bounds of its own, under the default ones: past them it is refused (lsn-security's S6 on 2cfb85af).
	past := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{"a":"b"},"clients":` + emptyObjects(realmBounds.values+10) + `}`})
	if _, err := past.GetRealm(ctx, "acme"); !errors.Is(err, ErrUnusable) {
		t.Errorf("a realm past its bound: %v", err)
	}
}

// TestAnAnswerMustBePlainJSON: a compressed answer, and a 2xx that is not JSON, are refused before anything is decoded; one client
// over the bounds of an entry is no list either.
func TestAnAnswerMustBePlainJSON(t *testing.T) {
	ctx := context.Background()
	list := `[{"id":"1","clientId":"docs"}]`
	for name, k := range map[string]*proxiedKeycloak{
		"gzip": {realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: list, clientsType: "application/json",
			clientsEncoding: "gzip"},
		"text/html 200": {realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: list},
		"too many redirect URIs": {realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json",
			clientsBody: `[{"id":"1","clientId":"docs","redirectUris":[` +
				strings.TrimSuffix(strings.Repeat(`"https://a.example.org/",`, maxClientURIs+1), ",") + `]}]`},
	} {
		if _, err := startProxied(t, k).ListClients(ctx, "acme"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	whole := `[{"id":"1","clientId":"docs","attributes":{}},{"id":"2","clientId":"realm-management","attributes":{}}]`
	if _, err := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsBody: whole,
		clientsType: "application/json; charset=utf-8"}).ListClients(ctx, "acme"); err != nil {
		t.Errorf("a JSON list with a charset: %v", err)
	}
}

// TestJSONValuesOver counts objects, arrays and scalars, not the keys.
func TestJSONValuesOver(t *testing.T) {
	for body, want := range map[string]int{
		`{}`: 1, `[]`: 1, `[{},{}]`: 3, `{"a":1,"b":[true,null,"x"]}`: 6, `{"a":{"b":{"c":"d"}}}`: 4,
	} {
		if jsonValuesOver([]byte(body), want) || !jsonValuesOver([]byte(body), want-1) {
			t.Errorf("%s: want %d values", body, want)
		}
	}
	for _, body := range []string{`{"a":`, `[1,]`, `{"a" 1}`, `not json`} {
		if !jsonValuesOver([]byte(body), 100) {
			t.Errorf("%s: not JSON, and accepted", body)
		}
	}
}

// TestOnlyAListedRealmIsListedNotFound holds S1 of lsn-main's review of f684f820: only a probe whose list names the realm makes a
// 404 a listed one; a probe that answers 500 or 404, or whose login is refused, does not, and its status is in the text.
func TestOnlyAListedRealmIsListedNotFound(t *testing.T) {
	ctx := context.Background()
	_, err := startProxied(t, &proxiedKeycloak{proxied: true, realms: []string{"acme"}}).GetRealm(ctx, "acme")
	if !ListedNotFound(err) {
		t.Errorf("a listed realm: %v", err)
	}
	for name, k := range map[string]http.Handler{
		"probe 500":       &proxiedKeycloak{proxied: true, listStatus: http.StatusInternalServerError},
		"probe 404":       &proxiedKeycloak{proxied: true, listStatus: http.StatusNotFound},
		"relogin refused": &reloginRefused{proxiedKeycloak: &proxiedKeycloak{proxied: true}},
	} {
		_, err := startHandler(t, k).GetRealm(ctx, "acme")
		if ListedNotFound(err) || errors.Is(err, ErrNotFound) || err == nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = startProxied(t, &proxiedKeycloak{proxied: true, listStatus: http.StatusInternalServerError}).GetRealm(ctx, "acme")
	if err == nil || !strings.Contains(err.Error(), "the list of the realms answered 500") {
		t.Errorf("the probe status is not in the text: %v", err)
	}
}

// TestADecodeErrorIsBounded holds S3 of lsn-main's review of f684f820: a 2xx whose decoding fails (a number that overflows, its
// whole literal in the error of encoding/json) gives an error whose text is bounded.
func TestADecodeErrorIsBounded(t *testing.T) {
	err := wrap("log in to the master realm", errors.New("json: cannot unmarshal number "+strings.Repeat("9", 100000)+
		" into Go struct field"))
	if len(err.Error()) > 512 {
		t.Errorf("an error of %d bytes", len(err.Error()))
	}
	inner := errors.New("inner")
	if !errors.Is(wrap("op", inner), inner) {
		t.Error("the error under it is lost")
	}
}

// TestGocloakDecodesAtTheBudget holds lsn-main's budget point on f684f820: every answer that gocloak decodes into its own types is
// refused past defaultJSONValues, and at the edge of it decoding stays within a bound (bodies far under 2 MiB).
func TestGocloakDecodesAtTheBudget(t *testing.T) {
	ctx := context.Background()
	list := func(n int) string { return emptyObjects(n) }
	for _, edge := range []struct {
		n    int
		over bool
	}{{defaultJSONValues - 10, false}, {defaultJSONValues + 10, true}} {
		bodies := map[string]string{
			"/admin/realms/acme/users":                             `[{"credentials":` + list(edge.n-2) + `}]`,
			"/admin/realms/acme/client-scopes":                     `[{"protocolMappers":` + list(edge.n-2) + `}]`,
			"/admin/realms/acme/authentication/flows":              list(edge.n),
			"/admin/realms/acme/authentication/flows/f/executions": list(edge.n),
			"/admin/realms/acme/users/profile":                     `{"attributes":` + list(edge.n) + `}`,
			"/admin/realms/acme/clients/id/service-account-user":   `{"id":"u","credentials":` + list(edge.n) + `}`,
			"/admin/realms/acme/roles/r":                           `{"name":"r","attributes":{"a":[` + strings.TrimSuffix(strings.Repeat(`"x",`, edge.n), ",") + `]}}`,
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
				writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
				return
			}
			if body, ok := bodies[r.URL.Path]; ok && r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		admin, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second},
			ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
		if err != nil {
			t.Fatal(err)
		}
		a := admin.(*client)
		for name, call := range map[string]func() error{
			"DisableUser (GetUsers)":       func() error { return a.DisableUser(ctx, "acme", "nobody") },
			"AddDefaultClientScope":        func() error { return a.AddDefaultClientScope(ctx, "acme", "id", "s") },
			"Flows":                        func() error { _, err := a.Flows(ctx, "acme"); return err },
			"Executions":                   func() error { _, err := a.Executions(ctx, "acme", "f"); return err },
			"UserProfile":                  func() error { _, err := a.UserProfile(ctx, "acme"); return err },
			"ServiceAccountUserID":         func() error { _, err := a.ServiceAccountUserID(ctx, "acme", "id"); return err },
			"AddRealmRoles (GetRealmRole)": func() error { return a.AddRealmRoles(ctx, "acme", "u", "r") },
		} {
			var err error
			grown := allocOf(func() { err = call() })
			if grown > 48<<20 {
				t.Errorf("%s at %d values: decoding allocated %d MiB", name, edge.n, grown>>20)
			}
			if edge.over && !errors.Is(err, ErrUnusable) {
				t.Errorf("%s past the budget: %v", name, err)
			}
			if !edge.over && errors.Is(err, ErrUnusable) {
				t.Errorf("%s under the budget is refused: %v", name, err)
			}
		}
	}
}

// TestAListOfClientsThatAnswers404IsConfirmed: a 404 of the list of all the clients says that the realm is gone only once the
// list of the realms confirms it (the reviews of f684f820): a proxy that answers 404 while the realm is listed is no verdict.
func TestAListOfClientsThatAnswers404IsConfirmed(t *testing.T) {
	ctx := context.Background()
	_, err := startProxied(t, &proxiedKeycloak{proxied: true, realms: []string{"acme"}}).ListClients(ctx, "acme")
	if err == nil || errors.Is(err, ErrNotFound) || !ListedNotFound(err) {
		t.Errorf("a listed realm: %v", err)
	}
	if _, err := startProxied(t, &proxiedKeycloak{proxied: true, realms: []string{"other"}}).ListClients(ctx, "acme"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a realm that the list does not show: %v, want ErrNotFound", err)
	}
}

// tokenRefused answers the token endpoint with 403 and a JSON error that a proxy or a tenant may have written.
type tokenRefused struct{ *proxiedKeycloak }

func (h tokenRefused) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"access_denied","error_description":"a-text-of-the-answer"}`)
		return
	}
	h.proxiedKeycloak.ServeHTTP(w, r)
}

// TestALoginErrorKeepsNoTextOfTheAnswer holds n9 of lsn-main's review of f684f820: the error of a refused login says its status,
// never the text of the answer, which reaches conditions that teams read.
func TestALoginErrorKeepsNoTextOfTheAnswer(t *testing.T) {
	_, err := startHandler(t, tokenRefused{&proxiedKeycloak{}}).GetRealm(context.Background(), "acme")
	if err == nil || strings.Contains(err.Error(), "a-text-of-the-answer") || !strings.Contains(err.Error(), "403") ||
		!strings.Contains(err.Error(), "access_denied") {
		t.Errorf("a refused login: %v", err)
	}
}

// TestDecodeListStopsAtItsBound holds R10 of reviewer B: the bound on the entries stops decoding when it is reached, not after
// every entry is decoded: many small valid entries cost what the bound allows, no more.
func TestDecodeListStopsAtItsBound(t *testing.T) {
	body := []byte("[" + strings.TrimSuffix(strings.Repeat(`{"id":"1","clientId":"c"},`, 40000), ",") + "]")
	if len(body) > 2<<20 {
		t.Fatalf("a body of %d bytes", len(body))
	}
	var err error
	grown := allocOf(func() { _, err = decodeList(body, maxListedClients, clientEntryBounds, (*listedClient).valid) })
	if err == nil {
		t.Fatal("40000 clients: no error")
	}
	if grown > 4<<20 {
		t.Errorf("decoding allocated %d KiB before it stopped", grown>>10)
	}
}

// TestA2xxThatIsNotJSONIsNoAnswerForGocloak: a 200 page of a proxy where gocloak decodes (the users of a realm) is an error, never
// an empty answer that a reader would take for "no such user".
func TestA2xxThatIsNotJSONIsNoAnswerForGocloak(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "[]")
	}))
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	a, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second},
		ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DisableUser(context.Background(), "acme", "someone"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a 200 page: %v, want an error that is not ErrNotFound", err)
	}
}

// TestNoCookieIsKept holds M1 of the reviews of 2cfb85af: an answer that sets cookies leaves nothing that a later request carries.
func TestNoCookieIsKept(t *testing.T) {
	var carried atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			carried.Store(true)
		}
		http.SetCookie(w, &http.Cookie{Name: "c", Value: strings.Repeat("v", 100)})
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
			return
		}
		writeJSON(w, map[string]any{"realm": "acme", "attributes": map[string]string{}})
	}))
	t.Cleanup(srv.Close)
	a := clientOf(t, srv)
	for range 3 {
		if _, err := a.GetRealm(context.Background(), "acme"); err != nil {
			t.Fatal(err)
		}
	}
	if carried.Load() {
		t.Error("a request carried a cookie that an answer set")
	}
}

// clientOf is a client of the test server srv.
func clientOf(t *testing.T, srv *httptest.Server) *client {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	a, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 2 * time.Second},
		ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	if err != nil {
		t.Fatal(err)
	}
	return a.(*client)
}

// TestAHeldUpgradeNeverHangs holds M3 of lsn-security's review of 2cfb85af: a 101 that hands over a connection and holds it, on an
// Admin call or on the token endpoint, is refused at once, and a second caller is not held by the first.
func TestAHeldUpgradeNeverHangs(t *testing.T) {
	for _, held := range []string{"/admin/realms/acme", "/realms/master/protocol/openid-connect/token"} {
		release := make(chan struct{})
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == held {
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n")
				_ = rw.Flush()
				<-release
				_ = conn.Close()
				return
			}
			writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
		}))
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		admin, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 30 * time.Second},
			ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
		if err != nil {
			t.Fatal(err)
		}
		a := admin.(*client)
		done := make(chan error, 2)
		start := time.Now()
		for range 2 {
			go func() {
				_, err := a.GetRealm(context.Background(), "acme") // no deadline: only the refusal ends it
				done <- err
			}()
		}
		for range 2 {
			select {
			case err := <-done:
				if err == nil {
					t.Errorf("%s: a held 101 is taken for an answer", held)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("%s: a held 101 hangs the call", held)
			}
		}
		if took := time.Since(start); took > 500*time.Millisecond {
			t.Errorf("%s: a held 101 took %v to be refused", held, took)
		}
		close(release)
		srv.Close()
	}
}

// TestARefusalOfTheTransportIsNoProbeVerdict holds S3 of lsn-security's review of 2cfb85af: a list of the realms that the
// transport refuses (compressed, not JSON, over its bounds) is an answer that the operator cannot use, and a redirect is its status
// (S1 of lsn-main's review of 374d9fdb); none is a refusal, a listed realm or a confirmed 404.
func TestARefusalOfTheTransportIsNoProbeVerdict(t *testing.T) {
	ctx := context.Background()
	old := realmListBounds
	realmListBounds = answerBounds{body: 4 << 10, values: old.values}
	t.Cleanup(func() { realmListBounds = old })
	for name, c := range map[string]struct {
		k      *proxiedKeycloak
		usable bool
	}{
		"gzip":     {&proxiedKeycloak{proxied: true, listBody: `[{"realm":"acme"}]`, listEncoding: "gzip"}, false},
		"not JSON": {&proxiedKeycloak{proxied: true, listBody: `[{"realm":"acme"}]`, listType: "text/html"}, false},
		"over":     {&proxiedKeycloak{proxied: true, listBody: `[{"realm":"other"}` + strings.Repeat(" ", 8<<10) + `]`}, false},
		"redirect": {&proxiedKeycloak{proxied: true, listStatus: http.StatusFound}, true},
		// usable here: a status, neither unusable nor unanswered.
	} {
		_, err := startProxied(t, c.k).GetRealm(ctx, "acme")
		var e *Error
		if !errors.As(err, &e) || !e.Unconfirmed || e.ProbeForbidden || ListedNotFound(err) || errors.Is(err, ErrNotFound) ||
			errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v (%+v)", name, err, e)
			continue
		}
		if e.ProbeUnanswered || !c.usable != e.ProbeUnusable || c.usable != (e.ProbeStatus == http.StatusFound) {
			t.Errorf("%s: unanswered %v, unusable %v, status %d", name, e.ProbeUnanswered, e.ProbeUnusable, e.ProbeStatus)
		}
	}
}

// TestProbeAnswered: a 404 whose list answered as Keycloak does (it names the realm, or a JSON list over its bounds) says that the
// token of the operator is good; a list that is a page or not a list does not (lsn-security's R11 on ef05e0d1).
func TestProbeAnswered(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnusable: true, ProbeOverBounds: true}, true},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnusable: true}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true}, true},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnanswered: true}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeStatus: 500}, false},
		{&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnusable: true, Login: true}, false},
		{&Error{Status: http.StatusForbidden}, false},
	} {
		if got := ProbeAnswered(c.err); got != c.want {
			t.Errorf("%v: %v", c.err, got)
		}
	}
}

// TestIdsAndOpsAreBounded holds S7 of lsn-security's review of 2cfb85af: a listed client with an id over 255 bytes is no list, and an
// op that names a long id gives an error of bounded text.
func TestIdsAndOpsAreBounded(t *testing.T) {
	long := strings.Repeat("i", 300)
	k := &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json",
		clientsBody: `[{"id":"` + long + `","clientId":"docs","attributes":{}},{"id":"2","clientId":"realm-management","attributes":{}}]`}
	if _, err := startProxied(t, k).ListClients(context.Background(), "acme"); err == nil {
		t.Error("a client with an id of 300 bytes is listed")
	}
	e := &Error{Op: "delete client " + strings.Repeat("x", 200000) + " in realm acme", Status: http.StatusForbidden}
	if len(e.Error()) > 512 {
		t.Errorf("an error of %d bytes", len(e.Error()))
	}
}

// TestAPartialListIsNoView holds S6 of lsn-main's review of 2cfb85af: a client listed without its attributes, or a list of all the
// clients without realm-management, is a refusal (NoView), never a list to act on.
func TestAPartialListIsNoView(t *testing.T) {
	for name, body := range map[string]string{
		"no attributes":       `[{"id":"1","clientId":"docs"},{"id":"2","clientId":"realm-management","attributes":{}}]`,
		"no realm-management": `[{"id":"1","clientId":"docs","attributes":{}}]`,
	} {
		_, err := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK,
			clientsType: "application/json", clientsBody: body}).ListClients(context.Background(), "acme")
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}

// TestCountingAllocatesNothing: the counter of values reads the bytes, and the media types are the ones that resty decodes.
func TestCountingAllocatesNothing(t *testing.T) {
	body := []byte(`{"a":[1,2,3,{"b":"c"}],"d":true}`)
	if n := testing.AllocsPerRun(10, func() { _ = jsonValuesOver(body, 100) }); n > 0 {
		t.Errorf("%v allocations", n)
	}
	for ct, want := range map[string]bool{"application/json": true, "application/problem+json": true,
		"application/json; charset=utf-8": true, "foo/bar+json": false, "text/json": false, "text/html": false} {
		if jsonContentType(ct) != want {
			t.Errorf("%s: %v", ct, !want)
		}
	}
}

// TestAnEntryIsCheckedBeforeItIsDecoded holds S2 of lsn-main's review of 2cfb85af: one client whose mappers are many empty objects
// is refused before it becomes a structure per object.
func TestAnEntryIsCheckedBeforeItIsDecoded(t *testing.T) {
	body := []byte(`[{"id":"1","clientId":"c","attributes":{},"protocolMappers":` + emptyObjects(150000) + `}]`)
	if len(body) > 1<<20 {
		t.Fatalf("a body of %d bytes", len(body))
	}
	var err error
	grown := allocOf(func() { _, err = decodeList(body, maxListedClients, clientEntryBounds, (*listedClient).valid) })
	if err == nil {
		t.Fatal("an entry of 150000 mappers: no error")
	}
	if grown > 6<<20 {
		t.Errorf("checking the entry allocated %d MiB", grown>>20)
	}
}

// TestTheBoundsOfARealmAndAClient: a realm with more attributes than the operator reads, and a client with more mappers, are no
// answer to act on (the re-checks of lsn-security on a979a23f).
func TestTheBoundsOfARealmAndAClient(t *testing.T) {
	ctx := context.Background()
	var attrs strings.Builder
	for i := range maxRealmAttributes + 1 {
		if i > 0 {
			attrs.WriteString(",")
		}
		fmt.Fprintf(&attrs, `"a%d":"v"`, i)
	}
	k := &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{` + attrs.String() + `}}`}
	if _, err := startProxied(t, k).GetRealm(ctx, "acme"); err == nil {
		t.Errorf("a realm of %d attributes is read", maxRealmAttributes+1)
	}
	mappers := strings.TrimSuffix(strings.Repeat(`{"name":"m"},`, maxClientMappers+1), ",")
	k = &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json",
		clientsBody: `[{"id":"1","clientId":"docs","attributes":{},"protocolMappers":[` + mappers + `]},` +
			`{"id":"2","clientId":"realm-management","attributes":{}}]`}
	if _, err := startProxied(t, k).ListClients(ctx, "acme"); err == nil {
		t.Errorf("a client of %d mappers is listed", maxClientMappers+1)
	}
}

// TestTheRequestsAskForNoCompressionAndBoundTheHeaders: every request asks for an answer that is not compressed, and an answer
// whose headers are over their bound is no answer.
func TestTheRequestsAskForNoCompressionAndBoundTheHeaders(t *testing.T) {
	var asked atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.Header.Get("Accept-Encoding"))
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/admin/realms/")
		if name == "big" {
			w.Header().Set("X-Filler", strings.Repeat("h", maxResponseHeaders+1024))
		}
		writeJSON(w, map[string]any{"realm": name, "attributes": map[string]string{}})
	}))
	t.Cleanup(srv.Close)
	a := clientOf(t, srv)
	if _, err := a.GetRealm(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	if got, _ := asked.Load().(string); got != "identity" {
		t.Errorf("Accept-Encoding %q, want identity", got)
	}
	if _, err := a.GetRealm(context.Background(), "big"); err == nil {
		t.Error("an answer with headers over their bound is read")
	}
}

// TestAClient404IsConfirmedByItsRealm: a 404 of a client is confirmed by the read of its realm, which is there; no list of every
// realm is read for it (S1 of lsn-main's review of a979a23f).
func TestAClient404IsConfirmedByItsRealm(t *testing.T) {
	k := &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json", realmBody: `{"realm":"acme","attributes":{}}`}
	err := startProxied(t, k).DeleteClient(context.Background(), "acme", "id-1")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a client 404 in a realm that reads: %v, want ErrNotFound", err)
	}
	if k.lists != 0 {
		t.Errorf("the list of the realms was read %d times", k.lists)
	}
}

// TestABodyThatNeverEndsIsClosedOnCancel: a 200 whose body never ends is closed when the request is cancelled, whatever the timeout
// of the client (M3 of lsn-security's review of 2cfb85af).
func TestABodyThatNeverEndsIsClosedOnCancel(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"realm":"acme","attributes":{`)
		w.(http.Flusher).Flush()
		<-release
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	a, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 30 * time.Second},
		ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	if _, err := a.GetRealm(ctx, "acme"); err == nil {
		t.Error("a body that never ends is read")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the cancel took %v to end the read", took)
	}
}

// TestALongDisplayNameNeverHidesTheList holds M1 of lsn-main's review of a979a23f: one realm whose HTML display name is 300 KiB, and
// one whose name no Suite can have, leave the list usable: a 404 of another realm is confirmed.
func TestALongDisplayNameNeverHidesTheList(t *testing.T) {
	list := `[{"realm":"big","displayNameHtml":"` + strings.Repeat("x", 300<<10) + `"},{"realm":"` + strings.Repeat("n", 300) +
		`"},{"realm":"master"}]`
	_, err := startProxied(t, &proxiedKeycloak{listBody: list}).GetRealm(context.Background(), "acme")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a 404 with a long display name in the list: %v, want a confirmed ErrNotFound", err)
	}
}

// TestAListOfManyRealmsConfirms: a list of many realms, under its bounds, confirms a 404 (lsn-main's S9 on a979a23f).
func TestAListOfManyRealmsConfirms(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := range maxListedRealms - 1 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"%d","realm":"r%d","displayName":"r%d","enabled":true}`, i, i, i)
	}
	b.WriteString("]")
	_, err := startProxied(t, &proxiedKeycloak{proxied: false, listBody: b.String()}).GetRealm(context.Background(), "acme")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("a list of %d realms: %v, want a confirmed ErrNotFound", maxListedRealms-1, err)
	}
}

// TestAnEntryOfManyValuesIsCheckedBeforeDecoding: an entry under the bytes of an entry with more values than it may have is refused
// before it is decoded (lsn-main's S9 on a979a23f).
func TestAnEntryOfManyValuesIsCheckedBeforeDecoding(t *testing.T) {
	var attrs strings.Builder
	for i := range maxEntryValues + 100 {
		if i > 0 {
			attrs.WriteString(",")
		}
		fmt.Fprintf(&attrs, `"a%d":"v"`, i)
	}
	body := []byte(`[{"id":"1","clientId":"c","attributes":{` + attrs.String() + `}}]`)
	if len(body) > maxEntryBytes {
		t.Fatalf("an entry of %d bytes", len(body))
	}
	var err error
	grown := allocOf(func() { _, err = decodeList(body, maxListedClients, clientEntryBounds, (*listedClient).valid) })
	if err == nil {
		t.Fatal("an entry of too many values is decoded")
	}
	if grown > 128<<10 {
		t.Errorf("checking the entry allocated %d KiB", grown>>10)
	}
}

// realmNotFoundServer answers the realm lsn_check with status, type and body, and the list of the realms with list.
func realmNotFoundServer(t *testing.T, status int, ct, body, list string) *client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/master/protocol/openid-connect/token":
			writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300, "token_type": "Bearer"})
		case "/admin/realms":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, list)
		default:
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}))
	t.Cleanup(srv.Close)
	return clientOf(t, srv)
}

// TestTheAdminNotFoundVerdict holds the gate design of lsn-main and lsn-security on a979a23f: only Keycloak's own JSON 404 of a realm
// sets AdminNotFound; a page, another message, another type, a non-object or a 403 never does.
func TestTheAdminNotFoundVerdict(t *testing.T) {
	ctx := context.Background()
	refused := `[{"realm":"other"}]`
	for name, c := range map[string]struct {
		status   int
		ct, body string
		want     bool
	}{
		"Keycloak's 404":        {http.StatusNotFound, "application/json", `{"error":"Realm not found."}`, true},
		"with other fields":     {http.StatusNotFound, "application/json", `{"error":"Realm not found.","x":1}`, false}, // F1
		"with its description":  {http.StatusNotFound, "application/json", `{"error":"Realm not found.","error_description":null}`, true},
		"another message":       {http.StatusNotFound, "application/json", `{"error":"Not found"}`, false},
		"a text/html type":      {http.StatusNotFound, "text/html", `{"error":"Realm not found."}`, false},
		"an HTML page":          {http.StatusNotFound, "text/html", proxyPage, false},
		"not an object":         {http.StatusNotFound, "application/json", `["Realm not found."]`, false},
		"an error not a string": {http.StatusNotFound, "application/json", `{"error":{"m":"Realm not found."}}`, false},
		"a JSON 403":            {http.StatusForbidden, "application/json", `{"error":"Realm not found."}`, false},
	} {
		_, err := realmNotFoundServer(t, c.status, c.ct, c.body, refused).GetRealm(ctx, "lsn_check")
		if RealmNotFoundAnswer(err) != c.want {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// TestNoAnswer: a transport error of the client and a gateway status are no answer; a refused redirect, an unusable answer and an
// error that did not come through the client are not.
func TestNoAnswer(t *testing.T) {
	for err, want := range map[error]bool{
		wrap("read realm x", &url.Error{Op: "Get", URL: "https://kc.example.org", Err: errors.New("connection refused")}): true,
		wrap("read realm x", context.DeadlineExceeded):                                                                    true,
		// The same errors not through the client: the Kubernetes API (S3 of lsn-main's review of 374d9fdb).
		&url.Error{Op: "Get", URL: "https://kc.example.org", Err: errors.New("connection refused")}: false,
		context.DeadlineExceeded: false,
		wrap("read realm x", &url.Error{Op: "Get", URL: "https://kc.example.org", Err: &refusedStatus{302}}): false,
		&Error{Status: http.StatusBadGateway}:                                          true,
		&Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnanswered: true}:  true,
		&Error{Status: http.StatusNotFound}:                                            false,
		&Error{Unusable: true}:                                                         false,
		&url.Error{Op: "Get", URL: "https://kc.example.org", Err: &refusedStatus{302}}: false,
		fmt.Errorf("apply: %w", errors.New("forbidden by the API server")):             false,
	} {
		if NoAnswer(err) != want {
			t.Errorf("%v: %v", err, !want)
		}
	}
}

// TestTheMasterRealmHasItsOwnClient: in the master realm, the client that every realm has is master-realm.
func TestTheMasterRealmHasItsOwnClient(t *testing.T) {
	k := &proxiedKeycloak{realms: []string{"master"}, clientsStatus: http.StatusOK, clientsType: "application/json",
		clientsBody: `[{"id":"1","clientId":"lsn-operator","attributes":{}},{"id":"2","clientId":"master-realm","attributes":{}}]`}
	if _, err := startProxied(t, k).ListClients(context.Background(), MasterRealm); err != nil {
		t.Errorf("the clients of master: %v", err)
	}
}

// TestAClientIDCountsCharacters: the bound of an id is 255 characters, as Keycloak counts them, not bytes.
func TestAClientIDCountsCharacters(t *testing.T) {
	id := strings.Repeat("é", 200) // 200 characters, 400 bytes
	body := `[{"id":"1","clientId":"` + id + `","attributes":{}},{"id":"2","clientId":"realm-management","attributes":{}}]`
	k := &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json", clientsBody: body}
	if _, err := startProxied(t, k).ListClients(context.Background(), "acme"); err != nil {
		t.Errorf("a clientId of 200 characters: %v", err)
	}
}

// TestOneListOfTheRealmsPerPass: with the memo of a pass, two 404s that the list confirms read it once; a realm made in the pass
// makes it be read again.
func TestOneListOfTheRealmsPerPass(t *testing.T) {
	k := &proxiedKeycloak{realms: []string{"master"}}
	a := startProxied(t, k)
	ctx := WithProbeMemo(context.Background())
	_, _ = a.GetRealm(ctx, "acme")
	_, _ = a.GetRealm(ctx, "other")
	if k.lists != 1 {
		t.Errorf("the list was read %d times in a pass, want 1", k.lists)
	}
	a.forgetRealmNames(ctx)
	_, _ = a.GetRealm(ctx, "acme")
	if k.lists != 2 {
		t.Errorf("the list was read %d times after it was forgotten, want 2", k.lists)
	}
}

// TestTheRoleMappingsAreBounded: role mappings over maxRoleNames are refused (S2 of lsn-main's review of a979a23f).
func TestTheRoleMappingsAreBounded(t *testing.T) {
	roles := strings.TrimSuffix(strings.Repeat(`{"name":"r"},`, maxRoleNames+1), ",")
	a := realmNotFoundServer(t, http.StatusOK, "application/json", `{"realmMappings":[`+roles+`]}`, `[]`)
	if _, err := a.RoleMappings(context.Background(), "master", "u"); err == nil {
		t.Errorf("%d roles are read", maxRoleNames+1)
	}
}
