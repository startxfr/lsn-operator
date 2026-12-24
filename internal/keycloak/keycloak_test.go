/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKeycloak answers the Admin API calls of the bootstrap, as Keycloak 26 does.
type fakeKeycloak struct {
	t  *testing.T
	mu sync.Mutex
	// logins counts the token requests; tokenStatus, when set, is their answer.
	logins      int
	tokenStatus int
	// tokenBody, when set, is the body of a 400 answer of the token endpoint, in place of "Account disabled".
	tokenBody string
	// failNext answers the next Admin call with this status, once.
	failNext int
	// unauthorized answers every Admin call with 401.
	unauthorized bool
	clients      map[string]map[string]any // by id
	users        map[string]map[string]any // by id
	grants       []string
	scopes       []string
	lastBody     map[string]any
}

func newFakeKeycloak(t *testing.T) *fakeKeycloak {
	return &fakeKeycloak{t: t, clients: map[string]map[string]any{},
		users: map[string]map[string]any{"user-admin": {"id": "user-admin", "username": "temp-admin", "enabled": true}}}
}

func (k *fakeKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	path := r.URL.Path
	if path == "/realms/master/protocol/openid-connect/token" {
		k.login(w, r)
		return
	}
	if !strings.HasPrefix(path, "/admin/realms/master/") {
		http.NotFound(w, r)
		return
	}
	if want := fmt.Sprintf("Bearer token-%d", k.logins); r.Header.Get("Authorization") != want {
		k.t.Errorf("%s %s: Authorization %q, want %q", r.Method, path, r.Header.Get("Authorization"), want)
	}
	if k.unauthorized {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if k.failNext != 0 {
		w.WriteHeader(k.failNext)
		_, _ = io.WriteString(w, `{"errorMessage":"refused"}`)
		k.failNext = 0
		return
	}
	k.admin(w, r, strings.TrimPrefix(path, "/admin/realms/master/"))
}

// admin answers one Admin API call on the master realm; rest is the path after the realm.
func (k *fakeKeycloak) admin(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if parts[0] == "clients" {
		k.clientsAPI(w, r, rest, parts)
		return
	}
	switch {
	case r.Method == http.MethodGet && rest == "roles/create-realm":
		writeJSON(w, map[string]any{"id": "role-1", "name": "create-realm"})
	case r.Method == http.MethodGet && strings.HasPrefix(rest, "roles/"):
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"Could not find role"}`)
	case r.Method == http.MethodGet && rest == "users":
		list := []map[string]any{}
		for _, u := range k.users {
			if u["username"] == r.URL.Query().Get("username") {
				list = append(list, u)
			}
		}
		writeJSON(w, list)
	case r.Method == http.MethodPut && len(parts) == 2 && parts[0] == "users":
		body := k.decode(r)
		if _, ok := k.users[parts[1]]; !ok {
			http.NotFound(w, r)
			return
		}
		// A PUT of a user changes the fields that it sends.
		for key, value := range body {
			k.users[parts[1]][key] = value
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && len(parts) == 4 && parts[0] == "users" && parts[2] == "role-mappings":
		var roles []map[string]any
		if err := json.NewDecoder(r.Body).Decode(&roles); err != nil {
			k.t.Error(err)
		}
		for _, role := range roles {
			k.grants = append(k.grants, parts[1]+":"+fmt.Sprint(role["name"]))
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && rest == "client-scopes":
		writeJSON(w, []map[string]any{{"id": "scope-1", "name": "profile"}, {"id": "scope-2", "name": AdminScope}})
	default:
		k.t.Errorf("unexpected call %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

// clientsAPI answers the calls on clients/.
func (k *fakeKeycloak) clientsAPI(w http.ResponseWriter, r *http.Request, rest string, parts []string) {
	switch {
	case r.Method == http.MethodGet && rest == "clients":
		list := []map[string]any{}
		for _, c := range k.clients {
			if c["clientId"] == r.URL.Query().Get("clientId") {
				list = append(list, c)
			}
		}
		writeJSON(w, list)
	case r.Method == http.MethodPost && rest == "clients":
		body := k.decode(r)
		for _, c := range k.clients {
			if c["clientId"] == body["clientId"] {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"errorMessage":"Client lsn-operator already exists"}`)
				return
			}
		}
		id := fmt.Sprintf("uuid-%d", len(k.clients)+1)
		body["id"] = id
		k.clients[id] = body
		w.Header().Set("Location", "https://"+r.Host+"/admin/realms/master/clients/"+id)
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut && len(parts) == 2 && parts[0] == "clients":
		body := k.decode(r)
		if _, ok := k.clients[parts[1]]; !ok {
			http.NotFound(w, r)
			return
		}
		k.clients[parts[1]] = body
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut && len(parts) == 4 && parts[2] == "default-client-scopes":
		k.scopes = append(k.scopes, parts[1]+":"+parts[3])
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && len(parts) == 3 && parts[2] == "client-secret":
		value := k.clients[parts[1]]["secret"]
		if value == nil || value == "" {
			value = "a-secret-of-" + parts[1] // a client that was never given one: a real Keycloak makes its secret
		}
		writeJSON(w, map[string]any{"type": "secret", "value": value})
	case r.Method == http.MethodGet && len(parts) == 3 && parts[2] == "service-account-user":
		writeJSON(w, map[string]any{"id": "user-" + parts[1], "username": "service-account-lsn-operator"})
	default:
		k.t.Errorf("unexpected call %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

// login answers the token endpoint.
func (k *fakeKeycloak) login(w http.ResponseWriter, r *http.Request) {
	k.logins++
	if err := r.ParseForm(); err != nil {
		k.t.Error(err)
	}
	if k.tokenStatus != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(k.tokenStatus)
		if k.tokenStatus == http.StatusBadRequest {
			body := k.tokenBody
			if body == "" {
				body = `{"error":"invalid_grant","error_description":"Account disabled"}`
			}
			_, _ = io.WriteString(w, body)
			return
		}
		_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
		return
	}
	writeJSON(w, map[string]any{"access_token": fmt.Sprintf("token-%d", k.logins), "expires_in": 300,
		"token_type": "Bearer", "grant": r.PostForm.Get("grant_type")})
}

func (k *fakeKeycloak) decode(r *http.Request) map[string]any {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		k.t.Error(err)
	}
	k.lastBody = body
	return body
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// start runs the fake over TLS and returns a client that trusts its certificate.
func start(t *testing.T, creds Credentials) (*fakeKeycloak, *client) {
	t.Helper()
	k := newFakeKeycloak(t)
	srv := httptest.NewTLSServer(k)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	a, err := New(Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second}, creds)
	if err != nil {
		t.Fatal(err)
	}
	return k, a.(*client)
}

func TestBootstrapCalls(t *testing.T) {
	ctx := context.Background()
	k, a := start(t, AdminPassword{Username: "temp-admin", Password: "initial"})

	if _, err := a.FindClient(ctx, MasterRealm, "lsn-operator"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindClient before create: %v, want ErrNotFound", err)
	}
	want := OIDCClient{ClientID: "lsn-operator", Enabled: true, ServiceAccountsEnabled: true,
		Secret: "op-secret", Attributes: map[string]string{ManagedAttribute: "true"}}
	id, err := a.CreateClient(ctx, MasterRealm, want)
	if err != nil || id != "uuid-1" {
		t.Fatalf("CreateClient: %q, %v", id, err)
	}
	if k.lastBody["publicClient"] != false || k.lastBody["standardFlowEnabled"] != false ||
		k.lastBody["directAccessGrantsEnabled"] != false || k.lastBody["frontchannelLogout"] != false {
		t.Errorf("a confidential service-account client must turn the other flows off: %v", k.lastBody)
	}
	if _, err := a.CreateClient(ctx, MasterRealm, want); !errors.Is(err, ErrConflict) {
		t.Errorf("CreateClient twice: %v, want ErrConflict", err)
	}
	got, err := a.FindClient(ctx, MasterRealm, "lsn-operator")
	if err != nil || got.ID != "uuid-1" || !got.Managed() || !got.ServiceAccountsEnabled {
		t.Fatalf("FindClient: %+v, %v", got, err)
	}
	got.Secret = "rotated"
	if err := a.UpdateClient(ctx, MasterRealm, *got); err != nil {
		t.Fatal(err)
	}
	if s, err := a.ClientSecret(ctx, MasterRealm, id); err != nil || s != "rotated" {
		t.Errorf("ClientSecret: %q, %v", s, err)
	}
	user, err := a.ServiceAccountUserID(ctx, MasterRealm, id)
	if err != nil || user != "user-uuid-1" {
		t.Fatalf("ServiceAccountUserID: %q, %v", user, err)
	}
	if err := a.AddRealmRoles(ctx, MasterRealm, user, "create-realm"); err != nil {
		t.Fatal(err)
	}
	if err := a.AddRealmRoles(ctx, MasterRealm, user, "no-such-role"); !errors.Is(err, ErrNotFound) {
		t.Errorf("AddRealmRoles of a missing role: %v, want ErrNotFound", err)
	}
	if err := a.AddDefaultClientScope(ctx, MasterRealm, id, AdminScope); err != nil {
		t.Fatal(err)
	}
	if err := a.AddDefaultClientScope(ctx, MasterRealm, id, "no-such-scope"); !errors.Is(err, ErrScopeNotFound) {
		t.Errorf("AddDefaultClientScope of a missing scope: %v, want ErrNotFound", err)
	}
	if !slices.Equal(k.grants, []string{"user-uuid-1:create-realm"}) || !slices.Equal(k.scopes, []string{"uuid-1:scope-2"}) {
		t.Errorf("grants %v, default scopes %v", k.grants, k.scopes)
	}
	if err := a.Login(ctx); err != nil {
		t.Fatal(err)
	}
	// One login for all the calls: the token is cached.
	if k.logins != 1 {
		t.Errorf("%d logins, want 1", k.logins)
	}
}

func TestTokenRenewal(t *testing.T) {
	ctx := context.Background()
	k, a := start(t, ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	now := time.Now()
	a.now = func() time.Time { return now }
	if _, err := a.ClientSecret(ctx, MasterRealm, "x"); err != nil {
		t.Fatal(err)
	}
	// Within the lifetime of the token (300 s, renewed 30 s early): no new login.
	now = now.Add(260 * time.Second)
	if _, err := a.ClientSecret(ctx, MasterRealm, "x"); err != nil || k.logins != 1 {
		t.Fatalf("logins %d, %v; want 1", k.logins, err)
	}
	now = now.Add(20 * time.Second)
	if _, err := a.ClientSecret(ctx, MasterRealm, "x"); err != nil || k.logins != 2 {
		t.Fatalf("logins %d, %v; want 2 once the token is about to expire", k.logins, err)
	}
}

func TestUnauthorizedRetriesOnce(t *testing.T) {
	ctx := context.Background()
	k, a := start(t, ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	// A revoked token: 401 once, then the new token works.
	k.failNext = http.StatusUnauthorized
	if _, err := a.ClientSecret(ctx, MasterRealm, "x"); err != nil {
		t.Fatalf("after one 401: %v", err)
	}
	if k.logins != 2 {
		t.Errorf("%d logins, want 2", k.logins)
	}
	// Still 401 with a new token, as without the kc-admin-api scope: ErrUnauthorized.
	k.unauthorized = true
	_, err := a.ClientSecret(ctx, MasterRealm, "x")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("%v, want ErrUnauthorized", err)
	}
	if k.logins != 3 {
		t.Errorf("%d logins, want 3 (one retry only)", k.logins)
	}
}

func TestErrors(t *testing.T) {
	ctx := context.Background()
	k, a := start(t, ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"})
	k.failNext = http.StatusForbidden
	_, err := a.FindClient(ctx, MasterRealm, "docs")
	var e *Error
	if !errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotFound) || !errors.As(err, &e) ||
		e.Op != "find client docs in realm master" {
		t.Errorf("403: %v", err)
	}
	if err := a.UpdateClient(ctx, MasterRealm, OIDCClient{ClientID: "docs"}); err == nil {
		t.Error("UpdateClient without an id must fail")
	}

	// Refused credentials.
	k.tokenStatus = http.StatusUnauthorized
	a.token = ""
	_, err = a.FindClient(ctx, MasterRealm, "docs")
	if !errors.Is(err, ErrUnauthorized) || !strings.HasPrefix(err.Error(), "log in to the master realm") {
		t.Errorf("refused login: %v", err)
	}
	if strings.Contains(err.Error(), "op-secret") {
		t.Errorf("the error shows the secret: %v", err)
	}
}

func TestTLSTrust(t *testing.T) {
	k := newFakeKeycloak(t)
	srv := httptest.NewTLSServer(k)
	defer srv.Close()
	// Without the CA, the self-signed certificate is refused.
	a, err := New(Config{URL: srv.URL}, ClientCredentials{ClientID: "lsn-operator", Secret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.FindClient(context.Background(), MasterRealm, "docs")
	var uerr *url.Error
	if err == nil || !errors.As(err, &uerr) || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("untrusted certificate: %v", err)
	}
	if _, err := New(Config{URL: srv.URL, CA: []byte("not a certificate")}, nil); err == nil {
		t.Error("a CA without a certificate must be refused")
	}
	for _, u := range []string{"", "auth.example.com", "ftp://auth.example.com"} {
		if _, err := New(Config{URL: u}, nil); err == nil {
			t.Errorf("URL %q must be refused", u)
		}
	}
}

func TestFake(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	if _, err := f.FindClient(ctx, MasterRealm, "lsn-operator"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	id, err := f.CreateClient(ctx, MasterRealm, OIDCClient{ClientID: "lsn-operator", ServiceAccountsEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, MasterRealm, OIDCClient{ClientID: "lsn-operator"}); !errors.Is(err, ErrConflict) {
		t.Errorf("%v", err)
	}
	if s, _ := f.ClientSecret(ctx, MasterRealm, id); s == "" {
		t.Error("a confidential client gets a secret")
	}
	user, err := f.ServiceAccountUserID(ctx, MasterRealm, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddRealmRoles(ctx, MasterRealm, user, "create-realm", "create-realm"); err != nil {
		t.Fatal(err)
	}
	if err := f.AddDefaultClientScope(ctx, MasterRealm, id, AdminScope); err != nil {
		t.Fatal(err)
	}
	if got := f.RealmRoles(MasterRealm, user); !slices.Equal(got, []string{"create-realm"}) {
		t.Errorf("roles %v", got)
	}
	if got := f.DefaultScopes(MasterRealm, id); !slices.Equal(got, []string{AdminScope}) {
		t.Errorf("scopes %v", got)
	}
	if err := f.Login(ctx); err != nil {
		t.Fatal(err)
	}
	f.LoginErr = &Error{Op: "log in", Status: 401}
	if err := f.Login(ctx); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("LoginErr: %v", err)
	}
	f.Err = ErrForbidden
	if _, err := f.FindClient(ctx, MasterRealm, "lsn-operator"); !errors.Is(err, ErrForbidden) {
		t.Errorf("%v", err)
	}
}

func TestDisableUser(t *testing.T) {
	ctx := context.Background()
	k, a := start(t, AdminPassword{Username: "temp-admin", Password: "initial"})
	if err := a.DisableUser(ctx, MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	if enabled, _ := k.users["user-admin"]["enabled"].(bool); enabled {
		t.Errorf("the user is still enabled: %v", k.users["user-admin"])
	}
	// Only the switch is sent, not the whole record (the user profile of Keycloak 26 may refuse or strip it).
	if len(k.lastBody) != 2 || k.lastBody["id"] != "user-admin" {
		t.Errorf("the update is not minimal: %v", k.lastBody)
	}
	// Disabling it again is not an error.
	if err := a.DisableUser(ctx, MasterRealm, "temp-admin"); err != nil {
		t.Errorf("a second disable: %v", err)
	}
	if err := a.DisableUser(ctx, MasterRealm, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a user that does not exist: %v, want ErrNotFound", err)
	}
}

// TestADisabledAccountIsRefused checks that a password grant answered 400 invalid_grant is a refusal of the credentials, and
// that only "Account disabled" says that the account is disabled (lsn-main). On Keycloak 26.0.0 a wrong password or a brute-force
// lockout answer 401 invalid_grant (token_test.go); a 400 invalid_grant with another description (an account not fully set up, an
// older Keycloak) must not be taken for a disabled account either.
func TestADisabledAccountIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		disabled   bool
	}{
		{"a disabled account", "", true},
		{"a wrong password", `{"error":"invalid_grant","error_description":"Invalid user credentials"}`, false},
		{"a lockout", `{"error":"invalid_grant","error_description":"Account temporarily disabled"}`, false},
		{"an account not fully set up", `{"error":"invalid_grant","error_description":"Account is not fully set up"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, a := start(t, AdminPassword{Username: "temp-admin", Password: "initial"})
			k.tokenStatus, k.tokenBody = http.StatusBadRequest, tc.body
			err := a.Login(context.Background())
			if !errors.Is(err, ErrUnauthorized) {
				t.Errorf("Login: %v, want ErrUnauthorized", err)
			}
			if errors.Is(err, ErrAccountDisabled) != tc.disabled {
				t.Errorf("Login: %v, disabled = %v, want %v", err, errors.Is(err, ErrAccountDisabled), tc.disabled)
			}
			if err != nil && strings.Contains(err.Error(), "400 Bad Request") {
				t.Errorf("the message mixes two statuses: %v", err)
			}
		})
	}
}

// TestOnlyTheServiceCAIsTrusted checks the pool of a client: the system roots and the CA by default, the CA alone when the operator
// reaches a Keycloak that it runs.
func TestOnlyTheServiceCAIsTrusted(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	only, err := rootPool(Config{CA: ca, OnlyCA: true})
	if err != nil {
		t.Fatal(err)
	}
	system, err := x509.SystemCertPool()
	if err != nil {
		t.Skip("no system pool")
	}
	if len(only.Subjects()) != 1 { //nolint:staticcheck // the count of the roots is the point
		t.Errorf("the pool of OnlyCA has %d certificates, want 1", len(only.Subjects())) //nolint:staticcheck
	}
	both, err := rootPool(Config{CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	if len(both.Subjects()) != len(system.Subjects())+1 && len(system.Subjects()) > 0 { //nolint:staticcheck
		t.Errorf("the default pool has %d certificates, want the roots and one", len(both.Subjects())) //nolint:staticcheck
	}
	if _, err := rootPool(Config{CA: []byte("not pem"), OnlyCA: true}); err == nil {
		t.Error("a CA that holds no certificate was accepted")
	}
}

// TestNewRefusesToTrustOnlyACAThatIsNotThere checks N1: a client that is to trust one CA alone has none to trust when it is given
// nothing, and must not quietly trust the system roots, nor nothing.
func TestNewRefusesToTrustOnlyACAThatIsNotThere(t *testing.T) {
	if _, err := New(Config{URL: "https://kc.example.svc:8443", OnlyCA: true}, ClientCredentials{ClientID: "a", Secret: "b"}); err == nil {
		t.Error("a client with OnlyCA and no CA was made")
	}
	if _, err := rootPool(Config{OnlyCA: true}); err == nil {
		t.Error("a pool with OnlyCA and no CA was made")
	}
	if _, err := New(Config{URL: "https://kc.example.svc:8443"}, ClientCredentials{ClientID: "a", Secret: "b"}); err != nil {
		t.Errorf("a client with the system roots: %v", err)
	}
}
