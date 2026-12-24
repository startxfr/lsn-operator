/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// recorder answers the realm calls with canned bodies and records what it receives.
type recorder struct {
	mu       sync.Mutex
	requests []string          // "METHOD path"
	bodies   map[string]string // by "METHOD path"
	answers  map[string]string // canned JSON by "METHOD path"
	status   map[string]int
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
		writeJSON(w, map[string]any{"access_token": "token", "expires_in": 300})
		return
	}
	key := r.Method + " " + r.URL.EscapedPath()
	rec.requests = append(rec.requests, key)
	b, _ := io.ReadAll(r.Body)
	rec.bodies[key] = string(b)
	if st, ok := rec.status[key]; ok {
		w.WriteHeader(st)
		return
	}
	if strings.HasSuffix(key, "/config") && r.Method == http.MethodPost {
		w.Header().Set("Location", "http://"+r.Host+"/admin/realms/acme/authentication/config/cfg-1")
		w.WriteHeader(http.StatusCreated)
		return
	}
	if a, ok := rec.answers[key]; ok {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, a)
		return
	}
	if key == "GET /admin/realms" {
		writeJSON(w, []map[string]any{{"realm": "master"}}) // the probe of a 404 (confirmNotFound)
		return
	}
	if r.Method == http.MethodPost {
		w.WriteHeader(http.StatusCreated)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func startRecorder(t *testing.T) (*recorder, Admin) {
	t.Helper()
	rec := &recorder{bodies: map[string]string{}, answers: map[string]string{}, status: map[string]int{}}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	a, err := New(Config{URL: srv.URL}, ClientCredentials{ClientID: "lsn-operator", Secret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	return rec, a
}

func TestRealmCalls(t *testing.T) {
	ctx := context.Background()
	rec, a := startRecorder(t)
	rec.answers["GET /admin/realms/acme"] = `{"realm":"acme","enabled":true,"sslRequired":"external",` +
		`"accessTokenLifespan":300,"ssoSessionIdleTimeout":28800,"ssoSessionMaxLifespan":43200,` +
		`"loginWithEmailAllowed":true,"attributes":{"lasuite.startx.fr/managed":"true","cibaExpiresIn":"120"}}`
	got, err := a.GetRealm(ctx, "acme")
	if err != nil || !got.Managed() || got.SSLRequired != "external" || got.SSOSessionMaxLifespan != 43200 ||
		!got.LoginWithEmailAllowed || got.RegistrationAllowed {
		t.Fatalf("GetRealm: %+v, %v", got, err)
	}
	rec.status["GET /admin/realms/gone"] = http.StatusNotFound
	if _, err := a.GetRealm(ctx, "gone"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing realm: %v", err)
	}

	want := Realm{Name: "acme", Enabled: true, SSLRequired: "external", LoginWithEmailAllowed: true,
		AccessTokenLifespan: 300, SSOSessionIdleTimeout: 28800, SSOSessionMaxLifespan: 43200,
		Attributes: map[string]string{ManagedAttribute: "true"}}
	if err := a.CreateRealm(ctx, want); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(rec.bodies["POST /admin/realms/"]), &body); err != nil {
		t.Fatalf("%v; requests %v", err, rec.requests)
	}
	// The false flags are sent: a realm must not keep Keycloak's value when it differs.
	for k, v := range map[string]any{"realm": "acme", "registrationAllowed": false, "rememberMe": false,
		"accessTokenLifespan": float64(300), "sslRequired": "external"} {
		if body[k] != v {
			t.Errorf("create body %s = %v, want %v", k, body[k], v)
		}
	}
	if err := a.UpdateRealm(ctx, want); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteRealm(ctx, "acme"); err != nil {
		t.Fatal(err)
	}

	rec.answers["GET /admin/realms/acme/users/profile"] = `{"attributes":[{"name":"username","validations":{"length":{"min":3}}}],"unmanagedAttributePolicy":"ADMIN_EDIT"}`
	profile, err := a.UserProfile(ctx, "acme")
	if err != nil || !strings.Contains(string(profile), `"validations":{"length":{"min":3}}`) {
		t.Fatalf("the user profile is read as is: %s, %v", profile, err)
	}
	if err := a.SetUserProfile(ctx, "acme", []byte(`{"attributes":[]}`)); err != nil {
		t.Fatal(err)
	}
	if rec.bodies["PUT /admin/realms/acme/users/profile"] != `{"attributes":[]}` {
		t.Errorf("profile body %q", rec.bodies["PUT /admin/realms/acme/users/profile"])
	}
	if err := a.SetUserProfile(ctx, "acme", []byte(`{`)); err == nil {
		t.Error("a profile that is not JSON must be refused")
	}
	for _, want := range []string{"GET /admin/realms/acme", "POST /admin/realms/", "PUT /admin/realms/acme",
		"DELETE /admin/realms/acme", "PUT /admin/realms/acme/users/profile"} {
		if !contains(rec.requests, want) {
			t.Errorf("no request %s in %v", want, rec.requests)
		}
	}
}

func TestFlowCalls(t *testing.T) {
	ctx := context.Background()
	rec, a := startRecorder(t)
	rec.answers["GET /admin/realms/acme/authentication/flows"] = `[{"id":"f1","alias":"browser","topLevel":true,"builtIn":true},` +
		`{"id":"f2","alias":"lsn first broker login","topLevel":true,"builtIn":false}]`
	flows, err := a.Flows(ctx, "acme")
	if err != nil || len(flows) != 2 || flows[1].Alias != "lsn first broker login" || !flows[0].BuiltIn {
		t.Fatalf("Flows: %+v, %v", flows, err)
	}
	if err := a.CreateFlow(ctx, "acme", Flow{Alias: "lsn first broker login", Description: "d"}); err != nil {
		t.Fatal(err)
	}
	var flow map[string]any
	_ = json.Unmarshal([]byte(rec.bodies["POST /admin/realms/acme/authentication/flows"]), &flow)
	if flow["alias"] != "lsn first broker login" || flow["providerId"] != "basic-flow" || flow["topLevel"] != true {
		t.Errorf("flow body %v", flow)
	}

	exec := "/admin/realms/acme/authentication/flows/lsn%20first%20broker%20login/executions"
	rec.answers["GET "+exec] = `[{"id":"e1","providerId":"idp-review-profile","requirement":"REQUIRED","level":0,"index":0,"authenticationConfig":"c1"},` +
		`{"id":"e2","displayName":"lsn user creation or linking","authenticationFlow":true,"requirement":"REQUIRED","level":0,"index":1},` +
		`{"id":"e3","providerId":"idp-create-user-if-unique","requirement":"ALTERNATIVE","level":1,"index":0}]`
	steps, err := a.Executions(ctx, "acme", "lsn first broker login")
	if err != nil || len(steps) != 3 || steps[0].ConfigID != "c1" || steps[1].SubFlow != "lsn user creation or linking" ||
		steps[1].Provider != "" || steps[2].Level != 1 || steps[2].Provider != "idp-create-user-if-unique" {
		t.Fatalf("Executions: %+v, %v", steps, err)
	}
	if err := a.AddExecution(ctx, "acme", "lsn first broker login", "idp-review-profile"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.bodies["POST "+exec+"/execution"], `"provider":"idp-review-profile"`) {
		t.Errorf("execution body %q", rec.bodies["POST "+exec+"/execution"])
	}
	if err := a.AddSubFlow(ctx, "acme", "lsn first broker login", "lsn user creation or linking", "d"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.bodies["POST "+exec+"/flow"], `"alias":"lsn user creation or linking"`) {
		t.Errorf("sub-flow body %q", rec.bodies["POST "+exec+"/flow"])
	}
	if err := a.SetRequirement(ctx, "acme", "lsn first broker login", Execution{ID: "e3", Requirement: "ALTERNATIVE"}); err != nil {
		t.Fatal(err)
	}
	if b := rec.bodies["PUT "+exec]; !strings.Contains(b, `"requirement":"ALTERNATIVE"`) || !strings.Contains(b, `"priority":`) {
		t.Errorf("requirement body %q: Keycloak resets a missing priority", b)
	}

	rec.answers["GET /admin/realms/acme/authentication/config/c1"] = `{"id":"c1","alias":"lsn review profile","config":{}}`
	cfg, err := a.AuthenticatorConfig(ctx, "acme", "c1")
	if err != nil || cfg.Alias != "lsn review profile" || len(cfg.Config) != 0 {
		t.Fatalf("AuthenticatorConfig: %+v, %v", cfg, err)
	}
	cfg.Config = map[string]string{"update.profile.on.first.login": "missing"}
	if err := a.UpdateAuthenticatorConfig(ctx, "acme", *cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.bodies["PUT /admin/realms/acme/authentication/config/c1"], `"update.profile.on.first.login":"missing"`) {
		t.Errorf("config body %q", rec.bodies["PUT /admin/realms/acme/authentication/config/c1"])
	}
	id, err := a.CreateStepConfig(ctx, "acme", "e3", AuthenticatorConfig{Alias: "lsn create unique user",
		Config: map[string]string{"require.password.update.after.registration": "false"}})
	if err != nil || id != "cfg-1" {
		t.Errorf("CreateStepConfig: %q, %v", id, err)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestFakeRealm(t *testing.T) {
	ctx := context.Background()
	f := NewFake()
	if _, err := f.GetRealm(ctx, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := f.CreateRealm(ctx, Realm{Name: "acme", Attributes: map[string]string{ManagedAttribute: "true"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateRealm(ctx, Realm{Name: "acme"}); !errors.Is(err, ErrConflict) {
		t.Errorf("%v", err)
	}
	if err := f.CreateFlow(ctx, "acme", Flow{Alias: "top"}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []func() error{
		func() error { return f.AddExecution(ctx, "acme", "top", "a") },
		func() error { return f.AddSubFlow(ctx, "acme", "top", "sub", "") },
		func() error { return f.AddExecution(ctx, "acme", "sub", "b") },
		func() error { return f.AddExecution(ctx, "acme", "top", "c") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	steps, err := f.Executions(ctx, "acme", "top")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(steps))
	for _, s := range steps {
		got = append(got, strings.Repeat(">", s.Level)+s.Provider+s.SubFlow)
	}
	if strings.Join(got, " ") != "a sub >b c" {
		t.Errorf("steps %v: depth first, as Keycloak lists them", got)
	}
	id, err := f.CreateStepConfig(ctx, "acme", steps[0].ID, AuthenticatorConfig{Alias: "x", Config: map[string]string{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	f.EmptyConfigs("acme")
	if c, _ := f.AuthenticatorConfig(ctx, "acme", id); len(c.Config) != 0 {
		t.Errorf("EmptyConfigs: %v", c.Config)
	}
	f.RemoveRealm("acme")
	if f.HasRealm("acme") {
		t.Error("RemoveRealm")
	}
}

func TestClientCalls(t *testing.T) {
	ctx := context.Background()
	rec, a := startRecorder(t)
	rec.answers["GET /admin/realms/acme/clients"] = `[{"id":"u1","clientId":"docs","name":"Docs","rootUrl":"https://docs.example.com",` +
		`"webOrigins":["https://docs.example.com"],"frontchannelLogout":true,"attributes":{"lasuite.startx.fr/managed":"true"},` +
		`"protocolMappers":[{"name":"siret","protocol":"openid-connect","protocolMapper":"oidc-usermodel-attribute-mapper","config":{"claim.name":"siret"}}]},` +
		`{"id":"u2","clientId":"realm-management","attributes":{}}]`
	list, err := a.ListClients(ctx, "acme")
	if err != nil || len(list) != 2 || !list[0].Managed() || list[0].RootURL != "https://docs.example.com" ||
		len(list[0].ProtocolMappers) != 1 || list[0].ProtocolMappers[0].Config["claim.name"] != "siret" {
		t.Fatalf("ListClients: %+v, %v", list, err)
	}
	if err := a.AddClientMapper(ctx, "acme", "u1", ProtocolMapper{Name: "siret", Protocol: "openid-connect",
		Mapper: "oidc-usermodel-attribute-mapper", Config: map[string]string{"user.attribute": "siret"}}); err != nil {
		t.Fatal(err)
	}
	if b := rec.bodies["POST /admin/realms/acme/clients/u1/protocol-mappers/models"]; !strings.Contains(b, `"protocolMapper":"oidc-usermodel-attribute-mapper"`) {
		t.Errorf("mapper body %q", b)
	}
	rec.answers["GET /admin/realms/acme/clients/u2/roles/view-users"] = `{"id":"r1","name":"view-users"}`
	if err := a.AddClientRoles(ctx, "acme", "user-1", "realm-management", "view-users"); err != nil {
		t.Fatal(err)
	}
	if b := rec.bodies["POST /admin/realms/acme/users/user-1/role-mappings/clients/u2"]; !strings.Contains(b, `"name":"view-users"`) {
		t.Errorf("role body %q; requests %v", b, rec.requests)
	}
	if list[0].Owner() != LegacyOwner || list[1].Owner() != "" || list[1].Managed() || !list[0].FrontchannelLogout {
		t.Errorf("owners %q and %q", list[0].Owner(), list[1].Owner())
	}
	rec.answers["GET /admin/realms/master/users/sa-1/role-mappings"] = `{"realmMappings":[{"id":"r1","name":"create-realm"}],` +
		`"clientMappings":{"docs-realm":{"id":"c9","client":"docs-realm","mappings":[{"id":"r2","name":"manage-realm"},` +
		`{"id":"r3","name":"view-realm"}]}}}`
	roles, err := a.RoleMappings(ctx, MasterRealm, "sa-1")
	if err != nil || !slices.Equal(roles.RealmNames(), []string{"create-realm"}) || len(roles.Clients) != 1 ||
		roles.Clients[0].ID != "c9" || roles.Clients[0].ClientID != "docs-realm" ||
		!slices.Equal(roles.Clients[0].Roles, []RoleRef{{ID: "r2", Name: "manage-realm"}, {ID: "r3", Name: "view-realm"}}) {
		t.Errorf("RoleMappings: %+v, %v", roles, err)
	}
	if err := a.DeleteClient(ctx, "acme", "u1"); err != nil {
		t.Fatal(err)
	}
	if !contains(rec.requests, "DELETE /admin/realms/acme/clients/u1") {
		t.Errorf("requests %v", rec.requests)
	}
}

func TestStepPriority(t *testing.T) {
	ctx := context.Background()
	rec, a := startRecorder(t)
	exec := "/admin/realms/acme/authentication/flows/lsn%20first%20broker%20login/executions"
	rec.answers["GET "+exec] = `[{"id":"e1","providerId":"idp-review-profile","level":0,"index":0},` +
		`{"id":"e3","providerId":"idp-create-user-if-unique","level":1,"index":0,"priority":20}]`
	steps, err := a.Executions(ctx, "acme", "lsn first broker login")
	if err != nil || len(steps) != 2 || steps[0].Priority != 0 || steps[1].Priority != 20 {
		t.Fatalf("Executions: %+v, %v", steps, err)
	}
	err = a.SetPriority(ctx, "acme", "lsn first broker login", Execution{ID: "e3", Requirement: "ALTERNATIVE", Priority: 30})
	if err != nil {
		t.Fatal(err)
	}
	if b := rec.bodies["PUT "+exec]; !strings.Contains(b, `"priority":30`) || !strings.Contains(b, `"id":"e3"`) ||
		!strings.Contains(b, `"requirement":"ALTERNATIVE"`) {
		t.Errorf("priority body %q", b)
	}
}

// An answer with no role at all is not the list of a client that has no role: it is a failure, and the roles are not copied as if there
// were nothing to copy. A body that cannot be read is a failure too.
func TestRoleMappingsWithNothingIsAFailure(t *testing.T) {
	for name, answer := range map[string]string{
		"an empty object": `{}`,
		"empty lists":     `{"realmMappings":[],"clientMappings":{}}`,
		"a null":          `null`,
		"an empty body":   ``,
	} {
		t.Run(name, func(t *testing.T) {
			rec, a := startRecorder(t)
			rec.answers["GET /admin/realms/master/users/sa-1/role-mappings"] = answer
			roles, err := a.RoleMappings(context.Background(), MasterRealm, "sa-1")
			if err == nil || roles.Count() != 0 {
				t.Errorf("got %+v, %v, want an error and no role", roles, err)
			}
			if name != "an empty body" && !errors.Is(err, ErrNothing) {
				t.Errorf("got %v, want ErrNothing", err)
			}
		})
	}
}

// Roles of one kind only are a list: the answer that is not one has none of either kind.
func TestRoleMappingsOfOneKindAreAList(t *testing.T) {
	for name, tc := range map[string]struct {
		answer  string
		realm   []string
		clients map[string][]string
	}{
		"realm roles only": {`{"realmMappings":[{"id":"r1","name":"create-realm"}]}`, []string{"create-realm"}, map[string][]string{}},
		"client roles only": {`{"clientMappings":{"docs-realm":{"id":"c9","client":"docs-realm","mappings":[{"id":"r2",` +
			`"name":"manage-realm"}]}}}`, nil, map[string][]string{"docs-realm": {"manage-realm"}}},
	} {
		t.Run(name, func(t *testing.T) {
			rec, a := startRecorder(t)
			rec.answers["GET /admin/realms/master/users/sa-1/role-mappings"] = tc.answer
			roles, err := a.RoleMappings(context.Background(), MasterRealm, "sa-1")
			clients := map[string][]string{}
			for _, c := range roles.Clients {
				for _, r := range c.Roles {
					clients[c.ClientID] = append(clients[c.ClientID], r.Name)
				}
			}
			if err != nil || !slices.Equal(roles.RealmNames(), tc.realm) && len(tc.realm) > 0 || len(clients) != len(tc.clients) {
				t.Fatalf("got %+v, %v", roles, err)
			}
			for k, v := range tc.clients {
				if !slices.Equal(clients[k], v) {
					t.Errorf("client %s: %v, want %v", k, clients[k], v)
				}
			}
		})
	}
}
