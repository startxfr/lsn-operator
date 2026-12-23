/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package keycloak is the operator's client of the Keycloak Admin API (ADR-0007,
// ADR-0016). The reconcilers depend on the Admin interface and the types of this package
// only; the implementation uses gocloak. This package is the single place for the token
// source, the trust of a custom CA, the timeouts and the mapping of HTTP errors.
package keycloak

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Nerzal/gocloak/v15"
)

// MasterRealm is the realm of the operator's own client.
const MasterRealm = "master"

// ManagedAttribute tags the objects that the operator owns, with the name of their owner:
// "<namespace>/<name>" of a Suite for a realm and its clients, the name of a SuitePlatform
// for its client of the master realm. The operator reconciles only the objects of their
// owner, and never touches an object without the attribute.
const ManagedAttribute = "lasuite.startx.fr/managed"

// LegacyOwner is the value of ManagedAttribute written by the operator v0.5: the operator
// owns the object, but the value does not say for whom.
const LegacyOwner = "true"

// AdminScope is the client scope that a client of the master realm needs as a default
// scope to call the Admin API: without it Keycloak 26 answers 401 to every call.
const AdminScope = "kc-admin-api"

// defaultTimeout bounds each Admin API call.
const defaultTimeout = 30 * time.Second

// tokenMargin renews a token this long before it expires.
const tokenMargin = 30 * time.Second

// OIDCClient is a Keycloak client, with the fields that the operator manages.
type OIDCClient struct {
	// ID is the internal id that Keycloak gives the client; empty to create one.
	ID       string
	ClientID string
	Enabled  bool
	// Public is false for a confidential client, which has a secret.
	Public                    bool
	ServiceAccountsEnabled    bool
	StandardFlowEnabled       bool
	DirectAccessGrantsEnabled bool
	// FrontchannelLogout is the front-channel logout of the client, which the operator
	// turns off: its clients use the back-channel logout.
	FrontchannelLogout bool
	Name               string
	RootURL            string
	BaseURL            string
	RedirectURIs       []string
	WebOrigins         []string
	// ProtocolMappers are read with the client; they are added with AddClientMapper.
	ProtocolMappers []ProtocolMapper
	// Secret is written on create and update when set; Keycloak never returns it in a
	// client representation (see Admin.ClientSecret).
	Secret     string
	Attributes map[string]string
}

// ProtocolMapper is a protocol mapper of a client.
type ProtocolMapper struct {
	Name     string
	Protocol string
	Mapper   string
	Config   map[string]string
}

// Managed tells whether the operator owns c, for any owner.
func (c *OIDCClient) Managed() bool { return c.Owner() != "" }

// Owner is the value of the ownership attribute of c: "" when the operator does not own
// it, LegacyOwner when the operator v0.5 created it.
func (c *OIDCClient) Owner() string { return c.Attributes[ManagedAttribute] }

// Admin is what the reconcilers call. Every method returns an error that matches
// ErrUnauthorized, ErrForbidden, ErrNotFound or ErrConflict with errors.Is when Keycloak
// answers 401, 403, 404 or 409.
type Admin interface {
	RealmAdmin
	// Login obtains a token, which checks the credentials: ErrUnauthorized when Keycloak
	// refuses them.
	Login(ctx context.Context) error
	// FindClient returns the client with clientID in realm, or ErrNotFound.
	FindClient(ctx context.Context, realm, clientID string) (*OIDCClient, error)
	// CreateClient creates c in realm and returns its id.
	CreateClient(ctx context.Context, realm string, c OIDCClient) (string, error)
	// UpdateClient replaces the client c.ID of realm with c.
	UpdateClient(ctx context.Context, realm string, c OIDCClient) error
	// DeleteClient deletes the client id of realm.
	DeleteClient(ctx context.Context, realm, id string) error
	// ClientSecret returns the secret of the confidential client id.
	ClientSecret(ctx context.Context, realm, id string) (string, error)
	// ServiceAccountUserID returns the user of the service account of the client id.
	ServiceAccountUserID(ctx context.Context, realm, id string) (string, error)
	// AddRealmRoles grants realm roles to a user; granting a role twice is not an error.
	AddRealmRoles(ctx context.Context, realm, userID string, roles ...string) error
	// AddDefaultClientScope makes the client scope named scope a default scope of the
	// client id; adding it twice is not an error.
	AddDefaultClientScope(ctx context.Context, realm, id, scope string) error
	// ListClients lists the clients of a realm, in one call.
	ListClients(ctx context.Context, realm string) ([]OIDCClient, error)
	// AddClientMapper adds a protocol mapper to the client id.
	AddClientMapper(ctx context.Context, realm, id string, m ProtocolMapper) error
	// AddClientRoles grants roles of the client rolesClientID (a clientId, such as
	// realm-management) to a user; granting a role twice is not an error.
	AddClientRoles(ctx context.Context, realm, userID, rolesClientID string, roles ...string) error
	// DisableUser disables the user named username of realm (ErrNotFound when there is none); disabling twice is not an
	// error.
	DisableUser(ctx context.Context, realm, username string) error
	// RoleMappings returns the realm roles and the client roles, by clientId, granted to
	// a user directly.
	RoleMappings(ctx context.Context, realm, userID string) (realmRoles []string, clientRoles map[string][]string, err error)
}

// Credentials log in to the master realm.
type Credentials interface {
	login(ctx context.Context, gc *gocloak.GoCloak) (*gocloak.JWT, error)
}

// AdminPassword logs in as a user of the master realm through the admin-cli client (the
// password grant), as the initial admin that RHBK writes in keycloak-initial-admin. It
// is used only to bootstrap the operator's client.
type AdminPassword struct {
	Username, Password string
}

func (a AdminPassword) login(ctx context.Context, gc *gocloak.GoCloak) (*gocloak.JWT, error) {
	return gc.LoginAdmin(ctx, a.Username, a.Password, MasterRealm)
}

// ClientCredentials logs in as a confidential client of the master realm (the client
// credentials grant): the operator's own client once bootstrapped.
type ClientCredentials struct {
	ClientID, Secret string
}

func (c ClientCredentials) login(ctx context.Context, gc *gocloak.GoCloak) (*gocloak.JWT, error) {
	return gc.LoginClient(ctx, c.ClientID, c.Secret, MasterRealm)
}

// Config is how to reach a Keycloak.
type Config struct {
	// URL is the base URL of Keycloak, such as https://auth.example.com.
	URL string
	// CA is a PEM bundle trusted in addition to the system roots, from caSecretRef.
	CA []byte
	// OnlyCA trusts CA alone, not the system roots: the operator reaches a Keycloak that it runs, over the CA of the service
	// certificates of its cluster, and no public CA is a reason to trust another certificate for it.
	OnlyCA bool
	// Timeout bounds each call; 30 s when zero.
	Timeout time.Duration
}

// client implements Admin with gocloak.
type client struct {
	gc    *gocloak.GoCloak
	base  string
	creds Credentials

	mu      sync.Mutex
	token   string
	expires time.Time
	now     func() time.Time
}

// rootPool is the CAs that the client trusts: the system roots and cfg.CA, or cfg.CA alone when cfg.OnlyCA is set.
func rootPool(cfg Config) (*x509.CertPool, error) {
	if cfg.OnlyCA && len(cfg.CA) == 0 {
		return nil, errors.New("the Keycloak CA is required when only that CA is trusted")
	}
	pool := x509.NewCertPool()
	if !cfg.OnlyCA {
		if system, err := x509.SystemCertPool(); err == nil {
			pool = system
		}
	}
	if !pool.AppendCertsFromPEM(cfg.CA) {
		return nil, errors.New("the Keycloak CA holds no PEM certificate")
	}
	return pool, nil
}

// maxResponseBody bounds the body of every answer of Keycloak: the largest one that the operator reads, the brief list of 10000
// realms, is about 1.2 MB (lsn-main's review of f684f820, M3).
const maxResponseBody = 1536 << 10

// The JSON values of an answer (every object, array and scalar, not the keys) are bounded: the bound on its bytes is no bound on
// what decoding them takes, since an empty object of two bytes becomes a whole structure of hundreds (lsn-main's review of
// f684f820, M3; F4 of lsn-security's review of d8d13f21).
//
//   - defaultJSONValues is the budget of every answer that gocloak decodes into its own types. The largest of them, a client
//     (about 560 bytes per empty object), makes about 11 MB for 20000 values; two platform workers and four Suite workers that
//     decode at once stay under 100 MB.
//   - narrowJSONValues is the budget of the answers that the operator decodes into its own narrow types (the list of the realms,
//     a realm, the lists of clients, through withJSONBudget): the brief list of 10000 realms needs it, and an object that the
//     operator does not read costs nothing of its own.
const (
	defaultJSONValues = 20000
	narrowJSONValues  = 100000
)

// jsonBudgetKey is the context key of the budget of a request.
type jsonBudgetKey struct{}

// withJSONBudget gives the requests made with ctx the budget n of JSON values.
func withJSONBudget(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, jsonBudgetKey{}, n)
}

// jsonBudget is the budget of JSON values of a request: defaultJSONValues unless withJSONBudget set another.
func jsonBudget(ctx context.Context) int {
	if n, ok := ctx.Value(jsonBudgetKey{}).(int); ok {
		return n
	}
	return defaultJSONValues
}

// maxResponseHeaders bounds the headers of an answer, which the bound on the body does not count (S5 of lsn-main's review).
const maxResponseHeaders = 64 << 10

// boundedAnswers reads every answer whole through the bounds above, once for every caller, gocloak's own decodes included: it asks
// for no compression and refuses a Content-Encoding (the bound on the bytes is then a bound on what came over the wire), refuses a
// 2xx with a body that is not JSON, and refuses an answer over maxResponseBody or its budget of JSON values. A status that is not a success keeps
// its status, and loses a body that is not JSON (the page of a proxy says nothing that the operator reads).
type boundedAnswers struct{ inner http.RoundTripper }

func (b boundedAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := b.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	orig := resp.Body
	defer func() { _ = orig.Close() }()
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, fmt.Errorf("keycloak answered with a Content-Encoding (%s) that the operator did not ask for", capMessage(ce))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBody {
		return nil, fmt.Errorf("keycloak answered with more than %d bytes", maxResponseBody)
	}
	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	switch {
	case len(body) == 0:
	case !jsonContentType(resp.Header.Get("Content-Type")) && success:
		return nil, fmt.Errorf("keycloak answered %d with a body that is not JSON", resp.StatusCode)
	case !jsonContentType(resp.Header.Get("Content-Type")):
		body = nil
	case jsonValuesOver(body, jsonBudget(req.Context())):
		return nil, fmt.Errorf("keycloak answered with more than %d JSON values, or with a body that is not JSON",
			jsonBudget(req.Context()))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Length")
	return resp, nil
}

// jsonContentType tells a JSON media type.
func jsonContentType(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && (mt == "application/json" || strings.HasSuffix(mt, "+json"))
}

// jsonValuesOver tells whether body is not JSON, or holds more than limit values: objects, arrays and scalars, the keys of the
// objects apart.
func jsonValuesOver(body []byte, limit int) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	type frame struct{ object, key bool }
	var stack []frame
	count := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return len(stack) != 0
		}
		if err != nil {
			return true
		}
		if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if n := len(stack); n > 0 && stack[n-1].object {
			if stack[n-1].key {
				stack[n-1].key = false // a key, not counted
				continue
			}
			stack[n-1].key = true // a value: the next token is a key
		}
		if count++; count > limit {
			return true
		}
		if d, ok := tok.(json.Delim); ok {
			stack = append(stack, frame{object: d == '{', key: d == '{'})
		}
	}
}

// ErrNothing is what a call answers when Keycloak says that it went well and gives nothing of what was asked for: no id for a client that
// was made, no secret, no user of a service account. An empty value is not a result: it would be stored.
var ErrNothing = errors.New("keycloak answered with nothing where an answer was expected")

// refuseRedirects turns an answer that is not a final one into an error: 300 to 399 (the Admin API of Keycloak does not redirect, and a
// redirect is not an answer to a request that the operator may take for done), and anything under 200 (Go lets a 101 through, and a status
// under 100 as well). It has to be the last wrapper of the transport: whatever is put around it sees only what it lets through.
type refuseRedirects struct{ inner http.RoundTripper }

func (r refuseRedirects) RoundTrip(req *http.Request) (*http.Response, error) {
	inner := r.inner
	if inner == nil {
		inner = http.DefaultTransport
	}
	resp, err := inner.RoundTrip(req)
	if err == nil && (resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode < 400) {
		status := resp.StatusCode
		_ = resp.Body.Close()
		return nil, fmt.Errorf("keycloak answered %d, which is not an answer that the operator takes (a redirect is not followed)", status)
	}
	return resp, err
}

// New returns an Admin client for cfg that logs in with creds. It does not call Keycloak.
func New(cfg Config, creds Credentials) (Admin, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		// Never the URL itself: one stored before the pattern refused user information may hold a password.
		return nil, errors.New("the Keycloak URL is not an http or https URL")
	}
	if u.User != nil {
		// The CRD refuses it; one stored before that pattern is refused here too, and never printed.
		return nil, errors.New("the Keycloak URL holds user information")
	}
	if cfg.OnlyCA && u.Scheme != "https" {
		// Trusting one CA alone is a claim about a TLS connection: with a plain URL it would only look like one.
		return nil, errors.New("the Keycloak URL must be https when only the Keycloak CA is trusted")
	}
	gc := gocloak.NewClient(strings.TrimRight(cfg.URL, "/"))
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	// Every answer of Keycloak is read through a bound: a body over it is an error, never decoded (lsn-security's review of
	// 11fc4df1). The largest answer that the operator reads, the list of the realms, is far below it.
	rc := gc.RestyClient().SetTimeout(timeout).SetResponseBodyLimit(maxResponseBody)
	// The Admin API answers where it is asked: a redirect, from HTTPS to plain HTTP or to anywhere, would carry the password, or the
	// Authorization header of the client, to a place that the CA was not asked about. A redirect is an answer, not a place to go.
	rc.GetClient().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if len(cfg.CA) > 0 || cfg.OnlyCA {
		pool, err := rootPool(cfg)
		if err != nil {
			return nil, err
		}
		rc.SetTLSClientConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	}
	// With no redirect followed, a 3xx would be an answer that the library takes for a success (it treats only 400 and above as an
	// error, and decodes only 2xx): a login with no token, a client "made" with the id that the Location header names. A redirect is an
	// error, and nothing that comes with it is read.
	base := rc.GetClient().Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if t, ok := base.(*http.Transport); ok {
		t = t.Clone()
		t.MaxResponseHeaderBytes = maxResponseHeaders
		t.DisableCompression = true
		base = t
	}
	rc.GetClient().Transport = refuseRedirects{inner: boundedAnswers{inner: base}}
	return &client{gc: gc, base: strings.TrimRight(cfg.URL, "/"), creds: creds, now: time.Now}, nil
}

// accessToken returns a valid token, logging in again when the cached one expires.
func (c *client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expires) {
		return c.token, nil
	}
	jwt, err := c.creds.login(ctx, c.gc)
	if err != nil {
		err = wrap("log in to the master realm", err)
		// A password grant that Keycloak refuses answers 400 invalid_grant, not 401, whatever the reason: a wrong password, a
		// disabled account ("Account disabled"), a brute-force lockout, an account not fully set up. For the credentials, all
		// mean that Keycloak refuses them (ErrUnauthorized); only a disabled account is ErrAccountDisabled, since nothing else
		// says that the account is disabled.
		var e *Error
		if errors.As(err, &e) {
			e.Login = true
		}
		if errors.As(err, &e) && e.Status == http.StatusBadRequest && strings.Contains(e.Message, "invalid_grant") {
			e.Status = http.StatusUnauthorized
			e.Disabled = strings.Contains(strings.ToLower(e.Message), "account disabled")
			e.Message = "the credentials are refused (invalid_grant)"
			if e.Disabled {
				e.Message = "the account is disabled (invalid_grant)"
			}
		} else if errors.As(err, &e) {
			// The text of an answer of the token endpoint reaches conditions that teams read: its status says enough (n9 of
			// lsn-main's review of f684f820).
			e.Message = ""
		}
		return "", err
	}
	if jwt == nil || jwt.AccessToken == "" {
		return "", wrap("log in to the master realm", errors.New("keycloak gave no access token"))
	}
	c.token = jwt.AccessToken
	c.expires = c.now().Add(time.Duration(jwt.ExpiresIn)*time.Second - tokenMargin)
	return c.token, nil
}

// call runs f with a token. On 401 it logs in again once: the token may have been revoked.
func (c *client) call(ctx context.Context, op string, f func(token string) error) error {
	for attempt := 0; ; attempt++ {
		token, err := c.accessToken(ctx)
		if err != nil {
			return err
		}
		err = wrap(op, f(token))
		if attempt == 0 && errors.Is(err, ErrUnauthorized) {
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
			continue
		}
		return err
	}
}

func (c *client) Login(ctx context.Context) error {
	_, err := c.accessToken(ctx)
	return err
}

func (c *client) FindClient(ctx context.Context, realm, clientID string) (*OIDCClient, error) {
	var found *OIDCClient
	listed := false
	op := "find client " + clientID + " in realm " + realm
	err := c.call(ctx, op, func(token string) error {
		list, err := c.getClients(ctx, token, op, realm, clientID)
		if err != nil {
			return err
		}
		listed = true
		for _, lc := range list {
			if *lc.ClientID == clientID {
				found = lc.oidc()
				return nil
			}
		}
		return &Error{Op: "find client " + clientID + " in realm " + realm, Status: 404, Message: "no such client"}
	})
	if !listed {
		// A 404 on the list itself says that the realm is gone, or comes from something in front of Keycloak. An empty list of
		// one clientId is what Keycloak answers when that client is not there, and also when the caller may not view it: a
		// verdict for good takes the list of all the clients (ListClients), which is never empty.
		err = c.confirmNotFound(ctx, err, realm, true)
	}
	return found, err
}

func (c *client) CreateClient(ctx context.Context, realm string, oc OIDCClient) (string, error) {
	var id string
	err := c.call(ctx, "create client "+oc.ClientID+" in realm "+realm, func(token string) error {
		var err error
		id, err = c.gc.CreateClient(ctx, token, realm, toGocloak(oc))
		if err == nil && id == "" {
			err = ErrNothing
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func (c *client) UpdateClient(ctx context.Context, realm string, oc OIDCClient) error {
	if oc.ID == "" {
		return fmt.Errorf("update client %s in realm %s: no id", oc.ClientID, realm)
	}
	return c.call(ctx, "update client "+oc.ClientID+" in realm "+realm, func(token string) error {
		return c.gc.UpdateClient(ctx, token, realm, toGocloak(oc))
	})
}

func (c *client) DeleteClient(ctx context.Context, realm, id string) error {
	err := c.call(ctx, "delete client "+id+" in realm "+realm, func(token string) error {
		return c.gc.DeleteClient(ctx, token, realm, id)
	})
	return c.confirmNotFound(ctx, err, realm, false)
}

func (c *client) ClientSecret(ctx context.Context, realm, id string) (string, error) {
	var secret string
	err := c.call(ctx, "read the secret of client "+id+" in realm "+realm, func(token string) error {
		cred, err := c.gc.GetClientSecret(ctx, token, realm, id)
		if err != nil {
			return err
		}
		if cred == nil || gocloak.PString(cred.Value) == "" {
			return ErrNothing
		}
		secret = gocloak.PString(cred.Value)
		return nil
	})
	return secret, c.confirmNotFound(ctx, err, realm, false)
}

func (c *client) ServiceAccountUserID(ctx context.Context, realm, id string) (string, error) {
	var userID string
	err := c.call(ctx, "read the service account of client "+id+" in realm "+realm, func(token string) error {
		u, err := c.gc.GetClientServiceAccount(ctx, token, realm, id)
		if err != nil {
			return err
		}
		if u == nil || gocloak.PString(u.ID) == "" {
			return ErrNothing
		}
		userID = gocloak.PString(u.ID)
		return nil
	})
	return userID, err
}

func (c *client) DisableUser(ctx context.Context, realm, username string) error {
	op := "disable user " + username + " in realm " + realm
	return c.call(ctx, op, func(token string) error {
		exact := true
		users, err := c.gc.GetUsers(ctx, token, realm, gocloak.GetUsersParams{Username: &username, Exact: &exact})
		if err != nil {
			return err
		}
		for _, u := range users {
			if u != nil && strings.EqualFold(gocloak.PString(u.Username), username) {
				// Only the switch: the whole record would be sent back, and the user profile of Keycloak 26 may refuse it or
				// drop the attributes that it does not manage.
				disabled := false
				return c.gc.UpdateUser(ctx, token, realm, gocloak.User{ID: u.ID, Enabled: &disabled})
			}
		}
		return &Error{Op: op, Status: 404, Message: "no such user"}
	})
}

func (c *client) AddRealmRoles(ctx context.Context, realm, userID string, roles ...string) error {
	op := fmt.Sprintf("grant realm roles %s to user %s in realm %s", strings.Join(roles, ", "), userID, realm)
	return c.call(ctx, op, func(token string) error {
		reps := make([]gocloak.Role, 0, len(roles))
		for _, name := range roles {
			r, err := c.gc.GetRealmRole(ctx, token, realm, name)
			if err != nil {
				return err
			}
			reps = append(reps, *r)
		}
		return c.gc.AddRealmRoleToUser(ctx, token, realm, userID, reps)
	})
}

func (c *client) AddDefaultClientScope(ctx context.Context, realm, id, scope string) error {
	op := fmt.Sprintf("add the default client scope %s to client %s in realm %s", scope, id, realm)
	return c.call(ctx, op, func(token string) error {
		scopes, err := c.gc.GetClientScopes(ctx, token, realm)
		if err != nil {
			return err
		}
		for _, s := range scopes {
			if s != nil && gocloak.PString(s.Name) == scope {
				return c.gc.AddDefaultScopeToClient(ctx, token, realm, id, gocloak.PString(s.ID))
			}
		}
		return fmt.Errorf("%s: %w", op, ErrScopeNotFound)
	})
}

func toGocloak(c OIDCClient) gocloak.Client {
	g := gocloak.Client{
		ClientID:                  new(c.ClientID),
		Enabled:                   new(c.Enabled),
		PublicClient:              new(c.Public),
		ServiceAccountsEnabled:    new(c.ServiceAccountsEnabled),
		StandardFlowEnabled:       new(c.StandardFlowEnabled),
		DirectAccessGrantsEnabled: new(c.DirectAccessGrantsEnabled),
		FrontChannelLogout:        new(c.FrontchannelLogout),
		RedirectURIs:              c.RedirectURIs,
		WebOrigins:                c.WebOrigins,
		Attributes:                c.Attributes,
	}
	if c.Name != "" {
		g.Name = new(c.Name)
	}
	if c.RootURL != "" {
		g.RootURL = new(c.RootURL)
	}
	if c.BaseURL != "" {
		g.BaseURL = new(c.BaseURL)
	}
	if c.ID != "" {
		g.ID = new(c.ID)
	}
	if c.Secret != "" {
		g.Secret = new(c.Secret)
	}
	return g
}

func (c *client) ListClients(ctx context.Context, realm string) ([]OIDCClient, error) {
	var out []OIDCClient
	op := "list the clients of realm " + realm
	err := c.call(ctx, op, func(token string) error {
		list, err := c.getClients(ctx, token, op, realm, "")
		if err != nil {
			return err
		}
		for _, lc := range list {
			out = append(out, *lc.oidc())
		}
		return nil
	})
	// A 404 of the list says that the realm is gone, or comes from something in front of Keycloak: only the Admin API tells.
	return out, c.confirmNotFound(ctx, err, realm, true)
}

// listedClient is the part of a client that the operator reads (M2 of lsn-main's review of f684f820): the representation of
// gocloak holds its authorization settings, whose empty policies would cost hundreds of bytes each.
type listedClient struct {
	ID                        *string           `json:"id"`
	ClientID                  *string           `json:"clientId"`
	Name                      string            `json:"name"`
	RootURL                   string            `json:"rootUrl"`
	BaseURL                   string            `json:"baseUrl"`
	Enabled                   bool              `json:"enabled"`
	PublicClient              bool              `json:"publicClient"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	FrontchannelLogout        bool              `json:"frontchannelLogout"`
	RedirectURIs              []string          `json:"redirectUris"`
	WebOrigins                []string          `json:"webOrigins"`
	Attributes                map[string]string `json:"attributes"`
	ProtocolMappers           []listedMapper    `json:"protocolMappers"`
}

type listedMapper struct {
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

// The bounds of one listed client: a client of a Suite holds a handful of each.
const (
	maxClientURIs       = 256
	maxClientAttributes = 256
	maxClientMappers    = 64
	maxMapperConfig     = 64
)

// valid tells a listed client with its id and clientId, and within the bounds above.
func (lc *listedClient) valid() bool {
	if lc == nil || lc.ID == nil || *lc.ID == "" || lc.ClientID == nil || *lc.ClientID == "" ||
		len(lc.RedirectURIs) > maxClientURIs || len(lc.WebOrigins) > maxClientURIs || len(lc.Attributes) > maxClientAttributes ||
		len(lc.ProtocolMappers) > maxClientMappers {
		return false
	}
	for _, m := range lc.ProtocolMappers {
		if len(m.Config) > maxMapperConfig {
			return false
		}
	}
	return true
}

func (lc *listedClient) oidc() *OIDCClient {
	mappers := make([]ProtocolMapper, 0, len(lc.ProtocolMappers))
	for _, m := range lc.ProtocolMappers {
		mappers = append(mappers, ProtocolMapper{Name: m.Name, Protocol: m.Protocol, Mapper: m.ProtocolMapper, Config: m.Config})
	}
	return &OIDCClient{ID: *lc.ID, ClientID: *lc.ClientID, Name: lc.Name, RootURL: lc.RootURL, BaseURL: lc.BaseURL,
		Enabled: lc.Enabled, Public: lc.PublicClient, ServiceAccountsEnabled: lc.ServiceAccountsEnabled,
		StandardFlowEnabled: lc.StandardFlowEnabled, DirectAccessGrantsEnabled: lc.DirectAccessGrantsEnabled,
		FrontchannelLogout: lc.FrontchannelLogout, RedirectURIs: lc.RedirectURIs, WebOrigins: lc.WebOrigins,
		ProtocolMappers: mappers, Attributes: lc.Attributes}
}

// getClients lists the clients of realm, the ones of clientID only when it is set, decoded strictly whatever the Content-Type
// says: an answer that is not a 200 with a JSON list (a page of a proxy, a 204) is an error, never an empty list (lsn-security's
// review of 72625407). gocloak decodes only a JSON Content-Type, and gives an empty list for anything else, which the operator
// would read as "no client": a revocation done, a v0.5 client never looked at again.
func (c *client) getClients(ctx context.Context, token, op, realm, clientID string) ([]*listedClient, error) {
	req := c.gc.RestyClient().R().SetContext(withJSONBudget(ctx, narrowJSONValues)).SetAuthToken(token)
	if clientID != "" {
		req.SetQueryParam("clientId", clientID)
	}
	resp, err := req.Get(c.base + "/admin/realms/" + url.PathEscape(realm) + "/clients")
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, &Error{Op: op, Status: resp.StatusCode(), Message: "not a list of clients"}
	}
	list, err := decodeList(resp.Body(), maxListedClients, (*listedClient).valid)
	if err != nil {
		return nil, &Error{Op: op, Status: resp.StatusCode(), Message: "not a list of clients: " + err.Error()}
	}
	if clientID == "" && len(list) == 0 {
		// A realm always has realm-management and broker, and Keycloak leaves out of the list the clients that the caller may not
		// view: an empty list of all the clients says that the operator cannot see them, never that the Suite has none there (F5
		// of lsn-security's review of d8d13f21). The list of one clientId may be empty: that client is not there.
		return nil, &Error{Op: op, Status: resp.StatusCode(), NoView: true, Message: "an empty list of all the clients: the " +
			"client of the operator may not view them"}
	}
	return list, nil
}

// maxListedClients bounds a list of clients: a realm of a Suite holds a handful.
const maxListedClients = 2000

// decodeList decodes a JSON list one entry at a time and refuses it past max entries, or on an entry that valid refuses (null, an
// entry without what it must have): the bound on the bytes of an answer is no bound on what decoding them takes, since an entry
// of two bytes becomes a whole structure ({} in a list of 16 MiB: F4 of lsn-security's review of d8d13f21).
func decodeList[T any](body []byte, maxEntries int, valid func(*T) bool) ([]*T, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil, errors.New("not a JSON list")
	}
	list := []*T{}
	for dec.More() {
		if len(list) == maxEntries {
			return nil, fmt.Errorf("more than %d entries", maxEntries)
		}
		var entry *T
		if err := dec.Decode(&entry); err != nil {
			return nil, errors.New("not a JSON list")
		}
		if !valid(entry) {
			return nil, errors.New("an entry is null or incomplete")
		}
		list = append(list, entry)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') {
		return nil, errors.New("not a JSON list")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("not a JSON list")
	}
	return list, nil
}

func (c *client) AddClientMapper(ctx context.Context, realm, id string, m ProtocolMapper) error {
	return c.call(ctx, "add mapper "+m.Name+" to client "+id+" in realm "+realm, func(token string) error {
		_, err := c.gc.CreateClientProtocolMapper(ctx, token, realm, id, gocloak.ProtocolMapperRepresentation{
			Name: new(m.Name), Protocol: new(m.Protocol), ProtocolMapper: new(m.Mapper), Config: m.Config})
		return err
	})
}

func (c *client) RoleMappings(ctx context.Context, realm, userID string) ([]string, map[string][]string, error) {
	var realmRoles []string
	clientRoles := map[string][]string{}
	err := c.call(ctx, "read the role mappings of user "+userID+" in realm "+realm, func(token string) error {
		m, err := c.gc.GetRoleMappingByUserID(ctx, token, realm, userID)
		if err != nil {
			return err
		}
		// The client that these roles are copied from always has some (the right to create realms, at least). An answer with none, or with
		// nothing at all (204, an empty object), is not the list of a client that has no role: it is read as a failure, and nothing is copied
		// as if there were nothing to copy.
		if m == nil || len(m.RealmMappings) == 0 && len(m.ClientMappings) == 0 {
			return ErrNothing
		}
		for _, r := range m.RealmMappings {
			realmRoles = append(realmRoles, gocloak.PString(r.Name))
		}
		for _, cm := range m.ClientMappings {
			for _, r := range cm.Mappings {
				clientRoles[cm.Client] = append(clientRoles[cm.Client], gocloak.PString(r.Name))
			}
		}
		return nil
	})
	return realmRoles, clientRoles, err
}

func (c *client) AddClientRoles(ctx context.Context, realm, userID, rolesClientID string, roles ...string) error {
	op := fmt.Sprintf("grant %s roles %s to user %s in realm %s", rolesClientID, strings.Join(roles, ", "), userID, realm)
	return c.call(ctx, op, func(token string) error {
		list, err := c.gc.GetClients(ctx, token, realm, gocloak.GetClientsParams{ClientID: &rolesClientID})
		if err != nil {
			return err
		}
		var id string
		for _, x := range list {
			if x != nil && gocloak.PString(x.ClientID) == rolesClientID {
				id = gocloak.PString(x.ID)
			}
		}
		if id == "" {
			return &Error{Op: op, Status: http.StatusNotFound, Message: "no client " + rolesClientID}
		}
		reps := make([]gocloak.Role, 0, len(roles))
		for _, name := range roles {
			r, err := c.gc.GetClientRole(ctx, token, realm, id, name)
			if err != nil {
				return err
			}
			reps = append(reps, *r)
		}
		return c.gc.AddClientRolesToUser(ctx, token, realm, id, userID, reps)
	})
}
