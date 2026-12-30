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
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Nerzal/gocloak/v15"
)

// MasterRealm is the realm of the operator's own client.
const MasterRealm = "master"

// MasterRealmClient is the client that the master realm has of its own, as every other realm has realm-management.
const MasterRealmClient = "master-realm"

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
	Public                 bool
	ServiceAccountsEnabled bool
	// BearerOnly is read, never written: a bearer-only client is a stop that a person made (Stopped).
	BearerOnly                bool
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
	// Secret is written on create and update when set. Keycloak returns it in the full representation of a confidential client;
	// the reads of the operator decode no secret field (listedClient) and read it only through Admin.ClientSecret (T3 of lsn-main's
	// list on 94727a8b).
	Secret     string
	Attributes map[string]string
	// StateUnread is set by a read whose answer lacks enabled, serviceAccountsEnabled, publicClient or bearerOnly: the state of the
	// client is unknown, which Stopped counts as a stop (fail closed, lsn-main's ruling E' on round 33).
	StateUnread bool
}

// Stopped tells a client that a person may have stopped: disabled, its service accounts off, public, bearer-only, or a read that
// does not say (StateUnread). The operator writes nothing to its own client in that state, on any path (E and E' of lsn-main's
// ruling on round 33): only the owner of the stop sets it back, in Keycloak.
func (c *OIDCClient) Stopped() bool {
	return !c.Enabled || !c.ServiceAccountsEnabled || c.Public || c.BearerOnly || c.StateUnread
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
	// RoleMappings returns the realm roles and the client roles granted to a user directly, in one read (ErrTooManyRoles past
	// maxRoleNames).
	RoleMappings(ctx context.Context, realm, userID string) (RoleMapping, error)
	// GrantClientRoles grants a user the roles of one client as RoleMappings names them, in one call; granting a role twice is not
	// an error.
	GrantClientRoles(ctx context.Context, realm, userID string, roles ClientRoles) error
	// RealmRoleMappings returns the names of the realm roles granted to a user directly, within the default bounds: what a check of
	// one realm role reads, whatever the number of its client roles (ME of lsn-main's verdict on ef05e0d1).
	RealmRoleMappings(ctx context.Context, realm, userID string) ([]string, error)
}

// RoleRef is a role as a grant sends it.
type RoleRef struct{ ID, Name string }

// ClientRoles are the roles of one client that a user holds: the id of the client, its clientId, and the roles.
type ClientRoles struct {
	ID, ClientID string
	Roles        []RoleRef
}

// RoleMapping is what RoleMappings reads of the roles of a user: the realm roles, and the roles of each client, sorted by clientId.
type RoleMapping struct {
	Realm   []RoleRef
	Clients []ClientRoles
}

// RealmNames are the names of the realm roles of m.
func (m RoleMapping) RealmNames() []string {
	out := make([]string, 0, len(m.Realm))
	for _, r := range m.Realm {
		out = append(out, r.Name)
	}
	return out
}

// Count is the number of roles of m.
func (m RoleMapping) Count() int {
	n := len(m.Realm)
	for _, c := range m.Clients {
		n += len(c.Roles)
	}
	return n
}

// ErrTooManyRoles is matched by the error of role mappings over maxRoleNames: what the operator does not copy, and says so.
var ErrTooManyRoles = fmt.Errorf("more than %d roles", maxRoleNames)

// tooManyRoles is the error of role mappings over maxRoleNames, with their number.
type tooManyRoles struct{ count int }

func (e *tooManyRoles) Error() string {
	return fmt.Sprintf("%d roles, more than %d", e.count, maxRoleNames)
}
func (e *tooManyRoles) Is(target error) bool { return target == ErrTooManyRoles }

// RoleCount is the number of roles of an error of ErrTooManyRoles, or 0.
func RoleCount(err error) int {
	var e *tooManyRoles
	if errors.As(err, &e) {
		return e.count
	}
	return 0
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

// answerBounds are the bounds of the answers to a request: its body, and its JSON values (every object, array and scalar, not the
// keys). The bound on the bytes is no bound on what decoding them takes, since an empty object of two bytes becomes a whole
// structure of hundreds (F4 of the reviews of f684f820 and 2cfb85af).
type answerBounds struct{ body, values int }

// The bounds of the answers, per request (withBounds); variables for the specs only.
//
//   - defaultBounds are the bounds of every answer that gocloak decodes into its own types. The largest that the operator still
//     reaches is a user or a client scope with its nested lists, under 50 MB allocated and 25 MB live for 20000 values (measured by
//     TestGocloakDecodesAtTheBudget); six workers stay under 150 MB live.
//   - realmListBounds are the bounds of the brief list of the realms that confirms a 404: a brief realm carries its name, its
//     display name and its HTML display name, up to about 900 bytes, so 10000 realms take up to about 9 MB; the narrow decode reads
//     the names only.
//   - clientListBounds are the bounds of a list of clients: at most maxListedClients, each within maxEntryBytes and
//     maxEntryValues, decoded into a narrow type.
//   - realmBounds are the bounds of a realm, decoded into a narrow type of 13 fields and at most maxRealmAttributes attributes.
//   - roleMappingBounds are the bounds of the role mappings of a user, decoded into the ids and names of the roles only: maxRoleNames
//     roles in Keycloak's shape (7 values each, and 4 per client) stay under the values, which refuse an answer before the decode
//     (lsn-main's rulings on 374d9fdb); its body is decoded under the slot of the large answers.
var (
	defaultBounds     = answerBounds{body: 1536 << 10, values: defaultJSONValues}
	realmListBounds   = answerBounds{body: 12 << 20, values: 100000}
	clientListBounds  = answerBounds{body: 4 << 20, values: 200000}
	realmBounds       = answerBounds{body: 1536 << 10, values: 5000}
	roleMappingBounds = answerBounds{body: 4 << 20, values: 90000}
)

// defaultJSONValues is the budget of JSON values of an answer that gocloak decodes.
const defaultJSONValues = 20000

// maxBodyBound is the largest of the bounds on a body: the limit of the client itself, under the one of each request.
func maxBodyBound() int {
	return max(defaultBounds.body, realmListBounds.body, clientListBounds.body, realmBounds.body, roleMappingBounds.body)
}

// maxResponseHeaders bounds the headers of an answer, which the bound on the body does not count.
const maxResponseHeaders = 64 << 10

// boundsKey is the context key of the bounds of a request.
type boundsKey struct{}

// withBounds gives the requests made with ctx the bounds b.
func withBounds(ctx context.Context, b answerBounds) context.Context {
	return context.WithValue(ctx, boundsKey{}, b)
}

// boundsOf are the bounds of a request: defaultBounds unless withBounds set others.
func boundsOf(ctx context.Context) answerBounds {
	if b, ok := ctx.Value(boundsKey{}).(answerBounds); ok {
		return b
	}
	return defaultBounds
}

// ErrUnusable is matched by the error of an answer that Keycloak gave and that the operator refuses to read: over its bounds,
// compressed, or not JSON. It is an answer, never "no answer": a reader that would stop the pass on a Keycloak that does not answer
// tells it apart (lsn-main's review of 2cfb85af, S1).
var ErrUnusable = errors.New("an answer that the operator cannot use")

// unusableError is an answer that the transport refuses to read. overBounds is set only on a JSON list over the bounds of its
// request (a JSON Content-Type, valid UTF-8 on what was read, a JSON array): a page, a body that is not JSON or not UTF-8, a
// compressed one or an object is never over its bounds (lsn-security's R11 on ef05e0d1). objectOverBounds is the same for a JSON
// object in a 200, which only GetRealm reads (M3 of the reviews of decision I, round 1).
type unusableError struct {
	why              string
	overBounds       bool
	objectOverBounds bool
}

func (e *unusableError) Error() string { return "keycloak answered " + e.why }

func (e *unusableError) Is(target error) bool { return target == ErrUnusable }

// boundedAnswers reads every answer whole through the bounds of its request, once for every caller, gocloak's own decodes and its
// logins included. It refuses, before reading anything, a status under 200 or a redirect (a 101 hands over the connection, which no
// timeout bounds: M3 of lsn-security's review of 2cfb85af), and closes the body when the request ends. It asks for no compression,
// drops the cookies (the client keeps no jar: M1 of the reviews of 2cfb85af), and refuses a 2xx that is compressed, over the bounds,
// or not JSON, as an answer that the operator cannot use (ErrUnusable). Any other status keeps its status, and loses such a body.
// A body that it lets through is labelled application/json, the type that resty decodes.
type boundedAnswers struct{ inner http.RoundTripper }

func (b boundedAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	bounds := boundsOf(req.Context())
	req = req.Clone(req.Context())
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := b.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	orig := resp.Body
	defer func() { _ = orig.Close() }()
	stop := context.AfterFunc(req.Context(), func() { _ = orig.Close() })
	defer stop()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &refusedStatus{resp.StatusCode}
	}
	if _, ok := orig.(io.Writer); ok {
		return nil, fmt.Errorf("keycloak answered %d with a connection, not a body", resp.StatusCode)
	}
	resp.Header.Del("Set-Cookie")
	success := resp.StatusCode < 300
	keep := func(body []byte) (*http.Response, error) {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Del("Content-Length")
		resp.Header.Del("Content-Encoding")
		if len(body) > 0 {
			resp.Header.Set("Content-Type", "application/json")
		}
		return resp, nil
	}
	body, err := readBounded(orig, bounds.body+1, resp.ContentLength)
	if err != nil {
		return nil, err
	}
	keepBody, err := verdictOf(resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Encoding"), body, bounds)
	switch {
	case err != nil:
		return nil, err
	case !keepBody:
		return keep(nil) // a status that is not a success keeps its status, never a body that is not one to read
	}
	if s, ok := req.Context().Value(largeReadKey{}).(*largeRead); ok {
		// A large answer is decoded two at a time, whatever the number of workers: the slot is taken once the body is read, so
		// that a Keycloak slow to send holds none, and given back by the reader once it decoded the body, which it reads from here,
		// with no copy (S1 of lsn-main's review of a979a23f, MB of its review of 374d9fdb). The JSON body of an error is given too,
		// for a reader that tells Keycloak's own error from a page (F-A of lsn-main's verdict on ef05e0d1).
		if success && len(body) > defaultBounds.body {
			if err := s.acquire(req.Context()); err != nil {
				return nil, err
			}
		}
		s.body = body
	}
	return keep(body)
}

// verdictOf says what boundedAnswers does with a body that it read: refuses the answer (an error, for a 2xx only), keeps the body, or
// drops it (a status that is not a success keeps its status, never a body that is not one to read).
func verdictOf(status int, ct, encoding string, body []byte, bounds answerBounds) (bool, error) {
	success := status < 300
	if len(body) > 0 && encoding != "" && !strings.EqualFold(encoding, "identity") {
		if !success {
			return false, nil
		}
		return false, &unusableError{why: "with a Content-Encoding that the operator did not ask for"}
	}
	switch {
	case len(body) > bounds.body && success:
		return false, &unusableError{why: fmt.Sprintf("with more than %d bytes", bounds.body),
			overBounds:       jsonContentType(ct) && jsonArrayStart(body) && validUntilCut(body),
			objectOverBounds: status == http.StatusOK && jsonContentType(ct) && jsonObjectStart(body) && validUntilCut(body)}
	case len(body) == 0:
		return false, nil
	case !jsonContentType(ct) && success:
		return false, &unusableError{why: fmt.Sprintf("%d with a body that is not JSON", status)}
	case success && !utf8.Valid(body):
		// encoding/json makes each byte that is not UTF-8 three bytes (U+FFFD) and grows its buffer for it: refused before any
		// decode (MB of lsn-main's review of 374d9fdb). Keycloak answers UTF-8.
		return false, &unusableError{why: "with a body that is not UTF-8"}
	case success && jsonValuesOver(body, bounds.values):
		return false, &unusableError{why: fmt.Sprintf("with more than %d JSON values, a key over %d bytes, or with a body that is not "+
			"JSON", bounds.values, maxJSONKey), overBounds: jsonArrayStart(body) && json.Valid(body),
			objectOverBounds: status == http.StatusOK && jsonObjectStart(body) && json.Valid(body)}
	case success:
		return true, nil
	}
	return len(body) <= bounds.body && jsonContentType(ct) && utf8.Valid(body) && !jsonValuesOver(body, bounds.values), nil
}

// jsonArrayStart tells a body whose first byte that is not JSON white space opens an array.
func jsonArrayStart(body []byte) bool {
	i := skipSpace(body, 0)
	return i < len(body) && body[i] == '['
}

// jsonObjectStart tells a body whose first byte that is not JSON white space opens an object.
func jsonObjectStart(body []byte) bool {
	i := skipSpace(body, 0)
	return i < len(body) && body[i] == '{'
}

// validUntilCut tells a body that is valid UTF-8 up to its last bytes, where the bound may have cut a character.
func validUntilCut(body []byte) bool {
	for cut := 0; cut < utf8.UTFMax && cut < len(body); cut++ {
		if utf8.Valid(body[:len(body)-cut]) {
			return true
		}
	}
	return false
}

// decodeHook, set by the specs only, runs when decodeList starts: it sees the slots of the large answers that the decode holds.
var decodeHook func()

// errListBounds is matched by the error of decodeList on a JSON list over the bounds of its entries, or of their number.
var errListBounds = errors.New("over the bounds of the list")

// largeAnswers holds the answers of the larger bounds being decoded, two at a time for every Keycloak of the cluster: the slot is
// taken once the body is read, so that one Keycloak couples with another only for the time of a decode, which is CPU only.
var largeAnswers = make(chan struct{}, 2)

// largeReadKey is the context key of a large read.
type largeReadKey struct{}

// largeRead is a request whose answer may be large: boundedAnswers gives it the body it read, and, over defaultBounds, a slot of
// largeAnswers that the reader gives back with release once it decoded the body.
type largeRead struct {
	body []byte
	held bool
}

// withLargeRead gives the request made with the returned context the bounds b, and the body of its answer in the largeRead; the
// reader calls release when it is done with that body, whatever happened.
func withLargeRead(ctx context.Context, b answerBounds) (context.Context, *largeRead) {
	s := &largeRead{}
	return context.WithValue(withBounds(ctx, b), largeReadKey{}, s), s
}

func (s *largeRead) acquire(ctx context.Context) error {
	if s.held {
		return errors.New("a large read takes one slot only")
	}
	select {
	case largeAnswers <- struct{}{}:
		s.held = true
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *largeRead) release() {
	s.body = nil
	if s.held {
		s.held = false
		<-largeAnswers
	}
}

// readBounded reads at most limit bytes of r, of which announced, when not negative, is the length that the answer announced (the
// HTTP transport holds an answer to it). The first MiB is read into a buffer of that size at most; once it came, the announced length
// is allocated, once: a read costs at most the announced length and the first MiB, whether the body meets that length or is cut
// short of it (lsn-security's N1 on 13e82922, its nit on 2fbec518). A body cut short of it is no answer (S-a of lsn-main's verdict on ef05e0d1). Without a
// length, io.ReadAll, about 2.3 times the body (measured by TestALargeListOfTheRealmsCostsLittle).
func readBounded(r io.Reader, limit int, announced int64) ([]byte, error) {
	r = io.LimitReader(r, int64(limit))
	if announced < 0 || announced >= int64(limit) {
		return io.ReadAll(r)
	}
	first := make([]byte, min(announced, 1<<20))
	if _, err := io.ReadFull(r, first); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if int64(len(first)) == announced {
		return first, nil
	}
	buf := make([]byte, announced)
	copy(buf, first)
	if _, err := io.ReadFull(r, buf[len(first):]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf, nil
}

// refusedStatus is the error of an answer under 200 or of a redirect: Keycloak answered, with nothing that the operator takes.
type refusedStatus struct{ status int }

func (e *refusedStatus) Error() string {
	return fmt.Sprintf("keycloak answered %d, which is not an answer that the operator takes (a redirect is not followed)", e.status)
}

// jsonContentType tells a JSON media type: application/json, or an application/ type with the +json suffix.
func jsonContentType(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && (mt == "application/json" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
}

// maxJSONKey bounds the keys of the objects of an answer, in bytes as written: the counted values do not count them.
const maxJSONKey = 4096

// jsonValuesOver tells whether body is not one JSON value, or holds more than limit values: objects, arrays and scalars, the keys
// of the objects apart. It counts on the bytes once json.Valid accepted them, and allocates nothing.
func jsonValuesOver(body []byte, limit int) bool {
	if !json.Valid(body) {
		return true
	}
	count := 0
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case c == '{' || c == '[':
			count++
		case c == '"':
			j := i + 1
			for j < len(body) && body[j] != '"' {
				if body[j] == '\\' {
					j++
				}
				j++
			}
			k := j + 1
			for k < len(body) && (body[k] == ' ' || body[k] == '\t' || body[k] == '\n' || body[k] == '\r') {
				k++
			}
			if k >= len(body) || body[k] != ':' {
				count++ // a string value, not a key
			} else if j-i-1 > maxJSONKey {
				return true // a key that no answer of Keycloak has, which the decode copies (S-e of lsn-main's verdict on ef05e0d1)
			}
			i = j
		case c == '-' || c >= '0' && c <= '9' || c == 't' || c == 'f' || c == 'n':
			count++
			for i+1 < len(body) && !strings.ContainsRune(",:]} \t\n\r", rune(body[i+1])) {
				i++
			}
		}
		if count > limit {
			return true
		}
	}
	return false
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
	rc := gc.RestyClient().SetTimeout(timeout).SetResponseBodyLimit(maxBodyBound())
	// No cookie jar: the Admin API needs none, and a jar keeps, for the life of the client, whatever an answer sets (M1 of the
	// reviews of 2cfb85af).
	rc.SetCookieJar(nil)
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
	t, ok := base.(*http.Transport)
	if !ok {
		return nil, errors.New("the transport of the Keycloak client is not one that the operator can bound")
	}
	t = t.Clone()
	t.MaxResponseHeaderBytes = maxResponseHeaders
	t.DisableCompression = true
	base = t
	rc.GetClient().Transport = refuseRedirects{inner: boundedAnswers{inner: base}}
	return &client{gc: gc, base: strings.TrimRight(cfg.URL, "/"), creds: creds, now: time.Now}, nil
}

// oauthErrorCode tells an error code of RFC 6749 (its token errors, and the codes of its authorization response): a list closed by
// construction, which no code of the package can extend (lsn-main's nit on a81002e7).
func oauthErrorCode(code string) bool {
	switch code {
	case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
		"access_denied", "temporarily_unavailable", "server_error":
		return true
	}
	return false
}

// accessToken returns a valid token, logging in again when the cached one expires.
func (c *client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.expires) {
		return c.token, nil
	}
	// The body of a refused login comes from the transport (a JSON error, within its bounds), so that its code is read from the
	// body alone, never from gocloak's text, which carries the reason phrase and a decode that ignores the case of a key (A1 and A2
	// of lsn-main's rulings on f8cb1241).
	lctx, read := withLargeRead(ctx, defaultBounds)
	jwt, err := c.creds.login(lctx, c.gc)
	body := read.body
	read.release()
	if err != nil {
		err = wrap("log in to the master realm", err)
		code, description := errorFields(body)
		var e *Error
		if errors.As(err, &e) {
			e.Login = true
			e.LoginError = code
		}
		// Keycloak 26 answers a disabled account with 400 invalid_grant "Account disabled", and a wrong or locked user with 401
		// invalid_grant "Invalid user credentials" (lsn-security's nit on f8cb1241). Only that body, exactly, says that the account is
		// disabled. Any other 400 or 401 invalid_grant (another description) becomes a 401: refused credentials, not a disabled
		// account. Another status, or another code, proves nothing.
		if errors.As(err, &e) && code == "invalid_grant" && (e.Status == http.StatusBadRequest || e.Status == http.StatusUnauthorized) {
			e.Disabled = e.Status == http.StatusBadRequest && description == "Account disabled"
			e.Status = http.StatusUnauthorized
			e.Message = "the credentials are refused (invalid_grant)"
			if e.Disabled {
				e.Message = "the account is disabled (invalid_grant)"
			}
		} else if errors.As(err, &e) && !e.Unusable {
			// The text of an answer of the token endpoint reaches conditions that teams read: its status says enough, with the
			// error code of OAuth 2.0 of its body when it is one of RFC 6749 (a closed list: n9 of lsn-main's reviews).
			e.Message = ""
			if oauthErrorCode(code) {
				e.Message = code
			}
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
	op := fmt.Sprintf("grant %d realm roles to user %s in realm %s", len(roles), userID, realm) // counts, never names
	return c.call(ctx, op, func(token string) error {
		reps := make([]gocloak.Role, 0, len(roles))
		for _, name := range roles {
			r, err := c.roleOf(ctx, token, op, c.base+"/admin/realms/"+url.PathEscape(realm)+"/roles/"+url.PathEscape(name), name)
			if err != nil {
				return err
			}
			reps = append(reps, r)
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
	ID       *string `json:"id"`
	ClientID *string `json:"clientId"`
	Name     string  `json:"name"`
	RootURL  string  `json:"rootUrl"`
	BaseURL  string  `json:"baseUrl"`
	// The four fields of a stop are pointers: a field that the answer lacks is told apart from false (StateUnread).
	Enabled                   *bool             `json:"enabled"`
	PublicClient              *bool             `json:"publicClient"`
	ServiceAccountsEnabled    *bool             `json:"serviceAccountsEnabled"`
	BearerOnly                *bool             `json:"bearerOnly"`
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
	maxClientIDLength   = 255
	maxClientURIs       = 256
	maxClientAttributes = 256
	maxClientMappers    = 64
	maxMapperConfig     = 64
)

// valid tells a listed client with its id and clientId, and within the bounds above.
func (lc *listedClient) valid() bool {
	if lc == nil || lc.ID == nil || *lc.ID == "" || utf8.RuneCountInString(*lc.ID) > maxClientIDLength || lc.ClientID == nil ||
		*lc.ClientID == "" || utf8.RuneCountInString(*lc.ClientID) > maxClientIDLength ||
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
		Enabled: isTrue(lc.Enabled), Public: isTrue(lc.PublicClient), ServiceAccountsEnabled: isTrue(lc.ServiceAccountsEnabled),
		BearerOnly:          isTrue(lc.BearerOnly),
		StateUnread:         lc.Enabled == nil || lc.PublicClient == nil || lc.ServiceAccountsEnabled == nil || lc.BearerOnly == nil,
		StandardFlowEnabled: lc.StandardFlowEnabled, DirectAccessGrantsEnabled: lc.DirectAccessGrantsEnabled,
		FrontchannelLogout: lc.FrontchannelLogout, RedirectURIs: lc.RedirectURIs, WebOrigins: lc.WebOrigins,
		ProtocolMappers: mappers, Attributes: lc.Attributes}
}

// isTrue is a decoded flag: a missing one is false, as a bool field decodes it.
func isTrue(b *bool) bool { return b != nil && *b }

// getClients lists the clients of realm, the ones of clientID only when it is set, decoded strictly whatever the Content-Type
// says: an answer that is not a 200 with a JSON list (a page of a proxy, a 204) is an error, never an empty list (lsn-security's
// review of 72625407). gocloak decodes only a JSON Content-Type, and gives an empty list for anything else, which the operator
// would read as "no client": a revocation done, a v0.5 client never looked at again.
func (c *client) getClients(ctx context.Context, token, op, realm, clientID string) ([]*listedClient, error) {
	// The list of one clientId holds one client: the default bounds, and never a slot of the large answers, so that a long or slow
	// list of a team never delays the lookups of the others (lsn-security's R11 on 374d9fdb).
	bounds := clientListBounds
	if clientID != "" {
		bounds = defaultBounds
	}
	rctx, read := withLargeRead(ctx, bounds)
	defer read.release()
	req := c.gc.RestyClient().R().SetContext(rctx).SetDoNotParseResponse(true).SetAuthToken(token)
	if clientID != "" {
		req.SetQueryParam("clientId", clientID)
	}
	resp, err := req.Get(c.base + "/admin/realms/" + url.PathEscape(realm) + "/clients")
	if err != nil {
		return nil, err
	}
	closeRaw(resp)
	if resp.IsError() {
		return nil, &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, &Error{Op: op, Status: resp.StatusCode(), Message: "not a list of clients"}
	}
	list, err := decodeList(read.body, maxListedClients, clientEntryBounds, (*listedClient).valid)
	if err != nil {
		return nil, &Error{Op: op, Status: resp.StatusCode(), Message: "not a list of clients: " + err.Error()}
	}
	for _, lc := range list {
		if lc.Attributes == nil {
			// A full representation always carries the attributes of a client: one without them is a view that hides its owner
			// (S6 of lsn-main's review of 2cfb85af). No verdict on such a list.
			return nil, &Error{Op: op, Status: resp.StatusCode(), NoView: true, Message: "a client listed without its " +
				"attributes: not a list of whole clients"}
		}
	}
	if own := realmClientOf(realm); clientID == "" && len(list) > 0 && clientIn(list, own) == nil {
		// A realm always has a client of its own (realm-management, and master-realm in the master realm): a list of all the clients
		// without it is not the whole list (S6).
		return nil, &Error{Op: op, Status: resp.StatusCode(), NoView: true, Message: "a list of all the clients without " + own +
			": not the whole list"}
	}
	if clientID == "" && len(list) == 0 {
		// A realm always has realm-management and broker, and Keycloak leaves out of the list the clients that the caller may not
		// view: an empty list of all the clients says that the operator cannot see them, never that the Suite has none there (F5
		// of lsn-security's review of d8d13f21). The list of one clientId may be empty: that client is not there.
		return nil, &Error{Op: op, Status: resp.StatusCode(), NoView: true, Message: "an empty list of all the clients: not " +
			"the whole list"}
	}
	return list, nil
}

// closeRaw closes the body of an answer that resty did not read: boundedAnswers already read it, and the reader takes it from its
// largeRead.
func closeRaw(resp interface{ RawBody() io.ReadCloser }) {
	if body := resp.RawBody(); body != nil {
		_ = body.Close()
	}
}

// realmClientOf is the client that every realm has of its own: realm-management, and master-realm in the master realm.
func realmClientOf(realm string) string {
	if realm == MasterRealm {
		return MasterRealmClient
	}
	return "realm-management"
}

// clientIn is the listed client clientID of list, or nil.
func clientIn(list []*listedClient, clientID string) *listedClient {
	for _, lc := range list {
		if *lc.ClientID == clientID {
			return lc
		}
	}
	return nil
}

// maxListedClients bounds a list of clients; the bounds of the answer (4 MiB, 200000 values) cap its memory first (S3 of lsn-main's
// review of a979a23f).
const maxListedClients = 2000

// The bounds of one entry of a list, checked before it is decoded: a client at the maxima of the CRD is under 128 KiB.
const (
	maxEntryBytes  = 256 << 10
	maxEntryValues = 4000
)

// entryBounds are the bounds of one entry of a list, checked on its bytes before it is decoded: bytes (0: none) and JSON values.
type entryBounds struct{ bytes, values int }

// The bounds of an entry: a client at the maxima of the CRD is under 128 KiB; an entry of the list of the realms is read for its name
// only, so its display names, whatever their size, cost nothing of their own (M1 of lsn-main's review of a979a23f).
var (
	clientEntryBounds = entryBounds{bytes: maxEntryBytes, values: maxEntryValues}
	realmEntryBounds  = entryBounds{values: 64}
)

// decodeList decodes a JSON list one entry at a time, each from its span of the body (no buffer of a decoder, no copy of the entry:
// S1 of lsn-main's review of a979a23f), and refuses it past maxEntries, on an entry over eb, or on an entry that valid refuses (null,
// an entry without what it must have). The bound on the bytes of an answer is no bound on what decoding them takes, since an entry
// of two bytes becomes a whole structure.
func decodeList[T any](body []byte, maxEntries int, eb entryBounds, valid func(*T) bool) ([]*T, error) {
	if decodeHook != nil {
		decodeHook()
	}
	if !json.Valid(body) {
		return nil, errors.New("not a JSON list")
	}
	i := skipSpace(body, 0)
	if i >= len(body) || body[i] != '[' {
		return nil, errors.New("not a JSON list")
	}
	list := []*T{}
	i = skipSpace(body, i+1)
	for i < len(body) && body[i] != ']' {
		if len(list) == maxEntries {
			return nil, fmt.Errorf("more than %d entries: %w", maxEntries, errListBounds)
		}
		end := valueEnd(body, i)
		span := body[i:end]
		if eb.bytes > 0 && len(span) > eb.bytes || jsonValuesOver(span, eb.values) {
			return nil, fmt.Errorf("entry %d is over the bounds of an entry: %w", len(list), errListBounds)
		}
		var entry *T
		if err := json.Unmarshal(span, &entry); err != nil {
			return nil, fmt.Errorf("entry %d is not one of the list", len(list))
		}
		if !valid(entry) {
			return nil, fmt.Errorf("entry %d is null or incomplete", len(list))
		}
		list = append(list, entry)
		i = skipSpace(body, end)
		if i < len(body) && body[i] == ',' {
			i = skipSpace(body, i+1)
		}
	}
	return list, nil
}

// skipSpace is the index of the first byte of body at or after i that is not JSON white space.
func skipSpace(body []byte, i int) int {
	for i < len(body) && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
		i++
	}
	return i
}

// valueEnd is the index right after the JSON value that starts at i, in a body that json.Valid accepted.
func valueEnd(body []byte, i int) int {
	switch body[i] {
	case '"':
		return stringEnd(body, i) + 1
	case '{', '[':
		depth := 0
		for j := i; j < len(body); j++ {
			switch body[j] {
			case '"':
				j = stringEnd(body, j)
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return j + 1
				}
			}
		}
		return len(body)
	}
	j := i
	for j < len(body) && !strings.ContainsRune(",:]} \t\n\r", rune(body[j])) {
		j++
	}
	return j
}

// stringEnd is the index of the quote that ends the JSON string whose opening quote is at i.
func stringEnd(body []byte, i int) int {
	j := i + 1
	for j < len(body) && body[j] != '"' {
		if body[j] == '\\' {
			j++
		}
		j++
	}
	return j
}

func (c *client) AddClientMapper(ctx context.Context, realm, id string, m ProtocolMapper) error {
	return c.call(ctx, "add mapper "+m.Name+" to client "+id+" in realm "+realm, func(token string) error {
		_, err := c.gc.CreateClientProtocolMapper(ctx, token, realm, id, gocloak.ProtocolMapperRepresentation{
			Name: new(m.Name), Protocol: new(m.Protocol), ProtocolMapper: new(m.Mapper), Config: m.Config})
		return err
	})
}

func (c *client) RoleMappings(ctx context.Context, realm, userID string) (RoleMapping, error) {
	var out RoleMapping
	op := "read the role mappings of user " + userID + " in realm " + realm
	err := c.call(ctx, op, func(token string) error {
		// One read, under bounds of its own and the slot of the large answers up to the end of the decode, into the ids and names
		// of the roles only: a client of the operator v0.5 holds about 18 roles per realm that it made (MC of lsn-main's review of
		// 374d9fdb).
		rctx, read := withLargeRead(ctx, roleMappingBounds)
		defer read.release()
		resp, err := c.gc.RestyClient().R().SetContext(rctx).SetDoNotParseResponse(true).SetAuthToken(token).
			Get(c.base + "/admin/realms/" + url.PathEscape(realm) + "/users/" + url.PathEscape(userID) + "/role-mappings")
		if err != nil {
			return err
		}
		closeRaw(resp)
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		var m *roleMappings
		if resp.StatusCode() != http.StatusOK || len(read.body) > 0 && json.Unmarshal(read.body, &m) != nil {
			return &Error{Op: op, Status: resp.StatusCode(), Message: "not the role mappings of a user"}
		}
		// The client that these roles are copied from always has some (the right to create realms, at least). An answer with none, or with
		// nothing at all (204, an empty object), is not the list of a client that has no role: it is read as a failure, and nothing is copied
		// as if there were nothing to copy.
		if m == nil || len(m.RealmMappings) == 0 && len(m.ClientMappings) == 0 {
			return ErrNothing
		}
		count := len(m.RealmMappings)
		for _, cm := range m.ClientMappings {
			count += len(cm.Mappings)
		}
		if count > maxRoleNames {
			return &tooManyRoles{count: count}
		}
		got := RoleMapping{}
		for _, r := range m.RealmMappings {
			if r.Name == "" {
				return &Error{Op: op, Status: resp.StatusCode(), Message: "a realm role without its name"}
			}
			got.Realm = append(got.Realm, RoleRef(r))
		}
		for _, key := range slices.Sorted(maps.Keys(m.ClientMappings)) {
			cm := m.ClientMappings[key]
			if cm.ID == "" || cm.Client == "" {
				return &Error{Op: op, Status: resp.StatusCode(), Message: "the roles of a client without its id"}
			}
			roles := ClientRoles{ID: cm.ID, ClientID: cm.Client}
			for _, r := range cm.Mappings {
				if r.ID == "" || r.Name == "" {
					return &Error{Op: op, Status: resp.StatusCode(), Message: "a client role without its id or name"}
				}
				roles.Roles = append(roles.Roles, RoleRef(r))
			}
			got.Clients = append(got.Clients, roles)
		}
		out = got
		return nil
	})
	return out, err
}

func (c *client) RealmRoleMappings(ctx context.Context, realm, userID string) ([]string, error) {
	var names []string
	op := "read the realm role mappings of user " + userID + " in realm " + realm
	err := c.call(ctx, op, func(token string) error {
		resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).
			Get(c.base + "/admin/realms/" + url.PathEscape(realm) + "/users/" + url.PathEscape(userID) + "/role-mappings/realm")
		if err != nil {
			return err
		}
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		var roles []namedRole
		if resp.StatusCode() != http.StatusOK || json.Unmarshal(resp.Body(), &roles) != nil || roles == nil {
			return &Error{Op: op, Status: resp.StatusCode(), Message: "not the realm role mappings of a user"}
		}
		for _, r := range roles {
			if r.Name == "" {
				return &Error{Op: op, Status: resp.StatusCode(), Message: "a realm role without its name"}
			}
			names = append(names, r.Name)
		}
		return nil
	})
	return names, err
}

func (c *client) GrantClientRoles(ctx context.Context, realm, userID string, roles ClientRoles) error {
	op := fmt.Sprintf("grant %d roles of client %s to user %s in realm %s", len(roles.Roles), roles.ClientID, userID, realm)
	reps := make([]gocloak.Role, 0, len(roles.Roles))
	for _, r := range roles.Roles {
		reps = append(reps, gocloak.Role{ID: new(r.ID), Name: new(r.Name)})
	}
	return c.call(ctx, op, func(token string) error {
		return c.gc.AddClientRolesToUser(ctx, token, realm, roles.ID, userID, reps)
	})
}

// roleOf reads a role into its id and name only, the part that a grant sends (S2 of lsn-main's review of a979a23f).
func (c *client) roleOf(ctx context.Context, token, op, at, want string) (gocloak.Role, error) {
	resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).Get(at)
	if err != nil {
		return gocloak.Role{}, err
	}
	if resp.IsError() {
		return gocloak.Role{}, &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
	}
	var r struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if resp.StatusCode() != http.StatusOK || json.Unmarshal(resp.Body(), &r) != nil || r.ID == "" || r.Name != want {
		// The role read must be the one asked for: a grant of another one would be a right that nobody asked for (lsn-security's
		// R11 on 374d9fdb).
		return gocloak.Role{}, &Error{Op: op, Status: resp.StatusCode(), Message: "not the role " + capMessage(want)}
	}
	return gocloak.Role{ID: &r.ID, Name: &r.Name}, nil
}

// maxRoleNames bounds the roles that the role mappings of a user give: a client of the operator v0.5 holds 18 per realm that it made,
// so this is 555 realms of the migration of v0.5 (measured in Keycloak's shape by TestTheRoleMappingsOfV05Realms; identity.md).
const maxRoleNames = 10000

// MaxRoleNames is maxRoleNames, for the texts that name it.
const MaxRoleNames = maxRoleNames

// roleMappings is the part of the role mappings of a user that the operator reads: the names of the roles.
type roleMappings struct {
	RealmMappings  []namedRole `json:"realmMappings"`
	ClientMappings map[string]struct {
		ID       string      `json:"id"`
		Client   string      `json:"client"`
		Mappings []namedRole `json:"mappings"`
	} `json:"clientMappings"`
}

type namedRole struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (c *client) AddClientRoles(ctx context.Context, realm, userID, rolesClientID string, roles ...string) error {
	op := fmt.Sprintf("grant %d roles of client %s to user %s in realm %s", len(roles), rolesClientID, userID, realm)
	return c.call(ctx, op, func(token string) error {
		// The narrow list of the clients: no client of gocloak is decoded (S3 of lsn-main's review of 2cfb85af).
		list, err := c.getClients(ctx, token, op, realm, rolesClientID)
		if err != nil {
			return err
		}
		var id string
		if lc := clientIn(list, rolesClientID); lc != nil {
			id = *lc.ID
		}
		if id == "" {
			return &Error{Op: op, Status: http.StatusNotFound, Message: "no client " + rolesClientID}
		}
		reps := make([]gocloak.Role, 0, len(roles))
		for _, name := range roles {
			r, err := c.roleOf(ctx, token, op, c.base+"/admin/realms/"+url.PathEscape(realm)+"/clients/"+url.PathEscape(id)+"/roles/"+
				url.PathEscape(name), name)
			if err != nil {
				return err
			}
			reps = append(reps, r)
		}
		return c.gc.AddClientRolesToUser(ctx, token, realm, id, userID, reps)
	})
}
