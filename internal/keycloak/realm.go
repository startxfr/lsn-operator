/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/Nerzal/gocloak/v15"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// Realm holds the realm settings that the operator manages (ADR-0007); Keycloak keeps
// its defaults for the others.
type Realm struct {
	Name        string
	DisplayName string
	// DisplayNameHTML is the HTML name of the realm: the operator owns it empty, so that a realm admin cannot grow the list of the
	// realms with it (M1 of lsn-main's review of a979a23f).
	DisplayNameHTML        string
	Enabled                bool
	SSLRequired            string
	RegistrationAllowed    bool
	ResetPasswordAllowed   bool
	RememberMe             bool
	DuplicateEmailsAllowed bool
	LoginWithEmailAllowed  bool
	AccessTokenLifespan    int
	SSOSessionIdleTimeout  int
	SSOSessionMaxLifespan  int
	Attributes             map[string]string
}

// Managed tells whether the operator owns the realm.
func (r *Realm) Managed() bool { return r.Owner() != "" }

// Owner is the value of the ownership attribute of r: "" when the operator does not own
// it, LegacyOwner when the operator v0.5 created it.
func (r *Realm) Owner() string { return r.Attributes[ManagedAttribute] }

// Flow is an authentication flow.
type Flow struct {
	ID          string
	Alias       string
	Description string
	TopLevel    bool
	BuiltIn     bool
}

// Execution is one step of a flow, as Keycloak lists them: the steps of the flow and of
// its sub-flows, in order, with their depth in Level.
type Execution struct {
	ID string
	// Provider is the authenticator of a step; empty for a sub-flow.
	Provider string
	// SubFlow is the alias of the sub-flow that the step runs, if it is one.
	SubFlow     string
	Requirement string
	Level       int
	Index       int
	// Priority orders the step among its siblings. Keycloak lists the steps by priority,
	// and breaks ties in no stable order: the operator gives each step its own.
	Priority int
	// ConfigID is the authenticator configuration of the step, if any.
	ConfigID string
}

// AuthenticatorConfig is the configuration of an authenticator step.
type AuthenticatorConfig struct {
	ID     string
	Alias  string
	Config map[string]string
}

// RealmAdmin is the part of the Admin API that manages a realm, its user profile and its
// authentication flows. Errors match ErrNotFound, ErrForbidden and so on, as in Admin.
type RealmAdmin interface {
	GetRealm(ctx context.Context, name string) (*Realm, error)
	CreateRealm(ctx context.Context, r Realm) error
	// UpdateRealm sets the managed settings of a realm; Keycloak keeps the others.
	UpdateRealm(ctx context.Context, r Realm) error
	DeleteRealm(ctx context.Context, name string) error

	// UserProfile returns the user profile configuration of a realm, as JSON.
	UserProfile(ctx context.Context, realm string) ([]byte, error)
	SetUserProfile(ctx context.Context, realm string, config []byte) error

	Flows(ctx context.Context, realm string) ([]Flow, error)
	// CreateFlow creates a top-level flow.
	CreateFlow(ctx context.Context, realm string, f Flow) error
	// Executions lists the steps of a top-level flow and of its sub-flows.
	Executions(ctx context.Context, realm, flow string) ([]Execution, error)
	// AddExecution adds an authenticator step at the end of flow, a top-level flow or a
	// sub-flow.
	AddExecution(ctx context.Context, realm, flow, provider string) error
	// AddSubFlow adds a sub-flow at the end of flow.
	AddSubFlow(ctx context.Context, realm, flow, alias, description string) error
	// SetRequirement sets the requirement of a step of flow, the top-level flow.
	SetRequirement(ctx context.Context, realm, flow string, e Execution) error
	// SetPriority sets the priority of the step e.ID of a flow, which orders it among its
	// siblings; flow is the top-level flow.
	SetPriority(ctx context.Context, realm, flow string, e Execution) error

	AuthenticatorConfig(ctx context.Context, realm, id string) (*AuthenticatorConfig, error)
	// CreateStepConfig creates the configuration of the step executionID.
	CreateStepConfig(ctx context.Context, realm, executionID string, c AuthenticatorConfig) (string, error)
	UpdateAuthenticatorConfig(ctx context.Context, realm string, c AuthenticatorConfig) error
}

func (c *client) GetRealm(ctx context.Context, name string) (*Realm, error) {
	var out *Realm
	op := "read realm " + name
	err := c.call(ctx, op, func(token string) error {
		// Read here into the fields that the operator uses only: the representation of gocloak holds every client of the realm,
		// and a list of empty clients would cost hundreds of bytes each (M1 of lsn-main's review of f684f820). encoding/json skips
		// the fields that it does not know without making anything of them.
		resp, err := c.gc.RestyClient().R().SetContext(withBounds(ctx, realmBounds)).SetAuthToken(token).
			Get(c.base + "/admin/realms/" + url.PathEscape(name))
		if ue := (*unusableError)(nil); errors.As(err, &ue) && ue.objectOverBounds {
			// One JSON object in a 200 over the bounds of the read of this realm: the name inside a body that the bound cut cannot be
			// read, and the realm is the one of the URL asked (M3 of the reviews of decision I, round 1). Still ErrUnusable.
			return &Error{Op: op, Unusable: true, Oversized: true, Message: "keycloak gave an answer " +
				"that the operator does not read (over its bounds, compressed, or not JSON)"}
		}
		if err != nil {
			return err
		}
		if resp.IsError() {
			// Keycloak's own 404 of a realm that is not there is the JSON object {"error":"Realm not found."}: a typed verdict for the
			// gates that measure that the Admin API took the token (AdminNotFound). A body that the transport dropped (not JSON) or
			// that is not that object never sets it.
			// The transport keeps the body of an error only when it is JSON (S-b of lsn-main's verdict on ef05e0d1); it is decoded
			// once (lsn-main's nit on f8cb1241).
			msg := errorMessage(resp.Body())
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status()), JSONBody: msg != "", KeycloakError: msg,
				AdminNotFound: resp.StatusCode() == http.StatusNotFound && msg == realmNotFoundText}
		}
		var r readRealm
		decoded := resp.StatusCode() == http.StatusOK && json.Unmarshal(resp.Body(), &r) == nil && r.Realm == name
		if !decoded || len(r.Attributes) > maxRealmAttributes {
			// A 200 that is not the realm asked for (another realm, an empty object), or a 2xx that is not a
			// 200, is no realm: never one without attributes, which a reader could take for a realm that it may not view
			// (lsn-security on decision I). Neither a 404 nor a 403.
			return &Error{Op: op, Status: resp.StatusCode(), Message: "the answer is not realm " + name,
				Oversized: decoded} // the realm asked, with more attributes than the operator reads
		}
		out = &Realm{Name: r.Realm, DisplayName: r.DisplayName, DisplayNameHTML: r.DisplayNameHTML, Enabled: r.Enabled,
			SSLRequired:         r.SSLRequired,
			RegistrationAllowed: r.RegistrationAllowed, ResetPasswordAllowed: r.ResetPasswordAllowed, RememberMe: r.RememberMe,
			DuplicateEmailsAllowed: r.DuplicateEmailsAllowed, LoginWithEmailAllowed: r.LoginWithEmailAllowed,
			AccessTokenLifespan: r.AccessTokenLifespan, SSOSessionIdleTimeout: r.SSOSessionIdleTimeout,
			SSOSessionMaxLifespan: r.SSOSessionMaxLifespan, Attributes: r.Attributes}
		return nil
	})
	return out, c.confirmNotFound(ctx, err, name, true)
}

// RealmOversized tells an answer of GetRealm for the realm asked over the bounds of the operator: a 200 that decodes as that realm
// with more than 512 attributes, or a JSON object in a 200 over the bounds of the read of a realm (more than its size, its 5000
// JSON values, or a key over its length; still ErrUnusable). Such an object, at the URL of a realm, counts as that realm: its name
// is not read. Only GetRealm sets it. The operator can neither use nor mark such a realm (M3 of the reviews of decision I, round
// 1). A page, a body that is not JSON, a 2xx that is not a 200 or a 200 that decodes as another realm is never one.
func RealmOversized(err error) bool {
	var kerr *Error
	return errors.As(err, &kerr) && kerr.Oversized
}

// readRealm is the part of a realm that the operator reads.
type readRealm struct {
	Realm                  string            `json:"realm"`
	DisplayName            string            `json:"displayName"`
	DisplayNameHTML        string            `json:"displayNameHtml"`
	Enabled                bool              `json:"enabled"`
	SSLRequired            string            `json:"sslRequired"`
	RegistrationAllowed    bool              `json:"registrationAllowed"`
	ResetPasswordAllowed   bool              `json:"resetPasswordAllowed"`
	RememberMe             bool              `json:"rememberMe"`
	DuplicateEmailsAllowed bool              `json:"duplicateEmailsAllowed"`
	LoginWithEmailAllowed  bool              `json:"loginWithEmailAllowed"`
	AccessTokenLifespan    int               `json:"accessTokenLifespan"`
	SSOSessionIdleTimeout  int               `json:"ssoSessionIdleTimeout"`
	SSOSessionMaxLifespan  int               `json:"ssoSessionMaxLifespan"`
	Attributes             map[string]string `json:"attributes"`
}

// maxRealmAttributes bounds the attributes of a realm that the operator reads.
const maxRealmAttributes = 512

// maxListedRealms bounds the list that confirmNotFound reads.
const maxListedRealms = 10000

// confirmNotFound keeps a 404 of the Admin API as ErrNotFound only when the Admin API confirms it, with the same client, in the same
// call or from the list that the same client read earlier in the pass (the memo is kept per client: MA of lsn-main's review of
// 374d9fdb): the list of the realms that the client may see answers 200, and, for a 404 that says that a realm is gone
// (realmGone), does not name it. Any other answer marks the error Unconfirmed. A proxy or a WAF in front of Keycloak, or a URL that
// reaches something else, answers 404 for paths that Keycloak never saw; taken as gone, that 404 would end a revocation for good, or
// release a Suite whose realm and clients are still there (lsn-main's review of 11fc4df1).
func (c *client) confirmNotFound(ctx context.Context, err error, realm string, realmGone bool) error {
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusNotFound || e.Login || e.Unconfirmed {
		return err
	}
	if !realmGone {
		// A client, a secret or a user: the read of its realm tells whether the 404 is about the object (the realm is there, or
		// is gone too) or comes from something in front of Keycloak; no list of every realm for each object (S1 of lsn-main's
		// review of a979a23f).
		got, gerr := c.GetRealm(ctx, realm)
		if gerr == nil && got.Name == realm || errors.Is(gerr, ErrNotFound) {
			return err
		}
		e.Unconfirmed = true
		classifyProbe(e, gerr, false)
		return err
	}
	names, lerr := c.memoRealmNames(ctx)
	if lerr != nil {
		// Only this note says why the 404 stays unconfirmed (N3 of lsn-main's review of d8d13f21); the text is bounded.
		logf.FromContext(ctx).Info("the list of the realms does not confirm a 404", "realm", realm, "error", lerr.Error())
	}
	switch {
	case lerr == nil && len(names) == 0:
		// Keycloak answers 403, not an empty list, to a client that may see no realm: an empty list comes from something else,
		// and is taken as that refusal (lsn-security's review of 72625407).
		e.Unconfirmed, e.ProbeForbidden = true, true
	case lerr == nil:
		e.Unconfirmed = slices.Contains(names, realm)
		e.ProbeListed = e.Unconfirmed
	default:
		e.Unconfirmed = true
		classifyProbe(e, lerr, true)
	}
	return err
}

// classifyProbe sets on the unconfirmed 404 e what the probe that did not confirm it (a read of its realm, or the list of the realms)
// answered: no answer, a refused login, a refusal, an answer that the operator cannot use, a listed realm, or another status.
//
// ProbeForbiddenJSON is set from the list of the realms only (fromList), never from the read of the realm of an object, so that no
// gate ever takes the 403 of another call for the refusal of the list (G2 of lsn-main's verdict on 13e82922).
func classifyProbe(e *Error, probe error, fromList bool) {
	var p *Error
	switch {
	case errors.As(probe, &p) && p.Unconfirmed:
		// The probe was itself an unconfirmed 404 (the read of the realm): what did not confirm it says the same here.
		e.ProbeForbidden, e.ProbeUnanswered, e.ProbeListed = p.ProbeForbidden, p.ProbeUnanswered, p.ProbeListed
		e.ProbeUnusable, e.ProbeLogin, e.ProbeStatus = p.ProbeUnusable, p.ProbeLogin, p.ProbeStatus
		e.ProbeOverBounds = p.ProbeOverBounds
		e.ProbeForbiddenJSON = fromList && p.ProbeForbiddenJSON
	case p == nil || !p.Unusable && p.Status >= http.StatusBadGateway && p.Status <= http.StatusGatewayTimeout:
		e.ProbeUnanswered = true
	case p.Login:
		e.ProbeLogin = true // the login of the probe was refused: nothing about the realms
	case p.Status == http.StatusForbidden:
		// Keycloak's own 403 comes with a JSON body; a page of something in front of it does not (F-A of lsn-main's verdict on
		// ef05e0d1).
		e.ProbeForbidden, e.ProbeForbiddenJSON = true, fromList && p.JSONBody
	case p.Unusable:
		// An answer that the operator does not read: over its bounds only when the transport or the decode said so of a JSON list
		// (lsn-security's R11 on ef05e0d1), else a page, an object, a body that is not JSON or not UTF-8, a compressed one.
		e.ProbeUnusable, e.ProbeOverBounds = true, p.OverBounds
	case p.Status >= 200 && p.Status < 300:
		e.ProbeUnusable = true // a 2xx that is not the 200 of a list
	default:
		e.ProbeStatus = p.Status
	}
}

// probeMemoKey is the context key of the lists of the realms of a pass.
type probeMemoKey struct{}

// probeMemo holds the list of the realms that each client of each Keycloak may see, read once in a pass: at most maxListedRealms
// names of 255 characters per client that the pass uses, and the pass ends with it.
type probeMemo struct {
	mu    sync.Mutex
	names map[memoKey][]string
}

// memoKey holds every input of a list of the realms: the Keycloak, and the client whose token reads it, since each client sees the
// realms that its rights show (MA of lsn-main's review of 374d9fdb: the list of the initial admin never confirms a 404 that the
// client of the operator got). The base lets a change of the realms forget the lists of every client of that Keycloak.
type memoKey struct {
	base string
	c    *client
}

// WithProbeMemo gives the requests made with ctx one list of the realms per Keycloak: the first that answers is reused for the rest
// of the pass, and the operator forgets it when it makes or deletes a realm (S1 of lsn-main's review of a979a23f).
func WithProbeMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeMemoKey{}, &probeMemo{names: map[memoKey][]string{}})
}

// memoRealmNames is realmNames, read once per pass, Keycloak and client when the context holds a memo.
func (c *client) memoRealmNames(ctx context.Context) ([]string, error) {
	m, ok := ctx.Value(probeMemoKey{}).(*probeMemo)
	if !ok {
		return c.realmNames(ctx)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := memoKey{base: c.base, c: c}
	if names, ok := m.names[key]; ok {
		return names, nil
	}
	names, err := c.realmNames(ctx)
	if err == nil {
		m.names[key] = names
	}
	return names, err
}

// forgetRealmNames drops the lists of the realms of this Keycloak from the memo of the pass, the ones of every client: a realm that
// one client makes or deletes changes what each of them sees.
func (c *client) forgetRealmNames(ctx context.Context) {
	if m, ok := ctx.Value(probeMemoKey{}).(*probeMemo); ok {
		m.mu.Lock()
		for key := range m.names {
			if key.base == c.base {
				delete(m.names, key)
			}
		}
		m.mu.Unlock()
	}
}

// realmNames lists the names of the realms that the client of the operator may see, in their brief representation.
func (c *client) realmNames(ctx context.Context) ([]string, error) {
	var names []string
	op := "list the realms"
	skipped := 0
	err := c.call(ctx, op, func(token string) error {
		rctx, read := withLargeRead(ctx, realmListBounds)
		defer read.release()
		resp, err := c.gc.RestyClient().R().SetContext(rctx).SetDoNotParseResponse(true).SetAuthToken(token).
			SetQueryParam("briefRepresentation", "true").Get(c.base + "/admin/realms")
		if err != nil {
			return err
		}
		closeRaw(resp)
		if resp.IsError() || resp.StatusCode() != http.StatusOK {
			// Keycloak's own error object or not: no reader of the list needs its text (W32 of lsn-security's addendum 3 on 9caaabfb).
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status()), JSONBody: errorMessage(read.body) != ""}
		}
		// Decoded here, strictly, whatever the Content-Type says: a proxy page or anything but a list of realms, each with its
		// name, confirms nothing.
		type listedRealm struct {
			Realm *listedName `json:"realm"`
		}
		list, err := decodeList(read.body, maxListedRealms, realmEntryBounds, func(r *listedRealm) bool {
			return r != nil && r.Realm != nil && (r.Realm.long || r.Realm.name != "")
		})
		if err != nil {
			logf.FromContext(ctx).Info("the list of the realms is not one that the operator can use", "why", err.Error())
			return &Error{Op: op, Status: resp.StatusCode(), Unusable: true, OverBounds: errors.Is(err, errListBounds),
				Message: "not a list of realms: " + err.Error()}
		}
		names, skipped = nil, 0
		for _, r := range list {
			if r.Realm.long || utf8.RuneCountInString(r.Realm.name) > 255 {
				skipped++ // no Suite has a realm of that name: it is not one that a 404 is about (M1 of lsn-main's review)
				continue
			}
			names = append(names, r.Realm.name)
		}
		return nil
	})
	if skipped > 0 {
		// Once per list, with the count only (S9 of lsn-main's review of 374d9fdb).
		logf.FromContext(ctx).Info("realms with a name over 255 characters are left out of the list of the realms", "count", skipped)
	}
	return names, err
}

// maxRealmNameSpan is the largest JSON string of a name of 255 characters: each one escaped as twelve bytes (an astral character is a
// pair of escapes), and the quotes.
const maxRealmNameSpan = 255*12 + 2

// listedName is the name of a listed realm. A JSON string over maxRealmNameSpan bytes is no name of a Suite: it is left out before
// it is unquoted, so that it costs no copy (MB of lsn-main's review of 374d9fdb); encoding/json hands it here as a part of the body.
type listedName struct {
	name string
	long bool
}

func (n *listedName) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] != '"' {
		// A long array, object or number is no name: an error, so that the list is not one to confirm a 404 with (S11 of
		// lsn-security's R11 on ef05e0d1).
		return errors.New("a realm name that is not a string")
	}
	if len(b) > maxRealmNameSpan {
		n.long = true
		return nil
	}
	return json.Unmarshal(b, &n.name)
}

func realmRep(r Realm) gocloak.RealmRepresentation {
	return gocloak.RealmRepresentation{
		Realm: new(r.Name), DisplayName: new(r.DisplayName), DisplayNameHTML: new(r.DisplayNameHTML), Enabled: new(r.Enabled),
		SSLRequired:         new(r.SSLRequired),
		RegistrationAllowed: new(r.RegistrationAllowed), ResetPasswordAllowed: new(r.ResetPasswordAllowed),
		RememberMe: new(r.RememberMe), DuplicateEmailsAllowed: new(r.DuplicateEmailsAllowed),
		LoginWithEmailAllowed: new(r.LoginWithEmailAllowed), AccessTokenLifespan: new(r.AccessTokenLifespan),
		SSOSessionIdleTimeout: new(r.SSOSessionIdleTimeout), SSOSessionMaxLifespan: new(r.SSOSessionMaxLifespan),
		Attributes: r.Attributes,
	}
}

func (c *client) CreateRealm(ctx context.Context, r Realm) error {
	defer c.forgetRealmNames(ctx) // the list of the realms of the pass is not this one any more
	return c.call(ctx, "create realm "+r.Name, func(token string) error {
		_, err := c.gc.CreateRealm(ctx, token, realmRep(r))
		return err
	})
}

func (c *client) UpdateRealm(ctx context.Context, r Realm) error {
	return c.call(ctx, "update realm "+r.Name, func(token string) error {
		return c.gc.UpdateRealm(ctx, token, realmRep(r))
	})
}

func (c *client) DeleteRealm(ctx context.Context, name string) error {
	err := c.call(ctx, "delete realm "+name, func(token string) error {
		return c.gc.DeleteRealm(ctx, token, name)
	})
	c.forgetRealmNames(ctx)
	return c.confirmNotFound(ctx, err, name, true)
}

// userProfileURL is the URL of the user profile of a realm. The profile is read and
// written as raw JSON, so that no field is lost through a typed representation.
func (c *client) userProfileURL(realm string) string {
	return c.base + "/admin/realms/" + url.PathEscape(realm) + "/users/profile"
}

func (c *client) UserProfile(ctx context.Context, realm string) ([]byte, error) {
	var out []byte
	op := "read the user profile of realm " + realm
	err := c.call(ctx, op, func(token string) error {
		resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).Get(c.userProfileURL(realm))
		if err != nil {
			return err
		}
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		// The profile is written over when it lacks the attributes of the operator: an answer that is empty or not an object (a
		// body cut before its first byte, a proxy) is never taken for a profile, or the customisations of an admin would go (MF of
		// lsn-main's verdict on ef05e0d1).
		body := resp.Body()
		// A profile always has its attributes (username, email at least), each with its name: {} of a gateway, [null] or [{}] is no
		// profile (S5 of lsn-main's verdict on 13e82922, its nit and lsn-security's on 2fbec518).
		if resp.StatusCode() != http.StatusOK || !jsonObjectStart(body) || !profileAttributesNamed(body) {
			return &Error{Op: op, Status: resp.StatusCode(), Message: "not the user profile of a realm"}
		}
		out = body
		return nil
	})
	return out, err
}

// profileAttributesNamed tells a user profile whose "attributes" (that exact key) is a non-empty list of objects that each have a
// non-empty string "name".
func profileAttributesNamed(body []byte) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return false
	}
	var attrs []map[string]json.RawMessage
	if json.Unmarshal(obj["attributes"], &attrs) != nil || len(attrs) == 0 {
		return false
	}
	for _, a := range attrs {
		raw := a["name"]
		var name string
		if a == nil || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &name) != nil || name == "" {
			return false
		}
	}
	return true
}

func (c *client) SetUserProfile(ctx context.Context, realm string, config []byte) error {
	if !json.Valid(config) {
		return fmt.Errorf("the user profile of realm %s is not JSON", realm)
	}
	op := "update the user profile of realm " + realm
	return c.call(ctx, op, func(token string) error {
		resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).
			SetHeader("Content-Type", "application/json").SetBody(config).Put(c.userProfileURL(realm))
		if err != nil {
			return err
		}
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		return nil
	})
}

func (c *client) Flows(ctx context.Context, realm string) ([]Flow, error) {
	var out []Flow
	op := "list the flows of realm " + realm
	err := c.call(ctx, op, func(token string) error {
		// Read narrow, a 200 only: flows are made when one is missing, so an empty answer, a list with a null, or a 2xx that is not
		// the 200 of a list is no list to make flows on (MF, S6, S7 of lsn-main's verdicts; N5 of lsn-security's R11 on 13e82922).
		resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).
			Get(c.base + "/admin/realms/" + url.PathEscape(realm) + "/authentication/flows")
		if err != nil {
			return err
		}
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		var flows []*struct {
			ID          *string `json:"id"`
			Alias       *string `json:"alias"`
			Description *string `json:"description"`
			TopLevel    *bool   `json:"topLevel"`
			BuiltIn     *bool   `json:"builtIn"`
		}
		body := resp.Body()
		if resp.StatusCode() != http.StatusOK || !jsonArrayStart(body) || json.Unmarshal(body, &flows) != nil {
			return &Error{Op: op, Status: resp.StatusCode(), Message: "not the flows of a realm"}
		}
		if len(flows) == 0 {
			// A realm always has its built-in flows: an empty list is no answer to make flows on.
			return &Error{Op: op, Status: resp.StatusCode(), Message: "an empty list of the flows"}
		}
		for _, f := range flows {
			if f == nil || f.ID == nil || *f.ID == "" {
				return &Error{Op: op, Status: resp.StatusCode(), Message: "a flow without its id"}
			}
			out = append(out, Flow{ID: *f.ID, Alias: gocloak.PString(f.Alias), Description: gocloak.PString(f.Description),
				TopLevel: gocloak.PBool(f.TopLevel), BuiltIn: gocloak.PBool(f.BuiltIn)})
		}
		return nil
	})
	return out, err
}

func (c *client) CreateFlow(ctx context.Context, realm string, f Flow) error {
	return c.call(ctx, "create flow "+f.Alias+" in realm "+realm, func(token string) error {
		return c.gc.CreateAuthenticationFlow(ctx, token, realm, gocloak.AuthenticationFlowRepresentation{
			Alias: new(f.Alias), Description: new(f.Description), ProviderID: new("basic-flow"),
			TopLevel: new(true), BuiltIn: new(false)})
	})
}

// executionsURL is the URL of the steps of a top-level flow. They are read and written as
// raw JSON: the typed representations of gocloak have no priority.
func (c *client) executionsURL(realm, flow string) string {
	return c.base + "/admin/realms/" + url.PathEscape(realm) + "/authentication/flows/" + url.PathEscape(flow) + "/executions"
}

// execution is the representation of a step that Keycloak lists.
type execution struct {
	ID                   string `json:"id"`
	Requirement          string `json:"requirement"`
	Level                int    `json:"level"`
	Index                int    `json:"index"`
	Priority             int    `json:"priority"`
	AuthenticationFlow   bool   `json:"authenticationFlow"`
	DisplayName          string `json:"displayName"`
	ProviderID           string `json:"providerId"`
	AuthenticationConfig string `json:"authenticationConfig"`
}

func (c *client) Executions(ctx context.Context, realm, flow string) ([]Execution, error) {
	var out []Execution
	op := "list the steps of flow " + flow + " in realm " + realm
	err := c.call(ctx, op, func(token string) error {
		var list []execution
		resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).SetResult(&list).
			Get(c.executionsURL(realm, flow))
		if err != nil {
			return err
		}
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		// The steps are added when they are missing: an empty answer, or one that is not a list, is never taken for a flow without
		// steps (MF of lsn-main's verdict on ef05e0d1).
		if resp.StatusCode() != http.StatusOK || !jsonArrayStart(resp.Body()) {
			return &Error{Op: op, Status: resp.StatusCode(), Message: "not the steps of a flow"}
		}
		for _, e := range list {
			x := Execution{ID: e.ID, Requirement: e.Requirement, Level: e.Level, Index: e.Index, Priority: e.Priority,
				ConfigID: e.AuthenticationConfig}
			if e.AuthenticationFlow {
				x.SubFlow = e.DisplayName
			} else {
				x.Provider = e.ProviderID
			}
			out = append(out, x)
		}
		return nil
	})
	return out, err
}

func (c *client) SetPriority(ctx context.Context, realm, flow string, e Execution) error {
	return c.updateExecution(ctx, "set the priority of a step of flow "+flow+" in realm "+realm, realm, flow, e)
}

// updateExecution writes the requirement and the priority of a step. Keycloak takes both
// from every update: a body without a priority would reset it to 0, and the order of the
// steps with it.
func (c *client) updateExecution(ctx context.Context, op, realm, flow string, e Execution) error {
	return c.call(ctx, op, func(token string) error {
		resp, err := c.gc.RestyClient().R().SetContext(ctx).SetAuthToken(token).
			SetHeader("Content-Type", "application/json").
			SetBody(map[string]any{"id": e.ID, "requirement": e.Requirement, "priority": e.Priority}).
			Put(c.executionsURL(realm, flow))
		if err != nil {
			return err
		}
		if resp.IsError() {
			return &Error{Op: op, Status: resp.StatusCode(), Message: capMessage(resp.Status())}
		}
		return nil
	})
}

func (c *client) AddExecution(ctx context.Context, realm, flow, provider string) error {
	return c.call(ctx, "add step "+provider+" to flow "+flow+" in realm "+realm, func(token string) error {
		return c.gc.CreateAuthenticationExecution(ctx, token, realm, flow,
			gocloak.CreateAuthenticationExecutionRepresentation{Provider: provider})
	})
}

func (c *client) AddSubFlow(ctx context.Context, realm, flow, alias, description string) error {
	return c.call(ctx, "add sub-flow "+alias+" to flow "+flow+" in realm "+realm, func(token string) error {
		return c.gc.CreateAuthenticationExecutionFlow(ctx, token, realm, flow,
			gocloak.CreateAuthenticationExecutionFlowRepresentation{
				Alias: alias, Description: description, Provider: "registration-page-form", Type: "basic-flow"})
	})
}

func (c *client) SetRequirement(ctx context.Context, realm, flow string, e Execution) error {
	return c.updateExecution(ctx, "set the requirement of a step of flow "+flow+" in realm "+realm, realm, flow, e)
}

func (c *client) AuthenticatorConfig(ctx context.Context, realm, id string) (*AuthenticatorConfig, error) {
	var out *AuthenticatorConfig
	op := "read authenticator configuration " + id + " in realm " + realm
	if id == "" {
		return nil, &Error{Op: op, Unusable: true, Message: "no configuration is asked for (an empty id)"}
	}
	err := c.call(ctx, op, func(token string) error {
		cfg, err := c.gc.GetAuthenticatorConfig(ctx, token, realm, id)
		if err != nil {
			return err
		}
		// A 204, an empty 200, {} or null decode to nothing: never taken for the configuration asked for, which a write would then
		// reset (MH of lsn-main's verdict on 13e82922), as GetRealm checks the name.
		if id == "" || cfg == nil || gocloak.PString(cfg.ID) != id {
			return &Error{Op: op, Unusable: true, Message: "an answer that is not the configuration asked for"} // no status invented
		}
		out = &AuthenticatorConfig{ID: gocloak.PString(cfg.ID), Alias: gocloak.PString(cfg.Alias), Config: cfg.Config}
		return nil
	})
	return out, err
}

func (c *client) CreateStepConfig(ctx context.Context, realm, executionID string, a AuthenticatorConfig) (string, error) {
	var id string
	err := c.call(ctx, "configure step "+executionID+" in realm "+realm, func(token string) error {
		var err error
		id, err = c.gc.CreateAuthenticationExecutionConfig(ctx, token, realm, executionID,
			gocloak.AuthenticatorConfigRepresentation{Alias: new(a.Alias), Config: a.Config})
		if err == nil && id == "" {
			return ErrNothing // no id in the Location: nothing to record
		}
		return err
	})
	return id, err
}

func (c *client) UpdateAuthenticatorConfig(ctx context.Context, realm string, a AuthenticatorConfig) error {
	return c.call(ctx, "update authenticator configuration "+a.Alias+" in realm "+realm, func(token string) error {
		return c.gc.UpdateAuthenticatorConfig(ctx, token, realm,
			gocloak.AuthenticatorConfigRepresentation{ID: new(a.ID), Alias: new(a.Alias), Config: a.Config}, a.ID)
	})
}
