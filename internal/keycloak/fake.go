/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Fake is an in-memory Admin for the unit tests of the reconcilers. Its zero value is not
// usable: use NewFake. It knows the realms given to NewFake, with their realm roles and
// client scopes; Err, when set, is returned by every call.
type Fake struct {
	// ReverseTies lists the steps of equal priority in reverse order of creation, as a
	// Keycloak after a restart may.
	ReverseTies bool
	mu          sync.Mutex
	realms      map[string]*fakeRealm
	nextID      int
	Err         error
	Calls       []string
	// LoginErr, when set, is returned by Login, such as ErrUnauthorized for refused
	// credentials.
	LoginErr error
	// Fail, when set, is asked before each call on a realm, with the name of the operation as Calls records it ("read realm acme",
	// "delete client id-3 in realm acme", "list the clients of realm acme"): an error that it returns is the answer of the call,
	// such as an *Error with status 403 or 503 for one realm or one client only.
	Fail func(op string) error
	// Stripped lists the realms that GetRealm gives without their attributes, as Keycloak does to a token that may not view the
	// realm.
	Stripped map[string]bool
	// Hidden lists the realms whose list of all the clients Keycloak gives empty, as to a token that may not view them (F5).
	Hidden  map[string]bool
	secrets int
}

type fakeRealm struct {
	clients map[string]*OIDCClient // by id
	roles   map[string]bool
	scopes  map[string]bool
	// userRoles and defaultScopes record the grants, by user and by client id.
	userRoles     map[string][]string
	defaultScopes map[string][]string
	users         map[string]string // service account user by client id
	settings      Realm
	profile       []byte
	flows         *fakeFlows
	// clientRoles records the client roles granted, by user, as "<clientId>/<role>".
	clientRoles map[string][]string
	// usernames are the users that exist by name (AddUser), and disabled the ones that DisableUser disabled.
	usernames map[string]bool
	disabled  map[string]bool
}

// clientNamed is the client clientID of the realm, made when it is not there.
func (r *fakeRealm) clientNamed(clientID string) *OIDCClient {
	for _, c := range r.clients {
		if c.ClientID == clientID {
			return c
		}
	}
	c := &OIDCClient{ID: "id-" + clientID, ClientID: clientID, Attributes: map[string]string{}}
	r.clients[c.ID] = c
	return c
}

func newFakeRealm() *fakeRealm {
	// A realm of Keycloak always has clients of its own, which no Suite owns: a list of all the clients is never empty.
	clients := map[string]*OIDCClient{
		"builtin-realm-management": {ID: "builtin-realm-management", ClientID: "realm-management"},
		"builtin-broker":           {ID: "builtin-broker", ClientID: "broker"},
	}
	return &fakeRealm{clients: clients, roles: map[string]bool{}, scopes: map[string]bool{},
		userRoles: map[string][]string{}, defaultScopes: map[string][]string{}, users: map[string]string{},
		clientRoles: map[string][]string{}, usernames: map[string]bool{}, disabled: map[string]bool{}}
}

// NewFake returns a Fake with the master realm, its create-realm role and its
// kc-admin-api client scope, as a new Keycloak 26 has them. A realm added with AddRealm
// has no ownership tag, as one that the operator did not create.
func NewFake() *Fake {
	f := &Fake{realms: map[string]*fakeRealm{}}
	f.AddRealm(MasterRealm, []string{"create-realm"}, []string{AdminScope})
	return f
}

// AddRealm adds a realm with its realm roles and client scopes.
func (f *Fake) AddRealm(name string, roles, scopes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := newFakeRealm()
	if name == MasterRealm {
		// The master realm has master-realm of its own, not realm-management.
		delete(r.clients, "builtin-realm-management")
		r.clients["builtin-master-realm"] = &OIDCClient{ID: "builtin-master-realm", ClientID: MasterRealmClient}
	}
	// A realm shown whole carries the attributes that Keycloak sets on every realm: an empty map, as a missing one, is a view that
	// hides them (S5 of lsn-main's review of 374d9fdb).
	r.settings = Realm{Name: name, Enabled: true, Attributes: map[string]string{"cibaBackchannelTokenDeliveryMode": "poll"}}
	for _, x := range roles {
		r.roles[x] = true
	}
	for _, x := range scopes {
		r.scopes[x] = true
	}
	f.realms[name] = r
}

// RealmRoles returns the realm roles granted to a user.
func (f *Fake) RealmRoles(realm, userID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.realms[realm].userRoles[userID])
}

// DefaultScopes returns the default client scopes added to the client id.
func (f *Fake) DefaultScopes(realm, id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.realms[realm].defaultScopes[id])
}

func (f *Fake) realm(op, name string) (*fakeRealm, error) {
	f.Calls = append(f.Calls, op)
	if f.Err != nil {
		return nil, f.Err
	}
	if f.Fail != nil {
		if err := f.Fail(op); err != nil {
			return nil, err
		}
	}
	r, ok := f.realms[name]
	if !ok {
		return nil, &Error{Op: op, Status: http.StatusNotFound, Message: "Realm not found."}
	}
	return r, nil
}

func (f *Fake) Login(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, "login")
	if f.Err != nil {
		return f.Err
	}
	return f.LoginErr
}

// ClientByClientID returns a copy of the client with clientID in realm, secret included,
// for the tests.
func (f *Fake) ClientByClientID(realm, clientID string) *OIDCClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.realms[realm].clients {
		if c.ClientID == clientID {
			out := *c
			return &out
		}
	}
	return nil
}

func (f *Fake) FindClient(_ context.Context, realm, clientID string) (*OIDCClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "find client " + clientID + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return nil, err
	}
	for _, c := range r.clients {
		if c.ClientID == clientID {
			out := *c
			out.Secret = ""
			out.Attributes = maps.Clone(c.Attributes)
			return &out, nil
		}
	}
	return nil, &Error{Op: op, Status: http.StatusNotFound, Message: "no such client"}
}

func (f *Fake) CreateClient(_ context.Context, realm string, c OIDCClient) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "create client " + c.ClientID + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return "", err
	}
	for _, x := range r.clients {
		if x.ClientID == c.ClientID {
			return "", &Error{Op: op, Status: http.StatusConflict, Message: "Client " + c.ClientID + " already exists"}
		}
	}
	f.nextID++
	c.ID = fmt.Sprintf("id-%d", f.nextID)
	if !c.Public && c.Secret == "" {
		f.secrets++
		c.Secret = fmt.Sprintf("generated-%d", f.secrets)
	}
	c.Attributes = maps.Clone(c.Attributes)
	r.clients[c.ID] = &c
	if c.ServiceAccountsEnabled {
		r.users[c.ID] = "user-" + c.ID
	}
	return c.ID, nil
}

func (f *Fake) UpdateClient(_ context.Context, realm string, c OIDCClient) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "update client " + c.ClientID + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	old, ok := r.clients[c.ID]
	if !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: clientNotFound}
	}
	if c.Secret == "" {
		c.Secret = old.Secret
	}
	c.Attributes = maps.Clone(c.Attributes)
	r.clients[c.ID] = &c
	if c.ServiceAccountsEnabled && r.users[c.ID] == "" {
		r.users[c.ID] = "user-" + c.ID
	}
	return nil
}

func (f *Fake) DeleteClient(_ context.Context, realm, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "delete client " + id + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	if _, ok := r.clients[id]; !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: clientNotFound}
	}
	delete(r.clients, id)
	delete(r.users, id)
	return nil
}

func (f *Fake) ClientSecret(_ context.Context, realm, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "read the secret of client " + id + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return "", err
	}
	c, ok := r.clients[id]
	if !ok {
		return "", &Error{Op: op, Status: http.StatusNotFound, Message: clientNotFound}
	}
	return c.Secret, nil
}

func (f *Fake) ServiceAccountUserID(_ context.Context, realm, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "read the service account of client " + id + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return "", err
	}
	u, ok := r.users[id]
	if !ok {
		return "", &Error{Op: op, Status: http.StatusBadRequest, Message: "Service account not enabled for the client"}
	}
	return u, nil
}

func (f *Fake) AddRealmRoles(_ context.Context, realm, userID string, roles ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "grant realm roles to user " + userID + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	for _, role := range roles {
		if !r.roles[role] {
			return &Error{Op: op, Status: http.StatusNotFound, Message: "Could not find role"}
		}
		if !slices.Contains(r.userRoles[userID], role) {
			r.userRoles[userID] = append(r.userRoles[userID], role)
		}
	}
	return nil
}

func (f *Fake) AddDefaultClientScope(_ context.Context, realm, id, scope string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "add the default client scope " + scope + " to client " + id + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	if _, ok := r.clients[id]; !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: clientNotFound}
	}
	if !r.scopes[scope] {
		return fmt.Errorf("%s: %w", op, ErrScopeNotFound)
	}
	if !slices.Contains(r.defaultScopes[id], scope) {
		r.defaultScopes[id] = append(r.defaultScopes[id], scope)
	}
	return nil
}

func (f *Fake) ListClients(_ context.Context, realm string) ([]OIDCClient, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "list the clients of realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return nil, err
	}
	if f.Hidden[realm] {
		// What the real client answers to an empty list of all the clients: the operator may not view them (F5).
		return nil, &Error{Op: op, Status: http.StatusOK, NoView: true, Message: "an empty list of all the clients"}
	}
	out := make([]OIDCClient, 0, len(r.clients))
	for _, c := range r.clients {
		x := *c
		x.Secret = ""
		x.Attributes = maps.Clone(c.Attributes)
		x.ProtocolMappers = slices.Clone(c.ProtocolMappers)
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b OIDCClient) int { return strings.Compare(a.ClientID, b.ClientID) })
	return out, nil
}

func (f *Fake) AddClientMapper(_ context.Context, realm, id string, m ProtocolMapper) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "add mapper " + m.Name + " to client " + id + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	c, ok := r.clients[id]
	if !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: clientNotFound}
	}
	for _, x := range c.ProtocolMappers {
		if x.Name == m.Name {
			return &Error{Op: op, Status: http.StatusConflict, Message: "Protocol mapper exists with same name"}
		}
	}
	m.Config = maps.Clone(m.Config)
	c.ProtocolMappers = append(c.ProtocolMappers, m)
	return nil
}

func (f *Fake) AddClientRoles(_ context.Context, realm, userID, rolesClientID string, roles ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("grant "+rolesClientID+" roles to user "+userID+" in realm "+realm, realm)
	if err != nil {
		return err
	}
	r.clientNamed(rolesClientID) // the roles of a client belong to that client: Keycloak has it (the <realm>-realm of master)
	for _, role := range roles {
		if x := rolesClientID + "/" + role; !slices.Contains(r.clientRoles[userID], x) {
			r.clientRoles[userID] = append(r.clientRoles[userID], x)
		}
	}
	return nil
}

func (f *Fake) RoleMappings(_ context.Context, realm, userID string) (RoleMapping, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("read the role mappings of user "+userID+" in realm "+realm, realm)
	if err != nil {
		return RoleMapping{}, err
	}
	var m RoleMapping
	for _, name := range r.userRoles[userID] {
		m.Realm = append(m.Realm, RoleRef{ID: "role-" + name, Name: name})
	}
	byClient := map[string][]RoleRef{}
	for _, x := range r.clientRoles[userID] {
		c, role, _ := strings.Cut(x, "/")
		byClient[c] = append(byClient[c], RoleRef{ID: "role-" + x, Name: role})
	}
	for _, c := range slices.Sorted(maps.Keys(byClient)) {
		id := "id-" + c // a read makes nothing: the client of a role that is gone keeps an id of its own
		for _, cl := range r.clients {
			if cl.ClientID == c {
				id = cl.ID
			}
		}
		m.Clients = append(m.Clients, ClientRoles{ID: id, ClientID: c, Roles: byClient[c]})
	}
	if m.Count() == 0 {
		return RoleMapping{}, ErrNothing
	}
	if m.Count() > maxRoleNames {
		return RoleMapping{}, &tooManyRoles{count: m.Count()}
	}
	return m, nil
}

func (f *Fake) RealmRoleMappings(_ context.Context, realm, userID string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("read the realm role mappings of user "+userID+" in realm "+realm, realm)
	if err != nil {
		return nil, err
	}
	return append([]string{}, r.userRoles[userID]...), nil
}

func (f *Fake) GrantClientRoles(_ context.Context, realm, userID string, roles ClientRoles) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("grant roles of client "+roles.ClientID+" to user "+userID+" in realm "+realm, realm)
	if err != nil {
		return err
	}
	for _, role := range roles.Roles {
		if x := roles.ClientID + "/" + role.Name; !slices.Contains(r.clientRoles[userID], x) {
			r.clientRoles[userID] = append(r.clientRoles[userID], x)
		}
	}
	return nil
}

// ClientRoles returns the client roles granted to a user, as "<clientId>/<role>".
func (f *Fake) ClientRoles(realm, userID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.realms[realm].clientRoles[userID])
}

// RemoveClient deletes a client, as an admin in the console would.
func (f *Fake) RemoveClient(realm, clientID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, c := range f.realms[realm].clients {
		if c.ClientID == clientID {
			delete(f.realms[realm].clients, id)
		}
	}
}

// clientNotFound is what Keycloak answers for a client id it does not know.
const clientNotFound = "Could not find client"

var _ Admin = (*Fake)(nil)

// AddUser adds a user of a realm that exists by name, such as the initial admin of the master realm.
func (f *Fake) AddUser(realm, username string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.realms[realm].usernames[username] = true
}

// UserDisabled tells whether DisableUser disabled the user.
func (f *Fake) UserDisabled(realm, username string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.realms[realm].disabled[username]
}

// EnableUser enables a user again, as an admin in the console would.
// SetRealmRoles adds realm roles to a realm, as an admin in the console would.
func (f *Fake) SetRealmRoles(realm string, roles ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, role := range roles {
		f.realms[realm].roles[role] = true
	}
}

// RemoveRealmRole takes a realm role away from a user, as an admin in the console would.
func (f *Fake) RemoveRealmRole(realm, userID, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.realms[realm]
	r.userRoles[userID] = slices.DeleteFunc(r.userRoles[userID], func(x string) bool { return x == role })
}

func (f *Fake) EnableUser(realm, username string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("enable user "+username, realm)
	if err != nil {
		return err
	}
	delete(r.disabled, username)
	return nil
}

func (f *Fake) DisableUser(_ context.Context, realm, username string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "disable user " + username + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	if !r.usernames[username] {
		return &Error{Op: op, Status: http.StatusNotFound, Message: "no such user"}
	}
	r.disabled[username] = true
	return nil
}
