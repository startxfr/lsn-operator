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
)

// illegalExecution is the message of Keycloak for an unknown step.
const illegalExecution = "Illegal execution"

// fakeFlows holds the authentication flows of a fake realm.
type fakeFlows struct {
	flows   []Flow
	steps   map[string][]*fakeStep // by flow alias
	configs map[string]*AuthenticatorConfig
}

type fakeStep struct {
	id, provider, subFlow, requirement, configID string
	priority                                     int
}

func (f *Fake) flowsOf(r *fakeRealm) *fakeFlows {
	if r.flows == nil {
		r.flows = &fakeFlows{steps: map[string][]*fakeStep{}, configs: map[string]*AuthenticatorConfig{}}
	}
	return r.flows
}

func (f *Fake) newID(prefix string) string {
	f.nextID++
	return fmt.Sprintf("%s-%d", prefix, f.nextID)
}

func (f *Fake) GetRealm(_ context.Context, name string) (*Realm, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("read realm "+name, name)
	if err != nil {
		return nil, err
	}
	out := r.settings
	out.Attributes = maps.Clone(r.settings.Attributes)
	if f.Stripped[name] {
		out.Attributes = nil
	}
	return &out, nil
}

// SetRealmSettings changes the settings of a realm, as an admin in the console would.
func (f *Fake) SetRealmSettings(name string, change func(*Realm)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.realms[name].settings)
}

// RemoveRealm deletes a realm, as an admin in the console would.
func (f *Fake) RemoveRealm(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.realms, name)
}

// HasRealm tells whether a realm exists.
func (f *Fake) HasRealm(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.realms[name]
	return ok
}

func (f *Fake) CreateRealm(_ context.Context, r Realm) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "create realm " + r.Name
	f.Calls = append(f.Calls, op)
	if f.Err != nil {
		return f.Err
	}
	if f.Fail != nil {
		if err := f.Fail(op); err != nil {
			return err
		}
	}
	if _, ok := f.realms[r.Name]; ok {
		return &Error{Op: op, Status: http.StatusConflict, Message: "Conflict detected. See logs for details"}
	}
	nr := newFakeRealm()
	for _, scope := range []string{"acr", "basic", "email", "profile", "roles", "web-origins", AdminScope} {
		nr.scopes[scope] = true
	}
	r.Attributes = maps.Clone(r.Attributes)
	nr.settings = r
	nr.profile = []byte(`{"attributes":[{"name":"username"},{"name":"email"},{"name":"firstName"},{"name":"lastName"}]}`)
	f.realms[r.Name] = nr
	return nil
}

func (f *Fake) UpdateRealm(_ context.Context, r Realm) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	fr, err := f.realm("update realm "+r.Name, r.Name)
	if err != nil {
		return err
	}
	r.Attributes = maps.Clone(r.Attributes)
	fr.settings = r
	return nil
}

func (f *Fake) DeleteRealm(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.realm("delete realm "+name, name); err != nil {
		return err
	}
	delete(f.realms, name)
	return nil
}

func (f *Fake) UserProfile(_ context.Context, realm string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("read the user profile of realm "+realm, realm)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), r.profile...), nil
}

func (f *Fake) SetUserProfile(_ context.Context, realm string, config []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("update the user profile of realm "+realm, realm)
	if err != nil {
		return err
	}
	r.profile = append([]byte(nil), config...)
	return nil
}

func (f *Fake) Flows(_ context.Context, realm string) ([]Flow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.realm("list the flows of realm "+realm, realm)
	if err != nil {
		return nil, err
	}
	return append([]Flow(nil), f.flowsOf(r).flows...), nil
}

func (f *Fake) CreateFlow(_ context.Context, realm string, fl Flow) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "create flow " + fl.Alias + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	ff := f.flowsOf(r)
	if _, ok := ff.steps[fl.Alias]; ok {
		return &Error{Op: op, Status: http.StatusConflict, Message: "Flow " + fl.Alias + " already exists"}
	}
	fl.ID, fl.TopLevel = f.newID("flow"), true
	ff.flows = append(ff.flows, fl)
	ff.steps[fl.Alias] = nil
	return nil
}

func (f *Fake) Executions(_ context.Context, realm, flow string) ([]Execution, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "list the steps of flow " + flow + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return nil, err
	}
	ff := f.flowsOf(r)
	if _, ok := ff.steps[flow]; !ok {
		return nil, &Error{Op: op, Status: http.StatusNotFound, Message: "Flow not found"}
	}
	var out []Execution
	var walk func(alias string, level int)
	walk = func(alias string, level int) {
		// As Keycloak after a restart: the steps by priority, and ties in no stable order
		// (reversed here when ReverseTies is set).
		steps := slices.Clone(ff.steps[alias])
		if f.ReverseTies {
			slices.Reverse(steps)
		}
		slices.SortStableFunc(steps, func(a, b *fakeStep) int { return a.priority - b.priority })
		for i, s := range steps {
			out = append(out, Execution{ID: s.id, Provider: s.provider, SubFlow: s.subFlow,
				Requirement: s.requirement, Level: level, Index: i, Priority: s.priority, ConfigID: s.configID})
			if s.subFlow != "" {
				walk(s.subFlow, level+1)
			}
		}
	}
	walk(flow, 0)
	return out, nil
}

func (f *Fake) AddExecution(_ context.Context, realm, flow, provider string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "add step " + provider + " to flow " + flow + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	ff := f.flowsOf(r)
	if _, ok := ff.steps[flow]; !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: "Parent flow doesn't exist"}
	}
	ff.steps[flow] = append(ff.steps[flow], &fakeStep{id: f.newID("step"), provider: provider, requirement: "DISABLED"})
	return nil
}

func (f *Fake) AddSubFlow(_ context.Context, realm, flow, alias, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "add sub-flow " + alias + " to flow " + flow + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	ff := f.flowsOf(r)
	if _, ok := ff.steps[flow]; !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: "Parent flow doesn't exist"}
	}
	if _, ok := ff.steps[alias]; ok {
		return &Error{Op: op, Status: http.StatusConflict, Message: "New flow alias name already exists"}
	}
	ff.flows = append(ff.flows, Flow{ID: f.newID("flow"), Alias: alias})
	ff.steps[alias] = nil
	ff.steps[flow] = append(ff.steps[flow], &fakeStep{id: f.newID("step"), subFlow: alias, requirement: "DISABLED"})
	return nil
}

func (f *Fake) step(ff *fakeFlows, id string) *fakeStep {
	for _, steps := range ff.steps {
		for _, s := range steps {
			if s.id == id {
				return s
			}
		}
	}
	return nil
}

func (f *Fake) SetRequirement(_ context.Context, realm, flow string, e Execution) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "set the requirement of a step of flow " + flow + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	s := f.step(f.flowsOf(r), e.ID)
	if s == nil {
		return &Error{Op: op, Status: http.StatusNotFound, Message: illegalExecution}
	}
	s.requirement = e.Requirement
	// As Keycloak: an update takes the priority of the body too.
	s.priority = e.Priority
	return nil
}

func (f *Fake) SetPriority(_ context.Context, realm, flow string, e Execution) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "set the priority of a step of flow " + flow + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	s := f.step(f.flowsOf(r), e.ID)
	if s == nil {
		return &Error{Op: op, Status: http.StatusNotFound, Message: illegalExecution}
	}
	s.priority = e.Priority
	return nil
}

func (f *Fake) AuthenticatorConfig(_ context.Context, realm, id string) (*AuthenticatorConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "read authenticator configuration " + id + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return nil, err
	}
	c, ok := f.flowsOf(r).configs[id]
	if !ok {
		return nil, &Error{Op: op, Status: http.StatusNotFound, Message: "Could not find authenticator config"}
	}
	out := *c
	out.Config = maps.Clone(c.Config)
	return &out, nil
}

// EmptyConfigs empties every authenticator configuration of a realm, as an import does
// (lsn-startx-context keycloak-realm-reference.md).
func (f *Fake) EmptyConfigs(realm string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.flowsOf(f.realms[realm]).configs {
		c.Config = map[string]string{}
	}
}

func (f *Fake) CreateStepConfig(_ context.Context, realm, executionID string, a AuthenticatorConfig) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "configure step " + executionID + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return "", err
	}
	ff := f.flowsOf(r)
	s := f.step(ff, executionID)
	if s == nil {
		return "", &Error{Op: op, Status: http.StatusNotFound, Message: illegalExecution}
	}
	a.ID = f.newID("config")
	a.Config = maps.Clone(a.Config)
	ff.configs[a.ID] = &a
	s.configID = a.ID
	return a.ID, nil
}

func (f *Fake) UpdateAuthenticatorConfig(_ context.Context, realm string, a AuthenticatorConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	op := "update authenticator configuration " + a.Alias + " in realm " + realm
	r, err := f.realm(op, realm)
	if err != nil {
		return err
	}
	ff := f.flowsOf(r)
	if _, ok := ff.configs[a.ID]; !ok {
		return &Error{Op: op, Status: http.StatusNotFound, Message: "Could not find authenticator config"}
	}
	a.Config = maps.Clone(a.Config)
	ff.configs[a.ID] = &a
	return nil
}
