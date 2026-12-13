/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package main

import (
	"os"
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

func rule(group, resource string, verbs ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
}

func TestSplit(t *testing.T) {
	manager, tenant := Split([]rbacv1.PolicyRule{
		rule("apps", "deployments", "get", "list", "watch", "create", "update", "patch", "delete"),
		rule("", "namespaces", "get", "list", "watch", "patch"),
		rule("lasuite.startx.fr", "suites", "get", "list", "watch", "create", "update", "patch", "delete"),
		rule("lasuite.startx.fr", "suites/status", "get", "patch", "update"),
		rule("events.k8s.io", "events", "create", "patch"),
		rule("config.openshift.io", "infrastructures", "get"),
		rule("authorization.k8s.io", "localsubjectaccessreviews", "create"),
	})
	has := func(rules []rbacv1.PolicyRule, group, resource string, verbs ...string) bool {
		for _, r := range rules {
			if slices.Contains(r.APIGroups, group) && slices.Contains(r.Resources, resource) && slices.Equal(r.Verbs, verbs) {
				return true
			}
		}
		return false
	}
	for name, ok := range map[string]bool{
		"deployments are read in the manager role":       has(manager, "apps", "deployments", "get", "list", "watch"),
		"deployments are written in the tenant role":     has(tenant, "apps", "deployments", "create", "update", "patch", "delete"),
		"a namespace is read in the manager role":        has(manager, "", "namespaces", "get", "list", "watch"),
		"a namespace is patched in the tenant role":      has(tenant, "", "namespaces", "patch"),
		"the own API keeps every verb in the manager":    has(manager, "lasuite.startx.fr", "suites", "get", "list", "watch", "create", "update", "patch", "delete"),
		"the own status stays in the manager":            has(manager, "lasuite.startx.fr", "suites/status", "get", "patch", "update"),
		"events stay in the manager":                     has(manager, "events.k8s.io", "events", "create", "patch"),
		"a read-only rule has no tenant part":            !has(tenant, "config.openshift.io", "infrastructures", "get"),
		"a write-only rule has no manager part":          !has(manager, "authorization.k8s.io", "localsubjectaccessreviews", "create"),
		"a write-only rule goes to the tenant role":      has(tenant, "authorization.k8s.io", "localsubjectaccessreviews", "create"),
		"nothing of the own API goes to the tenant role": !has(tenant, "lasuite.startx.fr", "suites", "create"),
	} {
		if !ok {
			t.Errorf("%s: manager %v, tenant %v", name, manager, tenant)
		}
	}
}

// TestGeneratedRoles reads the roles that `make manifests` wrote and checks the rule of ADR-0028: the manager role holds no
// write verb except on the API of the operator and on events, and the tenant role holds no read verb and no right on the
// API of the operator.
func TestGeneratedRoles(t *testing.T) {
	read := func(path string) rbacv1.ClusterRole {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal(raw, &role); err != nil {
			t.Fatal(err)
		}
		return role
	}
	manager, tenant := read("../../config/rbac/role.yaml"), read("../../config/rbac/tenant_role.yaml")
	for _, r := range manager.Rules {
		if inOwnAPI(r) || isEvents(r) {
			continue
		}
		for _, v := range r.Verbs {
			if !slices.Contains(readVerbs, v) {
				t.Errorf("the manager role can %s %v %v: only the own API and events are written everywhere", v, r.APIGroups, r.Resources)
			}
		}
	}
	for _, r := range tenant.Rules {
		if inOwnAPI(r) {
			t.Errorf("the tenant role holds a right on the own API: %v", r)
		}
		for _, v := range r.Verbs {
			if slices.Contains(readVerbs, v) {
				t.Errorf("the tenant role can %s %v %v: reads belong to the manager role", v, r.APIGroups, r.Resources)
			}
			if v == "*" || v == "bind" || v == "escalate" || v == "impersonate" {
				t.Errorf("the tenant role has the verb %s on %v %v", v, r.APIGroups, r.Resources)
			}
		}
		if slices.Contains(r.Resources, "namespaces") && (len(r.Verbs) != 1 || r.Verbs[0] != "patch") {
			t.Errorf("the tenant role may only patch a namespace: %v", r.Verbs)
		}
	}
	for _, r := range manager.Rules {
		if slices.Contains(r.Resources, "namespaces") && slices.Contains(r.Verbs, "create") {
			t.Errorf("the operator must not create namespaces: %v", r)
		}
		if slices.Contains(r.Resources, "subjectaccessreviews") {
			t.Errorf("the manager role must not create SubjectAccessReviews: %v", r)
		}
	}
}
