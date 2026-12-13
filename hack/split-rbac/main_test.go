/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

const authz = "authorization.k8s.io"

func rule(group, resource string, verbs ...string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{resource}, Verbs: verbs}
}

func TestSplit(t *testing.T) {
	manager, tenant := Split([]rbacv1.PolicyRule{
		rule("apps", "deployments", "get", "list", "watch", "create", "update", "patch", "delete"),
		rule("", "namespaces", "get", "list", "watch", "patch"),
		rule("lasuite.startx.fr", "suites", "get", "list", "watch", "create", "update", "patch", "delete"),
		rule("lasuite.startx.fr", "suites/status", "get", "patch", "update"),
		rule("lasuite.startx.fr", "suites/finalizers", "update"),
		rule("lasuite.startx.fr", "suiteplatforms", "get", "list", "watch", "create", "update", "patch", "delete"),
		rule("lasuite.startx.fr", "docs", "get", "list", "watch", "create", "update", "patch", "delete"),
		rule("events.k8s.io", "events", "create", "patch"),
		rule("config.openshift.io", "infrastructures", "get"),
		rule(authz, "localsubjectaccessreviews", "create"),
	})
	has := func(rules []rbacv1.PolicyRule, group, resource string, verbs ...string) bool {
		for _, r := range rules {
			if slices.Contains(r.APIGroups, group) && slices.Contains(r.Resources, resource) && slices.Equal(r.Verbs, verbs) {
				return true
			}
		}
		return false
	}
	const own, crud = "lasuite.startx.fr", "create update patch delete"
	all := []string{"get", "list", "watch", "create", "update", "patch", "delete"}
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"deployments are read in the manager", has(manager, "apps", "deployments", "get", "list", "watch")},
		{"deployments are written in the tenant", has(tenant, "apps", "deployments", "create", "update", "patch", "delete")},
		{"a namespace is read in the manager", has(manager, "", "namespaces", "get", "list", "watch")},
		{"a namespace is patched in the tenant role", has(tenant, "", "namespaces", "patch")},
		{"the apps of a team are written in the tenant role",
			has(tenant, own, "docs", "create", "update", "patch", "delete")},
		{"a Suite is patched in the manager role (its finalizer, R1), updated in the tenant role, never created or deleted",
			has(manager, own, "suites", "get", "list", "watch", "patch") && has(tenant, own, "suites", "update") &&
				!has(tenant, own, "suites", "create", "update", "patch", "delete")},
		{"the cluster-scoped SuitePlatform keeps update and patch in the manager, no create or delete",
			has(manager, own, "suiteplatforms", "get", "list", "watch", "update", "patch") &&
				!has(manager, own, "suiteplatforms", all...)},
		{"nothing of the SuitePlatform goes to the tenant role", !has(tenant, own, "suiteplatforms", "update", "patch")},
		{"the own status stays in the manager", has(manager, own, "suites/status", "get", "patch", "update")},
		{"the own finalizers stay in the manager", has(manager, own, "suites/finalizers", "update")},
		{"events stay in the manager", has(manager, "events.k8s.io", "events", "create", "patch")},
		{"a read-only rule has no tenant part", !has(tenant, "config.openshift.io", "infrastructures", "get")},
		{"a write-only rule has no manager part", !has(manager, authz, "localsubjectaccessreviews", "create")},
		{"a write-only rule goes to the tenant role", has(tenant, authz, "localsubjectaccessreviews", "create")},
		{"the status of the own API is never in the tenant role", !has(tenant, own, "suites/status", "patch")},
	} {
		if !c.ok {
			t.Errorf("%s: manager %v, tenant %v (%s)", c.name, manager, tenant, crud)
		}
	}
}

// TestGeneratedRoles reads the roles that `make manifests` wrote and checks the rule of ADR-0028: the manager role
// holds no write verb except on the API of the operator and on events, and the tenant role holds no read verb and no
// right on the API of the operator.
func TestGeneratedRoles(t *testing.T) {
	manager, tenant := readRole(t, "../../config/rbac/role.yaml"), readRole(t, "../../config/rbac/tenant_role.yaml")
	checkManager(t, manager)
	checkTenant(t, tenant)
}

func readRole(t *testing.T, path string) rbacv1.ClusterRole {
	t.Helper()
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

func checkManager(t *testing.T, manager rbacv1.ClusterRole) {
	t.Helper()
	for _, r := range manager.Rules {
		if isEvents(r) {
			continue
		}
		for _, v := range r.Verbs {
			if slices.Contains(readVerbs, v) {
				continue
			}
			// The own API: status, finalizers, and update/patch of the SuitePlatform only (S3).
			clusterWide := strings.Contains(r.Resources[0], "/") || slices.Equal(r.Resources, []string{"suiteplatforms"})
			own := inOwnAPI(r) && clusterWide || inOwnAPI(r) && slices.Equal(r.Resources, []string{"suites"}) && v == "patch"
			if !own || v == "create" || v == "delete" {
				t.Errorf("the manager role can %s %v %v: the status and finalizers of its own API and events only",
					v, r.APIGroups, r.Resources)
			}
		}
		if slices.Contains(r.Resources, "namespaces") && slices.Contains(r.Verbs, "create") {
			t.Errorf("the operator must not create namespaces: %v", r)
		}
		if slices.Contains(r.Resources, "subjectaccessreviews") {
			t.Errorf("the manager role must not create SubjectAccessReviews: %v", r)
		}
	}
}

func checkTenant(t *testing.T, tenant rbacv1.ClusterRole) {
	t.Helper()
	for _, r := range tenant.Rules {
		if inOwnAPI(r) {
			for _, res := range r.Resources {
				if strings.Contains(res, "/") || res == "suiteplatforms" {
					t.Errorf("the tenant role holds a right on %s of the own API: it is cluster-wide", res)
				}
				creates := slices.Contains(r.Verbs, "create") || slices.Contains(r.Verbs, "delete")
				if (res == "suites" || res == "suiteplatforms") && creates {
					t.Errorf("the tenant role creates or deletes %s", res)
				}
			}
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
}
