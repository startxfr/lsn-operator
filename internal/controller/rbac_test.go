/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"os"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// TestRoleGrantsWhatTheOperatorWrites checks the generated ClusterRole against the verbs that
// the code needs on the kinds of the upgrade and the backups. The envtests run as admin and
// cannot see a missing verb, which a real cluster refuses. The objects are applied
// server-side (PATCH, and create the first time), so patch is needed wherever apply is used.
func TestRoleGrantsWhatTheOperatorWrites(t *testing.T) {
	// The rights of the operator are in two roles (ADR-0028): the reads and its own API cluster-wide, the writes in the
	// tenant role that a RoleBinding gives it in each enrolled namespace. Together they grant what the code needs.
	rules := make([]rbacv1.PolicyRule, 0, 64)
	for _, file := range []string{"role.yaml", "tenant_role.yaml"} {
		data, err := os.ReadFile("../../config/rbac/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal(data, &role); err != nil {
			t.Fatal(err)
		}
		rules = append(rules, role.Rules...)
	}
	has := func(group, resource, verb string) bool {
		for _, rule := range rules {
			if slices.Contains(rule.APIGroups, group) && slices.Contains(rule.Resources, resource) &&
				(slices.Contains(rule.Verbs, verb) || slices.Contains(rule.Verbs, "*")) {
				return true
			}
		}
		return false
	}
	for _, need := range []struct {
		group, resource string
		verbs           []string
	}{
		// The pre-upgrade Backup: read, applied (create and patch), and deleted when it is old.
		{"postgresql.cnpg.io", "backups", []string{"get", "list", "watch", "create", "patch", "delete"}},
		// The object store of the backups: applied, and deleted when the settings go.
		{"barmancloud.cnpg.io", "objectstores", []string{"get", "list", "watch", "create", "patch", "delete"}},
		{"postgresql.cnpg.io", "clusters", []string{"get", "list", "watch", "create", "patch", "delete"}},
		// The release that the Suite runs is recorded in its status.
		{"lasuite.startx.fr", "suites/status", []string{"update", "patch"}},
		{"config.openshift.io", "infrastructures", []string{"get"}},
	} {
		for _, verb := range need.verbs {
			if !has(need.group, need.resource, verb) {
				t.Errorf("the two ClusterRoles do not grant %s on %s.%s", verb, need.resource, need.group)
			}
		}
	}
}

// TestRetainKeepsTheBackupObjects checks that a Suite with deletionPolicy Retain also keeps
// the object store that its retained cluster archives to, and its backups.
func TestRetainKeepsTheBackupObjects(t *testing.T) {
	for _, gvk := range []schema.GroupVersionKind{infra.BarmanObjectStore, infra.CNPGBackup, infra.CNPGCluster} {
		if !slices.Contains(infraKinds, gvk) {
			t.Errorf("infraKinds lacks %v: the garbage collector would delete it with the Suite", gvk)
		}
	}
}

// TestDelegationRoles checks the roles that people are given (ADR-0028): only the API of the operator, only the kinds
// they are for, no verb on a status or on finalizers (the records of the upgrade gate belong to the operator), no Secrets,
// pods or logs, and no wildcard. A viewer reads and nothing else.
func TestDelegationRoles(t *testing.T) {
	data, err := os.ReadFile("../../config/rbac/delegation_roles.yaml")
	if err != nil {
		t.Fatal(err)
	}
	wantKinds := map[string][]string{
		"suite-admin":       {"suites", "docs", "drives", "messages", "filescanners", "grists"},
		"docs-admin":        {"docs"},
		"drive-admin":       {"drives"},
		"messages-admin":    {"messages"},
		"filescanner-admin": {"filescanners"},
		"grist-admin":       {"grists"},
		"viewer":            {"suites", "docs", "drives", "messages", "filescanners", "grists"},
	}
	seen := map[string]bool{}
	for _, doc := range strings.Split(string(data), "\n---\n") {
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal([]byte(doc), &role); err != nil {
			t.Fatal(err)
		}
		if role.Name == "" {
			continue
		}
		seen[role.Name] = true
		kinds, ok := wantKinds[role.Name]
		if !ok {
			t.Errorf("an unexpected role %s", role.Name)
			continue
		}
		var resources []string
		for _, r := range role.Rules {
			if !slices.Equal(r.APIGroups, []string{"lasuite.startx.fr"}) {
				t.Errorf("%s: a rule outside the API of the operator: %v", role.Name, r.APIGroups)
			}
			resources = append(resources, r.Resources...)
			for _, v := range r.Verbs {
				if v == "*" || v == "bind" || v == "escalate" || v == "impersonate" || v == "deletecollection" {
					t.Errorf("%s: the verb %s", role.Name, v)
				}
				if role.Name == "viewer" && !slices.Contains([]string{"get", "list", "watch"}, v) {
					t.Errorf("viewer can %s", v)
				}
			}
		}
		for _, res := range resources {
			if strings.Contains(res, "/") || res == "*" || res == "secrets" || res == "pods" || strings.HasPrefix(res, "pods/") {
				t.Errorf("%s: the resource %q (no status, finalizers, Secrets, pods or logs)", role.Name, res)
			}
		}
		slices.Sort(resources)
		slices.Sort(kinds)
		if !slices.Equal(resources, kinds) {
			t.Errorf("%s: resources %v, want %v", role.Name, resources, kinds)
		}
	}
	for name := range wantKinds {
		if !seen[name] {
			t.Errorf("the role %s is missing", name)
		}
	}
}
