/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"os"
	"slices"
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
	data, err := os.ReadFile("../../config/rbac/role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var role rbacv1.ClusterRole
	if err := yaml.Unmarshal(data, &role); err != nil {
		t.Fatal(err)
	}
	has := func(group, resource, verb string) bool {
		for _, rule := range role.Rules {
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
				t.Errorf("the ClusterRole does not grant %s on %s.%s", verb, need.resource, need.group)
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
