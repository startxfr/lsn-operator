/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

func object(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(doc), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

// TestRoleRefusals checks what a rendered Role may grant (lsn-security S5): one case per refusal, and the Roles that charts
// need stay.
func TestRoleRefusals(t *testing.T) {
	role := func(rule string) *unstructured.Unstructured {
		return object(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: r}\nrules:\n- "+rule+"\n")
	}
	for name, tc := range map[string]struct{ rule, want string }{
		"configmaps read":       {"{apiGroups: [''], resources: [configmaps], verbs: [get, list, watch]}", ""},
		"secrets read":          {"{apiGroups: [''], resources: [secrets], verbs: [get]}", ""},
		"leader election":       {"{apiGroups: [coordination.k8s.io], resources: [leases], verbs: [get, create, update]}", ""},
		"events":                {"{apiGroups: [''], resources: [events], verbs: [create, patch]}", ""},
		"a wildcard verb":       {"{apiGroups: [''], resources: [pods], verbs: ['*']}", "a wildcard"},
		"a wildcard resource":   {"{apiGroups: [''], resources: ['*'], verbs: [get]}", "a wildcard"},
		"a wildcard group":      {"{apiGroups: ['*'], resources: [pods], verbs: [get]}", "a wildcard"},
		"escalate":              {"{apiGroups: [''], resources: [pods], verbs: [get, escalate]}", "the verb escalate"},
		"bind":                  {"{apiGroups: [rbac.authorization.k8s.io], resources: [roles], verbs: [bind]}", "the verb bind"},
		"impersonate":           {"{apiGroups: [''], resources: [users], verbs: [impersonate]}", "the verb impersonate"},
		"namespaces":            {"{apiGroups: [''], resources: [namespaces], verbs: [get]}", "namespaces"},
		"rbac resources":        {"{apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings], verbs: [get]}", "rbac.authorization.k8s.io"},
		"a write on a secret":   {"{apiGroups: [''], resources: [secrets], verbs: [create, delete]}", "not on the list"},
		"a resource not listed": {"{apiGroups: [apps], resources: [deployments], verbs: [get]}", "not on the list"},
		"a subresource":         {"{apiGroups: [''], resources: [pods/exec], verbs: [create]}", "not on the list"},
	} {
		got := roleRefusal(role(tc.rule))
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refusal %q, want %q", name, got, tc.want)
		}
	}
}

// TestTheJWTKeysRoleMayCreateSecrets checks the one exception: the Role of the Job that makes the JWT keys of Docs.
func TestTheJWTKeysRoleMayCreateSecrets(t *testing.T) {
	role := func(name string) *unstructured.Unstructured {
		return object(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: "+name+"}\nrules:\n"+
			"- {apiGroups: [''], resources: [secrets], verbs: [create]}\n"+
			"- {apiGroups: [''], resourceNames: [docs-jwt-keys], resources: [secrets], verbs: [get]}\n")
	}
	if got := roleRefusal(role("docs-jwt-keys")); got != "" {
		t.Errorf("the Role of the JWT keys was refused: %q", got)
	}
	if got := roleRefusal(role("docs-backend")); got == "" {
		t.Error("another Role may create Secrets")
	}
	// The exception does not extend to a verb or a resource beyond it.
	wide := object(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: docs-jwt-keys}\nrules:\n"+
		"- {apiGroups: [''], resources: [secrets], verbs: [create, delete]}\n")
	if got := roleRefusal(wide); got == "" {
		t.Error("the JWT keys Role may delete Secrets")
	}
}

func TestRoleBindingRefusals(t *testing.T) {
	binding := func(name, kind, role string) *unstructured.Unstructured {
		return object(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: "+name+"}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: "+kind+", name: "+role+"}\n")
	}
	for name, tc := range map[string]struct {
		u    *unstructured.Unstructured
		want string
	}{
		"a Role of the chart":                       {binding("b", "Role", "app"), ""},
		"the admin ClusterRole":                     {binding("b", "ClusterRole", "admin"), "ClusterRole admin"},
		"a role of the operator under OLM":          {binding("b", "ClusterRole", "lsn-operator.v0.11.0-5d8c7"), "ClusterRole lsn-operator.v0.11.0-5d8c7"},
		"the tenant role under another name":        {binding("helper", "ClusterRole", "lsn-operator-tenant"), "ClusterRole lsn-operator-tenant"},
		"the name of the tenant binding, on a Role": {binding("lsn-operator-tenant", "Role", "app"), "named like the tenant role"},
	} {
		got := roleBindingRefusal(tc.u)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refusal %q, want %q", name, got, tc.want)
		}
	}
	// A ClusterRole that the operator was told to accept passes: the list is empty by default.
	allowedClusterRoles["view"] = true
	defer delete(allowedClusterRoles, "view")
	if got := roleBindingRefusal(binding("b", "ClusterRole", "view")); got != "" {
		t.Errorf("an allowed ClusterRole was refused: %q", got)
	}
}
