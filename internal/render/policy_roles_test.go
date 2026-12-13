/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"context"
	"slices"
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
		"leader election":       {"{apiGroups: [coordination.k8s.io], resources: [leases], verbs: [get, create, update]}", "not on the list"},
		"events":                {"{apiGroups: [events.k8s.io], resources: [events], verbs: [create, patch]}", ""},
		"core events":           {"{apiGroups: [''], resources: [events], verbs: [create]}", "not on the list"},
		"pods read":             {"{apiGroups: [''], resources: [pods], verbs: [get]}", "not on the list"},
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
		got := roleRefusal(role(tc.rule), "")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refusal %q, want %q", name, got, tc.want)
		}
	}
}

// TestTheJWTKeysRoleMayCreateSecrets checks the one exception (lsn-main R3): the Role of the JWT keys of the Docs app of
// this render, named after it, in the shape of its chart and no other.
func TestTheJWTKeysRoleMayCreateSecrets(t *testing.T) {
	const jwt = "docs-jwt-keys"
	role := func(name, rules string) *unstructured.Unstructured {
		return object(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: "+name+"}\nrules:\n"+rules)
	}
	chart := "- {apiGroups: [''], resources: [secrets], verbs: [create]}\n" +
		"- {apiGroups: [''], resourceNames: [docs-jwt-keys], resources: [secrets], verbs: [get]}\n"
	if got := roleRefusal(role(jwt, chart), jwt); got != "" {
		t.Errorf("the Role of the JWT keys was refused: %q", got)
	}
	for name, tc := range map[string]struct {
		role *unstructured.Unstructured
		jwt  string
	}{
		"another app (no exception)": {role(jwt, chart), ""},
		"another name":               {role("docs-backend", chart), jwt},
		"another app's name":         {role("drive-jwt-keys", chart), jwt},
		"a read that is not by name": {role(jwt, "- {apiGroups: [''], resources: [secrets], verbs: [create]}\n- {apiGroups: [''], resources: [secrets], verbs: [get]}\n"), jwt},
		"a read of another Secret":   {role(jwt, "- {apiGroups: [''], resources: [secrets], verbs: [create]}\n- {apiGroups: [''], resourceNames: [other], resources: [secrets], verbs: [get]}\n"), jwt},
		"a list of Secrets":          {role(jwt, "- {apiGroups: [''], resources: [secrets], verbs: [create]}\n- {apiGroups: [''], resourceNames: [docs-jwt-keys], resources: [secrets], verbs: [get, list, watch]}\n"), jwt},
		"a create that also deletes": {role(jwt, "- {apiGroups: [''], resources: [secrets], verbs: [create, delete]}\n- {apiGroups: [''], resourceNames: [docs-jwt-keys], resources: [secrets], verbs: [get]}\n"), jwt},
		"a third rule":               {role(jwt, chart+"- {apiGroups: [''], resources: [configmaps], verbs: [get]}\n"), jwt},
		"two create rules":           {role(jwt, "- {apiGroups: [''], resources: [secrets], verbs: [create]}\n- {apiGroups: [''], resources: [secrets], verbs: [create]}\n"), jwt},
		"a create with a name":       {role(jwt, "- {apiGroups: [''], resourceNames: [x], resources: [secrets], verbs: [create]}\n- {apiGroups: [''], resourceNames: [docs-jwt-keys], resources: [secrets], verbs: [get]}\n"), jwt},
	} {
		if got := roleRefusal(tc.role, tc.jwt); got == "" {
			t.Errorf("%s: the Role was accepted", name)
		}
	}
	// Two reads (or two creates) are not the shape of the Role of the JWT keys, whatever the allowlist says of each rule.
	for name, rules := range map[string][]any{
		"two reads": {
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}, "resourceNames": []any{jwt}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}, "resourceNames": []any{jwt}}},
		"two creates": {
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"create"}},
			map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"create"}}},
	} {
		if isJWTKeysRole(rules, jwt) {
			t.Errorf("%s were taken for the Role of the JWT keys", name)
		}
	}
	if jwtKeysRole("Docs", "docs") != jwt || jwtKeysRole("Drive", "drive") != "" || jwtKeysRole("Messages", "docs") != "" {
		t.Error("only the Docs app has the exception, named after the app")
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
		got := roleBindingRefusal(tc.u, "acme")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refusal %q, want %q", name, got, tc.want)
		}
	}
	// A ClusterRole that the operator was told to accept passes: the list is empty by default.
	allowedClusterRoles["view"] = true
	defer delete(allowedClusterRoles, "view")
	if got := roleBindingRefusal(binding("b", "ClusterRole", "view"), "acme"); got != "" {
		t.Errorf("an allowed ClusterRole was refused: %q", got)
	}
}

func TestRoleBindingSubjects(t *testing.T) {
	binding := func(subjects string) *unstructured.Unstructured {
		return object(t, "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: b}\n"+
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: app}\nsubjects: "+subjects+"\n")
	}
	for name, tc := range map[string]struct{ subjects, want string }{
		"a ServiceAccount, no namespace":    {"[{kind: ServiceAccount, name: app}]", ""},
		"a ServiceAccount of the namespace": {"[{kind: ServiceAccount, name: app, namespace: acme}]", ""},
		"a ServiceAccount of another":       {"[{kind: ServiceAccount, name: app, namespace: kube-system}]", "kube-system"},
		"a User":                            {"[{kind: User, name: alice, apiGroup: rbac.authorization.k8s.io}]", "User"},
		"a Group (everyone)":                {"[{kind: Group, name: 'system:authenticated', apiGroup: rbac.authorization.k8s.io}]", "Group"},
		"one good and one bad":              {"[{kind: ServiceAccount, name: app}, {kind: Group, name: 'system:unauthenticated'}]", "Group"},
	} {
		got := roleBindingRefusal(binding(tc.subjects), "acme")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: refusal %q, want %q", name, got, tc.want)
		}
	}
}

// TestARoleBindingNeedsARoleOfTheSameRender checks that a chart binds only the Roles it renders itself (lsn-main R6).
func TestARoleBindingNeedsARoleOfTheSameRender(t *testing.T) {
	c := testChart(map[string]string{
		"sa.yaml":   "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: app}\n",
		"role.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: own}\nrules: []\n",
		"good.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: good}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: own}\nsubjects: [{kind: ServiceAccount, name: app}]\n",
		"bad.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: bad}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: from-the-namespace}\nsubjects: [{kind: ServiceAccount, name: app}]\n",
	})
	res, err := Render(context.Background(), Input{Chart: c, Name: "demo", Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(res.Objects))
	for _, o := range res.Objects {
		names = append(names, o.GetKind()+"/"+o.GetName())
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"Role/own", "RoleBinding/good", "ServiceAccount/app"}) {
		t.Errorf("objects = %v", names)
	}
	if len(res.Refused) != 1 || !strings.Contains(res.Refused[0].String(), "from-the-namespace") {
		t.Errorf("refused = %v", res.Refused)
	}
}

// TestARoleBindingNeedsAServiceAccountOfTheSameRender checks that a chart binds only the ServiceAccounts it renders: not the
// default one, which every pod without a ServiceAccount of its own runs as (lsn-main R6, nit 9).
func TestARoleBindingNeedsAServiceAccountOfTheSameRender(t *testing.T) {
	c := testChart(map[string]string{
		"sa.yaml":   "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: app}\n",
		"role.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: own}\nrules: []\n",
		"good.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: good}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: own}\nsubjects: [{kind: ServiceAccount, name: app}]\n",
		"default.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: to-default}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: own}\nsubjects: [{kind: ServiceAccount, name: default}]\n",
	})
	res, err := Render(context.Background(), Input{Chart: c, Name: "demo", Namespace: "ns"})
	if err != nil {
		t.Fatal(err)
	}
	var bound []string
	for _, o := range res.Objects {
		if o.GetKind() == "RoleBinding" {
			bound = append(bound, o.GetName())
		}
	}
	if !slices.Equal(bound, []string{"good"}) || len(res.Refused) != 1 || !strings.Contains(res.Refused[0].String(), "default") {
		t.Errorf("bound %v, refused %v", bound, res.Refused)
	}
}
