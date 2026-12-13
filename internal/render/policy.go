/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/startxfr/lsn-operator/internal/access"
)

// podSpecPath is where the pod spec is, for each kind that runs pods.
const (
	keySpec     = "spec"
	keyTemplate = "template"
)

var (
	templatePodSpec = []string{keySpec, keyTemplate, keySpec}
	podSpecPath     = map[schema.GroupKind][]string{
		{Group: appsGroup, Kind: kindDeployment}:  templatePodSpec,
		{Group: appsGroup, Kind: kindStatefulSet}: templatePodSpec,
		jobKind:                                templatePodSpec,
		{Group: batchGroup, Kind: kindCronJob}: {keySpec, "jobTemplate", keySpec, keyTemplate, keySpec},
	}
)

// podViolations lists the rules of ADR-0023 that the pods of a rendered object break: a
// privileged container, the host namespaces, a hostPath volume, an added capability, privilege
// escalation and the user 0. A chart, or the values of a user, must not be able to ask the
// operator for a pod that is root on the node. It is the minimal check of v0.10: the rest of the
// policy (images, Roles, hosts) comes later.
func podViolations(u *unstructured.Unstructured) []string {
	path, ok := podSpecPath[u.GroupVersionKind().GroupKind()]
	if !ok {
		return nil
	}
	spec, found, _ := unstructured.NestedMap(u.Object, path...)
	if !found {
		return nil
	}
	var out []string
	for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if v, _ := spec[k].(bool); v {
			out = append(out, k+" is true")
		}
	}
	volumes, _ := spec["volumes"].([]any)
	for _, v := range volumes {
		if m, ok := v.(map[string]any); ok {
			if _, hostPath := m["hostPath"]; hostPath {
				out = append(out, fmt.Sprintf("volume %v is a hostPath", m["name"]))
			}
		}
	}
	out = append(out, securityViolations("the pod", spec["securityContext"])...)
	for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
		containers, _ := spec[list].([]any)
		for _, c := range containers {
			if m, ok := c.(map[string]any); ok {
				out = append(out, securityViolations(fmt.Sprintf("%s %v", strings.TrimSuffix(list, "s"), m["name"]),
					m["securityContext"])...)
			}
		}
	}
	return out
}

// securityViolations checks one securityContext, of a pod or of a container.
func securityViolations(who string, sc any) []string {
	m, ok := sc.(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	if v, _ := m["privileged"].(bool); v {
		out = append(out, who+" is privileged")
	}
	if v, _ := m["allowPrivilegeEscalation"].(bool); v {
		out = append(out, who+" allows privilege escalation")
	}
	if isZero(m["runAsUser"]) {
		out = append(out, who+" runs as the user 0")
	}
	if caps, ok := m["capabilities"].(map[string]any); ok {
		if add, _ := caps["add"].([]any); len(add) > 0 {
			out = append(out, fmt.Sprintf("%s adds the capabilities %v", who, add))
		}
	}
	return out
}

// isZero tells whether a decoded number is 0: the decoders give int64 or float64.
func isZero(v any) bool {
	switch n := v.(type) {
	case int64:
		return n == 0
	case int:
		return n == 0
	case float64:
		return n == 0
	}
	return false
}

// allowedClusterRoles are the ClusterRoles that a rendered RoleBinding may name. None by default: a chart binds Roles that
// it renders in the namespace, never a role of the cluster (lsn-security S6).
var allowedClusterRoles = map[string]bool{}

// roleBindingRefusal says why a rendered RoleBinding is refused, or "": it is named like the tenant binding, it binds a
// ClusterRole that the operator does not accept (none by default), or it has a subject that is not a ServiceAccount of the
// namespace of the app (a User, a Group, a ServiceAccount of another namespace: system:authenticated would give the Role
// to everyone).
func roleBindingRefusal(u *unstructured.Unstructured, namespace string) string {
	kind, _, _ := unstructured.NestedString(u.Object, "roleRef", "kind")
	name, _, _ := unstructured.NestedString(u.Object, "roleRef", "name")
	switch {
	case u.GetName() == access.TenantRole:
		return "a RoleBinding named like the tenant role " + access.TenantRole + " is not allowed"
	case kind == "ClusterRole" && !allowedClusterRoles[name]:
		return "a RoleBinding to the ClusterRole " + name + " is not allowed: a chart binds the Roles it renders"
	case kind != "ClusterRole" && kind != kindRole:
		return "a RoleBinding to a " + kind + " is not allowed: a chart binds the Roles it renders"
	}
	subjects, _, _ := unstructured.NestedSlice(u.Object, "subjects")
	for i, sub := range subjects {
		subject, _ := sub.(map[string]any)
		subjectKind, _ := subject["kind"].(string)
		subjectNamespace, _ := subject["namespace"].(string)
		if subjectKind != kindServiceAccount || subjectNamespace != "" && subjectNamespace != namespace {
			return fmt.Sprintf("subject %d of the RoleBinding is a %s %q of the namespace %q: only the ServiceAccounts of %s are "+
				"allowed", i, subjectKind, subject["name"], subjectNamespace, namespace)
		}
	}
	return ""
}

// jwtKeysRole is the name of the one Role that may create Secrets: the Docs chart makes its JWT keys with a Job that creates
// one Secret and reads it back by name (docs-jwt-keys, ADR-0022). It is the Role of the Docs app of this render, named
// after the app, and nothing else; "" for any other app.
func jwtKeysRole(appLabel, name string) string {
	if strings.HasPrefix(appLabel, "Docs.") {
		return name + "-jwt-keys"
	}
	return ""
}

const (
	kindServiceAccount = "ServiceAccount"
	verbGet            = "get"
	verbCreate         = "create"
)

// roleRules is what a rendered Role may grant, by group and resource: no more than the operator holds itself in the namespace
// (it cannot grant what it does not have, and a Role that asks more would only fail at the apply). The reads of configmaps,
// secrets and services, and the events of events.k8s.io.
var roleRules = map[string][]string{
	"/configmaps":          readVerbs,
	"/secrets":             readVerbs,
	"/services":            readVerbs,
	"events.k8s.io/events": {verbCreate, "patch"},
}

// readVerbs are the verbs that read.
var readVerbs = []string{verbGet, "list", "watch"}

// roleRefusal says why a rendered Role is refused, or "": a rule that grants more than roleRules, in particular
// namespaces, anything of rbac.authorization.k8s.io, a wildcard, or the verbs escalate, bind and impersonate
// (lsn-security S5): a Role that a chart brings is bound by the chart, and must not reach beyond its own app.
func roleRefusal(u *unstructured.Unstructured, jwtRole string) string {
	rules, _, _ := unstructured.NestedSlice(u.Object, "rules")
	// The Role of the JWT keys of Docs, in the shape of its chart and no other: one rule that creates Secrets and nothing
	// else, one that reads the one Secret by its name.
	if jwtRole != "" && u.GetName() == jwtRole && isJWTKeysRole(rules, jwtRole) {
		return ""
	}
	for i, r := range rules {
		rule, _ := r.(map[string]any)
		groups, resources, verbs := stringList(rule["apiGroups"]), stringList(rule["resources"]), stringList(rule["verbs"])
		for _, list := range [][]string{groups, resources, verbs} {
			if slices.Contains(list, "*") {
				return fmt.Sprintf("rule %d of the Role grants a wildcard", i)
			}
		}
		for _, v := range verbs {
			if slices.Contains([]string{"escalate", "bind", "impersonate"}, v) {
				return fmt.Sprintf("rule %d of the Role grants the verb %s", i, v)
			}
		}
		for _, g := range groups {
			for _, res := range resources {
				if res == "namespaces" || g == "rbac.authorization.k8s.io" {
					return fmt.Sprintf("rule %d of the Role grants %s/%s", i, g, res)
				}
				allowed, ok := roleRules[g+"/"+strings.SplitN(res, "/", 2)[0]]
				if !ok || strings.Contains(res, "/") {
					return fmt.Sprintf("rule %d of the Role grants %s/%s, which is not on the list of the operator", i, g, res)
				}
				for _, v := range verbs {
					if !slices.Contains(allowed, v) {
						return fmt.Sprintf("rule %d of the Role grants %s on %s/%s, which is not on the list of the operator", i, v, g, res)
					}
				}
			}
		}
	}
	return ""
}

func stringList(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// isJWTKeysRole tells whether the rules of a Role are exactly those of the Role of the JWT keys: create on secrets, with no
// name, and get on the one Secret named jwtRole, with no list and no watch.
func isJWTKeysRole(rules []any, jwtRole string) bool {
	if len(rules) != 2 {
		return false
	}
	var creates, reads bool
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		groups, resources := stringList(rule["apiGroups"]), stringList(rule["resources"])
		verbs, names := stringList(rule["verbs"]), stringList(rule["resourceNames"])
		if !slices.Equal(groups, []string{""}) || !slices.Equal(resources, []string{"secrets"}) {
			return false
		}
		switch {
		case slices.Equal(verbs, []string{verbCreate}) && len(names) == 0:
			creates = true
		case slices.Equal(verbs, []string{verbGet}) && slices.Equal(names, []string{jwtRole}):
			reads = true
		default:
			return false
		}
	}
	return creates && reads
}
