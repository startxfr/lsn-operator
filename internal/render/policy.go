/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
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
