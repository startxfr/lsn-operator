/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestGristLivePodsAreCheckedLikeTheTemplate (review S-A of lsn-security): a Pod of the cluster is checked like the template of its workload, but for what the cluster sets itself (the user, the group, the
// fsGroup, the SELinux options and the supplemental groups of an SCC, the tolerations and the node). The mutations below passed on a live Pod when it was checked loosely: a hook, a probe that runs a command,
// a privileged container, a capability, an escalation, a host port, a mount in /etc, a sub path, a claim of another app. Each is tried on the home pod and on the doc pod, on Kubernetes and on OpenShift.
func TestGristLivePodsAreCheckedLikeTheTemplate(t *testing.T) {
	type mutation struct {
		name  string
		apply func(spec, c map[string]any)
	}
	secCtx := func(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }
	mutations := []mutation{
		{"a pod user that is root (review Q2)", func(s, _ map[string]any) { s["securityContext"] = map[string]any{"runAsUser": int64(0)} }},
		{"a group list that holds root (review Q2)", func(s, _ map[string]any) {
			s["securityContext"] = map[string]any{"supplementalGroups": []any{int64(0), int64(6)}}
		}},
		{"an fsGroup that is root (review Q2)", func(s, _ map[string]any) {
			s["securityContext"] = map[string]any{"fsGroup": int64(0), "runAsUser": int64(0)}
		}},
		{"SELinux options of another type (review Q2)", func(s, _ map[string]any) {
			s["securityContext"] = map[string]any{"seLinuxOptions": map[string]any{"type": "spc_t", "level": "s0"}}
		}},
		{"a container user that is root (review Q2)", func(_, c map[string]any) { secCtx(c)["runAsUser"] = int64(0) }},
		{"a container SELinux type (review Q2)", func(_, c map[string]any) { secCtx(c)["seLinuxOptions"] = map[string]any{"type": "spc_t"} }},
		{"a lifecycle hook that runs a command", func(_, c map[string]any) {
			c["lifecycle"] = map[string]any{"postStart": map[string]any{"exec": map[string]any{"command": []any{"sh", marker}}}}
		}},
		{"a liveness probe that runs a command", func(_, c map[string]any) {
			c["livenessProbe"] = map[string]any{"exec": map[string]any{"command": []any{"sh", marker}}}
		}},
		{"a privileged container", func(_, c map[string]any) { secCtx(c)["privileged"] = true }},
		{"an added capability", func(_, c map[string]any) {
			secCtx(c)["capabilities"] = map[string]any{"add": []any{"SYS_ADMIN"}, "drop": []any{"ALL"}}
		}},
		{"privilege escalation allowed", func(_, c map[string]any) { secCtx(c)["allowPrivilegeEscalation"] = true }},
		{"no escalation guard", func(_, c map[string]any) { delete(secCtx(c), "allowPrivilegeEscalation") }},
		{"a proc mount", func(_, c map[string]any) { secCtx(c)["procMount"] = "Unmasked" }},
		{"a host port", func(_, c map[string]any) { c["ports"].([]any)[0].(map[string]any)["hostPort"] = int64(80) }},
		{"the persist volume mounted in /etc", func(_, c map[string]any) {
			c["volumeMounts"].([]any)[0].(map[string]any)["mountPath"] = "/etc"
		}},
		{"a sub path", func(_, c map[string]any) { c["volumeMounts"].([]any)[0].(map[string]any)["subPath"] = "x" }},
		{"a second mount", func(_, c map[string]any) {
			c["volumeMounts"] = append(c["volumeMounts"].([]any), map[string]any{"name": "persist", "mountPath": "/data"})
		}},
		{"a command", func(_, c map[string]any) { c["command"] = []any{"sh", "-c", marker} }},
		{"an envFrom", func(_, c map[string]any) {
			c["envFrom"] = []any{map[string]any{"secretRef": map[string]any{"name": "tenant-secret"}}}
		}},
		{"a runtime class", func(s, _ map[string]any) { s["runtimeClassName"] = "kata" }},
		{"an affinity", func(s, _ map[string]any) {
			s["affinity"] = map[string]any{"podAntiAffinity": map[string]any{}, "nodeAffinity": map[string]any{"x": "y"}}
		}},
		{"a pod user that is not root's group list", func(s, _ map[string]any) {
			s["securityContext"] = map[string]any{"sysctls": []any{map[string]any{"name": "kernel.shm_rmid_forced", "value": "1"}}}
		}},
		{"a volume that is a claim of another app, for the doc pod and the home pod alike", func(s, _ map[string]any) {
			vols := s["volumes"].([]any)
			for i, v := range vols {
				if v.(map[string]any)["name"] == "persist" {
					vols[i] = map[string]any{"name": "persist", "persistentVolumeClaim": map[string]any{"claimName": "persist-docs-0"}}
				}
			}
		}},
		{"a read only claim flag", func(s, _ map[string]any) {
			vols := s["volumes"].([]any)
			for i, v := range vols {
				if v.(map[string]any)["name"] == "persist" {
					m := map[string]any{"name": "persist", "emptyDir": map[string]any{"medium": "Memory"}, "hostPath": map[string]any{"path": "/"}}
					vols[i] = m
				}
			}
		}},
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		base := podsOf(t, copyObjects(objects(res)))
		// the workloads and the pods together, as the live check reads them
		check := func(pods []*unstructured.Unstructured) []string {
			return EffectViolations(append(copyObjects(objects(res)), pods...), Effect(p))
		}
		if got := check(base); len(got) != 0 {
			t.Fatalf("openshift %v: the pods that the workloads make are refused: %v", openshift, got)
		}
		// What the cluster sets is not a finding: on OpenShift the user, group, fsGroup, supplemental groups and SELinux level of the SCC; everywhere the tolerations and the node.
		allowed := map[string]func(spec, c map[string]any){
			"tolerations and a node": func(s, _ map[string]any) {
				s["tolerations"] = []any{
					map[string]any{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": int64(300)},
					map[string]any{"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": int64(300)}}
				s["nodeName"] = "node-1"
			},
		}
		if openshift {
			allowed["the pod user and groups of an SCC"] = func(s, _ map[string]any) {
				s["securityContext"] = map[string]any{"runAsUser": int64(1000999000), "runAsGroup": int64(1000999000), "fsGroup": int64(1000999000),
					"supplementalGroups": []any{int64(1000999000)}, "seLinuxOptions": map[string]any{"level": "s0:c99,c98"}}
			}
			allowed["the user and the SELinux options of an SCC in the container"] = func(_, c map[string]any) {
				secCtx(c)["runAsUser"] = int64(1000999000)
				secCtx(c)["seLinuxOptions"] = map[string]any{"level": "s0:c99,c98"}
			}
		}
		for name, allow := range allowed {
			for i := range base {
				pods := podsOf(t, copyObjects(objects(res)))
				spec := pods[i].Object["spec"].(map[string]any)
				allow(spec, firstContainer(spec))
				if got := check(pods); len(got) != 0 {
					t.Errorf("openshift %v, pod %d, %s: refused: %v", openshift, i, name, got)
				}
			}
		}
		for _, m := range mutations {
			for i := range base {
				pods := podsOf(t, copyObjects(objects(res)))
				spec := pods[i].Object["spec"].(map[string]any)
				m.apply(spec, firstContainer(spec))
				got := strings.Join(check(pods), "\n")
				if got == "" {
					t.Errorf("openshift %v, pod %d, %s: no violation", openshift, i, m.name)
				}
				if strings.Contains(got, marker) {
					t.Errorf("openshift %v, pod %d, %s: a value is in a message: %s", openshift, i, m.name, got)
				}
			}
		}
	}
}
