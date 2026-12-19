/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristContainersDropEverythingAndProbeOnlyTheStatusPage (review S-B of lsn-security): every capability is dropped, the seccomp profile of the runtime is set (at the container, and Unconfined is refused at
// the pod too), and a probe is an HTTP GET of the status page on the port http, with no host (the kubelet would call it) and no header. The mutations are tried on the workloads as the chart renders them and on
// the Pods, on Kubernetes and OpenShift.
func TestGristContainersDropEverythingAndProbeOnlyTheStatusPage(t *testing.T) {
	type mutation struct {
		name  string
		apply func(spec, c map[string]any)
		want  string
	}
	sec := func(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }
	probe := func(name string, edit func(get map[string]any)) mutation {
		return mutation{name, func(_, c map[string]any) {
			get := map[string]any{"path": "/status", "port": "http"}
			edit(get)
			c["livenessProbe"] = map[string]any{"httpGet": get}
		}, "livenessProbe"}
	}
	mutations := []mutation{
		{"drop ALL removed", func(_, c map[string]any) { delete(sec(c), "capabilities") }, "securityContext"},
		{"drop empty", func(_, c map[string]any) { sec(c)["capabilities"] = map[string]any{"drop": []any{}} }, "securityContext"},
		{"drop another capability", func(_, c map[string]any) { sec(c)["capabilities"] = map[string]any{"drop": []any{"NET_RAW"}} }, "securityContext"},
		{"seccomp removed from the container", func(_, c map[string]any) { delete(sec(c), "seccompProfile") }, "securityContext"},
		{"seccomp Unconfined in the container", func(_, c map[string]any) { sec(c)["seccompProfile"] = map[string]any{"type": "Unconfined"} }, "securityContext"},
		{"seccomp of a profile of the node", func(_, c map[string]any) {
			sec(c)["seccompProfile"] = map[string]any{"type": "Localhost", "localhostProfile": "x.json"}
		}, "securityContext"},
		{"seccomp Unconfined at the pod", func(s, _ map[string]any) {
			s["securityContext"] = map[string]any{"seccompProfile": map[string]any{"type": "Unconfined"}}
		}, "securityContext"},
		probe("a probe on a host", func(g map[string]any) { g["host"] = "evil.example.net" }),
		probe("a probe with headers", func(g map[string]any) { g["httpHeaders"] = []any{map[string]any{"name": "X", "value": "y"}} }),
		probe("a probe on another path", func(g map[string]any) { g["path"] = "/admin" }),
		probe("a probe on another port", func(g map[string]any) { g["port"] = int64(8484) }),
		probe("a probe over HTTPS", func(g map[string]any) { g["scheme"] = "HTTPS" }),
		{"a startup probe on a host", func(_, c map[string]any) {
			c["startupProbe"] = map[string]any{"httpGet": map[string]any{"path": "/status", "port": "http", "host": "evil.example.net"}}
		}, "startupProbe"},
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		if got := EffectViolations(objects(res), Effect(p)); len(got) != 0 {
			t.Fatalf("openshift %v: the chart is refused: %v", openshift, got)
		}
		for _, m := range mutations {
			for _, kind := range []string{"Deployment", "StatefulSet"} {
				objs := copyObjects(objects(res))
				spec, write := podOf(t, objs, kind)
				m.apply(spec, firstContainer(spec))
				write(spec)
				got := strings.Join(EffectViolations(objs, Effect(p)), "\n")
				if !strings.Contains(got, m.want) {
					t.Errorf("openshift %v, %s, %s: the workload is not refused for it: %s", openshift, kind, m.name, got)
				}
			}
			for i := range 2 {
				pods := podsOf(t, copyObjects(objects(res)))
				spec := pods[i].Object["spec"].(map[string]any)
				m.apply(spec, firstContainer(spec))
				all := append(copyObjects(objects(res)), pods...)
				if got := strings.Join(EffectViolations(all, Effect(p)), "\n"); !strings.Contains(got, "Pod/") {
					t.Errorf("openshift %v, pod %d, %s: the live pod is not refused: %s", openshift, i, m.name, got)
				}
			}
		}
	}
}
