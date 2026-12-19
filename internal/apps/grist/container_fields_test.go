/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristContainerFieldsThatTheChartNeverSets (review R5): mutants that survived the first review. Each is tried on the workloads and on the Pods, on both platforms, and on a Pod of an older revision.
func TestGristContainerFieldsThatTheChartNeverSets(t *testing.T) {
	sec := func(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }
	podLevel := map[string]func(s map[string]any){
		"hostPID":               func(s map[string]any) { s["hostPID"] = true },
		"hostIPC":               func(s map[string]any) { s["hostIPC"] = true },
		"shareProcessNamespace": func(s map[string]any) { s["shareProcessNamespace"] = true },
		"an ephemeral container": func(s map[string]any) {
			s["ephemeralContainers"] = []any{map[string]any{"name": "debug", "image": "x"}}
		},
		"host aliases": func(s map[string]any) {
			s["hostAliases"] = []any{map[string]any{"ip": "192.0.2.1", "hostnames": []any{"x"}}}
		},
	}
	container := map[string]func(c map[string]any){
		"windowsOptions":  func(c map[string]any) { sec(c)["windowsOptions"] = map[string]any{"hostProcess": true} },
		"appArmorProfile": func(c map[string]any) { sec(c)["appArmorProfile"] = map[string]any{"type": "Unconfined"} },
		"a seccomp profile of the node with the runtime type": func(c map[string]any) {
			sec(c)["seccompProfile"] = map[string]any{"type": "RuntimeDefault", "localhostProfile": "x.json"}
		},
		"workingDir": func(c map[string]any) { c["workingDir"] = "/etc" },
		"stdin":      func(c map[string]any) { c["stdin"] = true },
		"tty":        func(c map[string]any) { c["tty"] = true },
		"volumeDevices": func(c map[string]any) {
			c["volumeDevices"] = []any{map[string]any{"name": "persist", "devicePath": "/dev/x"}}
		},
		"a hostIP on the port": func(c map[string]any) {
			c["ports"].([]any)[0].(map[string]any)["hostIP"] = "192.0.2.1"
		},
		"a probe with httpGet and tcpSocket": func(c map[string]any) {
			c["livenessProbe"] = map[string]any{"httpGet": map[string]any{"path": "/status", "port": "http"}, "tcpSocket": map[string]any{"port": "http"}}
		},
		"a startup probe with exec": func(c map[string]any) {
			c["startupProbe"] = map[string]any{"exec": map[string]any{"command": []any{"sh"}}}
		},
		"an optional Secret read as a string": func(c map[string]any) {
			c["env"] = append(c["env"].([]any), map[string]any{"name": "REDIS_URL", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "grist-cache", "key": "url", "optional": "true"}}})
		},
	}
	template := map[string]func(c map[string]any){
		"a container runAsUser on a template":  func(c map[string]any) { sec(c)["runAsUser"] = int64(1000) },
		"a container runAsGroup on a template": func(c map[string]any) { sec(c)["runAsGroup"] = int64(1000) },
		"a container seLinuxOptions on a template": func(c map[string]any) {
			sec(c)["seLinuxOptions"] = map[string]any{"level": "s0"}
		},
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		check := func(name string, apply func(spec map[string]any), onWorkload bool, onPods ...bool) {
			if onWorkload {
				for _, kind := range []string{"Deployment", "StatefulSet"} {
					objs := copyObjects(objects(res))
					spec, write := podOf(t, objs, kind)
					apply(spec)
					write(spec)
					if got := EffectViolations(objs, Effect(p)); len(got) == 0 {
						t.Errorf("openshift %v, %s, %s: accepted on the workload", openshift, kind, name)
					}
				}
			}
			if len(onPods) > 0 && !onPods[0] {
				return
			}
			for _, previous := range []bool{false, true} {
				pods := podsOf(t, copyObjects(objects(res)))
				apply(pods[0].Object["spec"].(map[string]any))
				facts := factsFor(pods)
				if previous {
					facts = factsFor(pods, pods[0].GetName())
				}
				if got := strings.Join(EffectViolationsLive(append(copyObjects(objects(res)), pods...), Effect(p), facts), "\n"); !strings.Contains(got, "Pod/") {
					t.Errorf("openshift %v, previous %v, %s: accepted on the Pod: %s", openshift, previous, name, got)
				}
			}
		}
		for name, f := range podLevel {
			check(name, f, true)
		}
		for name, f := range container {
			check(name, func(s map[string]any) { f(firstContainer(s)) }, true)
		}
		for name, f := range template {
			// on a Pod of OpenShift the user and the SELinux options of the container are the SCC's: only the workloads are checked there
			check(name, func(s map[string]any) { f(firstContainer(s)) }, true, !openshift)
		}
	}
}
