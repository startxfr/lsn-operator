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

// factsFor says, as the operator does from the objects that control the Pods, that every Pod is controlled and that the Pods whose names are given belong to an older revision.
func factsFor(pods []*unstructured.Unstructured, previous ...string) LiveFacts {
	f := LiveFacts{Live: true, Controlled: map[string]bool{}, Previous: map[string]bool{}}
	for _, p := range pods {
		f.Controlled[p.GetName()] = true
	}
	for _, n := range previous {
		f.Previous[n] = true
	}
	return f
}

func envSet(c map[string]any, name string, entry map[string]any) {
	entry["name"] = name
	env := c["env"].([]any)
	if i := envIndex(c, name); i >= 0 {
		env[i] = entry
		return
	}
	c["env"] = append(env, entry)
}

// TestGristPodsOfAPreviousRevisionAreStillChecked (reviews S-D and P1 of lsn-security): during a rollout the old Pods differ from the new render, which is no finding: the image of an earlier digest of the same
// repository, the host and the address of the administrator that were changed, another Secret for the CA. Everything else is checked as for any Pod: the images, the commands, envFrom, the pinned variables,
// the secret-like and expanded values, the hooks and the probes, the security context, the volumes and the mounts. A forged Pod that the operator took for an older revision gets none of the freedom that
// the old revision has beyond those few values.
func TestGristPodsOfAPreviousRevisionAreStillChecked(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		run := func(mutate func(spec map[string]any)) []string {
			pods := podsOf(t, copyObjects(objects(res)))
			mutate(pods[0].Object["spec"].(map[string]any))
			return EffectViolationsLive(append(copyObjects(objects(res)), pods...), Effect(p), factsFor(pods, pods[0].GetName()))
		}
		// an older render
		if got := run(func(spec map[string]any) {
			c := firstContainer(spec)
			c["image"] = "registry.example.com/team/grist-oss@sha256:" + strings.Repeat("9", 64)
			envSet(c, EnvHomeURL, map[string]any{"value": "https://the-old-host.example.com"})
			envSet(c, EnvAdminEmail, map[string]any{"value": "the.old.admin@example.org"})
			envSet(c, "GRIST_SINGLE_ORG", map[string]any{"value": "old"}) // not a pin: not compared on a previous Pod
		}); len(got) != 0 {
			t.Errorf("openshift %v: a pod of an older render is refused: %v", openshift, got)
		}
		for name, mutate := range map[string]func(spec map[string]any){
			"a tag image of another registry": func(s map[string]any) { firstContainer(s)["image"] = "registry.example.net/evil/grist:latest" },
			"an image of another repository by digest": func(s map[string]any) {
				firstContainer(s)["image"] = "registry.example.net/evil/grist@sha256:" + strings.Repeat("9", 64)
			},
			"a command": func(s map[string]any) { firstContainer(s)["command"] = []any{"sh", "-c", "x"} },
			"an envFrom": func(s map[string]any) {
				firstContainer(s)["envFrom"] = []any{map[string]any{"secretRef": map[string]any{"name": "tenant-secret"}}}
			},
			"the home URL read from a variable": func(s map[string]any) {
				envSet(firstContainer(s), EnvHomeURL, map[string]any{"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "x", "key": "y"}}})
			},
			"the home URL with an expansion": func(s map[string]any) {
				envSet(firstContainer(s), EnvHomeURL, map[string]any{"value": "https://$(GRIST_BOOT_KEY)"})
			},
			"login not forced":      func(s map[string]any) { envSet(firstContainer(s), EnvForceLogin, map[string]any{"value": "false"}) },
			"an unsandboxed flavor": func(s map[string]any) { envSet(firstContainer(s), EnvSandbox, map[string]any{"value": "unsandboxed"}) },
			"a secret-like literal": func(s map[string]any) { envSet(firstContainer(s), "SOME_TOKEN", map[string]any{"value": "x"}) },
			"the boot key from another Secret": func(s map[string]any) {
				envSet(firstContainer(s), EnvBootKey, map[string]any{"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "tenant", "key": "k"}}})
			},
			"an exec hook": func(s map[string]any) {
				firstContainer(s)["lifecycle"] = map[string]any{"postStart": map[string]any{"exec": map[string]any{"command": []any{"sh"}}}}
			},
			"an exec probe": func(s map[string]any) {
				firstContainer(s)["livenessProbe"] = map[string]any{"exec": map[string]any{"command": []any{"sh"}}}
			},
			"root with escalation": func(s map[string]any) {
				firstContainer(s)["securityContext"] = map[string]any{"runAsUser": int64(0), "allowPrivilegeEscalation": true}
			},
			"seccomp Unconfined": func(s map[string]any) {
				sc := firstContainer(s)["securityContext"].(map[string]any)
				sc["seccompProfile"] = map[string]any{"type": "Unconfined"}
			},
			"a Secret volume": func(s map[string]any) {
				s["volumes"] = append(listOf(s["volumes"]), map[string]any{"name": "tenant", "secret": map[string]any{"secretName": "tenant-secret"}})
			},
			"a claim of another app": func(s map[string]any) {
				for i, v := range listOf(s["volumes"]) {
					if v.(map[string]any)["name"] == "persist" {
						s["volumes"].([]any)[i] = map[string]any{"name": "persist", "persistentVolumeClaim": map[string]any{"claimName": "persist-docs-0"}}
					}
				}
			},
			"a second mount": func(s map[string]any) {
				c := firstContainer(s)
				c["volumeMounts"] = append(c["volumeMounts"].([]any), map[string]any{"name": "persist", "mountPath": "/grist"})
			},
			"an injected container": func(s map[string]any) {
				s["containers"] = append(s["containers"].([]any), map[string]any{"name": "istio-proxy", "image": "registry.example.com/mesh/proxy@sha256:" + strings.Repeat("a", 64)})
			},
			"an init container":       func(s map[string]any) { s["initContainers"] = []any{map[string]any{"name": "i", "image": "x"}} },
			"host network":            func(s map[string]any) { s["hostNetwork"] = true },
			"a token":                 func(s map[string]any) { s["automountServiceAccountToken"] = true },
			"another service account": func(s map[string]any) { s["serviceAccountName"] = "default" },
			"a host port":             func(s map[string]any) { firstContainer(s)["ports"].([]any)[0].(map[string]any)["hostPort"] = int64(80) },
		} {
			if got := run(mutate); len(got) == 0 {
				t.Errorf("openshift %v, %s: a pod of a previous revision with it is accepted", openshift, name)
			}
		}
		// the same older render, not marked previous: refused (the facts are what makes the difference)
		pods := podsOf(t, copyObjects(objects(res)))
		firstContainer(pods[0].Object["spec"].(map[string]any))["image"] = "registry.example.com/team/grist-oss@sha256:" + strings.Repeat("9", 64)
		if got := EffectViolationsLive(append(copyObjects(objects(res)), pods...), Effect(p), factsFor(pods)); len(got) == 0 {
			t.Errorf("openshift %v: an image that is not the planned one is accepted on a pod of the current revision", openshift)
		}
	}
}

// TestGristAPodThatNoWorkloadControlsIsRefused (review Q4): a Pod that carries the labels of the app and that the Deployment or the StatefulSet of the app does not control, by UID, is refused, even when it
// copies the render exactly.
func TestGristAPodThatNoWorkloadControlsIsRefused(t *testing.T) {
	p := testParams(false)
	res := renderGrist(t, p, nil)
	pods := podsOf(t, copyObjects(objects(res)))
	all := append(copyObjects(objects(res)), pods...)
	if got := EffectViolationsLive(all, Effect(p), factsFor(pods)); len(got) != 0 {
		t.Fatalf("the pods that the workloads make are refused: %v", got)
	}
	facts := factsFor(pods)
	delete(facts.Controlled, pods[1].GetName())
	if got := strings.Join(EffectViolationsLive(all, Effect(p), facts), "\n"); !strings.Contains(got, "no workload of the app controls this pod") {
		t.Errorf("a pod that no workload controls is accepted: %s", got)
	}
}

// TestGristARolloutThatNeverEndsIsRefused (review P1): a paused Deployment, a StatefulSet updated by hand and a StatefulSet held by a partition keep an old revision alive for ever, and the Pods of an old
// revision are not compared with the render: the workload is a refusal.
func TestGristARolloutThatNeverEndsIsRefused(t *testing.T) {
	p := testParams(false)
	res := renderGrist(t, p, nil)
	for name, tc := range map[string]struct {
		kind string
		edit func(spec map[string]any)
	}{
		"a paused Deployment":     {"Deployment", func(s map[string]any) { s["paused"] = true }},
		"a StatefulSet on delete": {"StatefulSet", func(s map[string]any) { s["updateStrategy"] = map[string]any{"type": "OnDelete"} }},
		"a StatefulSet on partition": {"StatefulSet", func(s map[string]any) {
			s["updateStrategy"] = map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"partition": int64(1)}}
		}},
	} {
		objs := copyObjects(objects(res))
		for _, u := range objs {
			if u.GetKind() == tc.kind {
				spec, _, _ := unstructured.NestedMap(u.Object, "spec")
				tc.edit(spec)
				_ = unstructured.SetNestedMap(u.Object, spec, "spec")
			}
		}
		if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, "stay for ever") {
			t.Errorf("%s: accepted: %s", name, got)
		}
	}
}
