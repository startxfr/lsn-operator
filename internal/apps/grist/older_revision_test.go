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

// factsFor says, as the operator does from the objects that control the Pods, which workload controls each Pod made by podsOf (the home pod by the Deployment, the doc pod by the StatefulSet).
func factsFor(pods []*unstructured.Unstructured) LiveFacts {
	f := LiveFacts{Live: true, Workloads: map[string]string{}}
	for _, p := range pods {
		kind := "Deployment"
		if strings.Contains(p.GetName(), "-doc-") {
			kind = kindStatefulSet
		}
		f.Workloads["Pod/"+p.GetName()] = kind + "/" + strings.TrimSuffix(p.GetName(), "-0")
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

// TestGristPodsOfAnOlderRevisionAreComparedInFull (review P1 of lsn-security, design note v2): nothing is relaxed for a Pod of an older revision any more. An older render (another digest, the host and the
// address of the administrator that changed) is reported like any difference, under the workload that controls the Pod (Findings.Controlled): the reconciler decides from its own render change whether
// that is a rollout in its bound. Every other change is reported the same way, and a Pod that no workload controls is in Other, a refusal whatever the rollout.
func TestGristPodsOfAnOlderRevisionAreComparedInFull(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		run := func(mutate func(spec map[string]any)) Findings {
			pods := podsOf(t, copyObjects(objects(res)))
			mutate(pods[0].Object["spec"].(map[string]any))
			return LiveFindings(append(copyObjects(objects(res)), pods...), Effect(p), factsFor(pods))
		}
		if got := run(func(map[string]any) {}); len(got.All()) != 0 {
			t.Fatalf("openshift %v: the pods of the render are refused: %v", openshift, got.All())
		}
		older := run(func(spec map[string]any) {
			c := firstContainer(spec)
			c["image"] = "registry.example.com/team/grist-oss@sha256:" + strings.Repeat("9", 64)
			envSet(c, EnvHomeURL, map[string]any{"value": "https://the-old-host.example.com"})
			envSet(c, EnvAdminEmail, map[string]any{"value": "the.old.admin@example.org"})
		})
		if len(older.Other) != 0 || older.Objects["Pod/grist-home-0"].Workload != "Deployment/grist-home" || len(older.Objects["Pod/grist-home-0"].Violations) == 0 {
			t.Errorf("openshift %v: a pod of an older render is not reported under its Deployment alone: %+v", openshift, older)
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
			if got := run(mutate); len(got.Objects["Pod/grist-home-0"].Violations) == 0 {
				t.Errorf("openshift %v, %s: not reported on the controlled pod: %+v", openshift, name, got)
			}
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
	delete(facts.Workloads, "Pod/"+pods[1].GetName())
	got := LiveFindings(all, Effect(p), facts)
	if !strings.Contains(strings.Join(got.Other, "\n"), "no workload of the app controls it") || len(got.Objects) != 0 {
		t.Errorf("a pod that no workload controls is not a refusal of its own: %+v", got)
	}
}

// TestGristTheRoleOfAPodIsTheOneOfItsController (review Q5): the role of a live Pod comes from the workload that controls it, by UID. A doc pod relabelled home, or a home pod relabelled doc, is refused,
// and its own label never chooses the rules that it is checked against.
func TestGristTheRoleOfAPodIsTheOneOfItsController(t *testing.T) {
	p := testParams(false)
	res := renderGrist(t, p, nil)
	for i, role := range []string{"doc", "home"} {
		pods := podsOf(t, copyObjects(objects(res)))
		labels := pods[i].GetLabels()
		labels["app.kubernetes.io/component"] = role
		pods[i].SetLabels(labels)
		got := strings.Join(EffectViolationsLive(append(copyObjects(objects(res)), pods...), Effect(p), factsFor(pods)), "\n")
		if !strings.Contains(got, "is not the role of the workload that controls it") {
			t.Errorf("pod %d relabelled %s: accepted: %s", i, role, got)
		}
	}
	// a Pod named and labelled as a doc worker, that the Deployment controls: checked as a home pod, and refused
	pods := podsOf(t, copyObjects(objects(res)))
	facts := factsFor(pods)
	facts.Workloads["Pod/"+pods[1].GetName()] = "Deployment/grist-home"
	if got := EffectViolationsLive(append(copyObjects(objects(res)), pods...), Effect(p), facts); len(got) == 0 {
		t.Error("a doc pod that the Deployment controls is accepted")
	}
}

// TestGristARolloutThatNeverEndsIsRefused (review P1): a paused Deployment, a StatefulSet updated by hand and a StatefulSet held by a partition keep an old revision alive for ever: the workload is a
// refusal.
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
