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

// TestGristPodSpecAndContainerAreAllowLists (reviews Q6 and Q7 of lsn-security): the pod spec and the container hold the keys that the chart renders or that the cluster sets, each with its only accepted
// value, and nothing else; a key that no rule lists (a field that a later API adds) is refused when it holds a value. The rendered chart passes; each mutation is refused on the workloads and on the live
// Pods, on Kubernetes and OpenShift.
func TestGristPodSpecAndContainerAreAllowLists(t *testing.T) {
	type mutation struct {
		name      string
		apply     func(spec, c map[string]any)
		want      string
		openshift bool // also on OpenShift
	}
	sec := func(m map[string]any) map[string]any {
		s, _ := m["securityContext"].(map[string]any)
		if s == nil {
			s = map[string]any{}
			m["securityContext"] = s
		}
		return s
	}
	mutations := []mutation{
		{"enableServiceLinks removed (the API server defaults it to true)", func(s, _ map[string]any) { delete(s, "enableServiceLinks") }, "enableServiceLinks", true},
		{"enableServiceLinks true", func(s, _ map[string]any) { s["enableServiceLinks"] = true }, "enableServiceLinks", true},
		{"another restart policy", func(s, _ map[string]any) { s["restartPolicy"] = "OnFailure" }, "restartPolicy", true},
		{"another scheduler", func(s, _ map[string]any) { s["schedulerName"] = "my-scheduler" }, "schedulerName", true},
		{"a long termination grace period", func(s, _ map[string]any) { s["terminationGracePeriodSeconds"] = int64(3600) }, "terminationGracePeriodSeconds", true},
		{"a pod field that no rule lists", func(s, _ map[string]any) { s["futurePodField"] = map[string]any{"x": "y"} }, "futurePodField", true},
		{"another service account in the deprecated alias", func(s, _ map[string]any) { s["serviceAccount"] = "default" }, "serviceAccount", true},
		{"a pull Secret that is not the dockercfg of the service account", func(s, _ map[string]any) {
			s["imagePullSecrets"] = []any{map[string]any{"name": "someone-else"}}
		}, "imagePullSecrets", true},
		{"a priority", func(s, _ map[string]any) { s["priority"] = int64(1000000) }, "priority", true},
		{"no numeric user on Kubernetes (review Q6)", func(s, _ map[string]any) { delete(sec(s), "runAsUser") }, "pod securityContext", false},
		{"runAsNonRoot false in the pod (review Q6)", func(s, _ map[string]any) { sec(s)["runAsNonRoot"] = false }, "pod securityContext", true},
		{"runAsNonRoot false in the container (review Q6)", func(_, c map[string]any) { sec(c)["runAsNonRoot"] = false }, "container securityContext", true},
		{"a container field that no rule lists", func(_, c map[string]any) { c["futureContainerField"] = "x" }, "futureContainerField", true},
		{"no readiness probe", func(_, c map[string]any) { delete(c, "readinessProbe") }, "readinessProbe is missing", true},
		{"no liveness probe", func(_, c map[string]any) { delete(c, "livenessProbe") }, "livenessProbe is missing", true},
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		base := objects(res)
		if got := EffectViolations(append(copyObjects(base), podsOf(t, copyObjects(base))...), Effect(p)); len(got) != 0 {
			t.Fatalf("openshift %v: the chart and its pods are refused: %v", openshift, got)
		}
		for _, m := range mutations {
			if openshift && !m.openshift {
				continue
			}
			for _, kind := range []string{"Deployment", "StatefulSet"} {
				objs := copyObjects(base)
				spec, write := podOf(t, objs, kind)
				m.apply(spec, firstContainer(spec))
				write(spec)
				if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, kind+"/") || !strings.Contains(got, m.want) {
					t.Errorf("openshift %v, %s, %s: not refused: %s", openshift, kind, m.name, got)
				}
			}
			for i := range 2 {
				pods := podsOf(t, copyObjects(base))
				spec := pods[i].Object["spec"].(map[string]any)
				m.apply(spec, firstContainer(spec))
				all := append(copyObjects(base), pods...)
				if got := strings.Join(EffectViolations(all, Effect(p)), "\n"); !strings.Contains(got, "Pod/") || !strings.Contains(got, m.want) {
					t.Errorf("openshift %v, pod %d, %s: the live pod is not refused: %s", openshift, i, m.name, got)
				}
			}
		}
	}
}

// TestGristLivePodsMayHoldWhatTheClusterSets: what the admission and OpenShift set on a Pod is accepted on a live Pod (the priority 0 and its preemption policy, the dockercfg pull Secret of the service
// account on OpenShift), never on a template, and the dockercfg Secret is refused on Kubernetes.
func TestGristLivePodsMayHoldWhatTheClusterSets(t *testing.T) {
	cluster := func(spec map[string]any, openshift bool) {
		spec["priority"] = int64(0)
		spec["preemptionPolicy"] = "PreemptLowerPriority"
		spec["serviceAccount"] = "grist"
		if openshift {
			spec["imagePullSecrets"] = []any{map[string]any{"name": "grist-dockercfg-x7k2q"}}
		}
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		base := objects(renderGrist(t, p, nil))
		pods := podsOf(t, copyObjects(base))
		for _, pod := range pods {
			cluster(pod.Object["spec"].(map[string]any), openshift)
		}
		if got := EffectViolations(append(copyObjects(base), pods...), Effect(p)); len(got) != 0 {
			t.Errorf("openshift %v: a live Pod with what the cluster sets is refused: %v", openshift, got)
		}
		objs := copyObjects(base)
		spec, write := podOf(t, objs, "Deployment")
		cluster(spec, openshift)
		write(spec)
		if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, "priority") {
			t.Errorf("openshift %v: a template with what the cluster sets on a Pod is not refused: %s", openshift, got)
		}
	}
	p := testParams(false)
	base := objects(renderGrist(t, p, nil))
	pods := podsOf(t, copyObjects(base))
	pods[0].Object["spec"].(map[string]any)["imagePullSecrets"] = []any{map[string]any{"name": "grist-dockercfg-x7k2q"}}
	if got := strings.Join(EffectViolations(append(copyObjects(base), pods...), Effect(p)), "\n"); !strings.Contains(got, "imagePullSecrets") {
		t.Errorf("a pull Secret on Kubernetes is not refused: %s", got)
	}
}

// TestGristPersistIsExactlyWhatTheChartRenders (review Q7): the empty directory of the home servers has no medium and no size, and the claim of a doc worker is not read-only.
func TestGristPersistIsExactlyWhatTheChartRenders(t *testing.T) {
	p := testParams(false)
	base := objects(renderGrist(t, p, nil))
	objs := copyObjects(base)
	spec, write := podOf(t, objs, "Deployment")
	for _, v := range spec["volumes"].([]any) {
		if vm := v.(map[string]any); vm["name"] == "persist" {
			vm["emptyDir"] = map[string]any{"medium": "Memory"}
		}
	}
	write(spec)
	if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, "volume persist") {
		t.Errorf("a persist directory in memory is not refused: %s", got)
	}
	pods := podsOf(t, copyObjects(base))
	for _, v := range pods[1].Object["spec"].(map[string]any)["volumes"].([]any) {
		if vm := v.(map[string]any); vm["name"] == "persist" {
			vm["persistentVolumeClaim"].(map[string]any)["readOnly"] = true
		}
	}
	if got := strings.Join(EffectViolations(append(copyObjects(base), pods...), Effect(p)), "\n"); !strings.Contains(got, "volume persist") {
		t.Errorf("a read-only claim is not refused: %s", got)
	}
}

// TestGristRolloutFieldsAreTheRender (reviews P1, Q10 and the answer (c) of lsn-security to the design note): the fork renders every field that holds a rollout, and each one is compared with the render. A
// workload whose rollout would stay open, or keep an old revision, is refused; a key of the workload spec that no rule lists is refused too.
func TestGristRolloutFieldsAreTheRender(t *testing.T) {
	type mutation struct {
		kind, name string
		apply      func(spec map[string]any)
		want       string
	}
	mutations := []mutation{
		{"Deployment", "paused", func(s map[string]any) { s["paused"] = true }, "paused"},
		{"Deployment", "a minimum ready time", func(s map[string]any) { s["minReadySeconds"] = int64(3600) }, "minReadySeconds"},
		{"Deployment", "a long progress deadline", func(s map[string]any) { s["progressDeadlineSeconds"] = int64(2147483647) }, "progressDeadlineSeconds"},
		{"Deployment", "Recreate", func(s map[string]any) { s["strategy"] = map[string]any{"type": "Recreate"} }, "strategy"},
		{"Deployment", "no unavailability", func(s map[string]any) {
			s["strategy"] = map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxSurge": "25%", "maxUnavailable": int64(0)}}
		}, "strategy"},
		{"Deployment", "no revision history", func(s map[string]any) { s["revisionHistoryLimit"] = int64(0) }, "revisionHistoryLimit"},
		{"Deployment", "a spec key that no rule lists", func(s map[string]any) { s["futureWorkloadField"] = "x" }, "futureWorkloadField"},
		{"StatefulSet", "OnDelete", func(s map[string]any) { s["updateStrategy"] = map[string]any{"type": "OnDelete"} }, "updateStrategy"},
		{"StatefulSet", "a partition", func(s map[string]any) {
			s["updateStrategy"] = map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"partition": int64(1)}}
		}, "updateStrategy"},
		{"StatefulSet", "a maximum unavailability", func(s map[string]any) {
			s["updateStrategy"] = map[string]any{"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxUnavailable": "100%"}}
		}, "updateStrategy"},
		{"StatefulSet", "a minimum ready time", func(s map[string]any) { s["minReadySeconds"] = int64(60) }, "minReadySeconds"},
		{"StatefulSet", "ordered start", func(s map[string]any) { s["podManagementPolicy"] = "OrderedReady" }, "podManagementPolicy"},
		{"StatefulSet", "claims kept when the set is deleted (residual 19)", func(s map[string]any) {
			s["persistentVolumeClaimRetentionPolicy"] = map[string]any{"whenDeleted": "Retain", "whenScaled": "Retain"}
		}, "persistentVolumeClaimRetentionPolicy"},
		{"StatefulSet", "no retention policy at all (an API server that drops it: review A-3)", func(s map[string]any) {
			delete(s, "persistentVolumeClaimRetentionPolicy")
		}, "persistentVolumeClaimRetentionPolicy"},
		{"StatefulSet", "claims deleted over a scale down", func(s map[string]any) {
			s["persistentVolumeClaimRetentionPolicy"] = map[string]any{"whenDeleted": "Delete", "whenScaled": "Delete"}
		}, "persistentVolumeClaimRetentionPolicy"},
		{"StatefulSet", "another headless Service", func(s map[string]any) { s["serviceName"] = "other" }, "serviceName"},
		{"StatefulSet", "ordinals that start elsewhere", func(s map[string]any) { s["ordinals"] = map[string]any{"start": int64(5)} }, "ordinals"},
		{"StatefulSet", "a progress deadline, which a StatefulSet has not", func(s map[string]any) { s["progressDeadlineSeconds"] = int64(600) }, "progressDeadlineSeconds"},
	}
	p := testParams(false)
	base := objects(renderGrist(t, p, nil))
	// The fields as the API server holds them when the render set none: absent, or the default value. Both pass.
	for _, u := range copyObjects(base) {
		if u.GetKind() != "Deployment" && u.GetKind() != "StatefulSet" {
			continue
		}
		unstructured.RemoveNestedField(u.Object, "spec", "minReadySeconds")
		unstructured.RemoveNestedField(u.Object, "spec", "paused")
		for _, v := range rolloutViolations("x", u) {
			t.Errorf("%s: a field at its default is refused: %s", u.GetKind(), v)
		}
	}
	for _, m := range mutations {
		objs := copyObjects(base)
		for _, u := range objs {
			if u.GetKind() != m.kind {
				continue
			}
			spec := u.Object["spec"].(map[string]any)
			m.apply(spec)
		}
		if got := strings.Join(EffectViolations(objs, Effect(p)), "\n"); !strings.Contains(got, m.kind+"/") || !strings.Contains(got, m.want) {
			t.Errorf("%s, %s: not refused: %s", m.kind, m.name, got)
		}
	}
}
