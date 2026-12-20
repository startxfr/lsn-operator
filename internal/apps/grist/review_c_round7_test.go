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

// liveVerdict runs the live check on the render and on its Pods after edit.
func liveVerdict(t *testing.T, user map[string]any, edit func(base, pods []*unstructured.Unstructured)) []string {
	t.Helper()
	p := testParams(false)
	base := objects(renderGrist(t, p, user))
	eff := liveEffect(p, base)
	pods := podsOf(t, copyObjects(base))
	live := copyObjects(base)
	edit(live, pods)
	return EffectViolationsLive(append(live, pods...), eff, factsFor(pods))
}

// TestGristALimitOnlyResourceIsComparedAsThePodHoldsIt (review C-1 of lsn-security on 399d8b1): a user value with limits only is allowed; on a Pod the API server copies each limit into the request, so
// the Pod passes; a request that a LimitRange of the namespace adds (one that the limits do not give) is refused, and so is a request that differs from the limit.
func TestGristALimitOnlyResourceIsComparedAsThePodHoldsIt(t *testing.T) {
	user := map[string]any{"home": map[string]any{"resources": map[string]any{"limits": map[string]any{"cpu": "1", "memory": "1Gi"}}}}
	setRequests := func(requests map[string]any) func(_, pods []*unstructured.Unstructured) {
		return func(_, pods []*unstructured.Unstructured) {
			for _, pod := range pods {
				if pod.GetName() != "grist-home-0" {
					continue
				}
				res := firstContainer(pod.Object["spec"].(map[string]any))["resources"].(map[string]any)
				res["requests"] = requests
			}
		}
	}
	if got := liveVerdict(t, user, setRequests(map[string]any{"cpu": "1", "memory": "1Gi"})); len(got) != 0 {
		t.Errorf("the requests that the API server copies from the limits are refused: %v", got)
	}
	if got := liveVerdict(t, user, setRequests(map[string]any{"cpu": "1", "memory": "1Gi", "ephemeral-storage": "1Gi"})); len(got) == 0 {
		t.Error("a request that a LimitRange adds is accepted")
	}
	if got := liveVerdict(t, user, setRequests(map[string]any{"cpu": "500m", "memory": "1Gi"})); len(got) == 0 {
		t.Error("a request other than the limit is accepted")
	}
	// The template of a workload is not defaulted: the same requests there are not the render.
	got := liveVerdict(t, user, func(base, _ []*unstructured.Unstructured) {
		for _, u := range base {
			if u.GetKind() == "Deployment" {
				spec, _, _ := unstructured.NestedMap(u.Object, "spec", "template", "spec")
				firstContainer(spec)["resources"].(map[string]any)["requests"] = map[string]any{"cpu": "1", "memory": "1Gi"}
				_ = unstructured.SetNestedMap(u.Object, spec, "spec", "template", "spec")
			}
		}
	})
	if len(got) == 0 {
		t.Error("requests added to the template of the Deployment are accepted")
	}
}

// TestGristFalseIsAcceptedOnlyForListedKeys (review C-2): a key that no rule lists is refused when it holds false too, on the pod and on the container.
func TestGristFalseIsAcceptedOnlyForListedKeys(t *testing.T) {
	for _, where := range []string{"pod", "container"} {
		got := liveVerdict(t, nil, func(_, pods []*unstructured.Unstructured) {
			spec := pods[0].Object["spec"].(map[string]any)
			if where == "pod" {
				spec["someFutureSwitch"] = false
			} else {
				firstContainer(spec)["someFutureSwitch"] = false
			}
		})
		if !strings.Contains(strings.Join(got, "\n"), "someFutureSwitch is set") {
			t.Errorf("%s: an unlisted key holding false is accepted: %v", where, got)
		}
	}
}

// TestGristTheValuesThatTheCheckComparedOnlyByKeyAreCompared (review C-3): the value of the connections hash, the metadata of a pod template, and the index label of a Pod of the StatefulSet.
func TestGristTheValuesThatTheCheckComparedOnlyByKeyAreCompared(t *testing.T) {
	cases := map[string]func(base, pods []*unstructured.Unstructured){
		"another connections hash on a Pod": func(_, pods []*unstructured.Unstructured) {
			ann := pods[0].GetAnnotations()
			ann["lasuite.startx.fr/connections-hash"] = "feedbeef"
			pods[0].SetAnnotations(ann)
		},
		"no connections hash on a Pod": func(_, pods []*unstructured.Unstructured) { pods[0].SetAnnotations(nil) },
		"a finalizer in the pod template of the Deployment": func(base, _ []*unstructured.Unstructured) {
			for _, u := range base {
				if u.GetKind() == "Deployment" {
					_ = unstructured.SetNestedStringSlice(u.Object, []string{"example.com/hold"}, "spec", "template", "metadata", "finalizers")
				}
			}
		},
		"an owner reference in the pod template of the StatefulSet": func(base, _ []*unstructured.Unstructured) {
			for _, u := range base {
				if u.GetKind() == "StatefulSet" {
					_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "x", "uid": "u"}}, "spec", "template", "metadata",
						"ownerReferences")
				}
			}
		},
		"a pod index that is not the ordinal": func(_, pods []*unstructured.Unstructured) {
			for _, pod := range pods {
				if pod.GetName() == "grist-doc-0" {
					labels := pod.GetLabels()
					labels["apps.kubernetes.io/pod-index"] = "7"
					pod.SetLabels(labels)
				}
			}
		},
	}
	for name, edit := range cases {
		if got := liveVerdict(t, nil, edit); len(got) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	if got := liveVerdict(t, nil, func(_, pods []*unstructured.Unstructured) {
		for _, pod := range pods {
			if pod.GetName() == "grist-doc-0" {
				labels := pod.GetLabels()
				labels["apps.kubernetes.io/pod-index"] = "0"
				pod.SetLabels(labels)
			}
		}
	}); len(got) != 0 {
		t.Errorf("the index label of the StatefulSet controller is refused: %v", got)
	}
}
