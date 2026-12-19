/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/apps/connection"
)

// TestGristPodsOfAPreviousRevisionAreCheckedForWhatNoRenderMakes (review S-D of lsn-security): during a rollout the old Pods differ from the new render (the image, the variables), which is no finding and must not
// refuse the app. What no render ever makes is still refused on them: an injected or extra container, a privileged one, a capability, a host namespace, a host path.
func TestGristPodsOfAPreviousRevisionAreCheckedForWhatNoRenderMakes(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		previous := func(mutate func(spec map[string]any)) []string {
			pods := podsOf(t, copyObjects(objects(res)))
			for i, pod := range pods {
				pod.SetAnnotations(map[string]string{connection.AnnotationPreviousRevision: "true"})
				spec := pod.Object["spec"].(map[string]any)
				if i == 0 {
					mutate(spec)
				}
			}
			return EffectViolations(append(copyObjects(objects(res)), pods...), Effect(p))
		}
		// an older render: another image, other variables, another mount
		if got := previous(func(spec map[string]any) {
			c := firstContainer(spec)
			c["image"] = "registry.example.com/team/grist-oss@sha256:" + strings.Repeat("9", 64)
			c["env"] = append(c["env"].([]any), map[string]any{"name": "GRIST_OLD_SETTING", "value": "x"})
			c["volumeMounts"] = []any{}
		}); len(got) != 0 {
			t.Errorf("openshift %v: a pod of an older render is refused: %v", openshift, got)
		}
		for name, mutate := range map[string]func(spec map[string]any){
			"an injected container": func(s map[string]any) {
				s["containers"] = append(s["containers"].([]any), map[string]any{"name": "istio-proxy", "image": "registry.example.com/mesh/proxy@sha256:" + strings.Repeat("a", 64)})
			},
			"an init container": func(s map[string]any) {
				s["initContainers"] = []any{map[string]any{"name": "init", "image": "registry.example.com/mesh/init@sha256:" + strings.Repeat("a", 64)}}
			},
			"a privileged container": func(s map[string]any) { firstContainer(s)["securityContext"] = map[string]any{"privileged": true} },
			"an added capability": func(s map[string]any) {
				firstContainer(s)["securityContext"] = map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}}
			},
			"host network":            func(s map[string]any) { s["hostNetwork"] = true },
			"a token":                 func(s map[string]any) { s["automountServiceAccountToken"] = true },
			"another service account": func(s map[string]any) { s["serviceAccountName"] = "default" },
			"a host port":             func(s map[string]any) { firstContainer(s)["ports"].([]any)[0].(map[string]any)["hostPort"] = int64(80) },
			"a host path": func(s map[string]any) {
				s["volumes"] = append(listOf(s["volumes"]), map[string]any{"name": "h", "hostPath": map[string]any{"path": "/"}})
			},
			"a container with another name": func(s map[string]any) { firstContainer(s)["name"] = "other" },
		} {
			if got := previous(mutate); len(got) == 0 {
				t.Errorf("openshift %v, %s: a pod of a previous revision with it is accepted", openshift, name)
			}
		}
		// the same Pod, not marked: the image of an older render is refused (the marker is what makes the difference)
		pods := podsOf(t, copyObjects(objects(res)))
		firstContainer(pods[0].Object["spec"].(map[string]any))["image"] = "registry.example.com/team/grist-oss@sha256:" + strings.Repeat("9", 64)
		if got := EffectViolations(append(copyObjects(objects(res)), pods...), Effect(p)); len(got) == 0 {
			t.Errorf("openshift %v: an image that is not the planned one is accepted on a pod of the current revision", openshift)
		}
	}
}
