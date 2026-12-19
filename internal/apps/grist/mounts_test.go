/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristVolumeMountsAreComparedAsAWhole (reviews P2 and P3 of lsn-security): a mount is name, mountPath and readOnly, nothing else, each expected mount is there once and no other. The kubelet expands
// $(VARIABLE) in four fields of a pod: the command, the args, the value of an env entry (tested in TestGristNoLiteralHoldsAVariableExpansion) and subPathExpr of a mount (here). A second mount of persist
// at another path, before or after the right one, survived a server-side apply by its own mountPath: the walk refuses a name twice. The mutations are tried on the workloads and on the Pods, on both platforms.
func TestGristVolumeMountsAreComparedAsAWhole(t *testing.T) {
	mount := func(extra map[string]any) map[string]any {
		m := map[string]any{"name": "persist", "mountPath": "/grist"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	mutations := map[string]func(c map[string]any){
		"persist mounted again after the right one":  func(c map[string]any) { c["volumeMounts"] = append(c["volumeMounts"].([]any), mount(nil)) },
		"persist mounted again before the right one": func(c map[string]any) { c["volumeMounts"] = append([]any{mount(nil)}, c["volumeMounts"].([]any)...) },
		"a subPathExpr with an expansion": func(c map[string]any) {
			c["volumeMounts"].([]any)[0].(map[string]any)["subPathExpr"] = "$(GRIST_BOOT_KEY)"
		},
		"a subPathExpr with no expansion": func(c map[string]any) { c["volumeMounts"].([]any)[0].(map[string]any)["subPathExpr"] = "x" },
		"a subPath":                       func(c map[string]any) { c["volumeMounts"].([]any)[0].(map[string]any)["subPath"] = "x" },
		"a mount propagation": func(c map[string]any) {
			c["volumeMounts"].([]any)[0].(map[string]any)["mountPropagation"] = "Bidirectional"
		},
		"a recursive read only":     func(c map[string]any) { c["volumeMounts"].([]any)[0].(map[string]any)["recursiveReadOnly"] = "Enabled" },
		"the persist mount removed": func(c map[string]any) { c["volumeMounts"] = []any{} },
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		for name, mutate := range mutations {
			for _, kind := range []string{"Deployment", "StatefulSet"} {
				objs := copyObjects(objects(res))
				spec, write := podOf(t, objs, kind)
				mutate(firstContainer(spec))
				write(spec)
				if got := EffectViolations(objs, Effect(p)); len(got) == 0 {
					t.Errorf("openshift %v, %s, %s: accepted", openshift, kind, name)
				}
			}
			for i := range 2 {
				pods := podsOf(t, copyObjects(objects(res)))
				mutate(firstContainer(pods[i].Object["spec"].(map[string]any)))
				all := append(copyObjects(objects(res)), pods...)
				if got := strings.Join(EffectViolations(all, Effect(p)), "\n"); !strings.Contains(got, "Pod/") {
					t.Errorf("openshift %v, pod %d, %s: the live pod is accepted: %s", openshift, i, name, got)
				}
			}
		}
		// the rule of subPathExpr alone, apart from the whole comparison
		objs := copyObjects(objects(res))
		spec, write := podOf(t, objs, "Deployment")
		firstContainer(spec)["volumeMounts"].([]any)[0].(map[string]any)["subPathExpr"] = "$(GRIST_BOOT_KEY)"
		write(spec)
		alone := Effect(p)
		alone.Expect = nil
		if got := strings.Join(EffectViolations(objs, alone), "\n"); !strings.Contains(got, "subPathExpr") {
			t.Errorf("openshift %v: an expansion in subPathExpr is not refused by the rule of expansions: %s", openshift, got)
		}
	}
}
