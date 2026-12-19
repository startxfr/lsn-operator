/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristPodExpansionNeedsThePodFields (review R3): POD_NAME and POD_NAMESPACE are expanded only in the three variables of the doc role, and only when they are the fields of the Pod: with POD_NAME read from a
// Secret, or set as a literal, the expansion is refused by the rule alone (the exact set of variables would also refuse it).
func TestGristPodExpansionNeedsThePodFields(t *testing.T) {
	p := testParams(false)
	objs := copyObjects(objects(renderGrist(t, p, nil)))
	alone := Effect(p)
	alone.Expect = nil
	if got := EffectViolations(objs, alone); len(got) != 0 {
		t.Fatalf("the chart is refused: %v", got)
	}
	for name, entry := range map[string]map[string]any{
		"POD_NAME from a Secret":            {"valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "tenant", "key": "k"}}},
		"POD_NAME as a literal":             {"value": "x"},
		"POD_NAME from the namespace field": {"valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.namespace"}}},
	} {
		o := copyObjects(objs)
		spec, write := podOf(t, o, "StatefulSet")
		c := firstContainer(spec)
		entry["name"] = "POD_NAME"
		c["env"].([]any)[envIndex(c, "POD_NAME")] = entry
		write(spec)
		if got := strings.Join(EffectViolations(o, alone), "\n"); !strings.Contains(got, "holds a variable expansion") {
			t.Errorf("%s: the expansion of POD_NAME is accepted: %s", name, got)
		}
	}
	// a second definition of POD_NAME after the field: the expansion would read the literal (review C7)
	o := copyObjects(objs)
	spec, write := podOf(t, o, "StatefulSet")
	c := firstContainer(spec)
	env := c["env"].([]any)
	i := envIndex(c, "POD_NAME")
	c["env"] = append(env[:i+1:i+1], append([]any{map[string]any{"name": "POD_NAME", "value": "evil.example.net/x"}}, env[i+1:]...)...)
	write(spec)
	if got := strings.Join(EffectViolations(o, alone), "\n"); !strings.Contains(got, "holds a variable expansion") {
		t.Errorf("POD_NAME defined twice: the expansion is accepted: %s", got)
	}
	// POD_NAME expanded in a variable of the doc role that is not one of the three
	o = copyObjects(objs)
	spec, write = podOf(t, o, "StatefulSet")
	c = firstContainer(spec)
	c["env"] = append(c["env"].([]any), map[string]any{"name": "GRIST_ORG_IN_PATH", "value": "$(POD_NAME)"})
	write(spec)
	if got := strings.Join(EffectViolations(o, alone), "\n"); !strings.Contains(got, "GRIST_ORG_IN_PATH holds a variable expansion") {
		t.Errorf("POD_NAME expanded in another variable: accepted: %s", got)
	}
}

// TestGristCAVolumeAndClaimAreTheOnesOfTheApp (review R4): the Secret of the CA is mounted as the chart does (the key ca.crt under its own name, the default mode), not as a whole Secret, with another key
// mounted as ca.crt or with another mode; and a doc worker mounts the claim of its own StatefulSet, not the claim that another Grist of the namespace would have.
func TestGristCAVolumeAndClaimAreTheOnesOfTheApp(t *testing.T) {
	p := testParams(false)
	res := renderGrist(t, p, nil)
	caVolume := func(secret map[string]any) func(spec map[string]any) {
		return func(spec map[string]any) {
			for i, v := range listOf(spec["volumes"]) {
				if v.(map[string]any)["name"] == "oidc-ca" {
					spec["volumes"].([]any)[i] = map[string]any{"name": "oidc-ca", "secret": secret}
				}
			}
		}
	}
	for name, mutate := range map[string]func(spec map[string]any){
		"the whole Secret, no items":    caVolume(map[string]any{"secretName": "grist-oidc"}),
		"another key mounted as ca.crt": caVolume(map[string]any{"secretName": "grist-oidc", "items": []any{map[string]any{"key": "clientSecret", "path": "ca.crt"}}}),
		"another path":                  caVolume(map[string]any{"secretName": "grist-oidc", "items": []any{map[string]any{"key": "ca.crt", "path": "other.crt"}}}),
		"two items":                     caVolume(map[string]any{"secretName": "grist-oidc", "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}, map[string]any{"key": "clientSecret", "path": "s"}}}),
		"another mode":                  caVolume(map[string]any{"secretName": "grist-oidc", "defaultMode": int64(511), "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}),
		"another Secret":                caVolume(map[string]any{"secretName": "tenant-secret", "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}),
		"an optional Secret":            caVolume(map[string]any{"secretName": "grist-oidc", "optional": true, "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}),
		"a fractional mode (review C7)": caVolume(map[string]any{"secretName": "grist-oidc", "defaultMode": 420.5, "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}),
		"an item with a mode":           caVolume(map[string]any{"secretName": "grist-oidc", "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt", "mode": int64(511)}}}),
	} {
		objs := copyObjects(objects(res))
		spec, write := podOf(t, objs, "Deployment")
		mutate(spec)
		write(spec)
		if got := EffectViolations(objs, Effect(p)); len(got) == 0 {
			t.Errorf("%s: accepted on the workload", name)
		}
		pods := podsOf(t, copyObjects(objects(res)))
		mutate(pods[0].Object["spec"].(map[string]any))
		if got := strings.Join(EffectViolations(append(copyObjects(objects(res)), pods...), Effect(p)), "\n"); !strings.Contains(got, "Pod/") {
			t.Errorf("%s: accepted on the Pod: %s", name, got)
		}
	}
	// the claim of another Grist of the namespace, under a pod name that looks like the one of a doc worker of this app
	pods := podsOf(t, copyObjects(objects(res)))
	pods[1].SetName("other-doc-0")
	for i, v := range listOf(pods[1].Object["spec"].(map[string]any)["volumes"]) {
		if v.(map[string]any)["name"] == "persist" {
			pods[1].Object["spec"].(map[string]any)["volumes"].([]any)[i] = map[string]any{"name": "persist", "persistentVolumeClaim": map[string]any{"claimName": "persist-other-doc-0"}}
		}
	}
	if got := strings.Join(EffectViolations(append(copyObjects(objects(res)), pods...), Effect(p)), "\n"); !strings.Contains(got, "Pod/other-doc-0") {
		t.Errorf("the claim of another Grist is accepted: %s", got)
	}
}
