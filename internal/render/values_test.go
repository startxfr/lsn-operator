/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

func TestMergeValues(t *testing.T) {
	rel := map[string]any{
		"image":   map[string]any{"repository": "lasuite/impress-backend", "tag": "v6.1.1"},
		"backend": map[string]any{"replicas": 3, "args": []any{"a"}},
	}
	user := map[string]any{
		"image":   map[string]any{"tag": "v6.1.2"},
		"backend": map[string]any{"replicas": 2, "args": []any{"b", "c"}},
		"ingress": map[string]any{"host": "wrong.example.com", "className": "nginx"},
		"oidc":    "custom",
	}
	operator := map[string]any{
		"ingress": map[string]any{"host": "docs.example.com", "enabled": true},
		"oidc":    map[string]any{"preset": "keycloak"},
	}
	merged, conflicts := MergeValues(rel, user, operator)

	want := map[string]any{
		"image":   map[string]any{"repository": "lasuite/impress-backend", "tag": "v6.1.2"},
		"backend": map[string]any{"replicas": 2, "args": []any{"b", "c"}},
		"ingress": map[string]any{"host": "docs.example.com", "enabled": true, "className": "nginx"},
		"oidc":    map[string]any{"preset": "keycloak"},
	}
	if !reflect.DeepEqual(merged, want) {
		t.Errorf("merged = %v\nwant %v", merged, want)
	}
	if wantConflicts := []string{"ingress.host", "oidc"}; !reflect.DeepEqual(conflicts, wantConflicts) {
		t.Errorf("conflicts = %v, want %v", conflicts, wantConflicts)
	}
	// The inputs are not modified.
	if rel["image"].(map[string]any)["tag"] != "v6.1.1" || len(user) != 4 {
		t.Error("MergeValues modified its inputs")
	}
}

func TestMergeValuesAtomicPaths(t *testing.T) {
	merged, conflicts := MergeValues(
		map[string]any{"backend": map[string]any{"nodeSelector": map[string]any{"default": "x"}}},
		map[string]any{"backend": map[string]any{"nodeSelector": map[string]any{"zone": "a"}, "replicas": 2}},
		map[string]any{"backend": map[string]any{"nodeSelector": map[string]any{"role": "lasuite"}}},
		"backend.nodeSelector")
	if !reflect.DeepEqual(conflicts, []string{"backend.nodeSelector.zone"}) {
		t.Errorf("conflicts = %v", conflicts)
	}
	want := map[string]any{"backend": map[string]any{"nodeSelector": map[string]any{"role": "lasuite"}, "replicas": 2}}
	if !reflect.DeepEqual(merged, want) {
		t.Errorf("merged = %v, want %v", merged, want)
	}
}

func TestPlacementValues(t *testing.T) {
	components := map[string]release.Component{
		"backend": {Path: "backend"},
		"jwtKeys": {Path: "jwtKeys.job"},
		"yhub":    {Path: "yhub"},
	}
	got, atomic, err := PlacementValues(components, map[string]lasuitev1alpha1.Placement{
		"backend": {
			NodeSelector: map[string]string{"node-role.kubernetes.io/lasuite": ""},
			Tolerations: []corev1.Toleration{{Key: "lasuite", Operator: corev1.TolerationOpEqual,
				Value: "prod", Effect: corev1.TaintEffectNoSchedule}},
		},
		"jwtKeys": {NodeSelector: map[string]string{"zone": "a"}},
		"yhub":    {PriorityClassName: "high"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"backend": map[string]any{
			"nodeSelector": map[string]any{"node-role.kubernetes.io/lasuite": ""},
			"tolerations": []any{map[string]any{"key": "lasuite", "operator": "Equal",
				"value": "prod", "effect": "NoSchedule"}},
		},
		"jwtKeys": map[string]any{"job": map[string]any{"nodeSelector": map[string]any{"zone": "a"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("PlacementValues() = %v\nwant %v", got, want)
	}
	if wantAtomic := []string{"backend.nodeSelector", "backend.tolerations", "jwtKeys.job.nodeSelector"}; !reflect.DeepEqual(atomic, wantAtomic) {
		t.Errorf("atomic = %v, want %v", atomic, wantAtomic)
	}

	if _, _, err := PlacementValues(components, map[string]lasuitev1alpha1.Placement{"worker": {}}); err == nil {
		t.Error("a placement for an undeclared component must be refused")
	}
}

// TestMergeValuesEmptyAndSiblingKeys checks what counts as a conflict with a value that the
// operator owns: only the same path, a path under it or above one of its leaves. An empty
// map of the user sets nothing (a `worker: {}` left by an edit), and a sibling key of an owned
// key, such as worker.replicaCount next to worker.podAnnotations, is the user's.
func TestMergeValuesEmptyAndSiblingKeys(t *testing.T) {
	operator := map[string]any{
		"worker": map[string]any{"podAnnotations": map[string]any{"lasuite.startx.fr/connections-hash": "abc"}},
		"app":    map[string]any{},
	}
	for _, tc := range []struct {
		name          string
		user          map[string]any
		wantConflicts []string
		wantReplicas  any
	}{
		{"an empty object", map[string]any{"worker": map[string]any{}}, nil, nil},
		{"empty objects at several levels", map[string]any{"worker": map[string]any{"podAnnotations": map[string]any{}},
			"app": map[string]any{}}, nil, nil},
		{"a sibling key of an owned key", map[string]any{"worker": map[string]any{"replicaCount": 0}}, nil, 0},
		{"a sibling key next to an empty object", map[string]any{"worker": map[string]any{"replicaCount": 0,
			"podAnnotations": map[string]any{}}}, nil, 0},
		{"the same path as an owned leaf", map[string]any{"worker": map[string]any{"podAnnotations": map[string]any{
			"lasuite.startx.fr/connections-hash": "mine"}}}, []string{"worker.podAnnotations.lasuite.startx.fr/connections-hash"}, nil},
		{"a scalar where the operator has a map", map[string]any{"worker": "off"}, []string{"worker"}, nil},
		{"a key under an owned empty object is the user's", map[string]any{"app": map[string]any{"replicaCount": 1}}, nil, nil},
	} {
		merged, conflicts := MergeValues(nil, tc.user, operator)
		if !reflect.DeepEqual(conflicts, tc.wantConflicts) {
			t.Errorf("%s: conflicts = %v, want %v", tc.name, conflicts, tc.wantConflicts)
		}
		worker := merged["worker"].(map[string]any)
		if worker["podAnnotations"].(map[string]any)["lasuite.startx.fr/connections-hash"] != "abc" {
			t.Errorf("%s: the value of the operator was lost: %v", tc.name, worker)
		}
		if worker["replicaCount"] != tc.wantReplicas {
			t.Errorf("%s: worker.replicaCount = %v, want %v", tc.name, worker["replicaCount"], tc.wantReplicas)
		}
	}
}
