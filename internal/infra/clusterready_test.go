/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestClusterReadyMeasuresTheGeneration checks S3 of the G1 audit of lsn-security: a Ready condition of CloudNativePG that names an
// older generation than the Cluster is the one of the spec before; one that names none is taken as it is.
func TestClusterReadyMeasuresTheGeneration(t *testing.T) {
	cluster := func(generation int64, ready map[string]any) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{}}
		u.SetName("pg")
		u.SetGeneration(generation)
		_ = unstructured.SetNestedSlice(u.Object, []any{ready}, "status", "conditions")
		return u
	}
	for name, tc := range map[string]struct {
		u    *unstructured.Unstructured
		want bool
	}{
		"ready of the generation before": {cluster(3, map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)}), false},
		"ready of this generation":       {cluster(3, map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)}), true},
		"ready as a float, behind":       {cluster(3, map[string]any{"type": "Ready", "status": "True", "observedGeneration": float64(2)}), false},
		"ready with no generation":       {cluster(3, map[string]any{"type": "Ready", "status": "True"}), true},
		"not ready":                      {cluster(3, map[string]any{"type": "Ready", "status": "False", "observedGeneration": int64(3)}), false},
	} {
		got, why := ClusterReady(tc.u, nil)
		if got != tc.want {
			t.Errorf("%s: %v (%s), want %v", name, got, why, tc.want)
		}
	}
}
