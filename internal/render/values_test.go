/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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
			"lasuite.startx.fr/connections-hash": "mine"}}}, []string{`worker.podAnnotations["lasuite.startx.fr/connections-hash"]`}, nil},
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

func TestDropNotAllowed(t *testing.T) {
	allowed := []string{"backend.replicas", "resources", "clamav.extraConf.AlertEncrypted", "clamav.extraConf.AlertEncryptedArchive"}
	user := map[string]any{
		"backend": map[string]any{"replicas": 2, "securityContext": map[string]any{"runAsUser": 0}},
		// Under an allowed path, whatever the depth.
		"resources": map[string]any{"limits": map[string]any{"memory": "1Gi"}},
		"clamav": map[string]any{"extraConf": map[string]any{
			"AlertEncrypted": "yes", "AlertEncryptedArchive": "yes", "ScanArchive": "no", "MaxFileSize": "4G"}},
		// A name that only starts like an allowed one is another key.
		"backendX": map[string]any{"replicas": 1},
		// A key above an allowed path: the user names the keys, not a subtree.
		"images": "x",
		// An empty map sets nothing.
		"worker": map[string]any{},
	}
	dropped := DropNotAllowed(user, allowed, nil)
	want := []string{"backend.securityContext.runAsUser", "backendX.replicas", "clamav.extraConf.MaxFileSize",
		"clamav.extraConf.ScanArchive", "images", "worker"}
	if !reflect.DeepEqual(dropped, want) {
		t.Errorf("dropped %v, want %v", dropped, want)
	}
	wantKept := []string{"backend.replicas", "clamav.extraConf.AlertEncrypted", "clamav.extraConf.AlertEncryptedArchive",
		"resources.limits.memory"}
	if got := UserValuePaths(user); !reflect.DeepEqual(got, wantKept) {
		t.Errorf("kept %v, want %v", got, wantKept)
	}
	// An allowlist that is empty allows nothing.
	if got := DropNotAllowed(map[string]any{"a": 1}, []string{}, nil); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("empty list dropped %v", got)
	}
	// A path above the key does not allow the key above it.
	if got := DropNotAllowed(map[string]any{"clamav": "x"}, allowed, nil); !reflect.DeepEqual(got, []string{"clamav"}) {
		t.Errorf("a leaf above an allowed path dropped %v", got)
	}
}

// TestDotsInKeys checks that a key that holds a dot, such as an annotation, is one key and not a path (lsn-security B1):
// the value is removed when it is dropped, and a top-level key named like an allowed path is not that path.
func TestDotsInKeys(t *testing.T) {
	user := func() map[string]any {
		return map[string]any{
			"backend": map[string]any{
				"replicas": 2,
				"podAnnotations": map[string]any{
					"haproxy.router.openshift.io/ip_whitelist":          "0.0.0.0/0",
					"nginx.ingress.kubernetes.io/configuration-snippet": "x",
				},
			},
			// A key that reads as the allowed path, at the top level.
			"backend.replicas": 9,
		}
	}
	u := user()
	dropped := DropNotAllowed(u, []string{"backend.replicas"}, nil)
	want := []string{`["backend.replicas"]`, `backend.podAnnotations["haproxy.router.openshift.io/ip_whitelist"]`,
		`backend.podAnnotations["nginx.ingress.kubernetes.io/configuration-snippet"]`}
	if !reflect.DeepEqual(dropped, want) {
		t.Errorf("dropped %v, want %v", dropped, want)
	}
	if got := UserValuePaths(u); !reflect.DeepEqual(got, []string{"backend.replicas"}) {
		t.Errorf("kept %v: a dotted key must be removed, not only reported", got)
	}
	if _, ok := u["backend.replicas"]; ok {
		t.Error("the top-level key named backend.replicas was kept")
	}
	if backend, _ := u["backend"].(map[string]any); backend["podAnnotations"] != nil {
		t.Errorf("annotations kept: %v", backend["podAnnotations"])
	}
	// Through Render, the chart never sees it.
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	res, err := Render(context.Background(), Input{Chart: c, App: release.App{AllowedValues: []string{"backend.replicas"}},
		Name: "demo", Namespace: "ns", UserValues: user()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(res.NotAllowed), "ip_whitelist") ||
		strings.Contains(fmt.Sprint(res.Values), "ip_whitelist") || strings.Contains(fmt.Sprint(res.Values), "configuration-snippet") {
		t.Errorf("NotAllowed %v, values %v", res.NotAllowed, res.Values)
	}
	// The same for the keys that the operator owns: a user annotation under an owned map is a conflict, and removed.
	owned := map[string]any{"podAnnotations": map[string]any{"a.b/hash": "x"}}
	merged, conflicts := MergeValues(nil, map[string]any{"podAnnotations": map[string]any{"a.b/hash": "mine", "c.d/e": "ok"}}, owned)
	if !reflect.DeepEqual(conflicts, []string{`podAnnotations["a.b/hash"]`}) ||
		merged["podAnnotations"].(map[string]any)["a.b/hash"] != "x" || merged["podAnnotations"].(map[string]any)["c.d/e"] != "ok" {
		t.Errorf("conflicts %v, merged %v", conflicts, merged)
	}
	// A key with a dot is not the path of the same letters.
	if got := OverriddenPaths(map[string]any{"a.b": 1}, map[string]any{"a": map[string]any{"b": 2}}); len(got) != 0 {
		t.Errorf("a.b the key is not a then b: %v", got)
	}
	if got := OverriddenPaths(map[string]any{"a": map[string]any{"b": 1}}, map[string]any{"a": map[string]any{"b": 2}}); !reflect.DeepEqual(got, []string{"a.b"}) {
		t.Errorf("overridden %v", got)
	}
}

// TestDropReplicaCounts checks that every replicas and replicaCount key goes, at any depth and in lists, and nothing else.
func TestDropReplicaCounts(t *testing.T) {
	v := map[string]any{
		"backend":      map[string]any{"replicas": 3, "celery": map[string]any{"replicas": 2}, "image": "x"},
		"app":          map[string]any{"replicaCount": 0},
		"workers":      []any{map[string]any{"name": "a", "replicas": 9}},
		"replicasNote": "kept",
	}
	got := DropReplicaCounts(v)
	want := []string{"app.replicaCount", "backend.celery.replicas", "backend.replicas", "workers[0].replicas"}
	if !slices.Equal(got, want) {
		t.Errorf("dropped %v, want %v", got, want)
	}
	if v["replicasNote"] != "kept" || v["backend"].(map[string]any)["image"] != "x" ||
		len(v["workers"].([]any)[0].(map[string]any)) != 1 {
		t.Errorf("left %v", v)
	}
	// app held its replicaCount only: the drop leaves no empty app (A-1 of lsn-security, 5458afff).
	if _, ok := v["app"]; ok {
		t.Errorf("an empty parent is left: %v", v)
	}
	only := map[string]any{"backend": map[string]any{"replicas": 2, "celery": map[string]any{"replicas": 1}}, "empty": map[string]any{}}
	DropReplicaCounts(only)
	if len(only) != 1 || only["empty"] == nil {
		t.Errorf("after the drop: %v, want the map that was empty before only", only)
	}
}

func TestReplacedMaps(t *testing.T) {
	suite := map[string]any{
		"backend":   map[string]any{"replicas": 3, "env": map[string]any{"A": "1"}},
		"pymta":     map[string]any{"tls": map[string]any{"enabled": true, "existingSecret": "s"}},
		"frontend":  map[string]any{"replicas": 2},
		"worker":    map[string]any{"replicas": 1},
		"ingress":   map[string]any{"host": "h"},
		"image":     "x",
		"extraEnv":  []any{"a"},
		"dotted.io": map[string]any{"k": "v"},
	}
	user := map[string]any{
		"backend":   map[string]any{"env": nil},  // a nested map erased
		"pymta":     nil,                         // null
		"frontend":  "off",                       // a scalar
		"worker":    []any{},                     // a list
		"ingress":   map[string]any{"host": "o"}, // a map that sets a leaf: kept
		"image":     nil,                         // over a scalar: not a map of the Suite
		"extraEnv":  nil,                         // over a list: not a map of the Suite
		"other":     nil,                         // nothing under it in the Suite
		"dotted.io": false,
	}
	got := ReplacedMaps(suite, user)
	want := []string{`["dotted.io"]`, "backend.env", "frontend", "pymta", "worker"}
	if !slices.Equal(got, want) {
		t.Errorf("replaced %v, want %v", got, want)
	}
	if got := ReplacedMaps(nil, user); len(got) != 0 {
		t.Errorf("without Suite values: %v", got)
	}
}

// TestTheListsOfAlpha13DropAParentSetToNull checks S2 of reviewer C (2026-12-20): a parent of a listed path set to null, a
// scalar or a list (workers.pools.default: null, which would remove a Deployment) is not a listed path, and the list of the
// release drops it, for every app that has a list in 2027.1.0-alpha.13.
func TestTheListsOfAlpha13DropAParentSetToNull(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "releases", "2027.1.0-alpha.13.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := release.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for name, app := range rel.Apps {
		if !app.Restricts() {
			continue
		}
		for _, p := range app.AllowedValues {
			keys := strings.Split(p, ".")
			for i := 1; i < len(keys); i++ {
				for _, v := range []any{nil, "x", []any{}} {
					user := map[string]any{}
					cur := user
					for _, k := range keys[:i-1] {
						next := map[string]any{}
						cur[k] = next
						cur = next
					}
					cur[keys[i-1]] = v
					if dropped := DropNotAllowed(user, app.AllowedValues, map[string]any{}); len(dropped) == 0 {
						t.Errorf("%s: %s set to %v is not dropped", name, strings.Join(keys[:i], "."), v)
					}
					checked++
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no list in alpha.13")
	}
}

// TestDropEmptyMaps checks F3 of the v0.11.0-rc.1 gate (lsn-main): an empty map over a map of the chart sets nothing, and is
// no value for any list (backend.envVars: {} left by a hand patch stopped a whole Suite); anywhere else it is a value.
func TestDropEmptyMaps(t *testing.T) {
	existing := map[string]any{
		"backend": map[string]any{
			"envVars": map[string]any{"A": "1"},
			"django":  map[string]any{"envVars": map[string]any{}},
			"args":    []any{"--secure"},
			"image":   "repo:tag",
			"probe":   nil,
		},
		"list": []any{"a"},
	}
	user := map[string]any{
		"backend": map[string]any{
			// Over a map: nothing, and the parents that this empties go with them.
			"envVars": map[string]any{},
			"django":  map[string]any{"envVars": map[string]any{}},
			// Over a list, a scalar, null or nothing: a value, kept for the list to judge.
			"args":    map[string]any{},
			"image":   map[string]any{},
			"probe":   map[string]any{},
			"missing": map[string]any{},
		},
		// An empty list replaces the list of the chart: kept.
		"list": []any{},
	}
	dropped := DropEmptyMaps(user, existing)
	if want := []string{"backend.django.envVars", "backend.envVars"}; !reflect.DeepEqual(dropped, want) {
		t.Errorf("dropped %v, want %v", dropped, want)
	}
	want := []string{"backend.args", "backend.image", "backend.missing", "backend.probe", "list"}
	if got := UserValuePaths(user); !reflect.DeepEqual(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
	if _, ok := user["backend"].(map[string]any)["django"]; ok {
		t.Errorf("the parent that the drop emptied is left: %v", user)
	}
	// Nothing in existing: nothing dropped.
	if got := DropEmptyMaps(map[string]any{"a": map[string]any{}}, nil); len(got) != 0 {
		t.Errorf("without existing values: dropped %v", got)
	}

	// DropNotAllowed drops the first ones unreported, whatever the list, and refuses the others.
	user = map[string]any{"backend": map[string]any{"envVars": map[string]any{}, "args": map[string]any{}},
		"list": []any{}}
	if got := DropNotAllowed(user, []string{"backend.replicas"}, existing); !reflect.DeepEqual(got,
		[]string{"backend.args", "list"}) {
		t.Errorf("DropNotAllowed refused %v, want backend.args and list", got)
	}
	if len(user) != 0 {
		t.Errorf("left %v", user)
	}
}
