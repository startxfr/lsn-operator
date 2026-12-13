/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// MergeValues merges the values of one app in the ADR-0006 order, highest priority last:
// the release defaults, the user values, then the operator-owned values. The chart
// defaults come first and are applied by the Helm engine.
//
// Maps merge key by key; any other value, lists included, replaces the one below. A user
// value at a path that the operator owns is dropped and returned in conflicts, sorted, so
// that the app can report Supported=False, reason ValuesConflict. Paths are dotted, such
// as backend.nodeSelector.
//
// The operator owns each leaf of operatorValues, and the whole value at each atomic path,
// such as backend.nodeSelector set by the placement: a user key under it is a conflict
// too, instead of being merged into it.
//
// The inputs are not modified.
func MergeValues(releaseValues, userValues, operatorValues map[string]any,
	atomic ...string) (merged map[string]any, conflicts []string) {
	merged = deepCopy(releaseValues)
	if merged == nil {
		merged = map[string]any{}
	}
	// An empty map sets nothing, on either side: it owns nothing and conflicts with nothing.
	owned := leaves(operatorValues, nil, true)
	for _, a := range atomic {
		owned = append(owned, splitPath(a))
	}
	user := deepCopy(userValues)
	// A `worker: {}` left by an edit must not be reported against worker.podAnnotations.
	for _, p := range leaves(userValues, nil, true) {
		if collides(p, owned) {
			conflicts = append(conflicts, p.String())
			deletePath(user, p)
		}
	}
	mergeInto(merged, user)
	for _, a := range atomic {
		deletePath(merged, splitPath(a))
	}
	mergeInto(merged, deepCopy(operatorValues))
	slices.Sort(conflicts)
	return merged, conflicts
}

// keyPath is the keys from the root of the values to a value. A key may hold a dot, such as an annotation
// "haproxy.router.openshift.io/ip_whitelist": paths are compared and deleted by key, never as dotted strings.
type keyPath []string

// String shows a path as dotted keys; a key that holds a dot is quoted: backend.podAnnotations["a.b/c"].
func (p keyPath) String() string {
	var b strings.Builder
	for i, k := range p {
		switch {
		case strings.ContainsAny(k, ".[]\""):
			fmt.Fprintf(&b, "[%q]", k)
		case i == 0:
			b.WriteString(k)
		default:
			b.WriteString("." + k)
		}
	}
	return b.String()
}

// splitPath reads a dotted path of the operator or of a release, whose keys hold no dot.
func splitPath(dotted string) keyPath { return strings.Split(dotted, ".") }

// within tells whether p is q or lies under q.
func (p keyPath) within(q keyPath) bool { return len(p) >= len(q) && slices.Equal(p[:len(q)], q) }

// DropNotAllowed removes from the user values every leaf whose path is not allowed, and returns those paths, sorted. A
// path in allowed allows itself and every path under it, key by key. A leaf above an allowed path, such as a whole map set
// as a string, is not allowed: the user names the keys the release names. Empty maps set nothing and are left.
func DropNotAllowed(user map[string]any, allowed []string) []string {
	ok := make([]keyPath, 0, len(allowed))
	for _, a := range allowed {
		ok = append(ok, splitPath(a))
	}
	var dropped []string
	for _, p := range leaves(user, nil, true) {
		if !slices.ContainsFunc(ok, p.within) {
			dropped = append(dropped, p.String())
			deletePath(user, p)
		}
	}
	slices.Sort(dropped)
	return dropped
}

// UserValuePaths lists, sorted, the leaf paths of user values, empty maps left out.
func UserValuePaths(user map[string]any) []string { return pathStrings(leaves(user, nil, true)) }

// OverriddenPaths lists, sorted, the leaf paths of upper that replace a value of lower:
// the same path, a path under a leaf of lower, or a path above one of its leaves.
func OverriddenPaths(lower, upper map[string]any) []string {
	if len(lower) == 0 || len(upper) == 0 {
		return nil
	}
	lowerLeaves := leaves(lower, nil, false)
	var out []keyPath
	for _, p := range leaves(upper, nil, false) {
		if collides(p, lowerLeaves) {
			out = append(out, p)
		}
	}
	return pathStrings(out)
}

func pathStrings(paths []keyPath) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}

// deletePath removes the value at a path, if any.
func deletePath(values map[string]any, p keyPath) {
	cur := values
	for _, k := range p[:len(p)-1] {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
	delete(cur, p[len(p)-1])
}

// collides tells whether a user path is, contains, or lies under an operator-owned path.
func collides(p keyPath, owned []keyPath) bool {
	for _, o := range owned {
		if p.within(o) || o.within(p) {
			return true
		}
	}
	return false
}

// leaves lists the paths of the values that are not maps, in key order. An empty map is a leaf: it sets the path to an
// empty map; skipEmpty leaves those out.
func leaves(values map[string]any, prefix keyPath, skipEmpty bool) []keyPath {
	var paths []keyPath
	for _, k := range slices.Sorted(maps.Keys(values)) {
		p := append(slices.Clone(prefix), k)
		if sub, ok := values[k].(map[string]any); ok && len(sub) > 0 {
			paths = append(paths, leaves(sub, p, skipEmpty)...)
		} else if ok && skipEmpty {
			continue
		} else {
			paths = append(paths, p)
		}
	}
	return paths
}

func mergeInto(dst, src map[string]any) {
	for k, v := range src {
		sub, isMap := v.(map[string]any)
		cur, curIsMap := dst[k].(map[string]any)
		if isMap && curIsMap {
			mergeInto(cur, sub)
			continue
		}
		dst[k] = v
	}
}

func deepCopy(values map[string]any) map[string]any {
	if values == nil {
		return nil
	}
	out := make(map[string]any, len(values))
	for k, v := range values {
		switch t := v.(type) {
		case map[string]any:
			out[k] = deepCopy(t)
		case []any:
			out[k] = deepCopyList(t)
		default:
			out[k] = v
		}
	}
	return out
}

func deepCopyList(list []any) []any {
	out := make([]any, len(list))
	for i, v := range list {
		switch t := v.(type) {
		case map[string]any:
			out[i] = deepCopy(t)
		case []any:
			out[i] = deepCopyList(t)
		default:
			out[i] = v
		}
	}
	return out
}

// PlacementValues returns the operator-owned values that place the components of an app
// (ADR-0010): for each component that the release declares and that has a placement, its
// nodeSelector, tolerations and affinity under the component values path. Fields left
// empty are not set, so the chart defaults stay. The paths it sets are returned as atomic
// for MergeValues. A placement for a component that the release does not declare is an
// error.
func PlacementValues(components map[string]release.Component,
	placements map[string]lasuitev1alpha1.Placement) (values map[string]any, atomic []string, err error) {
	values = map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(placements)) {
		c, ok := components[name]
		if !ok {
			return nil, nil, fmt.Errorf("component %q is not declared by the suite release", name)
		}
		p := placements[name]
		fields := map[string]any{}
		if len(p.NodeSelector) > 0 {
			fields["nodeSelector"] = p.NodeSelector
		}
		if len(p.Tolerations) > 0 {
			fields["tolerations"] = p.Tolerations
		}
		if p.Affinity != nil {
			fields["affinity"] = p.Affinity
		}
		if len(fields) == 0 {
			continue
		}
		plain, err := toValues(fields)
		if err != nil {
			return nil, nil, fmt.Errorf("placement of component %q: %w", name, err)
		}
		setPath(values, c.Path, plain)
		for _, f := range slices.Sorted(maps.Keys(fields)) {
			atomic = append(atomic, c.Path+"."+f)
		}
	}
	return values, atomic, nil
}

// toValues turns typed structures into plain values, as the Helm engine expects.
func toValues(v map[string]any) (map[string]any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(data, &out)
}

// setPath merges fields into the map at a dotted path, creating the maps on the way.
func setPath(values map[string]any, path string, fields map[string]any) {
	cur := values
	for _, k := range strings.Split(path, ".") {
		next, ok := cur[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[k] = next
		}
		cur = next
	}
	mergeInto(cur, fields)
}
