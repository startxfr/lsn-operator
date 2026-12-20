/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/valuepolicy"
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
	user := deepCopy(userValues)
	conflicts = DropOwned(user, operatorValues, atomic...)
	mergeInto(merged, user)
	for _, a := range atomic {
		deletePath(merged, splitPath(a))
	}
	mergeInto(merged, deepCopy(operatorValues))
	slices.Sort(conflicts)
	return merged, conflicts
}

// DropOwned removes from values, in place, every value at a path that the operator owns (each leaf of operatorValues, and the
// whole value at each atomic path), and returns those paths, sorted. Render calls it on the values of the Suite and on those of
// the app resource each, before it merges the second over the first: a value of the app resource at a path that the operator owns
// (pymta: null over the operator's pymta.enabled) is dropped alone, and never takes with it what the Suite set under that path.
func DropOwned(values, operatorValues map[string]any, atomic ...string) []string {
	// An empty map sets nothing, on either side: it owns nothing and conflicts with nothing.
	owned := leaves(operatorValues, nil, true)
	for _, a := range atomic {
		owned = append(owned, splitPath(a))
	}
	var conflicts []string
	// A `worker: {}` left by an edit must not be reported against worker.podAnnotations.
	for _, p := range leaves(values, nil, true) {
		if collides(p, owned) {
			conflicts = append(conflicts, p.String())
			deletePath(values, p)
		}
	}
	slices.Sort(conflicts)
	return conflicts
}

// keyPath is the keys from the root of the values to a value. A key may hold a dot, such as an annotation
// "haproxy.router.openshift.io/ip_whitelist": paths are compared and deleted by key, never as dotted strings.
type keyPath []string

// plainKey is a key that is shown as it is.
var plainKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// String shows a path as dotted keys; a key that is not a plain name is quoted: backend.podAnnotations["a.b/c"].
func (p keyPath) String() string {
	var b strings.Builder
	for i, k := range p {
		switch {
		case !plainKey.MatchString(k):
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

// DropNotAllowed removes from the user values every leaf that the release does not let a user set, and returns those
// paths, sorted. Paths are compared key by key. A leaf is dropped when:
//   - its path is not in allowed, which allows itself and every path under it. A leaf above an allowed path, such as a
//     whole map set as a string, is not allowed: the user names the keys the release names. An empty map is a leaf, and
//     null too (Helm deletes the chart default with it), except an empty map over a map of existing, which sets nothing
//     and is removed first, unreported (DropEmptyMaps);
//   - it holds a key that a user may never set, listed or not (internal/valuepolicy, except its exact leaves);
//   - it does not keep the kind of the value it replaces in existing (the values of the release and the chart): a
//     string where the chart has a map, a map where it has a boolean. The exact leaves of the exception list take a
//     scalar only.
//
// The parents that this empties are removed with them, so that nothing is left of a dropped value.
func DropNotAllowed(user map[string]any, allowed []string, existing map[string]any) []string {
	// An empty map over a map sets nothing: it is no value, listed or not (DropEmptyMaps).
	DropEmptyMaps(user, existing)
	ok := make([]keyPath, 0, len(allowed))
	for _, a := range allowed {
		ok = append(ok, splitPath(a))
	}
	all := leaves(user, nil, false)
	dropped := make([]string, 0, len(all))
	for _, p := range all {
		v, _ := valueAt(user, p)
		old, found := valueAt(existing, p)
		switch {
		case !slices.ContainsFunc(ok, p.within):
		case v == nil:
		case valuepolicy.Forbidden(p) != "":
		case insideList(p, v):
		case valuepolicy.IsException(p) && !valuepolicy.ExceptionValueOK(v):
		case found && old != nil && kindOf(old) != kindOf(v):
		case replacesAScalar(existing, p):
		default:
			continue
		}
		dropped = append(dropped, p.String())
		deletePath(user, p)
		pruneEmptyParents(user, p)
	}
	slices.Sort(dropped)
	return dropped
}

// DropEmptyMaps removes from the user values, in place, every empty map at a path where existing (the values of the chart
// and of the release) holds a map, with the parents that this empties, and returns those paths, sorted. Merged over a map,
// an empty map sets nothing, in the merge of the operator and in the coalesce of Helm under it: such a map, a leftover of an
// edit (backend.envVars: {}), is no value for any list, and stopping an app for it would stop it for nothing. Anywhere
// else it stays a value and goes through the list: over a list, a scalar or null it replaces them (an empty map over a
// list of arguments drops them), and where the chart has nothing it adds a key that a template may test. An empty list is
// never dropped: it replaces the list of the chart.
func DropEmptyMaps(user, existing map[string]any) []string {
	var dropped []string
	for _, p := range leaves(user, nil, false) {
		v, _ := valueAt(user, p)
		if m, isMap := v.(map[string]any); !isMap || len(m) > 0 {
			continue
		}
		if old, found := valueAt(existing, p); !found {
			continue
		} else if _, isMap := old.(map[string]any); !isMap {
			continue
		}
		dropped = append(dropped, p.String())
		deletePath(user, p)
		pruneEmptyParents(user, p)
	}
	slices.Sort(dropped)
	return dropped
}

// ExistingValues are the values that a user value replaces, without the operator defaults: the defaults of the chart with
// the values of the release over them. The inputs are not modified.
func ExistingValues(chartValues, releaseValues map[string]any) map[string]any {
	existing := deepCopy(chartValues)
	if existing == nil {
		existing = map[string]any{}
	}
	mergeInto(existing, deepCopy(releaseValues))
	return existing
}

// replacesAScalar tells whether some proper prefix of a path holds, in the existing values, something that is not a map: a
// map set under it would replace that value, though the leaf itself is not in the chart (backend.replicas.foo against
// replicas: 1).
func replacesAScalar(existing map[string]any, p keyPath) bool {
	for n := 1; n < len(p); n++ {
		if v, found := valueAt(existing, p[:n]); found && v != nil {
			if _, isMap := v.(map[string]any); !isMap {
				return true
			}
		}
	}
	return false
}

// insideList tells whether a list value holds, at any depth, a map with a key that a user may never set, or a list of
// maps under a key that is itself forbidden: the maps of a list are not leaves, so their keys are checked here.
func insideList(p keyPath, v any) bool {
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range list {
		switch t := item.(type) {
		case map[string]any:
			for _, leaf := range leaves(t, slices.Clone(p), false) {
				if valuepolicy.Forbidden(leaf) != "" {
					return true
				}
				if inner, _ := valueAt(t, leaf[len(p):]); insideList(leaf, inner) {
					return true
				}
			}
		case []any:
			if insideList(p, t) {
				return true
			}
		}
	}
	return false
}

// kindOf classifies a value for the comparison of kinds: map, list, string, bool, number, or null.
func kindOf(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "map"
	case []any:
		return "list"
	case string:
		return "string"
	case bool:
		return "bool"
	default:
		return "number"
	}
}

// valueAt reads the value at a path.
func valueAt(values map[string]any, p keyPath) (any, bool) {
	var cur any = values
	for _, k := range p {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[k]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// pruneEmptyParents removes the maps that deleting the value at p left empty, from the closest to the root.
func pruneEmptyParents(values map[string]any, p keyPath) {
	for n := len(p) - 1; n > 0; n-- {
		parent, ok := valueAt(values, p[:n])
		if m, isMap := parent.(map[string]any); !ok || !isMap || len(m) > 0 {
			return
		}
		deletePath(values, p[:n])
	}
}

// UserValuePaths lists, sorted, the leaf paths of user values; an empty map is a leaf.
func UserValuePaths(user map[string]any) []string { return pathStrings(leaves(user, nil, false)) }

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

// replicaKeys are the keys of the values that set a number of replicas.
var replicaKeys = []string{"replicas", "replicaCount"}

// DropReplicaCounts removes from values every key named replicas or replicaCount, at any depth (maps, and maps in lists), and
// returns their paths, sorted. The replicas of a Suite-managed app come from the Suite only (user decision P4). A map that the
// drop leaves empty goes too (backend: {replicas: 2} leaves nothing), so that a list of allowed values does not meet an empty
// parent that the user did not write; a map that was empty before stays.
func DropReplicaCounts(values map[string]any) []string {
	var out []string
	// walk returns whether it removed something under v and left v an empty map.
	var walk func(v any, path string) bool
	walk = func(v any, path string) bool {
		switch x := v.(type) {
		case map[string]any:
			removed := false
			for _, k := range slices.Sorted(maps.Keys(x)) {
				p := k
				if path != "" {
					p = path + "." + k
				}
				if slices.Contains(replicaKeys, k) {
					delete(x, k)
					out = append(out, p)
					removed = true
					continue
				}
				if walk(x[k], p) {
					delete(x, k)
					removed = true
				}
			}
			return removed && len(x) == 0
		case []any:
			for i, item := range x {
				walk(item, fmt.Sprintf("%s[%d]", path, i))
			}
		}
		return false
	}
	walk(values, "")
	slices.Sort(out)
	return out
}

// ReplacedMaps returns the paths, sorted, where upper sets a key to something that is not a map (null, a scalar or a list) while
// lower holds a map there. Merged over lower, such a value would erase every value of lower under that key: on a Suite-managed
// app, spec.values would wipe what the Suite set there, its replicas or its certificate of pymta included (user decision P4).
func ReplacedMaps(lower, upper map[string]any) []string {
	var out []string
	var walk func(lower, upper map[string]any, path keyPath)
	walk = func(lower, upper map[string]any, path keyPath) {
		for _, k := range slices.Sorted(maps.Keys(upper)) {
			low, isMap := lower[k].(map[string]any)
			if !isMap {
				continue
			}
			p := append(slices.Clone(path), k)
			if up, ok := upper[k].(map[string]any); ok {
				walk(low, up, p)
				continue
			}
			out = append(out, p.String())
		}
	}
	walk(lower, upper, nil)
	slices.Sort(out)
	return out
}
