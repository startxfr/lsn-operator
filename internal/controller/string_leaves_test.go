/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"encoding"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The walk of the string leaves of a type, which TestSuiteHostnamesCoverEveryPublicHostname runs on Suite.spec.apps (item 8 of
// lsn-security's R11 on c86b4c7..987605c, and the independent review of 946c11d).

// leafRules are what the string leaves of a type are checked against.
type leafRules struct {
	listed map[string]string   // the string leaves that are no hostname, each with its reason
	raw    map[string]string   // the []byte leaves (raw JSON), each with its reason
	must   []string            // the string leaves that must be checked hostnames
	enums  map[string][]string // the values of the enums, each given a pass with every field set
}

// leafValues is how many values fillLeaf puts in each slice and each map on the path to a leaf.
const leafValues = 3

// stringLeaf is a string leaf of a type, as a path (Messages.Relay.Host, Docs.Components{key}, X.Hosts[]) and the steps to it.
type stringLeaf struct {
	path  string
	steps []leafStep
}

// leafStep is one step to a leaf: into a field, a pointer, the items of a slice or an array, or the keys or the values of a map.
type leafStep struct {
	kind  string // field, pointer, items, key, value
	field int
}

// leafWalk is what collectStringLeaves finds in a type.
type leafWalk struct {
	leaves   map[string]stringLeaf
	raw      map[string]bool
	problems []string
}

// decodedTypes are the types with a decoding of their own (JSON or text) that the walk follows by their Go fields: their fields
// are what they hold. Any other type with a decoding of its own fails the walk, since its fields may not be what the API carries:
// encoding/json reads a JSON string into a TextUnmarshaler, and uses it for the keys of a map too (lsn-security, N1 of its R11 on
// 0911d612..dbc007a).
var decodedTypes = []string{
	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1.JSON",
	"k8s.io/apimachinery/pkg/api/resource.Quantity",
	"k8s.io/apimachinery/pkg/apis/meta/v1.Time",
	"k8s.io/apimachinery/pkg/apis/meta/v1.Duration",
	"k8s.io/apimachinery/pkg/util/intstr.IntOrString",
}

var (
	jsonUnmarshaler = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshaler = reflect.TypeFor[encoding.TextUnmarshaler]()
)

// ownDecoding tells whether encoding/json decodes t with a method of t (UnmarshalJSON or UnmarshalText) that is not one of
// decodedTypes.
func ownDecoding(t reflect.Type) bool {
	if t.Kind() == reflect.Pointer || t.Kind() == reflect.Interface {
		return false
	}
	p := reflect.PointerTo(t)
	return (p.Implements(jsonUnmarshaler) || p.Implements(textUnmarshaler)) &&
		!slices.Contains(decodedTypes, t.PkgPath()+"."+t.Name())
}

// leafPass is one pass with every field set: the number that every number gets, and the value of one enum.
type leafPass struct {
	number      int64
	enum, value string
}

// stringLeafProblems lists, for the struct that newRoot makes, every string leaf that the hosts of newRoot do not check and that
// rules do not list with a reason, every listed leaf that is checked or names no leaf, every required hostname that names no leaf
// or is not checked, and every []byte leaf that rules do not list. Each leaf is checked twice: alone (only the path to it set),
// so that a check that needs another field fails; and with every leaf set, so that a check skipped when another field is set fails.
func stringLeafProblems(newRoot func() (reflect.Value, func() []string), rules leafRules) []string {
	root, _ := newRoot()
	w := &leafWalk{leaves: map[string]stringLeaf{}, raw: map[string]bool{}}
	w.collect(root.Type(), "", nil, nil)
	problems := w.problems
	for _, path := range slices.Sorted(maps.Keys(rules.listed)) {
		if _, ok := w.leaves[path]; !ok {
			problems = append(problems, path+" names no string leaf any more: remove it from the list")
		}
		if rules.listed[path] == "" {
			problems = append(problems, path+" has no reason in the list")
		}
	}
	for _, path := range slices.Sorted(maps.Keys(w.raw)) {
		if rules.raw[path] == "" {
			problems = append(problems, path+" is raw bytes, which this walk cannot read: list it with its reason, or make it a "+
				"typed field")
		}
	}
	for _, path := range rules.must {
		if _, ok := w.leaves[path]; !ok {
			problems = append(problems, path+" names no string leaf any more, and must be a checked hostname")
		}
	}
	paths := slices.Sorted(maps.Keys(w.leaves))
	// Alone.
	for _, path := range paths {
		v, hosts := newRoot()
		n := 0
		values := fillLeaf(v, w.leaves[path].steps, func() string { n++; return fmt.Sprintf("h%d.example.com", n) })
		problems = append(problems, leafVerdict(path, values, hosts(), rules, "")...)
	}
	// With every leaf set, on a value where every pointer is set and every bool true: once with every number at 1, 2 and 3, and
	// once for each value of each enum.
	passes := []leafPass{{number: 1}, {number: 2}, {number: 3}}
	for _, path := range slices.Sorted(maps.Keys(rules.enums)) {
		if _, ok := w.leaves[path]; !ok {
			problems = append(problems, path+" names no string leaf any more: remove it from the enums")
		}
		for _, value := range rules.enums[path] {
			passes = append(passes, leafPass{number: 2, enum: path, value: value})
		}
	}
	for _, pass := range passes {
		problems = append(problems, allSetProblems(newRoot, w, paths, rules, pass)...)
	}
	return problems
}

// allSetProblems runs one pass with every leaf set.
func allSetProblems(newRoot func() (reflect.Value, func() []string), w *leafWalk, paths []string, rules leafRules,
	pass leafPass) []string {
	v, hosts := newRoot()
	setEverything(v, pass.number, 0)
	n := 0
	set := map[string][]string{}
	for _, path := range paths {
		if path == pass.enum {
			fillLeaf(v, w.leaves[path].steps, func() string { return pass.value })
			continue
		}
		set[path] = fillLeaf(v, w.leaves[path].steps, func() string { n++; return fmt.Sprintf("m%d.example.com", n) })
	}
	all := hosts()
	when := fmt.Sprintf(" when every field is set (numbers %d", pass.number)
	if pass.enum != "" {
		when += ", " + pass.enum + "=" + pass.value
	}
	when += ")"
	var problems []string
	for _, path := range paths {
		if _, listed := rules.listed[path]; !listed && path != pass.enum {
			problems = append(problems, leafVerdict(path, set[path], all, rules, when)...)
		}
	}
	return problems
}

// leafVerdict says what is wrong with the values of one leaf, given the hosts that are checked.
func leafVerdict(path string, values, hosts []string, rules leafRules, when string) []string {
	checked := 0
	for _, value := range values {
		if slices.Contains(hosts, value) {
			checked++
		}
	}
	_, listed := rules.listed[path]
	switch {
	case checked > 0 && checked < len(values):
		return []string{fmt.Sprintf("%s: only %d of its %d values are checked%s (%v of %v)", path, checked, len(values), when,
			hosts, values)}
	case checked > 0 && listed:
		return []string{path + " is checked now: remove it from the list"}
	case checked == 0 && slices.Contains(rules.must, path):
		return []string{path + " must be a checked hostname, and is not" + when}
	case checked == 0 && !listed:
		return []string{fmt.Sprintf("%s is a string that is not checked%s (%v): check it, or list it with the reason it is no "+
			"hostname", path, when, hosts)}
	}
	return nil
}

// collect records every string leaf of t under path. It fails on what it cannot see: an unexported embedded struct, an
// interface, a map whose keys are no strings but hold strings, a type with a JSON decoding of its own, a recursive or too deep
// type, and a path seen twice.
func (w *leafWalk) collect(t reflect.Type, path string, steps []leafStep, stack []reflect.Type) {
	next := func(step leafStep, suffix string, into reflect.Type) {
		w.collect(into, path+suffix, append(slices.Clone(steps), step), stack)
	}
	if ownDecoding(t) {
		w.problems = append(w.problems, path+" ("+t.String()+") has a decoding of its own (JSON or text): this walk cannot see "+
			"what it holds")
		return
	}
	switch t.Kind() {
	case reflect.String:
		if _, seen := w.leaves[path]; seen {
			w.problems = append(w.problems, path+" is seen twice")
		}
		w.leaves[path] = stringLeaf{path: path, steps: steps}
	case reflect.Struct:
		if slices.Contains(stack, t) || len(stack) > 12 {
			w.problems = append(w.problems, path+" is a recursive or too deep type: this walk cannot follow it")
			return
		}
		stack = append(slices.Clone(stack), t)
		for i := range t.NumField() {
			w.field(t.Field(i), i, path, next)
		}
	case reflect.Pointer:
		next(leafStep{kind: "pointer"}, "", t.Elem())
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			w.raw[path] = true
			return
		}
		next(leafStep{kind: "items"}, "[]", t.Elem())
	case reflect.Map:
		switch {
		case ownDecoding(t.Key()):
			w.problems = append(w.problems, path+" is a map keyed by "+t.Key().String()+", which has a decoding of its own: this "+
				"walk cannot see what it holds")
		case t.Key().Kind() == reflect.String:
			next(leafStep{kind: "key"}, "{key}", t.Key())
		case t.Key().Kind() == reflect.Interface || holdsString(t.Key()):
			w.problems = append(w.problems, path+" is a map whose keys may hold strings: this walk cannot follow it")
		}
		next(leafStep{kind: "value"}, "{}", t.Elem())
	case reflect.Interface:
		w.problems = append(w.problems, path+" is an interface: this walk cannot see what it holds")
	}
}

// field follows one field of a struct.
func (w *leafWalk) field(f reflect.StructField, i int, path string, next func(leafStep, string, reflect.Type)) {
	step := leafStep{kind: "field", field: i}
	switch {
	case !f.IsExported() && f.Anonymous:
		w.problems = append(w.problems, path+" embeds the unexported "+f.Name+": this walk cannot see its fields")
	case !f.IsExported():
	case f.Anonymous:
		next(step, "", f.Type)
	case path == "":
		next(step, f.Name, f.Type)
	default:
		next(step, "."+f.Name, f.Type)
	}
}

// setEverything sets every pointer of v to a new value, every bool to true and every number to number, so that a check skipped
// when another field is set (a pointer, a flag, a count) is skipped in the pass with every leaf set. It stops at a depth of 12.
func setEverything(v reflect.Value, number int64, depth int) {
	if depth > 12 || !v.CanSet() {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		setEverything(v.Elem(), number, depth+1)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				setEverything(v.Field(i), number, depth+1)
			}
		}
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(number)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(number))
	}
}

// holdsString tells whether a type has a string anywhere in it.
func holdsString(t reflect.Type) bool {
	w := &leafWalk{leaves: map[string]stringLeaf{}, raw: map[string]bool{}}
	w.collect(t, "x", nil, nil)
	return len(w.leaves) > 0 || len(w.raw) > 0
}

// fillLeaf sets the leaf at the end of steps in v, with a new value from next in each place: leafValues items in each slice and
// entries in each map on the way (it reuses those already there), every item of an array, and Enabled true on each struct on the
// way. It returns the values that it set.
func fillLeaf(v reflect.Value, steps []leafStep, next func() string) []string {
	if len(steps) == 0 {
		value := next()
		v.SetString(value)
		return []string{value}
	}
	step, rest := steps[0], steps[1:]
	var values []string
	switch step.kind {
	case "field":
		if f, ok := v.Type().FieldByName("Enabled"); ok && f.Type.Kind() == reflect.Bool {
			if enabled, err := v.FieldByIndexErr(f.Index); err == nil && enabled.CanSet() {
				enabled.SetBool(true)
			}
		}
		return fillLeaf(v.Field(step.field), rest, next)
	case "pointer":
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return fillLeaf(v.Elem(), rest, next)
	case "items":
		if v.Kind() == reflect.Slice && v.Len() != leafValues {
			v.Set(reflect.MakeSlice(v.Type(), leafValues, leafValues))
		}
		for i := range v.Len() {
			values = append(values, fillLeaf(v.Index(i), rest, next)...)
		}
	case "key":
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
		for i := range leafValues {
			key := reflect.New(v.Type().Key()).Elem()
			values = append(values, fillLeaf(key, rest, next)...)
			value := reflect.New(v.Type().Elem()).Elem()
			if value.Kind() == reflect.String {
				value.SetString(fmt.Sprintf("value-%d", i))
			}
			v.SetMapIndex(key, value)
		}
	default: // value
		if v.IsNil() {
			v.Set(reflect.MakeMap(v.Type()))
		}
		for i := range leafValues {
			key := reflect.New(v.Type().Key()).Elem()
			switch key.Kind() {
			case reflect.String:
				key.SetString(fmt.Sprintf("key-%d", i))
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				key.SetInt(int64(i))
			}
			value := reflect.New(v.Type().Elem()).Elem()
			if old := v.MapIndex(key); old.IsValid() {
				value.Set(old)
			}
			values = append(values, fillLeaf(value, rest, next)...)
			v.SetMapIndex(key, value)
		}
	}
	return values
}

// The types of the test of the walk.
type (
	WalkInner struct{ Endpoint string }
	WalkOpt   struct{ Host string }
	WalkRoot  struct {
		WalkInner
		Host    string
		Aliases []string
		ByHost  map[string]string
		Public  *string
		Opt     *WalkOpt
		Other   string
		Version string
		Flags   *WalkFlags
	}
	WalkFlags      struct{ Workers int32 }
	walkHidden     struct{ Host string }
	WalkWithHidden struct{ walkHidden }
	WalkNode       struct {
		Host string
		Next *WalkNode
	}
	WalkA     struct{ X string }
	WalkB     struct{ X string }
	WalkTwice struct {
		WalkA
		WalkB
	}
	WalkAny       struct{ Any any }
	WalkKey       struct{ Host string }
	WalkStructKey struct{ M map[WalkKey]int32 }
	WalkArray     struct{ Hosts [2]string }
	WalkValues    struct{ ByName map[string]string }
	WalkRaw       struct {
		Host string
		Raw  []byte
	}
	WalkHostList struct{ raw []byte }
	WalkCustom   struct{ Hosts WalkHostList }
	WalkTextHost struct{ v string }
	WalkText     struct{ Alias WalkTextHost }
	WalkTextKey  struct{ M map[WalkTextHost]int32 }
)

func (l *WalkHostList) UnmarshalJSON(b []byte) error { l.raw = b; return nil }

func (h *WalkTextHost) UnmarshalText(b []byte) error { h.v = string(b); return nil }

// leafCase runs the walk on a new T, with the hosts that check gives.
func leafCase[T any](check func(*T) []string, rules leafRules) string {
	return strings.Join(stringLeafProblems(func() (reflect.Value, func() []string) {
		r := new(T)
		return reflect.ValueOf(r).Elem(), func() []string { return check(r) }
	}, rules), "\n")
}

// TestTheStringLeafWalkCatchesPartialChecks checks the walk itself, on types of its own, with the faults that it must catch.
func TestTheStringLeafWalkCatchesPartialChecks(t *testing.T) {
	all := func(r *WalkRoot) []string {
		hosts := append([]string{r.Host, r.Endpoint, r.Other}, r.Aliases...)
		for k := range r.ByHost {
			hosts = append(hosts, k)
		}
		if r.Public != nil {
			hosts = append(hosts, *r.Public)
		}
		if r.Opt != nil {
			hosts = append(hosts, r.Opt.Host)
		}
		return hosts
	}
	without := func(r *WalkRoot, drop func(string) bool) []string { return slices.DeleteFunc(all(r), drop) }
	listed := map[string]string{"Version": "a version", "ByHost{}": "the values of the map, not hosts"}
	if got := leafCase(all, leafRules{listed: listed, must: []string{"Host"}}); got != "" {
		t.Fatalf("a checker that checks every host: %s", got)
	}
	for name, tc := range map[string]struct {
		got, want string
	}{
		"first item only": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return len(r.Aliases) > 1 && slices.Contains(r.Aliases[1:], s) })
		}, leafRules{listed: listed}), "Aliases[]: only 1 of its 3 values"},
		"map values instead of keys": {leafCase(func(r *WalkRoot) []string {
			h := without(r, func(s string) bool { _, key := r.ByHost[s]; return key })
			return append(h, slices.Collect(maps.Values(r.ByHost))...)
		}, leafRules{listed: listed}), "ByHost{key} is a string that is not checked"},
		"a host only with another field set": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return r.Other == "" && s == r.Host && s != "" })
		}, leafRules{listed: listed}), "Host is a string that is not checked ("},
		"a host skipped when another field is set": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return r.Other != "" && s == r.Host && s != "" })
		}, leafRules{listed: listed}), "Host is a string that is not checked when every field is set"},
		"a host skipped when a pointer with no string is set": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return r.Flags != nil && s == r.Host && s != "" })
		}, leafRules{listed: listed}), "Host is a string that is not checked when every field is set"},
		"an embedded field left unchecked": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return s == r.Endpoint && s != "" })
		}, leafRules{listed: listed}), "Endpoint is a string that is not checked"},
		"a listed entry that is checked": {leafCase(all, leafRules{listed: map[string]string{"Version": "x", "ByHost{}": "x",
			"Other": "x"}}), "Other is checked now"},
		"a listed entry with no field": {leafCase(all, leafRules{listed: map[string]string{"Version": "x", "ByHost{}": "x",
			"Gone": "x"}}), "Gone names no string leaf"},
		"a listed entry with no reason": {leafCase(all, leafRules{listed: map[string]string{"Version": "", "ByHost{}": "x"}}),
			"Version has no reason"},
		"a required hostname with no field": {leafCase(all, leafRules{listed: listed, must: []string{"Host", "Gone"}}),
			"Gone names no string leaf any more, and must be"},
		"a required hostname listed and unchecked": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return s == r.Host && s != "" })
		}, leafRules{listed: map[string]string{"Version": "x", "ByHost{}": "x", "Host": "x"}, must: []string{"Host"}}),
			"Host must be a checked hostname, and is not"},
		"the values of a map left unchecked": {leafCase(func(r *WalkValues) []string { return slices.Collect(maps.Keys(r.ByName)) },
			leafRules{}), "ByName{} is a string that is not checked"},
		"the second item of an array": {leafCase(func(r *WalkArray) []string { return r.Hosts[:1] }, leafRules{}),
			"Hosts[]: only 1 of its 2 values"},
		"an unexported embedded struct": {leafCase(func(*WalkWithHidden) []string { return nil }, leafRules{}),
			"embeds the unexported walkHidden"},
		"a recursive type": {leafCase(func(r *WalkNode) []string { return []string{r.Host} }, leafRules{}),
			"Next is a recursive or too deep type"},
		"a path seen twice": {leafCase(func(r *WalkTwice) []string { return []string{r.WalkA.X, r.WalkB.X} }, leafRules{}),
			"X is seen twice"},
		"an interface": {leafCase(func(*WalkAny) []string { return nil }, leafRules{}), "Any is an interface"},
		"map keys that hold strings": {leafCase(func(*WalkStructKey) []string { return nil }, leafRules{}),
			"M is a map whose keys may hold strings"},
		"raw bytes not listed": {leafCase(func(r *WalkRaw) []string { return []string{r.Host} }, leafRules{}),
			"Raw is raw bytes"},
		"a JSON decoding of its own": {leafCase(func(*WalkCustom) []string { return nil }, leafRules{}),
			"Hosts (controller.WalkHostList) has a decoding of its own"},
		"a text decoding of its own": {leafCase(func(*WalkText) []string { return nil }, leafRules{}),
			"Alias (controller.WalkTextHost) has a decoding of its own"},
		"a map keyed by a text decoding": {leafCase(func(*WalkTextKey) []string { return nil }, leafRules{}),
			"M is a map keyed by controller.WalkTextHost, which has a decoding of its own"},
		"a host skipped for one number": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return r.Flags != nil && r.Flags.Workers == 1 && s == r.Host && s != "" })
		}, leafRules{listed: listed}), "Host is a string that is not checked when every field is set (numbers 1)"},
		"a host skipped for one value of an enum": {leafCase(func(r *WalkRoot) []string {
			return without(r, func(s string) bool { return r.Version == "full" && s == r.Host && s != "" })
		}, leafRules{listed: listed, enums: map[string][]string{"Version": {"community", "full"}}}),
			"Host is a string that is not checked when every field is set (numbers 2, Version=full)"},
		"an enum with no field": {leafCase(all, leafRules{listed: listed, enums: map[string][]string{"Gone": {"x"}}}),
			"Gone names no string leaf any more: remove it from the enums"},
	} {
		if !strings.Contains(tc.got, tc.want) {
			t.Errorf("%s: the walk reports %q, want %q", name, tc.got, tc.want)
		}
	}
	if got := leafCase(func(r *WalkRaw) []string { return []string{r.Host} },
		leafRules{raw: map[string]string{"Raw": "raw JSON"}}); got != "" {
		t.Errorf("listed raw bytes: %s", got)
	}
}
