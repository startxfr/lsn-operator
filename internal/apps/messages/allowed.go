/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package messages

import (
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"
)

// The list of the values of Messages that a user may set, hard-coded in the operator (user decision of 2026-12-20, asked
// directly by lsn-main): the suite releases carry no list for Messages yet (ADR-0029), and its chart would otherwise let the
// values choose an image, a variable, a volume or a Secret of the namespace. It holds the leaves that decide the size of
// Messages only: replicas, concurrency, resources, PodDisruptionBudgets, and a few bounds. The operator checks the type of each
// leaf itself, before the render, and refuses any other value, in the values of the Suite and in spec.values alike. What
// Messages needs beyond it (its relay, its technical domain, inbound mail) is a field of the Suite or of the Messages resource,
// which the operator writes.

type leafKind int

const (
	leafInt leafKind = iota
	leafBool
	leafCPU
	leafMemory
	leafSecretName
)

// leaf is a value of the list: its kind, and for an integer its bounds.
type leaf struct {
	kind     leafKind
	min, max int64
}

// The bounds of the resources of a container.
var (
	maxCPU    = resource.MustParse("64")
	maxMemory = resource.MustParse("256Gi")
)

// components are the parts of the chart of Messages that run containers, by their path in the values.
var components = []string{"frontend", "backend", "pymta", valueSpamFilter, "workers.beat", "workers.pools.default",
	"workers.pools.imports", "workers.pools.reindex", valueSpamFilter + ".valkey", valueSpamFilter + ".unbound"}

// allowedValues is the list, by dotted path. A key of the chart holds no dot, so the paths are split on the dots.
var allowedValues = func() map[string]leaf {
	list := map[string]leaf{
		// The replicas: 0 stops a part of the app of the team; the spam filter and the SMTP server never go to 0 through a value
		// (inbound mail is turned on and off by spec.inbound). spec.values loses its replicas before this check (P4, 4.11).
		"frontend.replicas":              {kind: leafInt, min: 0, max: 20},
		"backend.replicas":               {kind: leafInt, min: 0, max: 20},
		"workers.pools.default.replicas": {kind: leafInt, min: 0, max: 20},
		"workers.pools.imports.replicas": {kind: leafInt, min: 0, max: 20},
		"workers.pools.reindex.replicas": {kind: leafInt, min: 0, max: 20},
		"pymta.replicas":                 {kind: leafInt, min: 1, max: 20},
		"mpa.replicas":                   {kind: leafInt, min: 1, max: 20},
		// The chart prints them, untyped, into the --concurrency argument of the workers: the operator checks them.
		"workers.pools.default.concurrency": {kind: leafInt, min: 1, max: 64},
		"workers.pools.imports.concurrency": {kind: leafInt, min: 1, max: 64},
		"workers.pools.reindex.concurrency": {kind: leafInt, min: 1, max: 64},
		"workers.beat.concurrency":          {kind: leafInt, min: 1, max: 64},
		"config.maxIncomingEmailSize":       {kind: leafInt, min: 1, max: 104857600},
		"pymta.maxConcurrentData":           {kind: leafInt, min: 1, max: 1000},
		// The bounds of the chart.
		"jobs.ttlSecondsAfterFinished": {kind: leafInt, min: 0, max: 31536000},
		"jobs.backoffLimit":            {kind: leafInt, min: 0, max: 1000},
		"frontend.pdb.enabled":         {kind: leafBool},
		"backend.pdb.enabled":          {kind: leafBool},
		"pymta.pdb.enabled":            {kind: leafBool},
	}
	for _, c := range components {
		for _, side := range []string{"limits", "requests"} {
			list[c+".resources."+side+".cpu"] = leaf{kind: leafCPU}
			list[c+".resources."+side+".memory"] = leaf{kind: leafMemory}
		}
	}
	return list
}()

// suiteOnlyValues are allowed in the values of the Suite only: the certificate of pymta (the user decision D3 of 2026-12-19).
// The Secret that it names is checked by the controller of Messages (it must hold a certificate that the operator did not make).
var suiteOnlyValues = map[string]leaf{
	"pymta.tls.enabled":        {kind: leafBool},
	"pymta.tls.existingSecret": {kind: leafSecretName},
}

// secretName is the name of a Secret (a DNS subdomain).
var secretName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

// RefusedValues returns, sorted, the paths of values that the list does not allow, with the reason after a path whose value is
// of the wrong kind or out of its bounds; never a value. suite allows the values of the Suite only (suiteOnlyValues). An empty
// map sets nothing and is let through where a listed path goes under it; anywhere else, and any null, scalar or list off the
// list, is refused: a null over a parent of a listed leaf erases what the Suite set under it.
func RefusedValues(values map[string]any, suite bool) []string {
	var out []string
	var walk func(node any, path []string)
	walk = func(node any, path []string) {
		if m, ok := node.(map[string]any); ok {
			if len(m) == 0 {
				if !underListed(path, suite) {
					out = append(out, strings.Join(path, "."))
				}
				return
			}
			for _, k := range slices.Sorted(maps.Keys(m)) {
				if strings.Contains(k, ".") || k == "" {
					// Not a key of the chart, and it would read as a path of the list.
					out = append(out, strings.Join(append(slices.Clone(path), k), ".")+" (not a key of the chart)")
					continue
				}
				walk(m[k], append(slices.Clone(path), k))
			}
			return
		}
		dotted := strings.Join(path, ".")
		spec, ok := allowedValues[dotted]
		if !ok && suite {
			spec, ok = suiteOnlyValues[dotted]
		}
		switch {
		case !ok:
			out = append(out, dotted)
		case !spec.accepts(node):
			out = append(out, dotted+" ("+spec.describe()+")")
		}
	}
	walk(values, nil)
	slices.Sort(out)
	return out
}

// underListed tells whether a listed path goes under path (an empty parent, such as backend: {}); suite counts the paths that the
// values of the Suite only may set.
func underListed(path []string, suite bool) bool {
	if len(path) == 0 {
		return true
	}
	prefix := strings.Join(path, ".") + "."
	for p := range allowedValues {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	if suite {
		for p := range suiteOnlyValues {
			if strings.HasPrefix(p, prefix) {
				return true
			}
		}
	}
	return false
}

// accepts tells whether a value is of the kind of the leaf and within its bounds. A number is a JSON number with no fraction;
// a string is never read as a number, nor a number as a boolean.
func (l leaf) accepts(v any) bool {
	switch l.kind {
	case leafInt:
		f, ok := v.(float64)
		return ok && f == math.Trunc(f) && f >= float64(l.min) && f <= float64(l.max)
	case leafBool:
		_, ok := v.(bool)
		return ok
	case leafCPU, leafMemory:
		limit := maxCPU
		if l.kind == leafMemory {
			limit = maxMemory
		}
		var q resource.Quantity
		switch x := v.(type) {
		case string:
			parsed, err := resource.ParseQuantity(x)
			if err != nil {
				return false
			}
			q = parsed
		case float64:
			if x != math.Trunc(x) || math.Abs(x) > 1<<40 {
				return false
			}
			q = *resource.NewQuantity(int64(x), resource.DecimalSI)
		default:
			return false
		}
		return q.Sign() >= 0 && q.Cmp(limit) <= 0
	case leafSecretName:
		// Empty is the default of the chart: no Secret.
		s, ok := v.(string)
		return ok && (s == "" || secretName.MatchString(s))
	}
	return false
}

// describe says what a leaf takes, for the message of a refusal.
func (l leaf) describe() string {
	switch l.kind {
	case leafInt:
		return fmt.Sprintf("a whole number from %d to %d", l.min, l.max)
	case leafBool:
		return "true or false"
	case leafCPU:
		return "a quantity of CPU up to " + maxCPU.String()
	case leafMemory:
		return "a quantity of memory up to " + maxMemory.String()
	case leafSecretName:
		return "the name of a Secret"
	}
	return "not allowed"
}

// WholeNumbers turns, in place, every JSON number of values that has no fraction into an int64. The values come from JSON as
// float64, and the chart prints some of them with toString, which writes a float64 of a million or more in the exponent form
// (1.048576e+07): an int64 prints as it is.
func WholeNumbers(values map[string]any) {
	var walk func(node any) any
	walk = func(node any) any {
		switch x := node.(type) {
		case map[string]any:
			for k, v := range x {
				x[k] = walk(v)
			}
		case []any:
			for i, v := range x {
				x[i] = walk(v)
			}
		case float64:
			if x == math.Trunc(x) && math.Abs(x) < 1<<53 {
				return int64(x)
			}
		}
		return node
	}
	walk(values)
}
