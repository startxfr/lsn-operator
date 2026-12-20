/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package valuepolicy says which value paths of a chart a user may never set, whatever a suite release lists (ADR-0029).
// The release parser applies it to the paths that a release allows, and the renderer applies it again to every value
// that a user sets: a list that was approved once, or a chart whose keys change meaning, cannot open one of them.
package valuepolicy

import (
	"fmt"
	"slices"
	"strings"
)

// forbiddenParts are the parts of a key that a user may never set. A key is forbidden when it contains one of them, in any
// case: what runs (image, env, container, sidecar, command, args, volume, mount, probe, lifecycle, extra, object), who it runs as
// (securityContext, privileged, capabilit, runAs, serviceAccount, rbac), what it may reach and who reaches it (host,
// domain, ingress, egress, route, service, tls, dns, networkPolic, annotation, label), the Secrets it reads (secret,
// existing), where it runs (toleration, nodeSelector, nodeName, affinity, topologySpread, priorityClass, runtimeClass).
// Placement belongs to spec.components of the app, which the operator owns. The match is by substring, on purpose, and
// it over-refuses: amount (mount), extract (extra), ghost (host) are refused too. A key that a chart really needs is
// added to the exceptions, one exact leaf at a time, with a decision.
var forbiddenParts = []string{"image", "env", "container", "sidecar", "securitycontext", "volume", "host", "secret", "annotation",
	"label", "extra", "probe", "command", "args", "object", "mount", "rbac", "tls", "route", "networkpolic", "serviceaccount",
	"service", "toleration", "nodeselector", "nodename", "affinity", "topologyspread", "priorityclass", "runtimeclass", "dns",
	"lifecycle", "privileged", "capabilit", "runas", "domain", "ingress", "egress", "existing"}

// closedPaths are the maps and lists that a chart copies to a manifest, or to a setting that the backend reads, as they are, and that
// no user may set, whatever a suite release lists: the cron jobs and the celery workers of Drive (a command to run, lsn-security A-M1 of
// 2026-12-20), the parameters of the malware detection (merged
// into the JSON that the backend reads), and the options of clamd (the scanning, which the team may only turn down for an encrypted
// archive, by the exceptions below). A path is closed with everything under it: backend.cronjobs.0.command is refused as
// backend.cronjobs is. The keys are compared exactly, from the top of the values. The charts of the forks: Docs and Drive for the
// first two, the file scanner for the third.
var closedPaths = [][]string{
	{"backend", "cronjobs"},
	{"backend", "celeryWorkers"},
	{"malwareDetection", "fileScanner", "parameters"},
	{clamav, "conf"},
}

// ClosedPath returns the last key of the closed path that a path is, or is under, or "" when it is under none.
func ClosedPath(path []string) string {
	for _, c := range closedPaths {
		if len(path) >= len(c) && slices.Equal(path[:len(c)], c) {
			return c[len(c)-1]
		}
	}
	return ""
}

// UnderClosedPaths lists the paths of values, written with dots, that are or lie under a closed path. The operator writes values of its
// own (the defaults, the connections): a test of each app gives it what the operator writes, to show that closing a path cannot break
// what the operator renders.
func UnderClosedPaths(values map[string]any) []string {
	var found []string
	var walk func(node any, path []string)
	walk = func(node any, path []string) {
		if ClosedPath(path) != "" {
			found = append(found, strings.Join(path, "."))
			return
		}
		switch n := node.(type) {
		case map[string]any:
			for k, v := range n {
				walk(v, append(slices.Clone(path), k))
			}
		case []any:
			for i, v := range n {
				walk(v, append(slices.Clone(path), fmt.Sprint(i)))
			}
		}
	}
	walk(values, nil)
	slices.Sort(found)
	return found
}

// exceptions are the exact leaves that a user may set although a part of their path is forbidden, with a boolean or yes or no (ExceptionValueOK)
// only. They are set per Suite by the team and weaken nothing the platform owns (user decision G7 of 2026-12-12: clamd
// keeps scanning, and says that an encrypted archive is not an alert). The list is here: a release cannot extend it.
var exceptions = [][]string{
	{clamav, extraConf, "AlertEncrypted"},
	{clamav, extraConf, "AlertEncryptedArchive"},
	{clamav, extraConf, "AlertEncryptedDoc"},
}

const (
	clamav    = "clamav"
	extraConf = "extraConf"
)

// ExceptionValueOK tells whether a value may be set on a leaf of the exception list: a boolean, or the string yes or no. The chart maps the
// leaf to an option of clamd.conf, which the entrypoint of the clamav container writes with the value as it is: another string would put
// its own text in the configuration of the scanner (a new line starts another option).
func ExceptionValueOK(v any) bool {
	switch x := v.(type) {
	case bool:
		return true
	case string:
		return x == "yes" || x == "no"
	}
	return false
}

// IsException tells whether a path is one of the exact leaves of the exception list.
func IsException(path []string) bool {
	return slices.ContainsFunc(exceptions, func(e []string) bool { return slices.Equal(e, path) })
}

// Forbidden returns the first key of a path that a user may never set, or "" when none is. The paths of the exception
// list are not forbidden.
func Forbidden(path []string) string {
	if IsException(path) {
		return ""
	}
	if key := ClosedPath(path); key != "" {
		return key
	}
	for i, key := range path {
		lower := strings.ToLower(key)
		for _, part := range forbiddenParts {
			if strings.Contains(lower, part) {
				return key
			}
		}
		// The client of an identity provider: its id and its secret.
		if lower == "oidc" && i+1 < len(path) && strings.HasPrefix(strings.ToLower(path[i+1]), "client") {
			return path[i+1]
		}
	}
	return ""
}

// CheckAllowed says why a release may not allow a dotted path, or returns nil: it must have at least two keys (a whole
// section of the chart is never allowed), not start with global (the values shared with the subcharts), and hold no
// forbidden key.
func CheckAllowed(dotted string) error {
	path := strings.Split(dotted, ".")
	switch {
	case len(path) < 2:
		return fmt.Errorf("%q has one key: name the leaf, never a whole section of the chart", dotted)
	case path[0] == "global":
		return fmt.Errorf("%q is under global, which the subcharts share", dotted)
	}
	if key := Forbidden(path); key != "" {
		return fmt.Errorf("%q has the key %q, which a user may never set", dotted, key)
	}
	return nil
}
