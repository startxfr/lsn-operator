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

// exceptions are the exact leaves that a user may set although a part of their path is forbidden, with a scalar value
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
