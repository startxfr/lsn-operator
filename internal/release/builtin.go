/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"regexp"
	"slices"
	"strconv"
)

// BuiltinReleaseVersion is the suite release whose lists of allowed values the operator holds.
const BuiltinReleaseVersion = "2027.1.0-alpha.13"

// builtinAllowedValues are the lists of allowed values of BuiltinReleaseVersion, copied from releases/2027.1.0-alpha.13.yaml
// (TestTheBuiltinListsAreThoseOfAlpha13 fails when they differ). The operator applies them to a Suite-managed Docs, Drive or
// file scanner whose release has no list (2027.1.0-alpha.1 to alpha.12): on the values of the Suite and on spec.values, and a
// value off the list is refused (user decision of 2026-12-20, asked directly by lsn-main). A release that carries its own list
// keeps it. Messages has its own list, in internal/apps/messages.
var builtinAllowedValues = map[string][]string{
	AppDocs: {
		"backend.replicas",
		"backend.celery.replicas",
		"frontend.replicas",
		"yProvider.replicas",
		"yhub.replicas",
		"yhub.worker.replicas",
		"docSpec.replicas",
		"mediaProxy.replicas",
		"backend.pdb.enabled",
		"frontend.pdb.enabled",
		"yProvider.pdb.enabled",
		"yhub.pdb.enabled",
		"yhub.worker.pdb.enabled",
		"backend.resources.limits.cpu",
		"backend.resources.limits.memory",
		"backend.resources.requests.cpu",
		"backend.resources.requests.memory",
		"backend.celery.resources.limits.cpu",
		"backend.celery.resources.limits.memory",
		"backend.celery.resources.requests.cpu",
		"backend.celery.resources.requests.memory",
		"frontend.resources.limits.cpu",
		"frontend.resources.limits.memory",
		"frontend.resources.requests.cpu",
		"frontend.resources.requests.memory",
		"yProvider.resources.limits.cpu",
		"yProvider.resources.limits.memory",
		"yProvider.resources.requests.cpu",
		"yProvider.resources.requests.memory",
		"yhub.resources.limits.cpu",
		"yhub.resources.limits.memory",
		"yhub.resources.requests.cpu",
		"yhub.resources.requests.memory",
		"yhub.worker.resources.limits.cpu",
		"yhub.worker.resources.limits.memory",
		"yhub.worker.resources.requests.cpu",
		"yhub.worker.resources.requests.memory",
		"docSpec.resources.limits.cpu",
		"docSpec.resources.limits.memory",
		"docSpec.resources.requests.cpu",
		"docSpec.resources.requests.memory",
		"mediaProxy.resources.limits.cpu",
		"mediaProxy.resources.limits.memory",
		"mediaProxy.resources.requests.cpu",
		"mediaProxy.resources.requests.memory",
	},
	AppDrive: {
		"backend.replicas",
		"frontend.replicas",
		"mediaProxy.replicas",
		"backend.pdb.enabled",
		"frontend.pdb.enabled",
		"backend.resources.limits.cpu",
		"backend.resources.limits.memory",
		"backend.resources.requests.cpu",
		"backend.resources.requests.memory",
		"frontend.resources.limits.cpu",
		"frontend.resources.limits.memory",
		"frontend.resources.requests.cpu",
		"frontend.resources.requests.memory",
		"mediaProxy.resources.limits.cpu",
		"mediaProxy.resources.limits.memory",
		"mediaProxy.resources.requests.cpu",
		"mediaProxy.resources.requests.memory",
	},
	AppFileScanner: {
		"app.replicaCount",
		"worker.replicaCount",
		"app.podDisruptionBudget.enabled",
		"app.podDisruptionBudget.minAvailable",
		"worker.podDisruptionBudget.enabled",
		"worker.podDisruptionBudget.minAvailable",
		"app.resources.limits.cpu",
		"app.resources.limits.memory",
		"app.resources.requests.cpu",
		"app.resources.requests.memory",
		"worker.resources.limits.cpu",
		"worker.resources.limits.memory",
		"worker.resources.requests.cpu",
		"worker.resources.requests.memory",
		"clamav.resources.limits.cpu",
		"clamav.resources.limits.memory",
		"clamav.resources.requests.cpu",
		"clamav.resources.requests.memory",
		"exav.resources.limits.cpu",
		"exav.resources.limits.memory",
		"exav.resources.requests.cpu",
		"exav.resources.requests.memory",
		"clamav.extraConf.AlertEncrypted",
		"clamav.extraConf.AlertEncryptedArchive",
		"clamav.extraConf.AlertEncryptedDoc",
	},
}

// listlessRelease matches the releases that came before the lists of allowed values: 2027.1.0-alpha.1 to alpha.12, with a
// suffix of a test build after the number.
var listlessRelease = regexp.MustCompile(`^2027\.1\.0-alpha\.([0-9]+)(?:[^0-9].*)?$`)

// BuiltinListServes tells whether the lists that the operator holds may serve a release that has none: only the releases that
// came before them, whose charts the lists were checked against (2027.1.0-alpha.1 to alpha.12). A later release without a list
// is refused: its charts may hold paths that the lists name with another meaning.
func BuiltinListServes(version string) bool {
	m := listlessRelease.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	n, err := strconv.Atoi(m[1])
	return err == nil && n >= 1 && n <= 12
}

// BuiltinAllowedValues returns a copy of the list of allowed values that the operator holds for an app, and false when it holds
// none.
func BuiltinAllowedValues(app string) ([]string, bool) {
	list, ok := builtinAllowedValues[app]
	return slices.Clone(list), ok
}
