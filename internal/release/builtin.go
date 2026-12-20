/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import "slices"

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

// listlessCharts are the digests of the charts that the releases without a list pin (2027.1.0-alpha.1 to alpha.12), by app,
// copied from releases/ (TestTheBuiltinListsServeTheChartsOfAlpha1To12 fails when they differ). The lists that the operator holds
// were checked against these charts, and serve them only: a release without a list that pins another chart is refused, whatever
// its version says (A-L1 of lsn-security, 7629c43f).
var listlessCharts = map[string][]string{
	AppDocs: {
		"sha256:49c3a5795245fc591df241f198807221e18d4998546b63cc0f07f5c167cf3b23", // alpha.1
		"sha256:af39abd974ddf61b4492ad0a12c321f817a01c483dd15ae0a25c771a29bfa593", // alpha.2
		"sha256:629ca9a7904752796f0d4a7bf2c4b7c9fea0b3626c4ec2a082e18b2744218b6a", // alpha.3
		"sha256:67bc6ca3be794d9313f6e8cab42a470ef81e62bd56fe4742f4c1a64a9be068c6", // alpha.4
		"sha256:5daa9cdc5f39c002b46a747e6aa88386caa3fcb6a98d16e57e6c091abc610d2a", // alpha.5
		"sha256:ce4e4285a92f30a0b823806e7a84aac3cf40dd694ca3246d2790f31bda3560ff", // alpha.6, alpha.7, alpha.8, alpha.9, alpha.10, alpha.11, alpha.12
	},
	AppDrive: {
		"sha256:01b6bcbc38dde07968e13798ea0d11552f0442675012f221983eecc81cdc8da4", // alpha.3
		"sha256:9227f596b902c3ac0e89e0ff413919fa3a4c5f6a0d1c63804d8c6ef67b5c5a37", // alpha.4
		"sha256:4030173b44184f31b0f4b9b7a3151e6941b0d5bab181231336ac936735247e5d", // alpha.5
		"sha256:533d94776aa90396bb545a1dddc004f550a39c4040573496b24cf9b6d80fe7ff", // alpha.6, alpha.7, alpha.8, alpha.9, alpha.10, alpha.11, alpha.12
	},
	AppFileScanner: {
		"sha256:363e840139abf83dcc586201d63e6819c79a6a52b991d8b0eb45a4e4ee0ad67a", // alpha.6, alpha.7
		"sha256:4ed2859e7a1e2ebfd5a0627aa3debe4c38b21e428b1064623bdb54b7cb04568b", // alpha.8, alpha.9, alpha.10, alpha.11, alpha.12
	},
}

// BuiltinListServes tells whether the list that the operator holds for an app may serve a release that has none: only for a chart
// that one of 2027.1.0-alpha.1 to alpha.12 pins, by its digest.
func BuiltinListServes(app, chartDigest string) bool {
	return slices.Contains(listlessCharts[app], chartDigest)
}

// BuiltinAllowedValues returns a copy of the list of allowed values that the operator holds for an app, and false when it holds
// none.
func BuiltinAllowedValues(app string) ([]string, bool) {
	list, ok := builtinAllowedValues[app]
	return slices.Clone(list), ok
}
