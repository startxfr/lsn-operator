/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// platformDefaultExternal tells whether the effective component of a kind is an external service that the platform gives to every Suite: the Suite lists no component of that kind (a Suite that
// lists one replaces the whole of the platform's, external block included, so its service is its own), and the component of the platform is not managed.
func platformDefaultExternal(platform *lasuitev1alpha1.SuitePlatform, suite []lasuitev1alpha1.Component, kind lasuitev1alpha1.ComponentKind) bool {
	if platform == nil {
		return false
	}
	for _, c := range suite {
		if c.Kind == kind {
			return false
		}
	}
	for _, c := range platform.Spec.Components {
		if c.Kind == kind {
			return !c.Managed
		}
	}
	return false
}

// gristPlatformDefaultRefusal is the text of the refusal of D2 (the user, 2026-12-22), or "" when Grist may run: Grist does not run on a PostgreSQL or an object storage that the platform gives to every
// Suite as an external service, until the isolation per Suite is done (D5 slice 2): every Suite would get the same database "grist", the same bucket and the same credentials. It fails closed, for Grist
// alone: the other apps keep what ADR-0024 documents. The text names no endpoint and no Secret. A platform that is not known (nil) refuses too: a caller with no platform cannot say that the services are
// not the platform's default, and fails closed (every production caller has one).
func gristPlatformDefaultRefusal(platform *lasuitev1alpha1.SuitePlatform, suite []lasuitev1alpha1.Component) string {
	if platform == nil {
		return "the platform of the Suite is not known, so Grist cannot tell whether its PostgreSQL and object storage are the ones that the platform gives to every Suite: nothing is made for it until it is"
	}
	var services []string
	if platformDefaultExternal(platform, suite, lasuitev1alpha1.ComponentPostgreSQL) {
		services = append(services, "PostgreSQL")
	}
	if platformDefaultExternal(platform, suite, lasuitev1alpha1.ComponentObjectStorage) {
		services = append(services, "object storage")
	}
	if len(services) == 0 {
		return ""
	}
	what := services[0]
	if len(services) == 2 {
		what += " and " + services[1]
	}
	return "Grist does not run on the external " + what + " that the platform gives to every Suite: every Suite would get the same database, the same bucket and the same credentials, until the isolation per Suite is done " +
		"(ADR-0024, D5 slice 2). Give this Suite its own service in spec.components (an external one with its own endpoint and credentials; a managed PostgreSQL also works); the other apps are not affected"
}
