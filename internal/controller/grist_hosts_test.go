/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// The untrusted hostname and the workers domain of a Grist reach its Routes, APP_UNTRUSTED_URL and the hosts of the doc workers as written
// (lsn-security's R11 on the hostname guard of v0.11.3): a Grist that no Suite owns refuses one that is no lowercase DNS name, as the Suite
// does for its own (suiteHostnames) and publicURL does for spec.hostname.
func TestGristRefusesAnUntrustedHostnameOrWorkersDomainThatIsNoDNSName(t *testing.T) {
	for _, tc := range []struct {
		name, untrusted, workers string
		refused                  bool
	}{
		{"two DNS names", "grist-content.example.net", "example.com", false},
		{"an upper-case untrusted hostname", "Grist-Content.example.net", "example.com", true},
		{"an untrusted hostname with a path", "grist-content.example.net/x", "example.com", true},
		{"an address as the untrusted hostname", "10.0.0.1", "example.com", true},
		{"a single label as the workers domain", "grist-content.example.net", "localhost", true},
		{"a workers domain with a port", "grist-content.example.net", "example.com:8080", true},
	} {
		g := &lasuitev1alpha1.Grist{}
		g.Spec.UntrustedHostname, g.Spec.WorkersDomain = tc.untrusted, tc.workers
		stop := gristHostsRefusal(g)
		if (stop != nil) != tc.refused {
			t.Errorf("%s: got %+v, want refused %v", tc.name, stop, tc.refused)
			continue
		}
		if stop != nil && (stop.state != stateDegraded || stop.reason != lasuitev1alpha1.ReasonDomainNotAllowed) {
			t.Errorf("%s: got state %v reason %s, want Degraded DomainNotAllowed", tc.name, stop.state, stop.reason)
		}
	}
}
