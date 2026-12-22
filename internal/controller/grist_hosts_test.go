/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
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

// The call site of gristHostsRefusal (lsn-security's R11 on fb02f7b, M5): the values of a Grist go through it, before the image is read, with the
// four connections set, the community edition and a release that limits the values; a mutant that deletes the call leaves every other unit test green.
func TestGristValuesRefuseAnUntrustedHostnameThatIsNoDNSName(t *testing.T) {
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
	for _, tc := range []struct {
		name, untrusted, workers string
		refused                  bool
	}{
		{"an address as the untrusted hostname", "10.0.0.1", "example.com", true},
		{"an upper-case workers domain", "content.example.net", "Example.com", true},
		{"two DNS names reach the next check (the release has no image)", "content.example.net", "example.com", false},
	} {
		g := &lasuitev1alpha1.Grist{}
		g.Spec.Edition = lasuitev1alpha1.GristEditionCommunity
		g.Spec.Hostname, g.Spec.UntrustedHostname, g.Spec.WorkersDomain = "grist.example.com", tc.untrusted, tc.workers
		g.Spec.Connections = lasuitev1alpha1.AppConnections{Database: ref("db"), Cache: ref("cache"), ObjectStorage: ref("s3"), OIDC: ref("oidc")}
		_, stop := gristApp{enabled: true}.valuesWithRelease(context.Background(), &appReconciler{}, g, nil, release.App{AllowedValues: []string{}})
		if stop == nil {
			t.Errorf("%s: no step", tc.name)
			continue
		}
		want, wantReason := stateDegraded, lasuitev1alpha1.ReasonDomainNotAllowed
		if !tc.refused {
			wantReason = lasuitev1alpha1.ReasonReleaseUnavailable
		}
		if stop.state != want || stop.reason != wantReason || stop.requeue != 0 {
			t.Errorf("%s: got %v %s %q (requeue %v), want Degraded %s with requeue 0", tc.name, stop.state, stop.reason, stop.message, stop.requeue, wantReason)
		}
	}
}
