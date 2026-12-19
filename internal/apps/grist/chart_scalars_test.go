/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"fmt"
	"strings"
	"testing"
)

// TestGristChartFreeScalarsCannotBecomeStructure (review M1 and M2): a newline-bearing string in each free value of the chart is refused by the chart or leaves the pods as the operator
// wants them: no key such as hostNetwork appears, and a user oidc.ca does not mount a Secret of the tenant as the CA of Node.
func TestGristChartFreeScalarsCannotBecomeStructure(t *testing.T) {
	const evil = "abc\nhostNetwork: true\nvolumes: [{name: x, hostPath: {path: /}}]"
	nest := func(path string, v any) map[string]any {
		parts := strings.Split(path, ".")
		out := map[string]any{parts[len(parts)-1]: v}
		for i := len(parts) - 2; i >= 0; i-- {
			out = map[string]any{parts[i]: out}
		}
		return out
	}
	paths := []string{"imagePullPolicy", "home.priorityClassName", "docWorkers.priorityClassName", "docWorkers.persistence.storageClassName",
		"docWorkers.persistence.size", "home.replicas", "docWorkers.replicas", "ingress.className", "ingress.tlsSecretName", "securityContext.runAsUser",
		"securityContext.runAsGroup", "securityContext.fsGroup", "oidc.ca.key", "oidc.ca.secret", "fullnameOverride", "database.secret", "database.keys.host",
		"cache.secret", "cache.key", "storage.secret", "storage.keys.bucket", "storage.host", "oidc.secret", "oidc.keys.clientId", "generated.secret",
		"generated.keys.session", "hostname", "untrustedHostname", "workersDomain", "singleOrg", "adminEmail", "oidc.issuer"}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		p.OIDC.CA = false // with no CA of its own, a user oidc.ca must not mount anything
		for _, path := range paths {
			user := nest(path, evil)
			res, err := renderGristErr(p, user, false)
			if err != nil {
				continue // refused by the chart: nothing is rendered
			}
			for _, u := range objects(res) {
				text := fmt.Sprint(u.Object)
				if strings.Contains(text, "hostNetwork") || strings.Contains(text, "hostPath") {
					t.Errorf("openshift %v, %s: the value became structure: %s %s", openshift, path, u.GetKind(), u.GetName())
				}
			}
			if got := EffectViolations(objects(res), Effect(p)); len(got) > 0 {
				t.Errorf("openshift %v, %s: the pods are refused: %v", openshift, path, got)
			}
		}
		// a user CA that the operator did not give
		res := renderGrist(t, p, map[string]any{"oidc": map[string]any{"ca": map[string]any{"secret": "tenant-secret", "key": "ca.crt"}}}, false)
		for _, u := range objects(res) {
			if strings.Contains(fmt.Sprint(u.Object), "tenant-secret") {
				t.Errorf("openshift %v: a Secret of the tenant is mounted as the CA of Node: %s", openshift, u.GetName())
			}
		}
		if got := EffectViolations(objects(res), Effect(p)); len(got) > 0 {
			t.Errorf("openshift %v: user oidc.ca: %v", openshift, got)
		}
	}
}
