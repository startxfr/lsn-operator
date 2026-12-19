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
	// The string is tried at every indentation that a pod, a container or a claim uses, so that a value that is written bare lands as a key at the level it aims at. One that does not parse is
	// refused by the renderer, which is not proof that the chart quotes it: the indented ones are.
	// Two payloads, a key of a pod and a key of a container, so that the one that the level of the value takes is a valid key there and is not refused by the renderer for being unknown.
	evils := make([]string, 0, 16)
	for _, first := range []string{"abc", "Always"} { // a word, and a valid pull policy: whichever the field takes first
		for _, n := range []int{6, 8, 10, 12} {
			for _, payload := range []string{"hostNetwork: true", "securityContext: {privileged: true}"} {
				evils = append(evils, first+"\n"+strings.Repeat(" ", n)+payload)
			}
		}
	}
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
		set := evils
		if openshift {
			set = evils[:4] // the templates are the same on OpenShift: a pod level and a container level indentation
		}
		for _, path := range paths {
			t.Run(fmt.Sprintf("openshift=%v/%s", openshift, path), func(t *testing.T) {
				t.Parallel()
				for _, evil := range set {
					res, err := renderGristErr(p, nest(path, evil), false)
					if err != nil {
						continue // refused by the chart or by the renderer: nothing is rendered
					}
					for _, u := range objects(res) {
						text := fmt.Sprint(u.Object)
						if strings.Contains(text, "hostNetwork") || strings.Contains(text, "privileged") {
							t.Errorf("the value became structure: %s %s", u.GetKind(), u.GetName())
						}
					}
					if got := EffectViolations(objects(res), Effect(p)); len(got) > 0 {
						t.Errorf("the pods are refused: %v", got)
					}
				}
			})
		}
		// a user CA that the operator did not give
		res := renderGrist(t, p, map[string]any{"oidc": map[string]any{"ca": map[string]any{"secret": "tenant-secret", "key": "ca.crt"}}})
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
