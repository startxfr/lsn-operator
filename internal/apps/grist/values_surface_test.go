/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"slices"
	"strings"
	"testing"
)

// TestGristReleaseDoesNotListWhatThePlatformOwns (review S-J of lsn-security): while no published release limits the values, the chart and the effect assertion hold on their own; the release of the tests lists
// the few values that a user may set, and none of the ones below: placement, priority class, pod annotations (a network attachment), the doc workers' own settings, the annotations and the class of the
// ingress (a snippet of the controller). Each is ignored by the render, reported as not allowed, and leaves the pods and the routes as the operator wants them.
func TestGristReleaseDoesNotListWhatThePlatformOwns(t *testing.T) {
	user := map[string]map[string]any{
		"home.tolerations":             {"home": map[string]any{"tolerations": []any{map[string]any{"operator": "Exists"}}}},
		"home.nodeSelector":            {"home": map[string]any{"nodeSelector": map[string]any{"node-role.kubernetes.io/control-plane": ""}}},
		"home.priorityClassName":       {"home": map[string]any{"priorityClassName": "system-cluster-critical"}},
		"home.podAnnotations":          {"home": map[string]any{"podAnnotations": map[string]any{"k8s.v1.cni.cncf.io/networks": "tenant/net"}}},
		"docWorkers.priorityClassName": {"docWorkers": map[string]any{"priorityClassName": "system-cluster-critical"}},
		"docWorkers.nodeSelector":      {"docWorkers": map[string]any{"nodeSelector": map[string]any{"x": "y"}}},
		"docWorkers.tolerations":       {"docWorkers": map[string]any{"tolerations": []any{map[string]any{"operator": "Exists"}}}},
		"docWorkers.podAnnotations":    {"docWorkers": map[string]any{"podAnnotations": map[string]any{"k8s.v1.cni.cncf.io/networks": "tenant/net"}}},
		"docWorkers.replicas":          {"docWorkers": map[string]any{"replicas": 50}},
		"ingress.annotations":          {"ingress": map[string]any{"annotations": map[string]any{"nginx.ingress.kubernetes.io/server-snippet": "return 200;"}}},
		"ingress.className":            {"ingress": map[string]any{"className": "evil"}},
		"ingress.tlsSecretName":        {"ingress": map[string]any{"tlsSecretName": "tenant-tls"}},
		"extraEnv":                     {"extraEnv": []any{map[string]any{"name": "GRIST_BOOT_KEY", "value": "x"}}},
		"image":                        {"image": "registry.example.com/evil/shell@sha256:" + "9999999999999999999999999999999999999999999999999999999999999999"},
	}
	for _, openshift := range []bool{false, true} {
		for path, values := range user {
			p := testParams(openshift)
			res, err := renderGristErr(p, values, true) // with the list of the release
			if err != nil {
				t.Errorf("openshift %v, %s: %v", openshift, path, err)
				continue
			}
			if !slices.ContainsFunc(res.NotAllowed, func(got string) bool {
				return got == path || strings.HasPrefix(got, path+".") || strings.HasPrefix(got, path+"[")
			}) {
				t.Errorf("openshift %v, %s: not reported as a value that the release does not allow: %v", openshift, path, res.NotAllowed)
			}
			if got := EffectViolations(objects(res), Effect(p)); len(got) != 0 {
				t.Errorf("openshift %v, %s: %v", openshift, path, got)
			}
		}
	}
}

// TestGristChartRefusesTheAnnotationsOfThePlatform (review S-J): with no list in the release, a snippet of the ingress controller, the URL of an external authentication, a network attachment, a sidecar
// injection or a security context constraint cannot be written as an annotation of the pods or of the ingress: the chart fails, naming no value.
func TestGristChartRefusesTheAnnotationsOfThePlatform(t *testing.T) {
	keys := []string{"nginx.ingress.kubernetes.io/server-snippet", "nginx.ingress.kubernetes.io/configuration-snippet", "nginx.ingress.kubernetes.io/auth-url", "k8s.v1.cni.cncf.io/networks",
		"sidecar.istio.io/inject", "openshift.io/scc", "io.kubernetes.cri-o.Devices"}
	where := map[string]func(k string) map[string]any{
		"home.podAnnotations": func(k string) map[string]any {
			return map[string]any{"home": map[string]any{"podAnnotations": map[string]any{k: "x"}}}
		},
		"docWorkers.podAnnotations": func(k string) map[string]any {
			return map[string]any{"docWorkers": map[string]any{"podAnnotations": map[string]any{k: "x"}}}
		},
		"ingress.annotations": func(k string) map[string]any {
			return map[string]any{"ingress": map[string]any{"annotations": map[string]any{k: "x"}}}
		},
	}
	for name, make := range where {
		for _, k := range keys {
			// the ingress annotations are rendered on Kubernetes only
			if _, err := renderGristErr(testParams(false), make(k), false); err == nil {
				t.Errorf("%s: the key %s is accepted", name, k)
			}
		}
	}
	// a harmless annotation stays possible
	if _, err := renderGristErr(testParams(false), map[string]any{"ingress": map[string]any{"annotations": map[string]any{"nginx.ingress.kubernetes.io/proxy-body-size": "50m"}}}, false); err != nil {
		t.Errorf("a harmless annotation is refused: %v", err)
	}
}
