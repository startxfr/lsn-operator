/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"fmt"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// routedTo says which Service a request for host and path reaches in the rendered objects: an Ingress (the path rules of a host, the longest prefix wins) or an OpenShift Route (the host, and the path when it
// has one, the longest wins). Paths are case-sensitive, as in both routers. An empty answer means that nothing serves the request.
func routedTo(objs []*unstructured.Unstructured, host, path string) string {
	best, bestLen := "", -1
	match := func(rule, request string) bool {
		return rule == "" || rule == "/" || request == rule || strings.HasPrefix(request, strings.TrimSuffix(rule, "/")+"/")
	}
	consider := func(rule, service string) {
		if match(rule, path) && len(rule) > bestLen {
			best, bestLen = service, len(rule)
		}
	}
	for _, u := range objs {
		switch u.GetKind() {
		case "Ingress":
			rules, _, _ := unstructured.NestedSlice(u.Object, "spec", "rules")
			for _, r := range rules {
				rm, _ := r.(map[string]any)
				if h, _ := rm["host"].(string); h != host {
					continue
				}
				http, _ := rm["http"].(map[string]any)
				for _, it := range asList(http["paths"]) {
					pm, _ := it.(map[string]any)
					rule, _ := pm["path"].(string)
					backend, _, _ := unstructured.NestedString(pm, "backend", "service", "name")
					consider(rule, backend)
				}
			}
		case "Route":
			if h, _, _ := unstructured.NestedString(u.Object, "spec", "host"); h != host {
				continue
			}
			rule, _, _ := unstructured.NestedString(u.Object, "spec", "path")
			service, _, _ := unstructured.NestedString(u.Object, "spec", "to", "name")
			consider(rule, service)
		}
	}
	return best
}

// TestGristRouteRefusesBoot (review S-H of lsn-security, ADR-0031 requirement 9): on every host of the app (the application, the untrusted content, each doc worker), a request for /boot or anything under it
// reaches the deny Service, which has no selector and so no endpoint, and never a Service of Grist; every other path reaches the Service of its host. The test reads the rendered Ingresses and Routes,
// on Kubernetes and on OpenShift, with one and several workers. It fails on a route that points /boot at Grist (the mutant that did it passed go test before).
func TestGristRouteRefusesBoot(t *testing.T) {
	bootPaths := []string{"/boot", "/boot/", "/boot/verify-boot-key", "/boot/login", "/boot/anything/else", "/boot?next=/"}
	for _, openshift := range []bool{false, true} {
		for _, workers := range []int32{1, 3} {
			p := testParams(openshift)
			p.DocWorkers = workers
			objs := objects(renderGrist(t, p, nil))
			deny := p.Name + "-deny"
			hosts := map[string]string{p.Hostname: p.Name + "-home", p.UntrustedHostname: p.Name + "-home"}
			for i := range workers {
				hosts[fmt.Sprintf("%s-doc-%d.%s", p.Name, i, p.WorkersDomain)] = fmt.Sprintf("%s-doc-%d", p.Name, i)
			}
			for host, service := range hosts {
				for _, path := range bootPaths {
					if got := routedTo(objs, host, strings.SplitN(path, "?", 2)[0]); got != deny {
						t.Errorf("openshift %v, %d workers, %s%s: reaches %q, want the deny Service", openshift, workers, host, path, got)
					}
				}
				for _, path := range []string{"/", "/o/docs", "/api/docs", "/bootstrap", "/admin", "/status"} {
					if got := routedTo(objs, host, path); got != service {
						t.Errorf("openshift %v, %d workers, %s%s: reaches %q, want %q", openshift, workers, host, path, got, service)
					}
				}
			}
			// the deny Service has no selector: no pod can be selected into it, and no endpoint exists for it
			found := false
			for _, u := range objs {
				if u.GetKind() == "Service" && u.GetName() == deny {
					found = true
					if sel, _, _ := unstructured.NestedMap(u.Object, "spec", "selector"); len(sel) != 0 {
						t.Errorf("openshift %v: the deny Service has a selector", openshift)
					}
				}
			}
			if !found {
				t.Errorf("openshift %v: there is no deny Service", openshift)
			}
		}
	}
	t.Run("case variants", func(t *testing.T) {
		t.Skip("T9 (fork WP-0014): Grist routes /BOOT, /Boot and /boot/Verify-Boot-Key like /boot (Express is case-insensitive, the routers are not), so the routes cannot refuse them; the patch of the fork makes the routing case-sensitive or turns the boot login off with OIDC. Until it is in the image, --enable-grist stays off and the lab gate tests /BOOT and /Boot")
	})
}
