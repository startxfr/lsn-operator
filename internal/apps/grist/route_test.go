/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"fmt"
	"slices"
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
			routeShape(t, fmt.Sprintf("openshift %v, %d workers", openshift, workers), objs, hosts)
		}
	}
	// Paths that Grist serves as /boot and that no route can refuse, because the server rewrites them before it matches its routes. They are closed in the server: the patch of the fork
	// (lsn-startx-context WP-0014 T9, fix/boot-key-in-service 95214c9aa) gives no boot key while the install is in service with an external login, whatever the path. The lab gate (lsn-operator WP-0014 T12)
	// sends each of them with the real key and wants 401.
	for name, why := range map[string]string{
		"case variants (/BOOT, /Boot, /boot/Verify-Boot-Key)":           "Express matches routes case-insensitively, the routers do not",
		"an org prefix (/o/x/boot/login)":                               "extractOrg removes /o/<org> before the boot routes are matched; with GRIST_SINGLE_ORG any org value is accepted",
		"a doc-worker prefix (/dw/x/boot/verify-boot-key)":              "the /dw/<worker> prefix is removed first, whatever it holds",
		"both prefixes (/dw/x/o/y/boot/login)":                          "the two rewrites above, one after the other",
		"the X-Boot-Key header on any route (POST /api/orgs, /api/...)": "the header gives the install administrator on any API route (Authorizer)",
	} {
		t.Run(name, func(t *testing.T) {
			t.Skip("not refused by the routes: " + why + ". Closed in the server by the fork patch (lsn-startx-context WP-0014 T9); checked with the real key by the lab gate (lsn-operator WP-0014 T12)")
		})
	}
}

// routeShape (review C2 of lsn-security): the shape that makes routedTo a faithful model of the routers. An Ingress path is a Prefix (an Exact /boot would let /boot/login through), each host has
// exactly the two rules / and /boot, a Route sends to one Service (no alternateBackends, which split the traffic) and the Services are ClusterIP.
func routeShape(t *testing.T, where string, objs []*unstructured.Unstructured, hosts map[string]string) {
	t.Helper()
	rules := map[string][]string{}
	for _, u := range objs {
		switch u.GetKind() {
		case "Ingress":
			ingressRules, _, _ := unstructured.NestedSlice(u.Object, "spec", "rules")
			for _, r := range ingressRules {
				rm, _ := r.(map[string]any)
				host, _ := rm["host"].(string)
				http, _ := rm["http"].(map[string]any)
				for _, it := range asList(http["paths"]) {
					pm, _ := it.(map[string]any)
					path, _ := pm["path"].(string)
					if pt, _ := pm["pathType"].(string); pt != "Prefix" {
						t.Errorf("%s: Ingress %s, %s%s: pathType %q, want Prefix", where, u.GetName(), host, path, pt)
					}
					rules[host] = append(rules[host], path)
				}
			}
		case "Route":
			host, _, _ := unstructured.NestedString(u.Object, "spec", "host")
			path, _, _ := unstructured.NestedString(u.Object, "spec", "path")
			if alt, found, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", "alternateBackends"); found && !emptyValue(alt) {
				t.Errorf("%s: Route %s has alternateBackends", where, u.GetName())
			}
			if kind, _, _ := unstructured.NestedString(u.Object, "spec", "to", "kind"); kind != "" && kind != "Service" {
				t.Errorf("%s: Route %s sends to a %s", where, u.GetName(), kind)
			}
			if path == "" {
				path = "/"
			}
			rules[host] = append(rules[host], path)
		case "Service":
			if typ, _, _ := unstructured.NestedString(u.Object, "spec", "type"); typ != "" && typ != "ClusterIP" {
				t.Errorf("%s: Service %s is of type %s", where, u.GetName(), typ)
			}
		}
	}
	for host := range hosts {
		got := rules[host]
		slices.Sort(got)
		if !slices.Equal(got, []string{"/", "/boot"}) {
			t.Errorf("%s: %s has the rules %v, want / and /boot", where, host, got)
		}
	}
	if len(rules) != len(hosts) {
		t.Errorf("%s: the routes serve %d hosts, want %d", where, len(rules), len(hosts))
	}
}
