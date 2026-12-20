/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/apps/connection"
)

// TestGristPodFieldsThatPlaceOrReachAPodEqualTheRender (review Q3 of lsn-security): tolerations, nodeSelector, priorityClassName, annotations, a renamed port, terminationMessagePath, hostUsers, dnsPolicy, hostname
// and subdomain are compared with the render on the workloads and on the Pods. On a Pod of the cluster only what the cluster sets is accepted: the node, the two tolerations of the admission, the default DNS policy, the
// name and the subdomain that the StatefulSet gives, and the annotations of clusterPodAnnotations. Not verified on a real cluster: the values below come from the documentation of each component.
func TestGristPodFieldsThatPlaceOrReachAPodEqualTheRender(t *testing.T) {
	type mutation struct {
		name  string
		apply func(spec, c map[string]any)
	}
	hostile := []mutation{
		{"a toleration of everything", func(s, _ map[string]any) { s["tolerations"] = []any{map[string]any{"operator": "Exists"}} }},
		{"a toleration that is not a default", func(s, _ map[string]any) {
			s["tolerations"] = []any{map[string]any{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}}
		}},
		{"a default toleration with another delay", func(s, _ map[string]any) {
			s["tolerations"] = []any{map[string]any{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": int64(31536000)}}
		}},
		{"a node selector", func(s, _ map[string]any) {
			s["nodeSelector"] = map[string]any{"node-role.kubernetes.io/control-plane": ""}
		}},
		{"a priority class", func(s, _ map[string]any) { s["priorityClassName"] = "system-cluster-critical" }},
		{"hostUsers", func(s, _ map[string]any) { s["hostUsers"] = true }},
		{"a DNS policy of the host", func(s, _ map[string]any) { s["dnsPolicy"] = "Default" }},
		{"a hostname that is not the pod's", func(s, _ map[string]any) { s["hostname"] = "evil" }},
		{"a subdomain that is not the headless Service", func(s, _ map[string]any) { s["subdomain"] = "evil" }},
		{"a topology spread constraint", func(s, _ map[string]any) { s["topologySpreadConstraints"] = []any{map[string]any{"maxSkew": int64(1)}} }},
		{"a pod annotation (a network attachment)", func(_, _ map[string]any) {}}, // set below, on the metadata
		{"the port http renamed", func(_, c map[string]any) { c["ports"].([]any)[0].(map[string]any)["name"] = "ssh" }},
		{"the port http moved to 22", func(_, c map[string]any) { c["ports"].([]any)[0].(map[string]any)["containerPort"] = int64(22) }},
		{"a second port", func(_, c map[string]any) {
			c["ports"] = append(c["ports"].([]any), map[string]any{"name": "x", "containerPort": int64(9000)})
		}},
		{"another termination message path", func(_, c map[string]any) { c["terminationMessagePath"] = "/etc/passwd" }},
	}
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		res := renderGrist(t, p, nil)
		// what the API server gives a workload that is read back is accepted: the default DNS policy, the defaults of the termination message and the protocol of the port
		read := copyObjects(objects(res))
		for _, kind := range []string{"Deployment", "StatefulSet"} {
			spec, write := podOf(t, read, kind)
			spec["dnsPolicy"] = "ClusterFirst"
			firstContainer(spec)["terminationMessagePath"] = "/dev/termination-log"
			firstContainer(spec)["terminationMessagePolicy"] = "File"
			firstContainer(spec)["ports"].([]any)[0].(map[string]any)["protocol"] = "TCP"
			write(spec)
		}
		if got := EffectViolations(read, Effect(p)); len(got) != 0 {
			t.Errorf("openshift %v: the defaults of the API server on a workload are refused: %v", openshift, got)
		}
		// what the cluster sets is accepted on a Pod
		pods := podsOf(t, copyObjects(objects(res)))
		for i, pod := range pods {
			spec := pod.Object["spec"].(map[string]any)
			spec["nodeName"] = "node-1"
			spec["dnsPolicy"] = "ClusterFirst"
			spec["tolerations"] = []any{
				map[string]any{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": int64(300)},
				map[string]any{"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": int64(300)}}
			spec["hostname"] = pod.GetName()
			if i == 1 {
				spec["subdomain"] = p.Name + "-doc"
			}
			firstContainer(spec)["terminationMessagePath"] = "/dev/termination-log"
			firstContainer(spec)["ports"].([]any)[0].(map[string]any)["protocol"] = "TCP"
			annotations := map[string]string{connection.AnnotationConnectionsHash: "0123", "k8s.v1.cni.cncf.io/network-status": "[]"}
			if openshift {
				annotations["openshift.io/scc"] = "restricted-v2"
				annotations["security.openshift.io/validated-scc-subject-type"] = "user"
				annotations["k8s.ovn.org/pod-networks"] = "{}"
			}
			pod.SetAnnotations(annotations)
			firstContainer(spec)["securityContext"].(map[string]any)["procMount"] = "Default"
		}
		all := append(copyObjects(objects(res)), pods...)
		if got := EffectViolations(all, Effect(p)); len(got) != 0 {
			t.Errorf("openshift %v: what the cluster sets is refused: %v", openshift, got)
		}
		if !openshift {
			// the annotations that OpenShift sets are refused on Kubernetes (review C-4)
			pods[0].SetAnnotations(map[string]string{connection.AnnotationConnectionsHash: "0123", "openshift.io/scc": "restricted-v2"})
			if got := strings.Join(EffectViolations(append(copyObjects(objects(res)), pods...), Effect(p)), "\n"); !strings.Contains(got, "openshift.io/scc") {
				t.Errorf("an OpenShift annotation on Kubernetes is accepted: %s", got)
			}
		}
		for _, m := range hostile {
			for _, kind := range []string{"Deployment", "StatefulSet"} {
				objs := copyObjects(objects(res))
				spec, write := podOf(t, objs, kind)
				m.apply(spec, firstContainer(spec))
				write(spec)
				if m.name == "a pod annotation (a network attachment)" {
					for _, u := range objs {
						if u.GetKind() == kind {
							u.Object["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"] = map[string]any{"k8s.v1.cni.cncf.io/networks": "tenant/net"}
						}
					}
				}
				if got := EffectViolations(objs, Effect(p)); len(got) == 0 {
					t.Errorf("openshift %v, %s, %s: accepted", openshift, kind, m.name)
				}
			}
			for i := range 2 {
				ps := podsOf(t, copyObjects(objects(res)))
				m.apply(ps[i].Object["spec"].(map[string]any), firstContainer(ps[i].Object["spec"].(map[string]any)))
				if m.name == "a pod annotation (a network attachment)" {
					ps[i].SetAnnotations(map[string]string{"k8s.v1.cni.cncf.io/networks": "tenant/net"})
				}
				if got := strings.Join(EffectViolations(append(copyObjects(objects(res)), ps...), Effect(p)), "\n"); !strings.Contains(got, "Pod/") {
					t.Errorf("openshift %v, pod %d, %s: the live pod is accepted: %s", openshift, i, m.name, got)
				}
			}
		}
		// the annotations that the cluster sets are not accepted on a template, and a key that is not in the list is refused on a Pod
		ps := podsOf(t, copyObjects(objects(res)))
		ps[0].SetAnnotations(map[string]string{"io.kubernetes.cri-o.Devices": "/dev/mem", "container.apparmor.security.beta.kubernetes.io/grist": "unconfined"})
		if got := EffectViolations(append(copyObjects(objects(res)), ps...), Effect(p)); len(got) < 2 {
			t.Errorf("openshift %v: a device and an AppArmor annotation are accepted on a Pod: %v", openshift, got)
		}
	}
}

// TestGristChartRefusesAPlacement (decision of 2026-12-20: no placement for Grist in v0.11): with no published release that limits the values, a user value could ask for a placement; the
// chart has none, and every placement key under home or docWorkers fails the render instead of being ignored. The effect assertion still refuses a placement on a live object (above).
func TestGristChartRefusesAPlacement(t *testing.T) {
	keys := map[string]any{
		"tolerations": []any{map[string]any{"operator": "Exists"}}, "nodeSelector": map[string]any{"node-role.kubernetes.io/control-plane": ""},
		"priorityClassName": "system-cluster-critical", "affinity": map[string]any{"nodeAffinity": map[string]any{}}, "nodeName": "n1", "runtimeClassName": "kata",
		"topologySpreadConstraints": []any{map[string]any{"maxSkew": 1}}, "schedulingGates": []any{map[string]any{"name": "g"}},
	}
	for _, role := range []string{"home", "docWorkers"} {
		for k, v := range keys {
			_, err := renderGristErr(testParams(false), map[string]any{role: map[string]any{k: v}}, false)
			if err == nil || !strings.Contains(err.Error(), k+" is not supported: this chart has no placement") {
				t.Errorf("%s.%s: the render is not refused: %v", role, k, err)
			}
		}
	}
	if _, err := renderGristErr(testParams(false), nil, false); err != nil {
		t.Fatalf("no placement: %v", err)
	}
}
