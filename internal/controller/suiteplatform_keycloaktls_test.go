/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestTheTrustedAddressesAreStable checks what Keycloak trusts as the router: the machine network of the installation, or else the
// subnets of the nodes, when the routers run on the host network; the cluster network too when they run in pods (the pods of a
// tenant are then believed, and the note says it); never one address per node and never more than the field can hold, so that a
// node that comes or goes does not change the Keycloak resource and does not restart its pods; and, when the cluster does not say, the
// loopback alone: a Keycloak that is given nothing trusts every address (S1, S2 of the review).
func TestTheTrustedAddressesAreStable(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	network := func(cidrs ...string) *unstructured.Unstructured {
		entries := make([]any, 0, len(cidrs))
		for _, c := range cidrs {
			entries = append(entries, map[string]any{"cidr": c, "hostPrefix": int64(23)})
		}
		u := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"clusterNetwork": entries}}}
		u.SetGroupVersionKind(openShiftNetwork)
		u.SetName("cluster")
		return u
	}
	podNetwork := network("10.128.0.0/14")
	router := func(strategy string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"endpointPublishingStrategy": map[string]any{
			"type": strategy}}}}
		u.SetGroupVersionKind(ingressControllerGVK)
		u.SetNamespace(routerNamespace)
		u.SetName(routerName)
		return u
	}
	node := func(name string, ips ...string) *corev1.Node {
		n := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name}}
		for _, ip := range ips {
			n.Status.Addresses = append(n.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeInternalIP, Address: ip})
		}
		n.Status.Addresses = append(n.Status.Addresses, corev1.NodeAddress{Type: corev1.NodeExternalIP, Address: "203.0.113.9"})
		return n
	}
	installConfig := func(cidr string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-config-v1"},
			Data: map[string]string{"install-config": "networking:\n  machineNetwork:\n  - cidr: " + cidr + "\n"}}
	}
	platformOf := func(given ...string) *lasuitev1alpha1.SuitePlatform {
		sp := &lasuitev1alpha1.SuitePlatform{}
		sp.Spec.Identity.Keycloak.TrustedProxies = given
		return sp
	}
	runFor := func(sp *lasuitev1alpha1.SuitePlatform, objects ...client.Object) ([]string, string) {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
		got, note, err := (&SuitePlatformReconciler{Client: c, Scheme: scheme}).trustedProxies(context.Background(), sp)
		if err != nil {
			t.Fatal(err)
		}
		return got, note
	}
	run := func(objects ...client.Object) ([]string, string) { return runFor(platformOf(), objects...) }
	equal := func(got []string, want ...string) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	closed := []string{"127.0.0.1/32"}

	// Routers on the host network: the machine network of the installation when the cluster has it, and nodes do not count. The
	// pod network is not trusted, so a pod of a tenant is not believed.
	got, note := run(router("HostNetwork"), podNetwork, installConfig("192.168.10.0/24"), node("a", "192.168.10.5"), node("b", "192.168.10.6"))
	equal(got, "192.168.10.0/24")
	if note != "" {
		t.Errorf("a note for routers on the host network: %q", note)
	}
	// Otherwise the nodes, by subnet: two nodes in a subnet are one range, and a node that comes changes nothing.
	two, _ := run(router("HostNetwork"), node("a", "192.168.10.5"), node("b", "192.168.10.6"), node("c", "192.168.20.7"))
	equal(two, "192.168.10.0/24", "192.168.20.0/24")
	again, _ := run(router("HostNetwork"), node("a", "192.168.10.5"), node("b", "192.168.10.6"), node("c", "192.168.20.7"), node("d", "192.168.10.99"))
	equal(again, two...)
	// The external addresses are not the router's.
	for _, a := range two {
		if p, _ := netip.ParsePrefix(a); p.Contains(netip.MustParseAddr("203.0.113.9")) {
			t.Errorf("%s holds an external address", a)
		}
	}
	// Routers in pods: the pod network is trusted too, and the note says that a pod can forge the client address.
	got, note = run(router("LoadBalancerService"), podNetwork, installConfig("192.168.10.0/24"))
	equal(got, "10.128.0.0/14", "192.168.10.0/24")
	if !strings.Contains(note, "can be forged from the pod network") {
		t.Errorf("the note for routers in pods: %q", note)
	}
	// A pod network alone is still a list.
	got, _ = run(router("NodePortService"), podNetwork)
	equal(got, "10.128.0.0/14")
	// A range that is too wide is refused, whatever its source: the install-config, and the cluster network.
	got, _ = run(router("HostNetwork"), installConfig("0.0.0.0/0"), node("a", "192.168.10.5"))
	equal(got, "192.168.10.0/24")
	got, _ = run(router("LoadBalancerService"), network("0.0.0.0/0", "10.0.0.0/7"), installConfig("192.168.10.0/24"))
	equal(got, "192.168.10.0/24")
	got, _ = run(router("LoadBalancerService"), network("10.0.0.0/8"))
	equal(got, "10.0.0.0/8")
	// IPv6 nodes are gathered by /64.
	got, _ = run(router("HostNetwork"), node("a", "2001:db8:1:2::5"), node("b", "2001:db8:1:2::6"))
	equal(got, "2001:db8:1:2::/64")

	// When the cluster does not say, Keycloak trusts the loopback alone, and the note says so: never every address.
	for name, objects := range map[string][]client.Object{
		"no ingress controller":                   {podNetwork, installConfig("192.168.10.0/24")},
		"routers on the host network, no address": {router("HostNetwork"), podNetwork},
		"routers in pods, nothing else":           {router("LoadBalancerService")},
	} {
		got, note = run(objects...)
		equal(got, closed...)
		if got == nil || note == "" {
			t.Errorf("%s: note %q", name, note)
		}
	}
	// More ranges than the field holds: the loopback alone, and the note says to set them.
	many := make([]client.Object, 0, maxTrustedProxies+6)
	many = append(many, router("HostNetwork"))
	for i := range maxTrustedProxies + 5 {
		many = append(many, node(fmt.Sprintf("n%d", i), fmt.Sprintf("10.%d.0.1", i)))
	}
	got, note = run(many...)
	equal(got, closed...)
	if !strings.Contains(note, "more than 32 ranges") {
		t.Errorf("the note for too many ranges: %q", note)
	}
	// What the cluster admin gives is used as it is, with nothing read.
	got, note = runFor(platformOf("203.0.113.0/24"))
	equal(got, "203.0.113.0/24")
	if note != "" {
		t.Errorf("a note for a list that is given: %q", note)
	}
}
