/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// TestTheTrustedAddressesAreStable checks what Keycloak trusts as the router: the cluster network, and the machine network of the
// installation, or else the subnets of the nodes, never one address per node and never more than the field can hold, so that a node
// that comes or goes does not change the Keycloak resource and does not restart its pods.
func TestTheTrustedAddressesAreStable(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	network := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"clusterNetwork": []any{
		map[string]any{"cidr": "10.128.0.0/14", "hostPrefix": int64(23)}}}}}
	network.SetGroupVersionKind(openShiftNetwork)
	network.SetName("cluster")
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
	run := func(objects ...client.Object) []string {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
		got, err := (&SuitePlatformReconciler{Client: c, Scheme: scheme}).trustedProxies(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	equal := func(got []string, want ...string) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("got %v, want %v", got, want)
		}
	}

	// The machine network of the installation is used when the cluster has it: nodes do not count.
	equal(run(network, installConfig("192.168.10.0/24"), node("a", "192.168.10.5"), node("b", "192.168.10.6")), "10.128.0.0/14", "192.168.10.0/24")
	// Otherwise the nodes, by subnet: two nodes in a subnet are one range, and a node that comes changes nothing.
	two := run(network, node("a", "192.168.10.5"), node("b", "192.168.10.6"), node("c", "192.168.20.7"))
	equal(two, "10.128.0.0/14", "192.168.10.0/24", "192.168.20.0/24")
	equal(run(network, node("a", "192.168.10.5"), node("b", "192.168.10.6"), node("c", "192.168.20.7"), node("d", "192.168.10.99")), two...)
	// The external addresses are not the router's.
	for _, a := range two {
		if p, _ := netip.ParsePrefix(a); p.Contains(netip.MustParseAddr("203.0.113.9")) {
			t.Errorf("%s holds an external address", a)
		}
	}
	// A cluster network alone, with no nodes and no install-config, is still a list; nothing at all is nothing.
	equal(run(network), "10.128.0.0/14")
	equal(run())
	// A range that is too wide is refused in the install-config (fewer than 8 bits), and the nodes are used.
	equal(run(installConfig("0.0.0.0/0"), node("a", "192.168.10.5")), "192.168.10.0/24")
	// More ranges than the field holds: none, and the note says to set them.
	many := make([]client.Object, 0, maxTrustedProxies+5)
	for i := range maxTrustedProxies + 5 {
		many = append(many, node(fmt.Sprintf("n%d", i), fmt.Sprintf("10.%d.0.1", i)))
	}
	equal(run(many...))
	// IPv6 nodes are gathered by /64.
	equal(run(node("a", "2001:db8:1:2::5"), node("b", "2001:db8:1:2::6")), "2001:db8:1:2::/64")
}
