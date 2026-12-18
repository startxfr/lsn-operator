package controller

import (
	"context"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// noNodeCache is the client of the manager as it is without the right to watch Nodes: the first List of Nodes through it would start an
// informer that never syncs. A read of the addresses of the nodes must go through the API reader, bounded.
type noNodeCache struct {
	client.Client
	t *testing.T
}

func (c noNodeCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.NodeList); ok {
		c.t.Error("the Nodes were listed through the cache of the manager")
	}
	return c.Client.List(ctx, list, opts...)
}

// moreNodes answers a read of Nodes as an API server does when the list is longer than the limit that was asked.
type moreNodes struct{ client.Client }

func (c moreNodes) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := c.Client.List(ctx, list, opts...); err != nil {
		return err
	}
	if nodes, ok := list.(*corev1.NodeList); ok {
		nodes.Continue = "more"
	}
	return nil
}

func TestTheNodesAreReadThroughTheAPIReaderAndTheirNumberIsBounded(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	router := func(strategy string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"endpointPublishingStrategy": map[string]any{"type": strategy}}}}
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
		return n
	}
	objects := []client.Object{router("HostNetwork"), node("a", "192.168.10.5"), node("b", "192.168.20.5")}
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()

	got, note, err := (&SuitePlatformReconciler{Client: noNodeCache{api, t}, APIReader: api, Scheme: scheme}).
		trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[192.168.10.0/24 192.168.20.0/24]" || note != "" {
		t.Errorf("got %v with the note %q", got, note)
	}

	got, note, err = (&SuitePlatformReconciler{Client: api, APIReader: moreNodes{api}, Scheme: scheme}).
		trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[127.0.0.1/32]" || note == "" {
		t.Errorf("a cluster with more nodes than one read takes: got %v with the note %q, want the loopback alone and a note", got, note)
	}

	// An IPv4 address that a node reports as an IPv6 one is an IPv4 address: as a /64 it would cover every IPv4 address.
	mapped := fake.NewClientBuilder().WithScheme(scheme).WithObjects(router("HostNetwork"), node("a", "::ffff:192.168.10.5")).Build()
	got, _, err = (&SuitePlatformReconciler{Client: mapped, Scheme: scheme}).trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[192.168.10.0/24]" {
		t.Errorf("an IPv4-mapped address: got %v, want the /24", got)
	}
}

// An ingress controller that does not say how its routers are published is not one that runs them in pods: it must not widen the trust
// to the pod network.
func TestAnIngressControllerThatSaysNothingOfItsRoutersWidensNothing(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	router := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{}}}
	router.SetGroupVersionKind(ingressControllerGVK)
	router.SetNamespace(routerNamespace)
	router.SetName(routerName)
	network := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"clusterNetwork": []any{
		map[string]any{"cidr": "10.128.0.0/14"}}}}}
	network.SetGroupVersionKind(openShiftNetwork)
	network.SetName("cluster")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(router, network).Build()
	got, note, err := (&SuitePlatformReconciler{Client: c, Scheme: scheme}).trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[127.0.0.1/32]" || note == "" {
		t.Errorf("got %v with the note %q, want the loopback alone and a note", got, note)
	}
}

// When the cluster network cannot be read, the routers in pods trust nothing of it, and the note does not say that they do.
func TestTheNoteOfRoutersInPodsIsOnlyWrittenWhenThePodNetworkIsTrusted(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	router := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"endpointPublishingStrategy": map[string]any{
		"type": "LoadBalancerService"}}}}
	router.SetGroupVersionKind(ingressControllerGVK)
	router.SetNamespace(routerNamespace)
	router.SetName(routerName)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cluster-config-v1"},
		Data: map[string]string{"install-config": "networking:\n  machineNetwork:\n  - cidr: 192.168.10.0/24\n"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(router, cm).Build()
	got, note, err := (&SuitePlatformReconciler{Client: c, Scheme: scheme}).trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[192.168.10.0/24]" || note != "" {
		t.Errorf("got %v with the note %q: no pod network was read, so none is trusted and none is claimed", got, note)
	}
}
