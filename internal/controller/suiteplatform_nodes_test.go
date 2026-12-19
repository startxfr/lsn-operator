package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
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

// moreNodes answers a read of Nodes as an API server does when the list is longer than the limit that was asked: only when one was
// asked, and the same limit is recorded.
type moreNodes struct {
	client.Client
	asked *int64
}

func (c moreNodes) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := c.Client.List(ctx, list, opts...); err != nil {
		return err
	}
	if nodes, ok := list.(*corev1.NodeList); ok {
		lo := &client.ListOptions{}
		for _, o := range opts {
			o.ApplyToList(lo)
		}
		*c.asked = lo.Limit
		if lo.Limit > 0 {
			nodes.Continue = "more"
		}
	}
	return nil
}

// failingNodes fails the read of the Nodes with the error that it is given.
type failingNodes struct {
	client.Client
	err error
}

func (c failingNodes) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*corev1.NodeList); ok {
		return c.err
	}
	return c.Client.List(ctx, list, opts...)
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

	var asked int64
	got, note, err = (&SuitePlatformReconciler{Client: api, APIReader: moreNodes{api, &asked}, Scheme: scheme}).
		trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if asked != 500 {
		t.Errorf("the read of the nodes asked for a limit of %d, want 500", asked)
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

// Without the right to read Nodes, the addresses are not known and Keycloak trusts the loopback alone; any other error stops the pass.
func TestTheErrorsOfTheReadOfTheNodes(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	router := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"endpointPublishingStrategy": map[string]any{"type": "HostNetwork"}}}}
	router.SetGroupVersionKind(ingressControllerGVK)
	router.SetNamespace(routerNamespace)
	router.SetName(routerName)
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(router).Build()

	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "", errors.New("no"))
	got, note, err := (&SuitePlatformReconciler{Client: api, APIReader: failingNodes{api, forbidden}, Scheme: scheme}).
		trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{})
	if err != nil || fmt.Sprint(got) != "[127.0.0.1/32]" || note == "" {
		t.Errorf("forbidden: got %v, %q, %v: want the loopback alone, a note, and no error", got, note, err)
	}
	if _, _, err := (&SuitePlatformReconciler{Client: api, APIReader: failingNodes{api, errors.New("the API server is down")}, Scheme: scheme}).
		trustedProxies(context.Background(), &lasuitev1alpha1.SuitePlatform{}); err == nil {
		t.Error("another error of the read of the nodes did not stop the pass")
	}
}

// A range is wide enough by its family: 8 bits is a range of IPv4, and a lot of IPv6. An IPv4 range written as IPv6 is measured as IPv4.
func TestARangeIsWideEnoughByItsFamily(t *testing.T) {
	for cidr, want := range map[string]bool{
		"10.0.0.0/8": true, "10.0.0.0/7": false, "192.168.1.0/24": true,
		"2001:db8::/32": true, "2000::/8": false, "fd00::/31": false, "fd00::/48": true,
		"::ffff:10.0.0.0/104": true, "::ffff:0:0/96": false, "::ffff:10.0.0.0/100": false,
		"not a cidr": false,
	} {
		if got := len(wideEnough(cidr)) == 1; got != want {
			t.Errorf("%s: wide enough %v, want %v", cidr, got, want)
		}
	}
}
