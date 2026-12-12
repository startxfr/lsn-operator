/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"reflect"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestLoadBalancedPods checks that only the inbound SMTP Service of the Messages of the Suite
// opens its pods to every source (lsn-security C7): a Service of a user that carries the label
// of the operator, even with a forged owner reference, opens nothing.
func TestLoadBalancedPods(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := appsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	yes := true
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "ns", UID: "suite-uid"}}
	messages := func(owner string) *lasuitev1alpha1.Messages {
		m := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns", UID: "messages-uid"}}
		if owner != "" {
			m.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "acme", UID: "suite-uid", Controller: &yes}}
		}
		return m
	}
	owned := func(uid string) []metav1.OwnerReference {
		return []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Messages",
			Name: "messages", UID: types.UID(uid), Controller: &yes}}
	}
	lb := func(name string, owners []metav1.OwnerReference, ports ...int32) *corev1.Service {
		svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "ns", OwnerReferences: owners,
			Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}},
			Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Selector: map[string]string{"app.kubernetes.io/instance": "messages", "app.kubernetes.io/component": "pymta"}}}
		for _, p := range ports {
			svc.Spec.Ports = append(svc.Spec.Ports, corev1.ServicePort{Port: p, TargetPort: intstr.FromInt32(p)})
		}
		return svc
	}
	// The Service as the Messages chart renders it: port 25, named target port smtp.
	chart := func(owners []metav1.OwnerReference) *corev1.Service {
		svc := lb("messages-pymta", owners)
		svc.Spec.Ports = []corev1.ServicePort{{Name: "smtp", Port: 25, TargetPort: intstr.FromString("smtp")}}
		return svc
	}
	// The pymta Deployment as the chart renders it, owned by Messages: the pod template names the port.
	pymta := func(port int32, owners []metav1.OwnerReference) *appsv1.Deployment {
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "messages-pymta", Namespace: "ns", OwnerReferences: owners},
			Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app.kubernetes.io/instance": "messages",
					"app.kubernetes.io/component": "pymta", "app.kubernetes.io/name": "messages"}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "pymta",
					Ports: []corev1.ContainerPort{{Name: "smtp", ContainerPort: port}, {Name: "metrics", ContainerPort: 9090}}}}}}}}
	}
	withSelector := func(svc *corev1.Service, sel map[string]string) *corev1.Service {
		svc.Spec.Selector = sel
		return svc
	}
	ports := func(e []int32) []intstr.IntOrString {
		out := make([]intstr.IntOrString, 0, len(e))
		for _, p := range e {
			out = append(out, intstr.FromInt32(p))
		}
		return out
	}

	for _, tc := range []struct {
		name     string
		objs     []client.Object
		wantSvc  []string
		wantPort []int32
	}{
		{"the Service of Messages, on its SMTP port only",
			[]client.Object{messages("suite"), lb("messages-pymta", owned("messages-uid"), 2525, 8080)},
			[]string{"messages-pymta"}, []int32{2525}},
		{"a Service of a user with the label of the operator",
			[]client.Object{messages("suite"), lb("evil", nil, 5432)}, nil, nil},
		{"a Service of a user with a forged owner reference",
			[]client.Object{messages("suite"), lb("evil", owned("another-uid"), 2525)}, nil, nil},
		{"a Service of a user that targets the SMTP port of another pod, without owner",
			[]client.Object{messages("suite"), lb("evil", nil, 2525)}, nil, nil},
		{"the Service of the chart, with a named target port that the pymta Deployment gives to 2525",
			[]client.Object{messages("suite"), chart(owned("messages-uid")), pymta(2525, owned("messages-uid"))},
			[]string{"messages-pymta"}, []int32{2525}},
		{"a named target port that the Deployment gives to another port",
			[]client.Object{messages("suite"), chart(owned("messages-uid")), pymta(8080, owned("messages-uid"))}, nil, nil},
		{"a named target port in a Deployment that Messages does not own, like a pod of a user",
			[]client.Object{messages("suite"), chart(owned("messages-uid")), pymta(2525, nil)}, nil, nil},
		{"a named target port with no Deployment yet",
			[]client.Object{messages("suite"), chart(owned("messages-uid"))}, nil, nil},
		{"an owned Service that selects other pods",
			[]client.Object{messages("suite"), withSelector(lb("messages-pymta", owned("messages-uid"), 2525),
				map[string]string{"cnpg.io/cluster": "acme-postgresql"})}, nil, nil},
		{"a Messages that this Suite does not control",
			[]client.Object{messages(""), lb("messages-pymta", owned("messages-uid"), 2525)}, nil, nil},
		{"no Messages", []client.Object{lb("messages-pymta", owned("messages-uid"), 2525)}, nil, nil},
	} {
		r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(tc.objs...).Build()}
		got, err := r.loadBalancedPods(context.Background(), suite)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var names []string
		for _, e := range got {
			names = append(names, e.Service)
			if !reflect.DeepEqual(e.Ports, ports(tc.wantPort)) {
				t.Errorf("%s: ports %v, want %v", tc.name, e.Ports, tc.wantPort)
			}
		}
		if !reflect.DeepEqual(names, tc.wantSvc) {
			t.Errorf("%s: Services %v, want %v", tc.name, names, tc.wantSvc)
		}
	}
}
