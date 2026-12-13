/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// The NetworkPolicies of a Suite namespace (ADR-0019): applied from the platform
// settings, the router let in to the pods behind the Ingresses of the apps, and all of
// them removed when the platform turns them off.
var _ = Describe("Suite NetworkPolicies", func() {
	ctx := context.Background()

	It("applies the policies of a Suite namespace and removes them when they are turned off", func() {
		s := newSuite("pol")
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		sp.Spec.Network.Policies.IngressNamespaceLabels = map[string]string{"name": "ingress-nginx"}
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}

		prefix := networkingv1.PathTypePrefix
		managed := map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "pol-web", Labels: managed},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app.kubernetes.io/component": "frontend"},
				// The internal port, like the 8081 of the Docs media proxy, is not behind the
				// Ingress: the router policy leaves it closed.
				Ports: []corev1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromString("http")},
					{Name: "internal", Port: 8081, TargetPort: intstr.FromInt32(8081)}},
			},
		}
		ing := &networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "pol-web", Labels: managed},
			Spec: networkingv1.IngressSpec{Rules: []networkingv1.IngressRule{{
				Host: "pol.example.com",
				IngressRuleValue: networkingv1.IngressRuleValue{HTTP: &networkingv1.HTTPIngressRuleValue{
					Paths: []networkingv1.HTTPIngressPath{{
						Path: "/", PathType: &prefix,
						Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
							Name: "pol-web", Port: networkingv1.ServiceBackendPort{Number: 80},
						}},
					}},
				}},
			}}},
		}
		for _, obj := range []client.Object{svc, ing} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
		}
		policies := func() map[string]networkingv1.NetworkPolicy {
			GinkgoHelper()
			list := &networkingv1.NetworkPolicyList{}
			Expect(k8sClient.List(ctx, list, client.InNamespace(testNamespace),
				client.MatchingLabels(infra.PolicyLabels(s.Name)))).To(Succeed())
			out := map[string]networkingv1.NetworkPolicy{}
			for _, np := range list.Items {
				out[np.Name] = np
			}
			return out
		}

		By("applying the policies, owned by the Suite")
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		got := policies()
		Expect(got).To(HaveKey("pol-deny-ingress"))
		Expect(got).To(HaveKey("pol-allow-same-namespace"))
		Expect(got).To(HaveKey("pol-allow-cloudnative-pg"))
		Expect(got).To(HaveKey("pol-docs-media-proxy-internal"))
		Expect(got).NotTo(HaveKey("pol-allow-monitoring"))
		for _, np := range got {
			Expect(metav1.IsControlledBy(&np, s)).To(BeTrue(), np.Name)
		}

		By("matching the operators in their namespace, by name: the defaults, then the platform's own")
		Expect(got).To(HaveKey("pol-allow-opensearch-operator"))
		peer := func(name string) map[string]string {
			GinkgoHelper()
			np := policies()[name]
			return np.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels
		}
		Expect(peer("pol-allow-cloudnative-pg")).To(Equal(map[string]string{"kubernetes.io/metadata.name": "cnpg-system"}))
		Expect(peer("pol-allow-opensearch-operator")).To(Equal(map[string]string{"kubernetes.io/metadata.name": "opensearch-operator"}))
		sp.Spec.Network.Policies.CloudNativePGNamespace = "databases"
		sp.Spec.Network.Policies.OpenSearchOperatorNamespace = "search"
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		Expect(peer("pol-allow-cloudnative-pg")).To(Equal(map[string]string{"kubernetes.io/metadata.name": "databases"}))
		Expect(peer("pol-allow-opensearch-operator")).To(Equal(map[string]string{"kubernetes.io/metadata.name": "search"}))
		sp.Spec.Network.Policies.CloudNativePGNamespace = ""
		sp.Spec.Network.Policies.OpenSearchOperatorNamespace = ""
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())

		By("applying the egress policy that blocks the cloud metadata address, on every pod")
		Expect(got).To(HaveKey("pol-egress-no-metadata"))
		egress := got["pol-egress-no-metadata"]
		Expect(egress.Spec.PolicyTypes).To(Equal([]networkingv1.PolicyType{networkingv1.PolicyTypeEgress}))
		Expect(egress.Spec.PodSelector.MatchLabels).To(BeEmpty())
		Expect(egress.Spec.Egress).To(HaveLen(1))
		Expect(egress.Spec.Egress[0].To).To(ContainElement(HaveField("IPBlock.Except", ContainElement("169.254.169.254/32"))))

		By("letting the ingress controller in to the pods behind the Ingress, on their target port")
		Expect(got).To(HaveKey("pol-router-pol-web"))
		router := got["pol-router-pol-web"]
		Expect(router.Spec.PodSelector.MatchLabels).To(Equal(svc.Spec.Selector))
		Expect(router.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels).To(Equal(map[string]string{"name": "ingress-nginx"}))
		Expect(router.Spec.Ingress[0].Ports).To(HaveLen(1), "only the port behind the Ingress")
		Expect(router.Spec.Ingress[0].Ports[0].Port.String()).To(Equal("http"))

		By("deleting the router policy of an Ingress that is gone")
		Expect(k8sClient.Delete(ctx, ing)).To(Succeed())
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		Expect(policies()).NotTo(HaveKey("pol-router-pol-web"))
		Expect(policies()).To(HaveKey("pol-deny-ingress"))

		By("removing every policy when the platform turns them off")
		off := false
		sp.Spec.Network.Policies.Enabled = &off
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		Expect(policies()).To(BeEmpty())
	})
})
