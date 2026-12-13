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
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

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

		By("matching the operators in any namespace while the platform names none, in their namespace once it does")
		Expect(got).To(HaveKey("pol-allow-opensearch-operator"))
		peer := func(name string) *metav1.LabelSelector {
			GinkgoHelper()
			np := policies()[name]
			return np.Spec.Ingress[0].From[0].NamespaceSelector
		}
		Expect(peer("pol-allow-cloudnative-pg").MatchLabels).To(BeEmpty())
		Expect(peer("pol-allow-opensearch-operator").MatchLabels).To(BeEmpty())
		sp.Spec.Network.Policies.CloudNativePGNamespace = "databases"
		sp.Spec.Network.Policies.OpenSearchOperatorNamespace = "search"
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		Expect(peer("pol-allow-cloudnative-pg").MatchLabels).To(Equal(map[string]string{"kubernetes.io/metadata.name": "databases"}))
		Expect(peer("pol-allow-opensearch-operator").MatchLabels).To(Equal(map[string]string{"kubernetes.io/metadata.name": "search"}))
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

	// The egress policy allows everything but the metadata addresses, so it would allow again what a
	// stricter egress policy of the namespace forbids: the operator leaves the namespace alone.
	Context("the egress policy and the policies of the administrator", func() {
		var (
			s  *lasuitev1alpha1.Suite
			sp *lasuitev1alpha1.SuitePlatform
			r  *SuiteReconciler
		)
		egressPolicy := func() *networkingv1.NetworkPolicy {
			np := &networkingv1.NetworkPolicy{}
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "egr-egress-no-metadata"}, np)
			if client.IgnoreNotFound(err) != nil {
				Fail(err.Error())
			}
			if err != nil {
				return nil
			}
			return np
		}
		BeforeEach(func() {
			s = newSuite("egr")
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
			// envtest has no garbage collector: the policies of this Suite stay unless they are deleted
			DeferCleanup(func() {
				Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(testNamespace),
					client.MatchingLabels(infra.PolicyLabels("egr")))).To(Succeed())
			})
			sp = newSuitePlatform("prod")
			r = &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		})
		admin := func(name string, types ...networkingv1.PolicyType) *networkingv1.NetworkPolicy {
			GinkgoHelper()
			np := &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name},
				Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{}, PolicyTypes: types},
			}
			Expect(k8sClient.Create(ctx, np)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, np))).To(Succeed()) })
			return np
		}

		It("does not apply it, deletes it and says so while a policy of the administrator restricts egress", func() {
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).NotTo(BeNil())
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)).To(BeNil())

			// an ingress-only policy of the administrator does not count
			ingressOnly := admin("tenant-ingress-only", networkingv1.PolicyTypeIngress)
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).NotTo(BeNil())

			egress := admin("tenant-egress", networkingv1.PolicyTypeEgress)
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).To(BeNil(), "the policy of the operator would allow again what the tenant's forbids")
			c := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
			Expect(c).NotTo(BeNil())
			Expect(c.Status).To(Equal(metav1.ConditionTrue))
			Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonAdminEgressPolicy))
			Expect(c.Message).To(ContainSubstring("tenant-egress"))
			Expect(c.Message).NotTo(ContainSubstring("tenant-ingress-only"))
			By("the other policies are still applied")
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "egr-deny-ingress"},
				&networkingv1.NetworkPolicy{})).To(Succeed())

			By("applying it again, and clearing the condition, once the policy of the administrator is gone")
			Expect(k8sClient.Delete(ctx, egress)).To(Succeed())
			Expect(k8sClient.Delete(ctx, ingressOnly)).To(Succeed())
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).NotTo(BeNil())
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)).To(BeNil())
		})

		It("counts a policy that has egress rules without naming the type, and leaves it to the switch of the platform", func() {
			// the API server adds Egress to the types of a policy that has egress rules
			np := &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "tenant-inferred"},
				Spec:       networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{}}},
			}
			Expect(k8sClient.Create(ctx, np)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, np))).To(Succeed()) })
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).To(BeNil())
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)).NotTo(BeNil())

			By("the switch off: no policy and no condition, whatever the namespace holds")
			off := false
			sp.Spec.Network.Policies.EgressNoMetadata = &off
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).To(BeNil())
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)).To(BeNil())
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "egr-deny-ingress"},
				&networkingv1.NetworkPolicy{})).To(Succeed())
		})

		It("maps a policy of the administrator to the Suites of its namespace, and ignores the operator's own", func() {
			var requested []string
			mapper := egressPolicyChanged(func(_ context.Context, namespace string) []reconcile.Request {
				requested = append(requested, namespace)
				return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: namespace, Name: "x"}}}
			})
			egress := &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "a"},
				Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}}}
			Expect(mapper(ctx, egress)).To(HaveLen(1))
			ingress := egress.DeepCopy()
			ingress.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
			Expect(mapper(ctx, ingress)).To(BeEmpty())
			ours := egress.DeepCopy()
			ours.Labels = map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}
			Expect(mapper(ctx, ours)).To(BeEmpty())
			Expect(requested).To(Equal([]string{"ns1"}))
		})
	})

	// A platform that does not name the CloudNativePG namespace keeps the peer of any namespace, on
	// OpenShift too (the namespace of OLM is not the one of every install), and says so.
	It("keeps the CloudNativePG peer open on OpenShift while the namespace is not named", func() {
		s := newSuite("osh")
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		DeferCleanup(func() {
			Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(testNamespace),
				client.MatchingLabels(infra.PolicyLabels("osh")))).To(Succeed())
		})
		sp := newSuitePlatform("prod")
		sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformOpenShift
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		peer := func() *metav1.LabelSelector {
			GinkgoHelper()
			np := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "osh-allow-cloudnative-pg"}, np)).To(Succeed())
			return np.Spec.Ingress[0].From[0].NamespaceSelector
		}
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		Expect(peer().MatchLabels).To(BeEmpty(), "no namespace to match: the operator must not be cut off")

		sp.Spec.Network.Policies.CloudNativePGNamespace = "default-cloudnativedb"
		Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
		Expect(peer().MatchLabels).To(Equal(map[string]string{"kubernetes.io/metadata.name": "default-cloudnativedb"}))
	})
})
