/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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

		It("counts a policy that carries the label of the operator but is not controlled by one of its objects", func() {
			np := admin("tenant-copy", networkingv1.PolicyTypeEgress)
			np.Labels = infra.PolicyLabels("someone")
			Expect(k8sClient.Update(ctx, np)).To(Succeed())
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(egressPolicy()).To(BeNil(), "a copy that keeps the label must not silently cancel the restriction")
			c := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)
			Expect(c).NotTo(BeNil())
			Expect(c.Message).To(ContainSubstring("tenant-copy"))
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
			controller := true
			ours := egress.DeepCopy()
			ours.Labels = map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}
			ours.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "x", UID: "u", Controller: &controller}}
			Expect(mapper(ctx, ours)).To(BeEmpty())
			By("a copy that keeps the label but has no controller of ours is the administrator's")
			copied := egress.DeepCopy()
			copied.Labels = ours.Labels
			Expect(mapper(ctx, copied)).To(HaveLen(1))
			Expect(requested).To(Equal([]string{"ns1", "ns1"}))
		})
	})

	Context("a refused egress policy", func() {
		It("does not stop the other policies and says the block is not in force", func() {
			s := newSuite("ref")
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
			DeferCleanup(func() {
				Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(testNamespace),
					client.MatchingLabels(infra.PolicyLabels("ref")))).To(Succeed())
			})
			sp := newSuitePlatform("prod")
			refusing := &SuiteReconciler{Client: refusingApply{Client: k8sClient, name: "ref-egress-no-metadata"}, Scheme: k8sClient.Scheme()}
			Expect(refusing.reconcilePolicies(ctx, s, sp)).To(Succeed())
			c := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
			Expect(c).NotTo(BeNil())
			Expect(c.Status).To(Equal(metav1.ConditionFalse))
			Expect(c.Message).To(ContainSubstring("NOT in force"))
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ref-deny-ingress"},
				&networkingv1.NetworkPolicy{})).To(Succeed())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ref-egress-no-metadata"},
				&networkingv1.NetworkPolicy{}))).To(BeTrue())

			By("the condition goes once the policy is applied")
			r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)).To(BeNil())

			By("a later refusal keeps the policy that is there")
			Expect(refusing.reconcilePolicies(ctx, s, sp)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ref-egress-no-metadata"},
				&networkingv1.NetworkPolicy{})).To(Succeed())
		})
	})

	Context("a lasting refusal, a clash of names, a failing list", func() {
		var s *lasuitev1alpha1.Suite
		sp := newSuitePlatform("prod")
		BeforeEach(func() {
			s = newSuite("las")
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
			DeferCleanup(func() {
				Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(testNamespace),
					client.MatchingLabels(infra.PolicyLabels("las")))).To(Succeed())
				_ = k8sClient.Delete(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "las-egress-no-metadata"}})
			})
		})

		It("keeps the same condition and one event while the refusal lasts, and says a stale version is in force", func() {
			events := &recordedEvents{}
			ok := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			Expect(ok.reconcilePolicies(ctx, s, sp)).To(Succeed())
			refusing := &SuiteReconciler{Client: refusingApply{Client: k8sClient, name: "las-egress-no-metadata"},
				Scheme: k8sClient.Scheme(), Recorder: events}
			Expect(refusing.reconcilePolicies(ctx, s, sp)).To(Succeed())
			first := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).DeepCopy()
			Expect(first.Message).To(ContainSubstring("still enforced (stale)"))
			time.Sleep(1100 * time.Millisecond)
			for range 3 {
				Expect(refusing.reconcilePolicies(ctx, s, sp)).To(Succeed())
			}
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)).To(Equal(first))
			Expect(events.notes).To(HaveLen(1))
		})

		It("does not apply over a policy of its name that another object controls", func() {
			controller := true
			other := &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "las-egress-no-metadata",
					OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "SuitePlatform",
						Name: "las", UID: "uid-of-another", Controller: &controller}}},
				Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}}},
			}
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			c := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
			Expect(c).NotTo(BeNil())
			Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonNameTaken))
			got := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(other), got)).To(Succeed())
			Expect(got.Spec.PodSelector.MatchLabels).To(HaveKeyWithValue("a", "b"))
			Expect(metav1.GetControllerOf(got).UID).To(BeEquivalentTo("uid-of-another"))
		})

		It("keeps the egress policy and returns the error when the NetworkPolicies cannot be listed", func() {
			r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
			Expect(r.reconcilePolicies(ctx, s, sp)).To(Succeed())
			failing := &SuiteReconciler{Client: listFailing{Client: k8sClient}, Scheme: k8sClient.Scheme()}
			Expect(failing.reconcilePolicies(ctx, s, sp)).NotTo(Succeed(),
				"the prune of the policies that are no longer wanted must be tried again")
			c := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
			Expect(c).NotTo(BeNil(), "the egress step ran first and said what it could not do")
			Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonApplyFailedStale))
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "las-egress-no-metadata"},
				&networkingv1.NetworkPolicy{})).To(Succeed())
		})

		It("applies the egress policy first: a refusal of another policy cannot leave the block missing", func() {
			r := &SuiteReconciler{Client: refusingApply{Client: k8sClient, name: "las-deny-ingress"}, Scheme: k8sClient.Scheme()}
			Expect(r.reconcilePolicies(ctx, s, sp)).NotTo(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "las-egress-no-metadata"},
				&networkingv1.NetworkPolicy{})).To(Succeed())
			Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)).To(BeNil())
		})
	})

	It("maps a NetworkPolicy of the namespace to its Suites", func() {
		s := newSuite("mapns")
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		Expect(r.suitesOfNamespace(ctx, testNamespace)).To(ContainElement(
			reconcile.Request{NamespacedName: client.ObjectKey{Namespace: testNamespace, Name: "mapns"}}))
		Expect(r.suitesOfNamespace(ctx, "elsewhere")).To(BeEmpty())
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
