/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// expectCondition checks one condition of a status.
func expectCondition(conditions []metav1.Condition, condType string, status metav1.ConditionStatus, reason string) *metav1.Condition {
	GinkgoHelper()
	c := meta.FindStatusCondition(conditions, condType)
	Expect(c).NotTo(BeNil(), "condition %s is missing", condType)
	Expect(c.Status).To(Equal(status), "condition %s: %s", condType, c.Message)
	Expect(c.Reason).To(Equal(reason), "condition %s: %s", condType, c.Message)
	return c
}

var _ = Describe("SuitePlatform controller", func() {
	ctx := context.Background()

	reconciler := func() *SuitePlatformReconciler {
		return &SuitePlatformReconciler{
			Client:    k8sClient,
			Scheme:    k8sClient.Scheme(),
			Detector:  platform.Static(lasuitev1alpha1.PlatformKubernetes),
			Providers: allProviders,
		}
	}

	reconcileAndGet := func(name string) *lasuitev1alpha1.SuitePlatform {
		GinkgoHelper()
		_, err := reconciler().Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp)).To(Succeed())
		return sp
	}

	// deletePlatform deletes a SuitePlatform and reconciles it until it is gone.
	deletePlatform := func(name string) {
		GinkgoHelper()
		sp := &lasuitev1alpha1.SuitePlatform{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp); apierrors.IsNotFound(err) {
			return
		}
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sp))).To(Succeed())
		_, err := reconciler().Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp))).To(BeTrue(),
			"SuitePlatform %s still exists", name)
	}

	create := func(sp *lasuitev1alpha1.SuitePlatform) {
		GinkgoHelper()
		createPlatform(ctx, sp)
		DeferCleanup(deletePlatform, sp.Name)
	}
	// createUnlabelled leaves the namespace as the cluster admin makes it, with no label of a platform: the specs of the labelling
	// need it, since createPlatform labels the namespace as the first pass of the platform would (A4 of lsn-main's round-2 verdict).
	createUnlabelled := func(sp *lasuitev1alpha1.SuitePlatform) {
		GinkgoHelper()
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: sp.Spec.Namespace}}))).To(Succeed())
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(deletePlatform, sp.Name)
	}

	It("labels the namespace of the cluster admin, detects the platform and becomes Available", func() {
		createUnlabelled(newSuitePlatform("ctl-new"))
		sp := reconcileAndGet("ctl-new")

		Expect(controllerutil.ContainsFinalizer(sp, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(sp.Status.DetectedPlatform).To(Equal(lasuitev1alpha1.PlatformKubernetes))
		Expect(sp.Status.ObservedGeneration).To(Equal(sp.Generation))
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProgressing, metav1.ConditionFalse, lasuitev1alpha1.ReasonReconciled)
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionFalse, lasuitev1alpha1.ReasonReconciled)

		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "lasuite-ctl-new"}, ns)).To(Succeed())
		Expect(ns.Labels).To(HaveKeyWithValue(lasuitev1alpha1.LabelPlatform, "ctl-new"))
		Expect(ns.OwnerReferences).To(BeEmpty())
	})

	It("applies the egress policy in its namespace by the rule of the Suites, and says what is not in force", func() {
		create(newSuitePlatform("ctl-np"))
		sp := reconcileAndGet("ctl-np")
		policy := func() *networkingv1.NetworkPolicy {
			GinkgoHelper()
			np := &networkingv1.NetworkPolicy{}
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: "lasuite-ctl-np", Name: "ctl-np-platform-egress-no-metadata"}, np)
			if apierrors.IsNotFound(err) {
				return nil
			}
			Expect(err).NotTo(HaveOccurred())
			return np
		}
		np := policy()
		Expect(np).NotTo(BeNil())
		Expect(metav1.IsControlledBy(np, sp)).To(BeTrue())
		Expect(np.Spec.PolicyTypes).To(Equal([]networkingv1.PolicyType{networkingv1.PolicyTypeEgress}))
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonFieldEmpty)
		Expect(c.Message).To(ContainSubstring("spec.network.policies.cloudNativePGNamespace"))
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)).To(BeNil())

		By("naming the namespace of the operator clears the warning")
		sp.Spec.Network.Policies.CloudNativePGNamespace = "default-cloudnativedb"
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		sp = reconcileAndGet("ctl-np")
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet)).To(BeNil())

		By("an egress policy of the administrator: the operator removes its own and says so")
		admin := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-ctl-np", Name: "tenant-egress"},
			Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}},
		}
		Expect(k8sClient.Create(ctx, admin)).To(Succeed())
		sp = reconcileAndGet("ctl-np")
		Expect(policy()).To(BeNil())
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonAdminEgressPolicy)
		Expect(c.Message).To(ContainSubstring("tenant-egress"))

		By("it applies its own again once the policy of the administrator is gone")
		Expect(k8sClient.Delete(ctx, admin)).To(Succeed())
		sp = reconcileAndGet("ctl-np")
		Expect(policy()).NotTo(BeNil())
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyByAdmin)).To(BeNil())

		By("the switch off removes it, and the policies off remove the warnings")
		off := false
		sp.Spec.Network.Policies.EgressNoMetadata = &off
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		sp = reconcileAndGet("ctl-np")
		Expect(policy()).To(BeNil())
		sp.Spec.Network.Policies.CloudNativePGNamespace = ""
		sp.Spec.Network.Policies.Enabled = &off
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		sp = reconcileAndGet("ctl-np")
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionCloudNativePGNamespaceNotSet)).To(BeNil())
	})

	It("goes on when the egress policy is refused, says which block is in force, and does not touch a policy it does not control", func() {
		create(newSuitePlatform("ctl-npf"))
		sp := reconcileAndGet("ctl-npf")
		name := "ctl-npf-platform-egress-no-metadata"
		key := client.ObjectKey{Namespace: "lasuite-ctl-npf", Name: name}
		get := func() error { return k8sClient.Get(ctx, key, &networkingv1.NetworkPolicy{}) }
		Expect(get()).To(Succeed())
		events := &recordedEvents{}
		refusing := &SuitePlatformReconciler{Client: refusingApply{Client: k8sClient, name: name}, Scheme: k8sClient.Scheme(),
			Recorder: events}

		By("an admission policy refuses the update: the earlier version is still enforced, and the condition says so")
		Expect(refusing.reconcileEgress(ctx, sp)).To(BeTrue(), "it reports the failure, for the retry")
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonApplyFailedStale)
		Expect(c.Message).To(ContainSubstring("still enforced (stale)"))
		Expect(c.Message).NotTo(ContainSubstring("NOT in force"))
		Expect(get()).To(Succeed(), "the policy that is there stays")

		By("a lasting refusal changes nothing: the same condition, the same transition time, one event")
		first := c.DeepCopy()
		time.Sleep(1100 * time.Millisecond)
		Expect(refusing.reconcileEgress(ctx, sp)).To(BeTrue())
		Expect(refusing.reconcileEgress(ctx, sp)).To(BeTrue())
		again := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
		Expect(again).To(Equal(first), "a pass must not stamp a new LastTransitionTime")
		Expect(events.notes).To(HaveLen(1), "one event for the transition into the failure, not one per pass")

		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonApplyFailedStale))

		By("with no earlier version the block is NOT in force: a worsening with the condition still False, announced again")
		Expect(k8sClient.Delete(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: name}})).To(Succeed())
		Expect(refusing.reconcileEgress(ctx, sp)).To(BeTrue())
		worse := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)
		Expect(worse.Message).To(ContainSubstring("NOT in force"))
		Expect(worse.Reason).To(Equal(lasuitev1alpha1.ReasonApplyFailed))
		Expect(events.notes).To(HaveLen(2), "the change from stale to NOT in force is announced")

		By("it is cleared when the policy goes through again")
		Expect(reconciler().reconcileEgress(ctx, sp)).To(BeFalse())
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)).To(BeNil())

		By("a policy of the same name that no object of ours controls is not applied over, and the condition says NameTaken")
		Expect(k8sClient.Delete(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: name}})).To(Succeed())
		foreign := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: name},
			Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
				PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		Expect(reconciler().reconcileEgress(ctx, sp)).To(BeTrue())
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied, metav1.ConditionFalse, lasuitev1alpha1.ReasonNameTaken)
		got := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
		Expect(got.Spec.PodSelector.MatchLabels).To(HaveKeyWithValue("a", "b"), "it is left as it was")

		By("with the switch off it is not deleted either")
		off := false
		sp.Spec.Network.Policies.EgressNoMetadata = &off
		Expect(reconciler().reconcileEgress(ctx, sp)).To(BeFalse())
		Expect(get()).To(Succeed())
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)).To(BeNil())
	})

	It("keeps the cause out of the status and in the event, and announces a change of cause", func() {
		create(newSuitePlatform("ctl-npv"))
		sp := reconcileAndGet("ctl-npv")
		name := "ctl-npv-platform-egress-no-metadata"
		events := &recordedEvents{}
		n := 0
		varying := &SuitePlatformReconciler{Client: refusingApply{Client: k8sClient, name: name, varying: &n}, Scheme: k8sClient.Scheme(),
			Recorder: events}
		Expect(varying.reconcileEgress(ctx, sp)).To(BeTrue())
		first := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).DeepCopy()
		Expect(events.notes).To(HaveLen(1))
		Expect(events.notes[0]).To(ContainSubstring("ipBlock 0.0.0.0/0 is not allowed"), "the event has the cause")
		Expect(events.notes[0]).To(ContainSubstring("(request 1)"))
		Expect(first.Message).NotTo(ContainSubstring("ipBlock"), "the status does not")
		Expect(first.Message).NotTo(ContainSubstring("request 1"))
		for range 3 {
			Expect(varying.reconcileEgress(ctx, sp)).To(BeTrue())
		}
		Expect(n).To(Equal(4), "the refusal did vary")
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied)).To(Equal(first),
			"the status holds the reason and the code, not the text, which would write it at every pass")
		Expect(first.Message).To(ContainSubstring("Forbidden"))
		Expect(events.notes).To(HaveLen(1), "a text that varies under the same cause is not announced again")

		By("a change of cause under the same reason (a timeout instead of a refusal) is announced")
		timeout := &SuitePlatformReconciler{Client: refusingApply{Client: k8sClient, name: name, fail: errors.New("dial tcp 10.0.0.1:443: i/o timeout")},
			Scheme: k8sClient.Scheme(), Recorder: events}
		Expect(timeout.reconcileEgress(ctx, sp)).To(BeTrue())
		Expect(events.notes).To(HaveLen(2))
		Expect(events.notes[1]).To(ContainSubstring("i/o timeout"))
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).Message).NotTo(ContainSubstring("10.0.0.1"))
	})

	It("cuts an event note to 1024 bytes on a rune boundary, the cause first", func() {
		// "a" then two-byte runes: the rune starts are at the odd offsets, so byte 1024 is inside a rune and the cut goes back to 1023
		note := eventNote("ns", lasuitev1alpha1.ReasonApplyFailed, errors.New("a"+strings.Repeat("é", 700)))
		Expect(note).To(HaveLen(1023))
		Expect(utf8.ValidString(note)).To(BeTrue())
		Expect(note).To(HavePrefix("aéé"))

		By("a note of exactly 1024 bytes comes back unchanged")
		suffix := len(eventNote("ns", lasuitev1alpha1.ReasonApplyFailed, errors.New("")))
		exact := eventNote("ns", lasuitev1alpha1.ReasonApplyFailed, errors.New(strings.Repeat("b", 1024-suffix)))
		Expect(exact).To(HaveLen(1024))
		Expect(exact).To(HavePrefix("bbb"))
		Expect(exact).To(HaveSuffix("ApplyFailed)"), "nothing cut")
	})

	It("calls the state stale, not NOT in force, when the policy cannot be read before the apply", func() {
		create(newSuitePlatform("ctl-npg"))
		sp := reconcileAndGet("ctl-npg")
		failing := &SuitePlatformReconciler{Client: getFailing{Client: k8sClient}, Scheme: k8sClient.Scheme()}
		Expect(failing.reconcileEgress(ctx, sp)).To(BeTrue())
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied, metav1.ConditionFalse, lasuitev1alpha1.ReasonApplyFailedStale)
	})

	It("keeps the existing policy and goes on when the NetworkPolicies cannot be listed", func() {
		create(newSuitePlatform("ctl-npl"))
		sp := reconcileAndGet("ctl-npl")
		key := client.ObjectKey{Namespace: "lasuite-ctl-npl", Name: "ctl-npl-platform-egress-no-metadata"}
		Expect(k8sClient.Get(ctx, key, &networkingv1.NetworkPolicy{})).To(Succeed())
		failing := &SuitePlatformReconciler{Client: listFailing{Client: k8sClient}, Scheme: k8sClient.Scheme()}
		Expect(failing.reconcileEgress(ctx, sp)).To(BeTrue())
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).Message).
			NotTo(ContainSubstring("not answering"), "the text of a non-API error may vary: the status keeps a fixed text")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied, metav1.ConditionFalse, lasuitev1alpha1.ReasonApplyFailedStale)
		Expect(k8sClient.Get(ctx, key, &networkingv1.NetworkPolicy{})).To(Succeed())
	})

	It("writes the status of the platform only when it changed, and retries a refused egress policy within a minute", func() {
		create(newSuitePlatform("ctl-nps"))
		sp := reconcileAndGet("ctl-nps")
		name := "ctl-nps-platform-egress-no-metadata"
		refusing := func() *SuitePlatformReconciler {
			return &SuitePlatformReconciler{Client: refusingApply{Client: k8sClient, name: name}, Scheme: k8sClient.Scheme(),
				Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}
		}
		Expect(k8sClient.Delete(ctx, &networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-ctl-nps", Name: name}})).To(Succeed())
		res, err := refusing().Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "ctl-nps"}})
		Expect(err).NotTo(HaveOccurred(), "a refused egress policy must not fail the reconcile")
		Expect(res.RequeueAfter).To(BeNumerically(">", 0))
		Expect(res.RequeueAfter).To(BeNumerically("<=", time.Minute))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-nps"}, sp)).To(Succeed())
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied, metav1.ConditionFalse, lasuitev1alpha1.ReasonApplyFailed)
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		// what comes after the egress step still ran: the providers are reported
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable)).NotTo(BeNil())

		By("two more passes under the same refusal write nothing")
		version, transition := sp.ResourceVersion, meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).LastTransitionTime
		time.Sleep(1100 * time.Millisecond)
		for range 2 {
			_, err = refusing().Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "ctl-nps"}})
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-nps"}, sp)).To(Succeed())
		Expect(sp.ResourceVersion).To(Equal(version), "the status must not be written when nothing changed")
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).LastTransitionTime).To(Equal(transition))
	})

	It("maps a NetworkPolicy of the namespace to the platform whose namespace it is", func() {
		create(newSuitePlatform("ctl-npm"))
		reconcileAndGet("ctl-npm")
		Expect(reconciler().platformsOfNamespace(ctx, "lasuite-ctl-npm")).To(ConsistOf(
			reconcile.Request{NamespacedName: client.ObjectKey{Name: "ctl-npm"}}))
		Expect(reconciler().platformsOfNamespace(ctx, "elsewhere")).To(BeEmpty())
	})

	It("does not create the namespace of its platform: it says so, and goes on when the cluster admin makes it", func() {
		sp := newSuitePlatform("ctl-nons")
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(deletePlatform, sp.Name)
		got := reconcileAndGet("ctl-nons")
		c := expectCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonNamespaceNotManaged)
		Expect(c.Message).To(ContainSubstring("does not create it"))
		Expect(c.Message).To(ContainSubstring("kubectl -n lasuite-ctl-nons create rolebinding lsn-operator-tenant"))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: "lasuite-ctl-nons"}, &corev1.Namespace{}))).
			To(BeTrue(), "the operator created a namespace")

		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "lasuite-ctl-nons"}})).To(Succeed())
		got = reconcileAndGet("ctl-nons")
		expectCondition(got.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
	})

	It("says in PlatformOpen that it sets no allowed domain, and stops saying it once it does", func() {
		create(newSuitePlatform("ctl-open"))
		sp := reconcileAndGet("ctl-open")
		c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionPlatformOpen)
		Expect(c).NotTo(BeNil())
		Expect(c.Status).To(Equal(metav1.ConditionTrue))
		Expect(c.Message).To(ContainSubstring("allowedDomains"))
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		sp.Spec.AllowedDomains = []string{"*.example.com"}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		sp = reconcileAndGet("ctl-open")
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionPlatformOpen)).To(BeNil())
	})

	It("refuses a system namespace for a platform, whatever it holds", func() {
		sp := newSuitePlatform("ctl-sys")
		sp.Spec.Namespace = "kube-system"
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(deletePlatform, sp.Name)
		got := reconcileAndGet("ctl-sys")
		expectCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonNamespaceRefused)
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "kube-system"}, ns)).To(Succeed())
		Expect(ns.Labels).NotTo(HaveKey(lasuitev1alpha1.LabelPlatform), "a platform labelled kube-system")
	})

	It("reports the providers of its default components, and stays Available without them", func() {
		create(newSuitePlatform("ctl-sp-prov"))
		sp := reconcileAndGet("ctl-sp-prov")
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		// The fixture leaves objectStorage to its default, auto, which needs ObjectBucketClaim.
		Expect(c.Message).To(HavePrefix("objectStorage: managed object storage (ObjectBucketClaim) is not implemented yet"))
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		sp.Spec.Components = append(sp.Spec.Components, lasuitev1alpha1.Component{
			Kind: lasuitev1alpha1.ComponentObjectStorage, Managed: false,
			External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://s3.example.com",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}},
		})
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		sp = reconcileAndGet("ctl-sp-prov")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
	})

	It("reports a missing Keycloak operator in IdentityReady and ProviderAvailable, and stays Available", func() {
		create(newSuitePlatform("ctl-sp-kc"))
		r := reconciler()
		missing := "identity: no Keycloak operator watches namespace lasuite-ctl-sp-kc"
		r.Identity = keycloakChecker{msg: missing}
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "ctl-sp-kc"}})
		Expect(err).NotTo(HaveOccurred())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-sp-kc"}, sp)).To(Succeed())
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(Equal(missing))
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(HaveSuffix("; " + missing))
		// The Suites do not use identity yet (WP-0004): the platform stays Available.
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		// Installed: the database cluster comes first, owned by the platform; Keycloak
		// waits for it.
		r.Identity = keycloakChecker{}
		key := client.ObjectKey{Name: "ctl-sp-kc"}
		reconcileOnce := func() time.Duration {
			GinkgoHelper()
			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
			return result.RequeueAfter
		}
		Expect(reconcileOnce()).To(BeNumerically(">", 0), "a database that is not ready is looked at again")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(Equal("the Keycloak database is not ready: PostgreSQL cluster ctl-sp-kc-keycloak-db: starting"))
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable).Message).
			NotTo(ContainSubstring("identity"))
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		ns := "lasuite-ctl-sp-kc"
		db := &unstructured.Unstructured{}
		db.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-sp-kc-keycloak-db"}, db)).To(Succeed())
		Expect(db.GetOwnerReferences()).To(HaveLen(1))
		owner, _, _ := unstructured.NestedString(db.Object, "spec", "bootstrap", "initdb", "owner")
		Expect(owner).To(Equal("keycloak"))
		kc := &unstructured.Unstructured{}
		kc.SetAPIVersion("k8s.keycloak.org/v2beta1")
		kc.SetKind("Keycloak")
		kcKey := client.ObjectKey{Namespace: ns, Name: "ctl-sp-kc-keycloak"}
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, kcKey, kc))).To(BeTrue(), "no Keycloak before its database")

		// CloudNativePG reports the cluster ready, then writes its CA with its key.
		Expect(unstructured.SetNestedSlice(db.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(Equal("waiting for the CA of the Keycloak database (Secret lasuite-ctl-sp-kc/ctl-sp-kc-keycloak-db-ca)"))
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ctl-sp-kc-keycloak-db-ca"},
			Data:       map[string][]byte{"ca.crt": []byte("cert"), "ca.key": []byte("private key")},
		})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ctl-sp-kc-keycloak-db-app"},
			Data:       map[string][]byte{"username": []byte("keycloak"), "password": []byte("pg-generated")},
		})).To(Succeed())

		// The database is ready: the CA without its key, then Keycloak and its Ingress.
		Expect(reconcileOnce()).To(BeNumerically(">", 0), "a Keycloak that is not ready is looked at again")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(Equal("Keycloak ctl-sp-kc-keycloak is starting"))
		trust := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-sp-kc-keycloak-db-trust"}, trust)).To(Succeed())
		Expect(trust.Data).To(Equal(map[string][]byte{"ca.crt": []byte("cert")}), "never the CA key")
		Expect(k8sClient.Get(ctx, kcKey, kc)).To(Succeed())
		Expect(kc.GetOwnerReferences()).To(HaveLen(1))
		Expect(kc.GetOwnerReferences()[0].Name).To(Equal("ctl-sp-kc"))
		host, _, _ := unstructured.NestedString(kc.Object, "spec", "hostname", "hostname")
		Expect(host).To(Equal("https://auth.apps.example.com"))
		store, _, _ := unstructured.NestedString(kc.Object, "spec", "truststores", "database", "secret", "name")
		Expect(store).To(Equal("ctl-sp-kc-keycloak-db-trust"))
		hash := kc.GetAnnotations()["lasuite.startx.fr/database-hash"]
		Expect(hash).NotTo(BeEmpty())
		env, _, _ := unstructured.NestedSlice(kc.Object, "spec", "env")
		Expect(env).To(ContainElement(map[string]any{"name": "LSN_DATABASE_HASH", "value": hash}))
		// ADR-0019: the HTTP port of Keycloak is restricted through the Keycloak operator's
		// own policy; without a Suite, its namespace and the router (every namespace on
		// Kubernetes without ingress labels).
		enabled, _, _ := unstructured.NestedBool(kc.Object, "spec", "networkPolicy", "enabled")
		Expect(enabled).To(BeTrue())
		peers, _, _ := unstructured.NestedSlice(kc.Object, "spec", "networkPolicy", "http")
		Expect(peers).To(ContainElement(map[string]any{"podSelector": map[string]any{}}))
		_, managementSet, _ := unstructured.NestedSlice(kc.Object, "spec", "networkPolicy", "management")
		Expect(managementSet).To(BeFalse(), "the management port stays as the Keycloak operator opens it")

		By("removing the networkPolicy field of Keycloak when the policies are turned off, and setting it back")
		policies := func(on bool) {
			GinkgoHelper()
			sp.Spec.Network.Policies.Enabled = &on
			Expect(k8sClient.Update(ctx, sp)).To(Succeed())
			reconcileOnce()
			Expect(k8sClient.Get(ctx, kcKey, kc)).To(Succeed())
		}
		policies(false)
		_, set, _ := unstructured.NestedMap(kc.Object, "spec", "networkPolicy")
		Expect(set).To(BeFalse(), "server-side apply drops the field that the operator no longer sends: "+
			"the Keycloak operator then applies its own default policy")
		policies(true)
		enabled, _, _ = unstructured.NestedBool(kc.Object, "spec", "networkPolicy", "enabled")
		Expect(enabled).To(BeTrue())
		ing := &networkingv1.Ingress{}
		Expect(k8sClient.Get(ctx, kcKey, ing)).To(Succeed())
		Expect(ing.Spec.Rules[0].Host).To(Equal("auth.apps.example.com"))

		// The Keycloak operator reports it ready: the operator's client is bootstrapped with
		// the initial admin, once the Keycloak operator has written it.
		fake := keycloak.NewFake()
		fake.AddUser(keycloak.MasterRealm, "temp-admin")
		var logins []keycloak.Credentials
		r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			Expect(cfg.URL).To(Equal("http://ctl-sp-kc-keycloak-service.lasuite-ctl-sp-kc.svc:8080"))
			logins = append(logins, creds)
			return fake, nil
		}
		Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		// S3 of lsn-main's verdict on 2cf66ab0 + 35f05141: the Keycloak operator writes that Secret, never a person.
		Expect(c.Message).To(HavePrefix("waiting for the initial admin of Keycloak (Secret ctl-sp-kc-keycloak-initial-admin, which the " +
			"Keycloak operator writes: never write it by hand)"))
		own := &corev1.Secret{}
		ownKey := client.ObjectKey{Namespace: ns, Name: "ctl-sp-kc-keycloak-operator-client"}
		Expect(k8sClient.Get(ctx, ownKey, own)).To(Succeed())
		Expect(string(own.Data["clientId"])).To(Equal("lsn-operator-ctl-sp-kc"))
		Expect(own.Data["clientSecret"]).NotTo(BeEmpty())
		Expect(own.OwnerReferences).To(HaveLen(1))

		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ctl-sp-kc-keycloak-initial-admin"},
			Data:       map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")},
		})).To(Succeed())
		Expect(reconcileOnce()).To(Equal(keycloakRecheck), "nothing watches Keycloak: looked at again")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(c.Message).To(Equal("Keycloak ctl-sp-kc-keycloak is ready; the lsn-operator client works"))
		Expect(logins).To(ContainElement(keycloak.AdminPassword{Username: "temp-admin", Password: "initial"}))
		created := fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-ctl-sp-kc")
		Expect(created).NotTo(BeNil())
		// Adapted (W of lsn-main's ruling M3 on 6270e979): the bootstrap puts a new random secret in the Secret first, then sends
		// that one: the client holds the secret that the Secret holds after the pass, never the one it held before.
		before := string(own.Data["clientSecret"])
		Expect(k8sClient.Get(ctx, ownKey, own)).To(Succeed())
		Expect(created.Secret).To(Equal(string(own.Data["clientSecret"])))
		Expect(created.Secret).NotTo(Equal(before))
		Expect(own.Annotations).To(HaveKeyWithValue("lasuite.startx.fr/bootstrapped-in", string(kc.GetUID())))

		// Bootstrapped: later reconciles only log in with the operator's own client.
		logins = nil
		Expect(reconcileOnce()).To(Equal(keycloakRecheck))
		// (a log in, and a call of the Admin API that shows that the client has its roles.)
		Expect(logins).NotTo(BeEmpty())
		Expect(logins).To(HaveEach(keycloak.ClientCredentials{
			ClientID: "lsn-operator-ctl-sp-kc", Secret: string(own.Data["clientSecret"])}))

		// Without CloudNativePG the database cannot be managed.
		r.Providers = platform.StaticProviders{}
		reconcileOnce()
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(Equal("identity: Keycloak database: CloudNativePG is not installed"))
		r.Providers = allProviders

		// An external Keycloak needs no Keycloak operator.
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false,
			External: &lasuitev1alpha1.ExternalKeycloak{URL: "https://auth.example.com",
				RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		r.Identity = keycloakChecker{msg: missing}
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "ctl-sp-kc"}})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-sp-kc"}, sp)).To(Succeed())
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonConnectionOnly)
		Expect(c.Message).To(ContainSubstring("external Keycloak https://auth.example.com, connection only"))
	})

	It("uses spec.platform when it is not auto", func() {
		sp := newSuitePlatform("ctl-ocp")
		sp.Spec.Platform = lasuitev1alpha1.PlatformOpenShift
		create(sp)
		Expect(reconcileAndGet("ctl-ocp").Status.DetectedPlatform).To(Equal(lasuitev1alpha1.PlatformOpenShift))
	})

	It("adopts an existing namespace, leaves its objects alone and keeps it after deletion", func() {
		By("creating the namespace and an OperatorGroup, as the OpenShift baseline does")
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   "lasuite-ctl-adopt",
			Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: "lsn-baseline"},
		}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		og := &unstructured.Unstructured{}
		og.SetGroupVersionKind(schema.GroupVersionKind{Group: "operators.coreos.com", Version: "v1", Kind: "OperatorGroup"})
		og.SetNamespace(ns.Name)
		og.SetName("rhbk")
		Expect(unstructured.SetNestedStringSlice(og.Object, []string{ns.Name}, "spec", "targetNamespaces")).To(Succeed())
		Expect(k8sClient.Create(ctx, og)).To(Succeed())

		createUnlabelled(newSuitePlatform("ctl-adopt"))
		sp := reconcileAndGet("ctl-adopt")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), ns)).To(Succeed())
		Expect(ns.Labels).To(HaveKeyWithValue(lasuitev1alpha1.LabelPlatform, "ctl-adopt"))
		Expect(ns.Labels).To(HaveKeyWithValue(lasuitev1alpha1.LabelManagedBy, "lsn-baseline"), "managed-by is not ours to change")
		Expect(ns.OwnerReferences).To(BeEmpty())

		By("deleting the SuitePlatform")
		deletePlatform("ctl-adopt")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), ns)).To(Succeed())
		Expect(ns.DeletionTimestamp.IsZero()).To(BeTrue(), "the namespace must not be deleted")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(og), og)).To(Succeed())
		Expect(og.GetDeletionTimestamp()).To(BeNil(), "the OperatorGroup must not be deleted")
	})

	It("refuses a namespace that belongs to another SuitePlatform", func() {
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   "lasuite-ctl-taken",
			Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "someone-else"},
		}})).To(Succeed())
		create(newSuitePlatform("ctl-taken"))
		sp := reconcileAndGet("ctl-taken")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonNamespaceConflict)
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonNamespaceConflict)
	})

	It("keeps a SuitePlatform while a Suite references it", func() {
		create(newSuitePlatform("ctl-inuse"))
		reconcileAndGet("ctl-inuse")
		s := newSuite("ctl-inuse")
		s.Spec.PlatformRef.Name = "ctl-inuse"
		Expect(k8sClient.Create(ctx, s)).To(Succeed())

		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-inuse"}, sp)).To(Succeed())
		Expect(k8sClient.Delete(ctx, sp)).To(Succeed())
		sp = reconcileAndGet("ctl-inuse")
		Expect(sp.DeletionTimestamp.IsZero()).To(BeFalse())
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonInUse)
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded).Message).
			To(ContainSubstring("default/ctl-inuse"))

		By("deleting the Suite, which releases the platform")
		Expect(k8sClient.Delete(ctx, s)).To(Succeed())
		deletePlatform("ctl-inuse")
	})

	It("never refuses or makes again the Keycloak database cluster of a platform that v0.10 made: conditions, a cluster that it controls, no record", func() {
		sp := newSuitePlatform("ctl-sp-v10")
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: true,
			Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://kc-v10",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "kc-backup"}}}
		create(sp)
		key := client.ObjectKey{Name: "ctl-sp-v10"}
		ns := "lasuite-ctl-sp-v10"
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		reconcileOnce := func() *lasuitev1alpha1.SuitePlatform {
			GinkgoHelper()
			r := reconciler()
			r.Providers, r.Identity, r.S3Inspect = withPlugin, keycloakChecker{}, s3Allowing
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			got := &lasuitev1alpha1.SuitePlatform{}
			Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
			return got
		}
		reconcileOnce() // the namespace
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "kc-backup"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "kc-backup-secret"}})).To(Succeed())
		got := reconcileOnce()
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-sp-v10-keycloak-db"}, cluster)).To(Succeed())
		Expect(got.Status.Conditions).NotTo(BeEmpty())

		By("what v0.10 left: the conditions and the cluster, no record of the backups, and a key that no longer opens the bucket")
		got.Status.KeycloakBackup = nil
		Expect(k8sClient.Status().Update(ctx, got)).To(Succeed())
		resetBucketChecks()
		closedKey := func() *lasuitev1alpha1.SuitePlatform {
			GinkgoHelper()
			r := reconciler()
			r.Providers, r.Identity = withPlugin, keycloakChecker{}
			r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
				return infra.S3Bucket{}, nil
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			out := &lasuitev1alpha1.SuitePlatform{}
			Expect(k8sClient.Get(ctx, key, out)).To(Succeed())
			return out
		}
		for pass := 1; pass <= 2; pass++ {
			got = closedKey()
			ready := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(ready).NotTo(BeNil(), "pass %d", pass)
			Expect(ready.Reason).NotTo(Equal(lasuitev1alpha1.ReasonBackupBucketUnreachable), "pass %d: a database that runs is not refused for its key", pass)
			Expect(ready.Message).NotTo(ContainSubstring("cannot be reached"))
			Expect(meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionBackupKeyUnverified)).NotTo(BeNil(),
				"pass %d: a database that runs is kept, with the warning, where a new one would be refused", pass)
			again := &unstructured.Unstructured{}
			again.SetGroupVersionKind(infra.CNPGCluster)
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-sp-v10-keycloak-db"}, again)).To(Succeed())
			Expect(again.GetUID()).To(Equal(cluster.GetUID()), "pass %d: the cluster was made again", pass)
			Expect(metav1.IsControlledBy(again, got)).To(BeTrue())
		}
	})

	It("backs up the Keycloak database through the Barman Cloud plugin, and waits for what it needs", func() {
		sp := newSuitePlatform("ctl-sp-bk")
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: true,
			Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://kc-backups",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "kc-backup"}}}
		create(sp)
		key := client.ObjectKey{Name: "ctl-sp-bk"}
		ns := "lasuite-ctl-sp-bk"
		reconcileWith := func(providers platform.ProviderChecker) *lasuitev1alpha1.SuitePlatform {
			GinkgoHelper()
			r := reconciler()
			r.Providers, r.Identity, r.S3Inspect = providers, keycloakChecker{}, s3Allowing
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			got := &lasuitev1alpha1.SuitePlatform{}
			Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
			return got
		}
		cluster := func() *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.CNPGCluster)
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-sp-bk-keycloak-db"}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}
		store := func() *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.BarmanObjectStore)
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-sp-bk-keycloak-db-backup"}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}

		By("saying that the plugin is missing, and creating no cluster without its backups")
		sp = reconcileWith(allProviders)
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(ContainSubstring("Keycloak database: backup: the Barman Cloud plugin of CloudNativePG is not installed"))
		Expect(cluster()).To(BeNil())

		By("waiting for the credentials Secret of the platform namespace")
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		sp = reconcileWith(withPlugin)
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(ContainSubstring("waiting for the backup credentials of the Keycloak database (Secret lasuite-ctl-sp-bk/kc-backup"))
		Expect(cluster()).To(BeNil())

		By("applying the object store, without a secret value, and the plugin on the cluster")
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "kc-backup"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "kc-backup-secret"}})).To(Succeed())
		reconcileWith(withPlugin)
		os := store()
		Expect(os).NotTo(BeNil())
		Expect(os.GetOwnerReferences()).To(HaveLen(1))
		dest, _, _ := unstructured.NestedString(os.Object, "spec", "configuration", "destinationPath")
		Expect(dest).To(Equal("s3://kc-backups"), "a bucket of its own: no prefix")
		Expect(fmt.Sprint(os.Object)).NotTo(ContainSubstring("kc-backup-secret"))
		plugins, _, _ := unstructured.NestedSlice(cluster().Object, "spec", "plugins")
		Expect(plugins).To(HaveLen(1))
		Expect(plugins[0]).To(HaveKeyWithValue("parameters", map[string]any{"barmanObjectName": "ctl-sp-bk-keycloak-db-backup"}))

		By("removing them when the settings go")
		current := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, key, current)).To(Succeed())
		current.Spec.Identity.Keycloak.Database.Backup = nil
		Expect(k8sClient.Update(ctx, current)).To(Succeed())
		reconcileWith(withPlugin)
		Expect(store()).To(BeNil())
		_, hasPlugins, _ := unstructured.NestedSlice(cluster().Object, "spec", "plugins")
		Expect(hasPlugins).To(BeFalse())
	})
})

// keycloakChecker answers KeycloakMissing with msg, for the tests.
type keycloakChecker struct{ msg string }

func (k keycloakChecker) KeycloakMissing(context.Context, string) (string, time.Duration, error) {
	return k.msg, 0, nil
}
