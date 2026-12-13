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
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// allProviders serves every provider the operator checks.
var allProviders = platform.StaticProviders{"cnpg": true, "opensearch-operator": true}

// s3Allowing is a fake S3 service where every bucket exists and allows PUT from
// everywhere.
func s3Allowing(_ context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
	return infra.S3Bucket{Exists: true, CORS: []infra.CORSRule{{AllowedOrigins: []string{"*"}, AllowedMethods: []string{"PUT"}}}}, nil
}

func suiteReconciler(providers platform.ProviderChecker) *SuiteReconciler {
	return &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Providers: providers, S3Inspect: s3Allowing,
		OpenSearchPing: func(context.Context, string, string, string) error { return nil }}
}

var _ = Describe("Suite controller", func() {
	ctx := context.Background()

	reconcileSuite := func(name string) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		key := client.ObjectKey{Namespace: testNamespace, Name: name}
		_, err := suiteReconciler(allProviders).
			Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s
	}

	reconcilePlatform := func(name string) {
		GinkgoHelper()
		_, err := (&SuitePlatformReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector:  platform.Static(lasuitev1alpha1.PlatformKubernetes),
			Providers: allProviders,
		}).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
	}

	// createPlatform creates a SuitePlatform; on cleanup it drops the finalizer and deletes it.
	createPlatform := func(name string) {
		GinkgoHelper()
		Expect(k8sClient.Create(ctx, newSuitePlatform(name))).To(Succeed())
		DeferCleanup(func() {
			sp := &lasuitev1alpha1.SuitePlatform{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp); err != nil {
				return
			}
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				Expect(k8sClient.Update(ctx, sp)).To(Succeed())
			}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sp))).To(Succeed())
		})
	}

	// createSuite creates a Suite on a platform; on cleanup it deletes it through the reconciler.
	createSuite := func(name, platformName string) {
		GinkgoHelper()
		s := newSuite(name)
		s.Spec.PlatformRef.Name = platformName
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed())
			_, err := suiteReconciler(allProviders).
				Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s)})
			Expect(err).NotTo(HaveOccurred())
		})
	}

	It("is Degraded while its SuitePlatform does not exist", func() {
		createSuite("ctl-orphan", "ctl-missing")
		s := reconcileSuite("ctl-orphan")
		Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(s.Status.ObservedGeneration).To(Equal(s.Generation))
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonPlatformNotFound)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformNotFound)
	})

	It("goes on when the egress policy is refused for good: no error, a retry within a minute, the same transition time of its condition", func() {
		createPlatform("ctl-egr")
		reconcilePlatform("ctl-egr")
		createSuite("ctl-egs", "ctl-egr")
		DeferCleanup(func() {
			Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(testNamespace),
				client.MatchingLabels(infra.PolicyLabels("ctl-egs")))).To(Succeed())
		})
		key := client.ObjectKey{Namespace: testNamespace, Name: "ctl-egs"}
		refusing := func() *SuiteReconciler {
			r := suiteReconciler(allProviders)
			r.Client = refusingApply{Client: k8sClient, name: "ctl-egs-egress-no-metadata"}
			return r
		}
		res, err := refusing().Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred(), "a refused egress policy must not fail the reconcile")
		Expect(res.RequeueAfter).To(BeNumerically(">", 0))
		Expect(res.RequeueAfter).To(BeNumerically("<=", time.Minute))
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied, metav1.ConditionFalse, lasuitev1alpha1.ReasonApplyFailed)
		// the steps after the policies ran: the providers and the infrastructure are reported
		Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable)).NotTo(BeNil())
		Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)).NotTo(BeNil())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-egs-deny-ingress"},
			&networkingv1.NetworkPolicy{})).To(Succeed())

		By("more passes under the same refusal: the same transition time of the egress condition")
		// the first passes may still be settling (generated objects), so look at two consecutive passes
		_, err = refusing().Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		transition := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).LastTransitionTime
		time.Sleep(1100 * time.Millisecond)
		for range 3 {
			_, err = refusing().Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
		}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied).LastTransitionTime).To(Equal(transition),
			"a pass must not stamp a new LastTransitionTime")
		// The resource version is not compared: while the Suite waits for its infrastructure, the Available and
		// Degraded conditions flip inside a pass (followPlatform, then followInfrastructure) and move their
		// transition time, which is not new and not about the egress policy. The platform spec does compare it.
	})

	It("is Progressing until its SuitePlatform is Available, then Available", func() {
		createPlatform("ctl-later")
		createSuite("ctl-wait", "ctl-later")
		// No app, so no infrastructure to wait for: this spec follows the platform only.
		noApps := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-wait"}, noApps)).To(Succeed())
		noApps.Spec.Apps = lasuitev1alpha1.SuiteApps{}
		Expect(k8sClient.Update(ctx, noApps)).To(Succeed())
		s := reconcileSuite("ctl-wait")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProgressing, metav1.ConditionTrue, lasuitev1alpha1.ReasonPlatformNotReady)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformNotReady)

		reconcilePlatform("ctl-later")
		s = reconcileSuite("ctl-wait")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProgressing, metav1.ConditionFalse, lasuitev1alpha1.ReasonReconciled)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionFalse, lasuitev1alpha1.ReasonReconciled)
	})

	It("is Degraded when its SuitePlatform is Degraded", func() {
		createPlatform("ctl-bad")
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-bad"}, sp)).To(Succeed())
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonNamespaceConflict, "taken")
		Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())

		createSuite("ctl-follow", "ctl-bad")
		s := reconcileSuite("ctl-follow")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonPlatformNotReady)
	})

	It("reports the providers of its managed components", func() {
		createPlatform("ctl-prov")
		reconcilePlatform("ctl-prov")
		createSuite("ctl-prov", "ctl-prov")
		s := reconcileSuite("ctl-prov")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		key := client.ObjectKeyFromObject(s)
		_, err := suiteReconciler(platform.StaticProviders{"opensearch-operator": true}).
			Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(Equal("postgresql: CloudNativePG is not installed"))
		// The Suite is Degraded as long as a provider of its infrastructure is missing.
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonProviderMissing)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
	})

	It("adds its finalizer without changing the spec", func() {
		// Created as a user would, without apps: a typed update would write apps: {} back.
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "lasuite.startx.fr/v1alpha1", "kind": "Suite",
			"metadata": map[string]any{"name": "ctl-noapps", "namespace": testNamespace},
			"spec": map[string]any{"platformRef": map[string]any{"name": "ctl-missing"},
				"version": testVersion, "domain": "acme.example.com"},
		}}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		DeferCleanup(func() {
			s := &lasuitev1alpha1.Suite{}
			if k8sClient.Get(ctx, client.ObjectKeyFromObject(u), s) == nil {
				Expect(k8sClient.Delete(ctx, s)).To(Succeed())
				_, _ = suiteReconciler(allProviders).Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s)})
			}
		})
		s := reconcileSuite("ctl-noapps")
		Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(s.Generation).To(Equal(int64(1)))
		Expect(s.Status.ObservedGeneration).To(Equal(int64(1)))
	})

	It("removes its finalizer on deletion", func() {
		s := newSuite("ctl-gone")
		s.Spec.PlatformRef.Name = "ctl-missing"
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		reconcileSuite("ctl-gone")
		Expect(k8sClient.Delete(ctx, s)).To(Succeed())
		_, err := suiteReconciler(allProviders).
			Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s)})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s))).To(BeTrue())
	})
})
