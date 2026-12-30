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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/identity"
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

// syncHoldNotBootstrapped is the error of the deletion pass of a Suite whose platform has no operator client (envtest has no
// Keycloak), while the flag IdentitySyncRevoked is unset (waitForAdmin, M2 of round 4 of decision I).
const syncHoldNotBootstrapped = "clean up the identity of the Suite: the identity sync client of Messages is not revoked yet: " +
	"the operator client is not bootstrapped"

// releaseThroughTheSyncHold is the deletion pass of a deleted Suite with no record, on a platform with managed realms and no
// operator client (no Keycloak in envtest). It fails unless the first pass holds the Suite with exactly the reason "the operator
// client is not bootstrapped" (M2: the identity sync client of Messages may be left in the realm of its spec), the Suite and its
// finalizer still there. The Suite has no record (asserted): the passes of these specs make no realm. So the helper writes, in the
// status of the live Suite, a record with no realm on the Keycloak of the platform (its UID and KeycloakKey, the record that
// fallbackRecord takes the flag from) with IdentitySyncRevoked set, as a revoke would. The next pass must release the Suite: it is
// gone. Adapted (round 5): before M2, such a Suite was released on the first pass.
func releaseThroughTheSyncHold(ctx context.Context, r *SuiteReconciler, key client.ObjectKey) {
	GinkgoHelper()
	req := reconcile.Request{NamespacedName: key}
	_, err := r.Reconcile(ctx, req)
	Expect(err).To(MatchError(syncHoldNotBootstrapped), "the deletion must hold on the identity sync client (M2)")
	s := &lasuitev1alpha1.Suite{}
	Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
	Expect(s.DeletionTimestamp).NotTo(BeNil())
	Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeTrue())
	Expect(s.Status.ManagedIdentity).To(BeNil(), "the Suite of these specs starts with no record")
	sp := &lasuitev1alpha1.SuitePlatform{}
	Expect(k8sClient.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp)).To(Succeed())
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true}
	Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
	_, err = r.Reconcile(ctx, req)
	Expect(err).NotTo(HaveOccurred())
	Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &lasuitev1alpha1.Suite{}))).To(BeTrue(), "released once the flag is set")
}

func suiteReconciler(providers platform.ProviderChecker) *SuiteReconciler {
	return &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme(), Providers: providers, S3Inspect: s3Allowing,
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
		sp := newSuitePlatform(name)
		// As its cluster admin does: the operator does not create the namespace of a platform (ADR-0028).
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace}}))).To(Succeed())
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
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

	// createSuite creates a Suite on a platform; on cleanup it deletes it through the reconciler. held says whether that deletion
	// holds on the identity sync client of Messages first (releaseThroughTheSyncHold, M2 of decision I); otherwise the first pass
	// releases it, with no error.
	createSuite := func(name, platformName string, held bool) {
		GinkgoHelper()
		s := newSuite(name)
		s.Spec.PlatformRef.Name = platformName
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed())
			r := suiteReconciler(allProviders)
			if held {
				releaseThroughTheSyncHold(ctx, r, client.ObjectKeyFromObject(s))
				return
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s)})
			Expect(err).NotTo(HaveOccurred())
		})
	}

	It("applies nothing in a namespace that is not enrolled, then not managed, and goes on once both are done", func() {
		createPlatform("ctl-enrol")
		reconcilePlatform("ctl-enrol")
		// The namespace of the other specs is "default", a system namespace: this one has a namespace of its own.
		const tenantNS = "lsn-enrol-test"
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: tenantNS}}))).To(Succeed())
		suite := newSuite("ctl-enrol")
		suite.Namespace, suite.Spec.PlatformRef.Name = tenantNS, "ctl-enrol"
		// Grist enabled, which this operator does not run (F1 of the B9 lab gate of v0.11.0).
		suite.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
		Expect(k8sClient.Create(ctx, suite)).To(Succeed())
		bound := false
		r := suiteReconciler(allProviders)
		r.Access = &access.Checker{Reader: k8sClient, OperatorNamespace: "lsn-operator-system",
			ServiceAccount: "lsn-operator-controller-manager", TTL: time.Minute,
			Review: func(context.Context, string) (bool, error) { return bound, nil }}
		key := client.ObjectKey{Namespace: tenantNS, Name: "ctl-enrol"}
		pass := func() *lasuitev1alpha1.Suite {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			return s
		}
		apps := func() int {
			GinkgoHelper()
			docs := &lasuitev1alpha1.DocsList{}
			Expect(k8sClient.List(ctx, docs, client.InNamespace(tenantNS))).To(Succeed())
			return len(docs.Items)
		}
		tenantOf := func(value string) {
			GinkgoHelper()
			ns := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: tenantNS}, ns)).To(Succeed())
			if value == "" {
				delete(ns.Labels, access.LabelTenantOf)
			} else {
				ns.Labels[access.LabelTenantOf] = value
			}
			Expect(k8sClient.Update(ctx, ns)).To(Succeed())
		}
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, suite))).To(Succeed())
			releaseThroughTheSyncHold(ctx, r, key)
		})

		By("a namespace without the label of the platform")
		s := pass()
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonNamespaceNotEnrolled)
		Expect(c.Message).To(ContainSubstring("kubectl label namespace " + tenantNS + " lasuite.startx.fr/tenant-of=ctl-enrol"))
		Expect(apps()).To(BeZero())
		// A refused public-sector Suite says that this version does not configure ProConnect, as any other.
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProConnectNotConfigured, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonProConnectNotConfigured)
		// And that this operator does not run Grist, on every status write as well.
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristNotAvailable, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonFeatureDisabled)
		// A Suite that has not passed the checks has no finalizer: nothing to clean up on the platform side (S1).
		Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeFalse())

		By("the label of another platform")
		tenantOf("another")
		expectCondition(pass().Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonNamespaceNotEnrolled)

		By("the label, and no right to write")
		tenantOf("ctl-enrol")
		c = expectCondition(pass().Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonNamespaceNotManaged)
		Expect(c.Message).To(ContainSubstring("create rolebinding lsn-operator-tenant"))
		Expect(apps()).To(BeZero())

		Expect(controllerutil.ContainsFinalizer(pass(), lasuitev1alpha1.Finalizer)).To(BeFalse())

		By("both done")
		bound = true
		s = pass()
		Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded).Reason).
			NotTo(Equal(lasuitev1alpha1.ReasonNamespaceNotManaged))
		// Whatever the operator patches on the namespace, it never changes the key of the enrolment.
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: tenantNS}, ns)).To(Succeed())
		Expect(ns.Labels).To(HaveKeyWithValue(access.LabelTenantOf, "ctl-enrol"))
	})

	It("applies nothing when the platform does not allow the namespace or the domain of the Suite", func() {
		createPlatform("ctl-guard")
		reconcilePlatform("ctl-guard")
		const tenantNS = "lsn-guard-test"
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: tenantNS, Labels: map[string]string{access.LabelTenantOf: "ctl-guard", "team": "a"}}}))).To(Succeed())
		suite := newSuite("ctl-guard")
		suite.Namespace, suite.Spec.PlatformRef.Name, suite.Spec.Domain = tenantNS, "ctl-guard", "acme.example.com"
		Expect(k8sClient.Create(ctx, suite)).To(Succeed())
		r := suiteReconciler(allProviders)
		r.Access = access.Permissive(k8sClient)
		key := client.ObjectKey{Namespace: tenantNS, Name: "ctl-guard"}
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, suite))).To(Succeed())
			releaseThroughTheSyncHold(ctx, r, key)
		})
		pass := func() *lasuitev1alpha1.Suite {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			got := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
			return got
		}
		setGuardrails := func(mutate func(sp *lasuitev1alpha1.SuitePlatform)) {
			GinkgoHelper()
			sp := &lasuitev1alpha1.SuitePlatform{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-guard"}, sp)).To(Succeed())
			mutate(sp)
			Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		}

		By("a platform that allows another namespace only")
		setGuardrails(func(sp *lasuitev1alpha1.SuitePlatform) { sp.Spec.AllowedNamespaces = []string{"someone-else"} })
		expectCondition(pass().Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonNamespaceNotAllowed)

		By("the namespace allowed by a selector of its labels")
		setGuardrails(func(sp *lasuitev1alpha1.SuitePlatform) {
			sp.Spec.AllowedNamespaces, sp.Spec.NamespaceSelector = nil, map[string]string{"team": "a"}
			sp.Spec.AllowedDomains = []string{"*.example.org"}
		})
		c := expectCondition(pass().Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonDomainNotAllowed)
		Expect(c.Message).To(ContainSubstring("acme.example.com"))

		By("the mail domain of Messages is a host too (lsn-main R5)")
		setGuardrails(func(sp *lasuitev1alpha1.SuitePlatform) { sp.Spec.AllowedDomains = []string{"*.example.com"} })
		c = expectCondition(pass().Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonDomainNotAllowed)
		Expect(c.Message).To(ContainSubstring("acme.fr"))

		By("a domain that is allowed")
		setGuardrails(func(sp *lasuitev1alpha1.SuitePlatform) { sp.Spec.AllowedDomains = []string{"*.example.com", "acme.fr"} })
		got := pass()
		Expect(apimeta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded).Reason).
			NotTo(Or(Equal(lasuitev1alpha1.ReasonDomainNotAllowed), Equal(lasuitev1alpha1.ReasonNamespaceNotAllowed)))

		By("the hostname of an app outside the allowed domains (the domain alone is not the only host)")
		Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
		got.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true,
			AppSettings: lasuitev1alpha1.AppSettings{Hostname: "docs.evil.test"}}
		Expect(k8sClient.Update(ctx, got)).To(Succeed())
		c = expectCondition(pass().Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonDomainNotAllowed)
		Expect(c.Message).To(ContainSubstring("docs.evil.test"))
	})

	It("is Degraded while its SuitePlatform does not exist", func() {
		createSuite("ctl-orphan", "ctl-missing", false)
		s := reconcileSuite("ctl-orphan")
		Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(s.Status.ObservedGeneration).To(Equal(s.Generation))
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonPlatformNotFound)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionFalse, lasuitev1alpha1.ReasonPlatformNotFound)
		// The Suite of the fixtures is in public-sector mode: this version says that it does not configure ProConnect.
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProConnectNotConfigured, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonProConnectNotConfigured)
	})

	It("goes on when the egress policy is refused for good: no error, a retry within a minute, the same transition time of its condition", func() {
		createPlatform("ctl-egr")
		reconcilePlatform("ctl-egr")
		createSuite("ctl-egs", "ctl-egr", true)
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
		createSuite("ctl-wait", "ctl-later", true)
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

	It("writes no status while it waits for its infrastructure, however many passes it makes", func() {
		// A Suite that waits goes through Available and Progressing in the same pass: the status that it ends with is the one
		// it read, and the times of its conditions are the times of the changes of status, so nothing is written.
		s3 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "acme-s3"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"}}
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, s3))).To(Succeed())
		createPlatform("ctl-wait-quiet")
		reconcilePlatform("ctl-wait-quiet")
		createSuite("ctl-quiet", "ctl-wait-quiet", true)
		key := client.ObjectKey{Namespace: testNamespace, Name: "ctl-quiet"}
		for range 2 {
			reconcileSuite("ctl-quiet")
		}
		// Stamp every condition with a time that no pass of the test can produce: a pass that stamps again moves it, whatever
		// the second it runs in (the times have a precision of one second).
		past := metav1.NewTime(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		for i := range s.Status.Conditions {
			s.Status.Conditions[i].LastTransitionTime = past
		}
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		version := s.ResourceVersion
		// It waits: Progressing, with Available going through the pass.
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProgressing, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonComponentNotReady)

		writes := 0
		counting, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		count := func() { writes++ }
		counted := interceptor.NewClient(counting, interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
				opts ...client.SubResourceUpdateOption) error {
				count()
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
			SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
				opts ...client.SubResourcePatchOption) error {
				count()
				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			},
		})
		quiet := &SuiteReconciler{Client: counted, Scheme: k8sClient.Scheme(), Providers: allProviders, S3Inspect: s3Allowing,
			OpenSearchPing: func(context.Context, string, string, string) error { return nil }}
		for pass := 3; pass <= 6; pass++ {
			_, err := quiet.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			got := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
			Expect(got.ResourceVersion).To(Equal(version), "pass %d wrote the status", pass)
			for _, c := range got.Status.Conditions {
				Expect(c.LastTransitionTime.Equal(&past)).To(BeTrue(), "%s moved at pass %d", c.Type, pass)
			}
		}
		Expect(writes).To(BeZero(), "the status was written while the Suite waited")
	})

	It("does not roll the record of a release back when a pass began from a stale read", func() {
		// persistStatus writes on top of the stored status, conditionally on the version that the pass read: a pass that began
		// from a stale cache (version v1) must not overwrite what another pass stored (version v2).
		createPlatform("ctl-stale")
		reconcilePlatform("ctl-stale")
		createSuite("ctl-stale", "ctl-stale", true)
		key := client.ObjectKey{Namespace: testNamespace, Name: "ctl-stale"}
		stale := reconcileSuite("ctl-stale")
		stored := stale.DeepCopy()
		stored.Status.Version = "2027.1.0-alpha.12"
		Expect(k8sClient.Status().Update(ctx, stored)).To(Succeed())

		behind := stale.DeepCopy()
		behind.Status.Version = "2027.1.0-alpha.11"
		err := suiteReconciler(allProviders).persistStatus(ctx, behind)
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "the stale pass wrote over a newer record: %v", err)
		got := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
		Expect(got.Status.Version).To(Equal("2027.1.0-alpha.12"))
	})

	It("is Degraded when its SuitePlatform is Degraded", func() {
		createPlatform("ctl-bad")
		// Adapted (P1b): the namespace carries the label of the platform, as its pass leaves it, and the platform is Degraded for a
		// reason other than a NamespaceConflict, which now stops the Suite with its own reason (below).
		ns := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: newSuitePlatform("ctl-bad").Spec.Namespace}, ns)).To(Succeed())
		ns.Labels = map[string]string{lasuitev1alpha1.LabelPlatform: "ctl-bad"}
		Expect(k8sClient.Update(ctx, ns)).To(Succeed())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-bad"}, sp)).To(Succeed())
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonComponentNotReady, "fake: not ready")
		Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())

		createSuite("ctl-follow", "ctl-bad", false)
		s := reconcileSuite("ctl-follow")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonPlatformNotReady)

		// A platform that reports a NamespaceConflict stops its Suites with that reason, whatever the label says (P1b).
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-bad"}, sp)).To(Succeed())
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonNamespaceConflict, "taken")
		Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
		s = reconcileSuite("ctl-follow")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonNamespaceConflict)
	})

	It("reports the providers of its managed components", func() {
		createPlatform("ctl-prov")
		reconcilePlatform("ctl-prov")
		createSuite("ctl-prov", "ctl-prov", true)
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
