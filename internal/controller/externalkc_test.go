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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("External Keycloak", func() {
	ctx := context.Background()

	platformWith := func(name string, kc lasuitev1alpha1.KeycloakSpec) *SuitePlatformReconciler {
		GinkgoHelper()
		sp := newSuitePlatform(name)
		sp.Spec.Identity.Keycloak = kc
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		return &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders, Identity: keycloakChecker{}}
	}
	reconcilePlatform := func(r *SuitePlatformReconciler, name string) *lasuitev1alpha1.SuitePlatform {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp)).To(Succeed())
		return sp
	}
	suiteOn := func(name, platformName string, identity lasuitev1alpha1.SuiteIdentity) client.ObjectKey {
		GinkgoHelper()
		s := newSuite(name)
		s.Spec.PlatformRef.Name = platformName
		s.Spec.Identity = identity
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			obj := &lasuitev1alpha1.Suite{}
			if k8sClient.Get(ctx, client.ObjectKeyFromObject(s), obj) == nil {
				if controllerutil.RemoveFinalizer(obj, lasuitev1alpha1.Finalizer) {
					_ = k8sClient.Update(ctx, obj)
				}
				_ = k8sClient.Delete(ctx, obj)
			}
		})
		return client.ObjectKeyFromObject(s)
	}
	reconcileSuite := func(r *SuiteReconciler, key client.ObjectKey) (*lasuitev1alpha1.Suite, int64) {
		GinkgoHelper()
		res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s, int64(res.RequeueAfter)
	}
	createSecret := func(ns, name string, data map[string]string) {
		GinkgoHelper()
		err := k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, StringData: data})
		if err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
	}
	BeforeEach(func() {
		createSecret(testNamespace, "acme-s3", map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"})
	})

	It("manages the realms of an external Keycloak with its admin, trusting its CA", func() {
		r := platformWith("ext-kc", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com/", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"},
			CASecretRef:    &corev1.LocalObjectReference{Name: "kc-ca"}}})
		fake := keycloak.NewFake()
		var seen []keycloak.Config
		newAdmin := func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
			seen = append(seen, cfg)
			return fake, nil
		}
		r.NewKeycloakAdmin = newAdmin
		ns := "lasuite-ext-kc"

		sp := reconcilePlatform(r, "ext-kc")
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(Equal("waiting for the CA of the external Keycloak (Secret lasuite-ext-kc/kc-ca with ca.crt)"))
		createSecret(ns, "kc-ca", map[string]string{"ca.crt": "external CA"})
		sp = reconcilePlatform(r, "ext-kc")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(HavePrefix("waiting for the admin of the external Keycloak (Secret kc-admin)"))
		createSecret(ns, "kc-admin", map[string]string{"username": "admin", "password": "admin-password"})
		sp = reconcilePlatform(r, "ext-kc")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(c.Message).To(Equal("external Keycloak https://sso.example.com/: the lsn-operator client works"))
		Expect(fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator")).NotTo(BeNil())
		Expect(seen).NotTo(BeEmpty())
		for _, cfg := range seen {
			Expect(cfg).To(Equal(keycloak.Config{URL: "https://sso.example.com", CA: []byte("external CA")}))
		}
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable).Status).To(Equal(metav1.ConditionTrue))

		By("giving a Suite its realm and clients there")
		key := suiteOn("ext-kc-suite", "ext-kc", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate})
		sr := suiteReconciler(allProviders)
		sr.NewKeycloakAdmin = newAdmin
		s, _ := reconcileSuite(sr, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		Expect(fake.HasRealm("default-ext-kc-suite")).To(BeTrue())
		oidc := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ext-kc-suite-docs-oidc"}, oidc)).To(Succeed())
		Expect(string(oidc.Data["issuer"])).To(Equal("https://sso.example.com/realms/default-ext-kc-suite"))
		Expect(oidc.Data).NotTo(HaveKey("internalIssuer"), "the pods reach an external Keycloak by its URL")
	})

	It("connects the Suites to a connection-only Keycloak with their own clients", func() {
		r := platformWith("ext-none", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}})
		sp := reconcilePlatform(r, "ext-none")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonConnectionOnly)

		ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
		key := suiteOn("ext-none-suite", "ext-none", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: ref("en-docs"), Drive: ref("en-drive")}})
		sr := suiteReconciler(allProviders)
		s, requeue := reconcileSuite(sr, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsRequired)
		Expect(c.Message).To(ContainSubstring("Secret en-docs"))
		Expect(c.Message).To(ContainSubstring("spec.identity.clients.messages"), "Messages is enabled in the fixture")
		Expect(requeue).To(BeNumerically(">", 0), "the Secrets of the customer are not watched")
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeFalse())

		createSecret(testNamespace, "en-docs", map[string]string{"clientId": "docs", "clientSecret": "d"})
		createSecret(testNamespace, "en-drive", map[string]string{"clientId": "drive", "clientSecret": "d"})
		createSecret(testNamespace, "en-messages", map[string]string{"clientId": "messages", "clientSecret": "m"})
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.Clients.Messages = ref("en-messages")
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(sr, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonConnectionOnly)
		Expect(c.Message).To(ContainSubstring("connection only to the realm acme"))
		Expect(c.Message).To(ContainSubstring("the Messages identity sync"))
	})

	It("refuses the clients of a Suite when the operator manages the realms", func() {
		platformWith("ext-man", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}})
		key := suiteOn("ext-man-suite", "ext-man", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "x"}}})
		s, _ := reconcileSuite(suiteReconciler(allProviders), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsNotAllowed)
		Expect(c.Message).To(ContainSubstring("remove spec.identity.clients"))
	})
})
