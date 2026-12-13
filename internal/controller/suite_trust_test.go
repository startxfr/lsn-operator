/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

var _ = Describe("The CA that the apps trust to reach Keycloak over HTTPS", func() {
	ctx := context.Background()
	certPEM := selfSignedPEM()

	It("waits for what OpenShift writes, joins the roots and the service CA, and is only for a managed Keycloak over HTTPS", func() {
		sp := newSuitePlatform("trust-sp")
		// The platform namespace is the cluster admin's: the CA of the service certificates is read there, not in the Suite namespace.
		sp.Spec.Namespace = "trust-platform-ns"
		platformNS := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace}}
		Expect(k8sClient.Create(ctx, platformNS)).To(Succeed())
		r := suiteReconciler(allProviders)

		By("nothing before HTTPS is recorded, and nothing for a Keycloak that is not the operator's")
		ca, wait, err := r.oidcTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(ca).To(BeNil())
		Expect(wait).To(BeEmpty())
		sp.Status.IdentityTransport = identity.TransportHTTPS
		sp.Spec.Identity.Keycloak.Managed = false
		ca, wait, _ = r.oidcTrust(ctx, sp)
		Expect(ca).To(BeNil())
		Expect(wait).To(BeEmpty())
		sp.Spec.Identity.Keycloak.Managed = true

		By("waiting for the ConfigMap that OpenShift fills with the trusted bundle, in the namespace of the platform")
		_, wait, err = r.oidcTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(wait).To(ContainSubstring("waiting for OpenShift to inject the trusted CA bundle"))
		Expect(wait).To(ContainSubstring("trust-platform-ns/lsn-trusted-ca"))

		By("not reading the bundle in the namespace of the Suite, where a person who edits ConfigMaps can add a CA (S3)")
		forgedBundle := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "lsn-trusted-ca"},
			Data: map[string]string{"ca-bundle.crt": selfSignedPEM()}}
		Expect(k8sClient.Create(ctx, forgedBundle)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, forgedBundle) })
		_, wait, _ = r.oidcTrust(ctx, sp)
		Expect(wait).To(ContainSubstring("waiting for OpenShift to inject the trusted CA bundle"))
		inject := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: "lsn-trusted-ca"},
			Data: map[string]string{"ca-bundle.crt": certPEM}}
		Expect(k8sClient.Create(ctx, inject)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, inject) })

		By("waiting for the CA of the service certificates")
		_, wait, _ = r.oidcTrust(ctx, sp)
		Expect(wait).To(ContainSubstring("waiting for OpenShift to write the CA of its service certificates"))

		By("not reading the CA of the service certificates in the namespace of the Suite either")
		forged := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "openshift-service-ca.crt"},
			Data: map[string]string{"service-ca.crt": selfSignedPEM()}}
		Expect(k8sClient.Create(ctx, forged)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, forged) })
		_, wait, _ = r.oidcTrust(ctx, sp)
		Expect(wait).To(ContainSubstring("waiting for OpenShift to write the CA of its service certificates"))
		Expect(wait).To(ContainSubstring("trust-platform-ns"))

		By("joining the roots and the service CA, certificates only")
		service := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: "openshift-service-ca.crt"},
			Data: map[string]string{"service-ca.crt": certPEM + "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n"}}
		Expect(k8sClient.Create(ctx, service)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, service) })
		_, wait, _ = r.oidcTrust(ctx, sp)
		Expect(wait).To(ContainSubstring("is refused"), "a bundle with anything but certificates is refused")
		service.Data["service-ca.crt"] = certPEM
		Expect(k8sClient.Update(ctx, service)).To(Succeed())
		ca, wait, err = r.oidcTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(wait).To(BeEmpty())
		Expect(string(ca)).To(Equal(certPEM + certPEM))
	})

	It("rewrites the oidc Secret of an app when Keycloak moves to HTTPS, keeps it otherwise, and never keeps a stale CA", func() {
		suite := newSuite("trust-secret")
		Expect(k8sClient.Create(ctx, suite)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, suite) })
		sp := newSuitePlatform("trust-secret-sp")
		sp.Spec.Identity.Keycloak.Hostname = "auth.example.com"
		r := suiteReconciler(allProviders)
		fake := keycloak.NewFake()
		fake.AddRealm("docs", nil, []string{keycloak.AdminScope})
		id, err := fake.CreateClient(ctx, "docs", keycloak.OIDCClient{ClientID: "docs", Secret: "the-client-secret"})
		Expect(err).NotTo(HaveOccurred())
		d := desiredClient{app: "docs", client: keycloak.OIDCClient{ClientID: "docs"}}
		secretKey := client.ObjectKey{Namespace: testNamespace, Name: "trust-secret-docs-oidc"}
		get := func() *corev1.Secret {
			GinkgoHelper()
			s := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, secretKey, s)).To(Succeed())
			return s
		}
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: secretKey.Namespace, Name: secretKey.Name}})
		})

		By("written once, over HTTP, with no CA")
		Expect(r.writeClientSecret(ctx, fake, suite, sp, "docs", d, id, false, nil)).To(Succeed())
		Expect(string(get().Data["internalIssuer"])).To(HavePrefix("http://trust-secret-sp-keycloak-service."))
		Expect(get().Data).NotTo(HaveKey("ca.crt"))

		By("kept as it is while nothing about where Keycloak is changed, even with another client secret in Keycloak")
		Expect(r.writeClientSecret(ctx, fake, suite, sp, "docs", d, id, false, nil)).To(Succeed())
		before := get().ResourceVersion
		Expect(r.writeClientSecret(ctx, fake, suite, sp, "docs", d, id, false, nil)).To(Succeed())
		Expect(get().ResourceVersion).To(Equal(before), "nothing was written")

		By("rewritten, with the CA and the HTTPS URL, when the platform records HTTPS, without a refresh of the Suite")
		sp.Status.IdentityTransport = identity.TransportHTTPS
		Expect(r.writeClientSecret(ctx, fake, suite, sp, "docs", d, id, false, []byte("BUNDLE"))).To(Succeed())
		s := get()
		Expect(string(s.Data["internalIssuer"])).To(Equal("https://trust-secret-sp-keycloak-serving." + sp.Spec.Namespace + ".svc:8443/realms/docs"))
		Expect(string(s.Data["issuer"])).To(Equal("https://auth.example.com/realms/docs"), "the issuer of the tokens does not move")
		Expect(string(s.Data["ca.crt"])).To(Equal("BUNDLE"))
		Expect(string(s.Data["clientSecret"])).To(Equal("the-client-secret"))

		By("rewritten again when the CA changes, which is what rolls the pods of the app")
		Expect(r.writeClientSecret(ctx, fake, suite, sp, "docs", d, id, false, []byte("NEW BUNDLE"))).To(Succeed())
		Expect(string(get().Data["ca.crt"])).To(Equal("NEW BUNDLE"))
	})
})

// selfSignedPEM is a certificate, for a bundle that must hold nothing else.
func selfSignedPEM() string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	Expect(err).NotTo(HaveOccurred())
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
