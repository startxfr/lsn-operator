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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// testCA returns a self-signed CA certificate and its key, in PEM.
func testCA(name string) (cert, key []byte) {
	GinkgoHelper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	Expect(err).NotTo(HaveOccurred())
	keyDER, err := x509.MarshalECPrivateKey(k)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

var _ = Describe("Trust of the apps' certificates by a managed Keycloak", func() {
	ctx := context.Background()

	It("copies the router CA of OpenShift and the CA of trustedCASecretRef, certificates only", func() {
		router, _ := testCA("ingress-operator")
		private, privateKey := testCA("private issuer")
		for _, n := range []string{"openshift-config-managed", "lasuite-trust"} {
			if err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}); err != nil {
				Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
			}
		}
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "openshift-config-managed",
			Name: "default-ingress-cert"}, Data: map[string]string{"ca-bundle.crt": string(router)}})).To(Succeed())
		sp := newSuitePlatform("trust")
		sp.Spec.Network.TLS.TrustedCASecretRef = &corev1.LocalObjectReference{Name: "private-ca"}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformOpenShift
		r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformOpenShift), Providers: allProviders}

		_, why, err := r.ingressTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(why).To(Equal("waiting for the Secret lasuite-trust/private-ca of network.tls.trustedCASecretRef, with ca.crt"))

		By("refusing a ca.crt that holds a key")
		secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-trust", Name: "private-ca"},
			Data: map[string][]byte{"ca.crt": append(append([]byte{}, private...), privateKey...), "tls.key": privateKey}}
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		_, why, err = r.ingressTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(why).To(ContainSubstring("is refused: the bundle holds a EC PRIVATE KEY, not only certificates"))
		Expect(why).NotTo(ContainSubstring("BEGIN"))

		By("trusting both CAs, and never another key of the Secret")
		secret.Data["ca.crt"] = private
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		trust, why, err := r.ingressTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(why).To(BeEmpty())
		Expect(trust.Secret).To(Equal("trust-keycloak-ingress-trust"))
		Expect(trust.Hash).To(HaveLen(32))
		copied := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "lasuite-trust", Name: trust.Secret}, copied)).To(Succeed())
		Expect(copied.Data).To(Equal(map[string][]byte{"ca.crt": append(append([]byte{}, router...), private...)}))
		Expect(copied.OwnerReferences).To(HaveLen(1))

		By("changing the hash, which restarts Keycloak, when a CA changes")
		other, _ := testCA("rotated router")
		cm := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "openshift-config-managed", Name: "default-ingress-cert"}, cm)).To(Succeed())
		cm.Data["ca-bundle.crt"] = string(other)
		Expect(k8sClient.Update(ctx, cm)).To(Succeed())
		rotated, _, err := r.ingressTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(rotated.Hash).NotTo(Equal(trust.Hash))

		By("trusting nothing on Kubernetes without trustedCASecretRef")
		sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformKubernetes
		sp.Spec.Network.TLS.TrustedCASecretRef = nil
		none, why, err := r.ingressTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(why).To(BeEmpty())
		Expect(none.Secret).To(BeEmpty())
	})
})
