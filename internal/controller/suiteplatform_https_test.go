/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("Keycloak over HTTPS on OpenShift", func() {
	ctx := context.Background()

	It("serves HTTPS with the certificate of its Service, records it once it works, closes HTTP, and never goes back", func() {
		sp := newSuitePlatform("ctl-https")
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			current := &lasuitev1alpha1.SuitePlatform{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: sp.Name}, current); err == nil {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, current))).To(Succeed())
				r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
					Detector: platform.Static(lasuitev1alpha1.PlatformOpenShift), Providers: allProviders}
				_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}})
			}
		})
		ns := "lasuite-ctl-https"
		key := client.ObjectKey{Name: sp.Name}
		fake := keycloak.NewFake()
		fake.AddUser(keycloak.MasterRealm, "temp-admin")
		var urls []string
		var cas []string
		r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformOpenShift), Providers: allProviders, Identity: keycloakChecker{},
			NewKeycloakAdmin: func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
				urls, cas = append(urls, cfg.URL), append(cas, string(cfg.CA))
				return fake, nil
			}}
		reconcileOnce := func() time.Duration {
			GinkgoHelper()
			result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
			return result.RequeueAfter
		}
		identityMessage := func() string {
			GinkgoHelper()
			c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(c).NotTo(BeNil())
			return c.Message
		}
		keycloakResource := func() *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetAPIVersion("k8s.keycloak.org/v2beta1")
			u.SetKind("Keycloak")
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-https-keycloak"}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}

		By("bringing the database and its Secrets up, as in the other platform specs")
		reconcileOnce()
		db := &unstructured.Unstructured{}
		db.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-https-keycloak-db"}, db)).To(Succeed())
		Expect(unstructured.SetNestedSlice(db.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		for name, data := range map[string]map[string][]byte{
			"ctl-https-keycloak-db-ca":  {"ca.crt": []byte("cert"), "ca.key": []byte("private key")},
			"ctl-https-keycloak-db-app": {"username": []byte("keycloak"), "password": []byte("pg-generated")},
		} {
			Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Data: data})).To(Succeed())
		}

		By("making the Service of the certificate, and waiting for OpenShift to make the certificate")
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		Expect(identityMessage()).To(ContainSubstring("waiting for OpenShift to make the certificate of the Service ctl-https-keycloak-serving"))
		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-https-keycloak-serving"}, svc)).To(Succeed())
		Expect(svc.Annotations).To(HaveKeyWithValue("service.beta.openshift.io/serving-cert-secret-name", "ctl-https-keycloak-serving"))
		Expect(svc.Spec.Selector).To(Equal(map[string]string{"app": "keycloak", "app.kubernetes.io/instance": "ctl-https-keycloak"}))
		Expect(keycloakResource()).To(BeNil(), "no Keycloak resource before its certificate")

		By("waiting for the CA of the service certificates too")
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ctl-https-keycloak-serving"},
			Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: []byte("leaf"), corev1.TLSPrivateKeyKey: []byte("key")}})).
			To(Succeed())
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		Expect(identityMessage()).To(ContainSubstring("waiting for OpenShift to write the CA of its service certificates"))
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "openshift-service-ca.crt"},
			Data: map[string]string{"service-ca.crt": "SERVICE CA"}})).To(Succeed())

		By("applying Keycloak with the certificate and HTTP still open, and the Route that re-encrypts")
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		Expect(identityMessage()).To(Equal("Keycloak ctl-https-keycloak is starting"))
		kc := keycloakResource()
		Expect(kc).NotTo(BeNil())
		tlsSecret, _, _ := unstructured.NestedString(kc.Object, "spec", "http", "tlsSecret")
		httpEnabled, _, _ := unstructured.NestedBool(kc.Object, "spec", "http", "httpEnabled")
		strict, _, _ := unstructured.NestedBool(kc.Object, "spec", "hostname", "strict")
		Expect(tlsSecret).To(Equal("ctl-https-keycloak-serving"))
		Expect(httpEnabled).To(BeTrue(), "HTTP stays open until HTTPS is recorded")
		Expect(strict).To(BeTrue())
		env, _, _ := unstructured.NestedSlice(kc.Object, "spec", "env")
		hasHash := false
		for _, e := range env {
			hasHash = hasHash || e.(map[string]any)["name"] == "LSN_TLS_HASH"
		}
		Expect(hasHash).To(BeTrue(), "a new certificate restarts Keycloak")
		route := &unstructured.Unstructured{}
		route.SetAPIVersion("route.openshift.io/v1")
		route.SetKind("Route")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ctl-https-keycloak"}, route)).To(Succeed())
		termination, _, _ := unstructured.NestedString(route.Object, "spec", "tls", "termination")
		destination, _, _ := unstructured.NestedString(route.Object, "spec", "tls", "destinationCACertificate")
		Expect(termination).To(Equal("reencrypt"))
		Expect(destination).To(Equal("SERVICE CA"))
		Expect(route.GetAnnotations()).To(HaveKeyWithValue("haproxy.router.openshift.io/set-forwarded-headers", "replace"))
		Expect(sp.Status.IdentityTransport).To(BeEmpty())
		warning := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
		Expect(warning).NotTo(BeNil(), "until HTTPS is recorded, the Keycloak is reached over HTTP and the platform says so")
		Expect(warning.Status).To(Equal(metav1.ConditionTrue))

		By("recording HTTPS once the operator's client works over it, with the CA of the service certificates only")
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ctl-https-keycloak-initial-admin"},
			Data: map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")}})).To(Succeed())
		Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		urls, cas = nil, nil
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		Expect(sp.Status.IdentityTransport).To(Equal("https"), identityMessage())
		Expect(urls).NotTo(BeEmpty())
		for i, u := range urls {
			Expect(u).To(Equal("https://ctl-https-keycloak-serving.lasuite-ctl-https.svc:8443"), "not once over HTTP")
			Expect(cas[i]).To(Equal("SERVICE CA"))
		}
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).To(BeNil())
		Expect(identityMessage()).To(ContainSubstring("the lsn-operator client works"))
		Expect(identityMessage()).To(ContainSubstring("trustedProxies"), "the routers could not be read from this cluster, and it is said")

		By("closing HTTP at the next pass, and moving the URL of the apps")
		reconcileOnce()
		kc = keycloakResource()
		httpEnabled, _, _ = unstructured.NestedBool(kc.Object, "spec", "http", "httpEnabled")
		Expect(httpEnabled).To(BeFalse())
		Expect(sp.Status.IdentityTransport).To(Equal("https"))

		By("never going back to HTTP when the certificate goes: the platform waits and says so")
		Expect(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ctl-https-keycloak-serving"}})).
			To(Succeed())
		urls = nil
		Expect(reconcileOnce()).To(BeNumerically(">", 0))
		Expect(identityMessage()).To(ContainSubstring("waiting for OpenShift to make the certificate"))
		Expect(sp.Status.IdentityTransport).To(Equal("https"))
		Expect(urls).To(BeEmpty(), "the operator did not reach Keycloak over any URL while there is no certificate")
		kc = keycloakResource()
		httpEnabled, _, _ = unstructured.NestedBool(kc.Object, "spec", "http", "httpEnabled")
		Expect(httpEnabled).To(BeFalse(), "HTTP did not open again")
		Expect(strings.Join(urls, "")).NotTo(ContainSubstring("http://"))
	})
})
