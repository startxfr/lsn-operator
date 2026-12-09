/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("TLS prerequisites of a SuitePlatform", func() {
	ctx := context.Background()

	It("checks cert-manager and the issuer of network.tls.issuerRef", func() {
		sp := newSuitePlatform("tls-check")
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://auth.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		sp.Spec.Network.TLS.IssuerRef = &lasuitev1alpha1.IssuerReference{Name: "public"}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(sp), sp)
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		providers := platform.StaticProviders{"cnpg": true, "opensearch-operator": true}
		r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: providers}
		message := func() string {
			GinkgoHelper()
			res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "tls-check"}})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "tls-check"}, sp)).To(Succeed())
			expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonReconciled)
			c := metaCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable)
			Expect(c).NotTo(BeNil())
			if strings.Contains(c.Message, "tls:") {
				Expect(res.RequeueAfter).To(BeNumerically(">", 0), "the issuers are not watched")
			}
			return c.Message
		}

		Expect(message()).To(ContainSubstring("tls: cert-manager is not installed"))
		providers["cert-manager"] = true
		Expect(message()).To(ContainSubstring("tls: the ClusterIssuer public of network.tls.issuerRef does not exist"))

		issuer := &unstructured.Unstructured{}
		issuer.SetAPIVersion("cert-manager.io/v1")
		issuer.SetKind("ClusterIssuer")
		issuer.SetName("public")
		Expect(k8sClient.Create(ctx, issuer)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, issuer) })
		Expect(unstructured.SetNestedSlice(issuer.Object, []any{map[string]any{"type": "Ready", "status": "False",
			"message": "the ACME account is not registered"}}, "status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, issuer)).To(Succeed())
		Expect(message()).To(ContainSubstring("tls: the ClusterIssuer public is not ready: the ACME account is not registered"))

		Expect(unstructured.SetNestedSlice(issuer.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, issuer)).To(Succeed())
		Expect(message()).NotTo(ContainSubstring("tls:"))
	})
})
