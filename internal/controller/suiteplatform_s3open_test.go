/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("The warning about the S3 services of a platform", func() {
	ctx := context.Background()

	It("says that no service is listed while a Suite uses an external S3, and stops once they are", func() {
		sp := newSuitePlatform("ctl-s3open")
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, sp)
			r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
				Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}})
		})
		r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}
		key := client.ObjectKey{Name: sp.Name}
		warning := func() *metav1.Condition {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
			return meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionS3EndpointsOpen)
		}

		Expect(warning()).To(BeNil(), "no Suite, nothing to say")

		suite := newSuite("s3open-suite") // the fixture names an external S3
		suite.Spec.PlatformRef.Name = sp.Name
		Expect(k8sClient.Create(ctx, suite)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, suite) })
		c := warning()
		Expect(c).NotTo(BeNil())
		Expect(c.Reason).To(Equal("NoAllowedS3Endpoints"))

		Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
		sp.Spec.AllowedS3Endpoints = []string{"https://s3.example.com"}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		Expect(warning()).To(BeNil(), "the services are listed")
	})
})
