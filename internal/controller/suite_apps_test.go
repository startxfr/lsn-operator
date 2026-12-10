/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	conn "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/filescanner"
)

// The composition of ADR-0017: the Suite creates its app resources with the fields it
// owns, never writes spec.values, never adopts a resource it did not create, and deletes
// the resource of a disabled app.
var _ = Describe("Suite composition", func() {
	ctx := context.Background()

	It("creates, updates and deletes the app resources of a Suite", func() {
		s := newSuite("cmp")
		s.Spec.Apps.Docs.Hostname = "write.example.com"
		s.Spec.Apps.Docs.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":2}}`)}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		sp.Spec.Releases = lasuitev1alpha1.ReleaseSource{Repository: "oci://registry.example.com/releases/suite"}
		sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformOpenShift
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		ready := func() {
			for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
				meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
					Reason: lasuitev1alpha1.ReasonReconciled})
			}
		}
		appsReady := func() *metav1.Condition {
			return meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		}
		docs := func() *lasuitev1alpha1.Docs {
			GinkgoHelper()
			d := &lasuitev1alpha1.Docs{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)).To(Succeed())
			return d
		}

		By("waiting for the infrastructure and the identity before creating anything")
		_, err := r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(appsReady().Reason).To(Equal(lasuitev1alpha1.ReasonAppsNotReady))
		Expect(appsReady().Message).To(ContainSubstring("waiting for the infrastructure and the identity"))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"},
			&lasuitev1alpha1.Docs{}))).To(BeTrue())

		By("creating the app resources with the fields the Suite owns")
		ready()
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		d := docs()
		Expect(metav1.IsControlledBy(d, s)).To(BeTrue())
		Expect(d.Spec.Hostname).To(Equal("write.example.com"))
		Expect(d.Spec.Version).To(Equal(testVersion))
		Expect(*d.Spec.OpenShift).To(BeTrue())
		Expect(d.Spec.Release.Repository).To(Equal("oci://registry.example.com/releases/suite"))
		Expect(d.Spec.Connections.Database.Name).To(Equal("cmp-docs-database"))
		Expect(d.Spec.Connections.CollaborationDatabase.Name).To(Equal("cmp-docs-collaboration-database"))
		Expect(d.Spec.Connections.OIDC.Name).To(Equal("cmp-docs-oidc"))
		Expect(d.Spec.Placement.NodeSelector).To(HaveKey("node-role.kubernetes.io/lasuite-prod"))
		Expect(string(d.Spec.SuiteValues.Raw)).To(MatchJSON(`{"backend":{"replicas":2}}`))
		Expect(d.Spec.Values).To(BeNil())
		drive := &lasuitev1alpha1.Drive{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, drive)).To(Succeed())
		Expect(drive.Spec.Hostname).To(Equal("drive.acme.example.com"))
		// Messages opens the Drive picker: Drive serves it, and answers its origin.
		Expect(string(drive.Spec.SuiteValues.Raw)).To(MatchJSON(`{"backend":{"envVars":{"SDK_ENABLED":"true",` +
			`"SDK_CORS_ALLOWED_ORIGINS":"https://messages.acme.example.com"}}}`))
		messages := &lasuitev1alpha1.Messages{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "messages"}, messages)).To(Succeed())
		Expect(messages.Spec.MailDomains).To(Equal(s.Spec.Apps.Messages.MailDomains))
		Expect(messages.Spec.Connections.Search).To(BeNil(), "no search before SearchReady")
		Expect(messages.Spec.Connections.Apps.Name).To(Equal("cmp-messages-apps"))
		apps := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "cmp-messages-apps"}, apps)).To(Succeed())
		Expect(string(apps.Data["driveURL"])).To(Equal("https://drive.acme.example.com"))
		Expect(appsReady().Message).To(ContainSubstring("not Available yet: docs, drive, messages"))

		By("keeping the user's spec.values, and setting back an owned field")
		patch := client.MergeFrom(d.DeepCopy())
		d.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}
		d.Spec.Hostname = "changed.example.com"
		Expect(k8sClient.Patch(ctx, d, patch, client.FieldOwner("someone"))).To(Succeed())
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		d = docs()
		Expect(d.Spec.Hostname).To(Equal("write.example.com"))
		Expect(string(d.Spec.Values.Raw)).To(MatchJSON(`{"backend":{"replicas":1}}`))

		By("creating the file scanner without a hostname, with its keys, and Docs and Drive still on Dummy")
		scanner := &lasuitev1alpha1.FileScanner{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, scanner)).To(Succeed())
		Expect(metav1.IsControlledBy(scanner, s)).To(BeTrue())
		Expect(scanner.Spec.Hostname).To(BeEmpty())
		Expect(scanner.Spec.Connections).To(Equal(lasuitev1alpha1.AppConnections{
			DurableCache: &corev1.LocalObjectReference{Name: "cmp-filescanner-durable-cache"},
			Apps:         &corev1.LocalObjectReference{Name: "cmp-filescanner-apps"}}))
		Expect(docs().Spec.Connections.Apps).To(BeNil())
		readSecret := func(name string) map[string][]byte {
			GinkgoHelper()
			sec := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, sec)).To(Succeed())
			return sec.Data
		}
		keys := readSecret("cmp-filescanner-keys")
		Expect(keys).To(HaveKey(filescanner.KeysSigningKey))
		Expect(keys).To(HaveKey(filescanner.KeysSigningKID))
		Expect(keys).To(HaveKey(filescanner.AppKey("docs")))
		Expect(keys).To(HaveKey(filescanner.AppKey("drive")))
		scannerApps := readSecret("cmp-filescanner-apps")
		Expect(scannerApps[filescanner.KeySigningKey]).To(Equal(keys[filescanner.KeysSigningKey]))
		docsPub, err := filescanner.PublicKey(string(keys[filescanner.AppKey("docs")]))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(scannerApps[filescanner.KeyIssuerKeys])).To(HavePrefix("docs:" + docsPub + ",drive:"))
		Expect(string(scannerApps[filescanner.KeySSRFAllowedHosts])).To(Equal(
			"docs-backend." + testNamespace + ".svc,drive-backend." + testNamespace + ".svc"))
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "cmp-docs-apps"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no apps Secret before the scanner is Available: %v", err)

		By("switching Docs and Drive to the file scanner once it is Available")
		markAppsAvailable(ctx)
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(appsReady().Status).To(Equal(metav1.ConditionFalse), "Docs and Drive roll")
		Expect(docs().Spec.Connections.Apps).To(Equal(&corev1.LocalObjectReference{Name: "cmp-docs-apps"}))
		docsApps := readSecret("cmp-docs-apps")
		Expect(string(docsApps[conn.KeyFileScannerURL])).To(Equal("http://filescanner." + testNamespace + ".svc"))
		Expect(string(docsApps[conn.KeyFileScannerIssuer])).To(Equal("docs"))
		Expect(docsApps[conn.KeyFileScannerPrivateKey]).To(Equal(keys[filescanner.AppKey("docs")]))
		Expect(string(docsApps[conn.KeyFileScannerWebhookURL])).To(Equal(conn.BackendURL("docs", testNamespace)))
		Expect(readSecret("cmp-filescanner-keys")).To(Equal(keys), "the keys are never rotated")

		By("keeping Docs on the scanner while the scanner rolls")
		scanner = &lasuitev1alpha1.FileScanner{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, scanner)).To(Succeed())
		meta.SetStatusCondition(&scanner.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionAvailable,
			Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonReconciled})
		Expect(k8sClient.Status().Update(ctx, scanner)).To(Succeed())
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(docs().Spec.Connections.Apps).NotTo(BeNil())

		By("becoming ready when every app is Available")
		markAppsAvailable(ctx)
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(appsReady().Status).To(Equal(metav1.ConditionTrue))
		Expect(s.Status.Apps).To(ContainElement(lasuitev1alpha1.SuiteAppStatus{Name: "docs",
			URL: "https://write.example.com", Ready: true}))

		By("deleting the resource of a disabled app")
		s.Spec.Apps.Drive.Enabled = false
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, &lasuitev1alpha1.Drive{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
		Expect(s.Status.Apps).To(HaveLen(3))
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "cmp-messages-apps"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the apps Secret goes with Drive: %v", err)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "messages"}, messages)).To(Succeed())
		Expect(messages.Spec.Connections.Apps).To(BeNil())
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "cmp-drive-apps"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the scanner Secret of Drive goes with Drive: %v", err)
		Expect(string(readSecret("cmp-filescanner-apps")[filescanner.KeyIssuerKeys])).To(Equal("docs:" + docsPub))

		By("sending Docs back to Dummy when the scanner is disabled, and keeping the keys")
		s.Spec.Apps.FileScanner.Enabled = false
		_, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(docs().Spec.Connections.Apps).To(BeNil())
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, &lasuitev1alpha1.FileScanner{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
		for _, name := range []string{"cmp-docs-apps", "cmp-filescanner-apps"} {
			err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, &corev1.Secret{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%s: %v", name, err)
		}
		Expect(readSecret("cmp-filescanner-keys")[filescanner.AppKey("docs")]).To(Equal(keys[filescanner.AppKey("docs")]))
	})

	It("never adopts an app resource that it did not create", func() {
		s := newSuite("cmp-own")
		s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		mine := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: testNamespace},
			Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion,
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "mine.example.com"}}}}
		Expect(k8sClient.Create(ctx, mine)).To(Succeed())
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict))
		Expect(c.Message).To(ContainSubstring("Docs docs exists and was not created by the Suite"))
		got := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(mine), got)).To(Succeed())
		Expect(got.Spec.Hostname).To(Equal("mine.example.com"))
		Expect(got.OwnerReferences).To(BeEmpty())
		data, _ := json.Marshal(got.Spec)
		Expect(string(data)).NotTo(ContainSubstring("suiteValues"))
	})
})
