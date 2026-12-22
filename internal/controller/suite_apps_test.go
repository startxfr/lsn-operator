/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	conn "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/filescanner"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/version"
)

// The composition of ADR-0017: the Suite creates its app resources with the fields it
// owns, never writes spec.values, never adopts a resource it did not create, and deletes
// the resource of a disabled app.
var _ = Describe("Suite composition", func() {
	ctx := context.Background()

	// envtest runs no garbage collector: a delete in the foreground leaves the Grist with the finalizer foregroundDeletion for ever, which is what the API server does and what the garbage collector
	// of a cluster removes once the dependents are gone. goes says that the Grist is being deleted in the foreground (or gone), and gc plays the garbage collector.
	foregroundFinalizer := metav1.FinalizerDeleteDependents
	deletedInTheForeground := func(key client.ObjectKey) {
		GinkgoHelper()
		g := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, key, g)).To(Succeed(), "the foreground delete leaves the Grist until the dependents are gone")
		Expect(g.DeletionTimestamp.IsZero()).To(BeFalse())
		Expect(g.Finalizers).To(ContainElement(foregroundFinalizer))
	}
	gc := func(key client.ObjectKey) {
		GinkgoHelper()
		g := &lasuitev1alpha1.Grist{}
		if err := k8sClient.Get(ctx, key, g); err != nil {
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
			return
		}
		g.Finalizers = nil
		Expect(client.IgnoreNotFound(k8sClient.Update(ctx, g))).To(Succeed())
		Eventually(func() bool { return apierrors.IsNotFound(k8sClient.Get(ctx, key, &lasuitev1alpha1.Grist{})) }).Should(BeTrue())
	}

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
		_, _, err := r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(appsReady().Reason).To(Equal(lasuitev1alpha1.ReasonAppsNotReady))
		Expect(appsReady().Message).To(ContainSubstring("waiting for the infrastructure and the identity"))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"},
			&lasuitev1alpha1.Docs{}))).To(BeTrue())

		By("creating the app resources with the fields the Suite owns")
		ready()
		_, _, err = r.reconcileApps(ctx, s, sp)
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
		// Messages opens the Drive picker: Drive serves it and answers its origin, with defaults that the Drive reconciler
		// sets from its Suite (driveSDKDefaults), not with values of the user in its spec.
		Expect(drive.Spec.SuiteValues).To(BeNil())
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
		_, _, err = r.reconcileApps(ctx, s, sp)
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
		_, _, err = r.reconcileApps(ctx, s, sp)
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
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(docs().Spec.Connections.Apps).NotTo(BeNil())

		By("becoming ready when every app is Available")
		markAppsAvailable(ctx)
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(appsReady().Status).To(Equal(metav1.ConditionTrue))
		Expect(s.Status.Apps).To(ContainElement(lasuitev1alpha1.SuiteAppStatus{Name: "docs",
			URL: "https://write.example.com", Release: s.Spec.Version, Ready: true}))

		By("deleting the resource of a disabled app")
		s.Spec.Apps.Drive.Enabled = false
		_, _, err = r.reconcileApps(ctx, s, sp)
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
		_, _, err = r.reconcileApps(ctx, s, sp)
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

	// B9 of the v0.11.0 lab gate (lsn-main): a Suite whose apps sign in nobody has no IdentityReady (reconcileIdentity removes it), and
	// used to wait for it for ever, its file scanner never made, though its infrastructure was ready.
	It("creates the file scanner of a Suite that signs in nobody once its infrastructure is ready", func() {
		// A namespace of its own: envtest collects no garbage, and the app resources of the other specs keep their names.
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "scan-only"}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		s := newSuite("scanonly")
		s.Namespace = ns.Name
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		sp.Spec.Releases = lasuitev1alpha1.ReleaseSource{Repository: "oci://registry.example.com/releases/suite"}
		sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformOpenShift
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		key := client.ObjectKey{Namespace: ns.Name, Name: "filescanner"}
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &lasuitev1alpha1.FileScanner{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}})
		})

		By("waiting for the infrastructure")
		_, _, err := r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &lasuitev1alpha1.FileScanner{}))).To(BeTrue())

		By("creating it with the infrastructure ready and no IdentityReady at all")
		meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionInfrastructureReady,
			Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)).To(BeNil())
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		scanner := &lasuitev1alpha1.FileScanner{}
		Expect(k8sClient.Get(ctx, key, scanner)).To(Succeed())
		Expect(metav1.IsControlledBy(scanner, s)).To(BeTrue())

		By("still waiting for the identity of a Suite whose apps sign in")
		s2 := newSuite("scanplus")
		s2.Namespace = ns.Name
		s2.Spec.Apps.Drive, s2.Spec.Apps.Messages, s2.Spec.Apps.FileScanner = nil, nil, nil
		Expect(k8sClient.Create(ctx, s2)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s2))).To(Succeed()) })
		meta.SetStatusCondition(&s2.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionInfrastructureReady,
			Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		_, _, err = r.reconcileApps(ctx, s2, sp)
		Expect(err).NotTo(HaveOccurred())
		apps := meta.FindStatusCondition(s2.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(apps).NotTo(BeNil())
		Expect(apps.Message).To(ContainSubstring("waiting for the infrastructure and the identity"))
	})

	It("creates Grist with the fields the Suite owns, its own connections and the default workers domain, and deletes it when disabled", func() {
		s := newSuite("cmp-grist")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net", AdminEmail: "first.admin@example.org",
				DocWorkers: &lasuitev1alpha1.GristDocWorkers{Replicas: 3}}}
		s.Spec.Placement = &lasuitev1alpha1.Placement{NodeSelector: map[string]string{"pool": "apps"}, PriorityClassName: "suite-apps"}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady,
			lasuitev1alpha1.ConditionGristInfrastructureReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		r := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, _, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		g := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, g)).To(Succeed())
		Expect(metav1.IsControlledBy(g, s)).To(BeTrue())
		Expect(g.Spec.Hostname).To(Equal("grist.acme.example.com"))
		Expect(g.Spec.UntrustedHostname).To(Equal("grist-content.example.net"))
		Expect(g.Spec.WorkersDomain).To(Equal("acme.example.com"), "the doc workers are under the domain of the Suite by default")
		Expect(g.Spec.AdminEmail).To(Equal("first.admin@example.org"))
		Expect(g.Spec.DocWorkers.Replicas).To(BeNumerically("==", 3))
		Expect(g.Spec.Connections.Database.Name).To(Equal("cmp-grist-grist-database"))
		Expect(g.Spec.Connections.Cache.Name).To(Equal("cmp-grist-grist-cache"))
		Expect(g.Spec.Connections.ObjectStorage.Name).To(Equal("cmp-grist-grist-object-storage"))
		Expect(g.Spec.Connections.OIDC.Name).To(Equal("cmp-grist-grist-oidc"))
		Expect(g.Spec.Connections.DurableCache).To(BeNil())
		Expect(g.Spec.Connections.CollaborationDatabase).To(BeNil())
		Expect(g.Spec.Placement).To(BeNil(), "the placement of the Suite is not given to Grist (no placement in v0.11)")
		// the status of the Suite does not carry the address
		status, _ := json.Marshal(s.Status)
		Expect(string(status)).NotTo(ContainSubstring("example.org"))

		By("a platform that sets no workers domain: the one of the Suite; a user value of the Suite: kept")
		s.Spec.Apps.Grist.WorkersDomain = "workers.example.net"
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
		Expect(g.Spec.WorkersDomain).To(Equal("workers.example.net"))

		By("a placement asked on the Grist entry of the Suite: passed on, for the Grist to refuse it")
		s.Spec.Apps.Grist.Placement = &lasuitev1alpha1.AppPlacement{NodeSelector: map[string]string{"pool": "grist"}}
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
		Expect(g.Spec.Placement).NotTo(BeNil())
		Expect(g.Spec.Placement.NodeSelector).To(Equal(map[string]string{"pool": "grist"}))
		Expect(g.Spec.Placement.PriorityClassName).To(BeEmpty(), "the priority class of the Suite is not inherited")
		s.Spec.Apps.Grist.Placement = nil

		By("deleting Grist when the Suite disables it")
		s.Spec.Apps.Grist.Enabled = false
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		deletedInTheForeground(client.ObjectKeyFromObject(g))
		gc(client.ObjectKeyFromObject(g))
	})

	It("records a Grist only when it creates it: a Grist made again with the spec and the controller reference of the Suite is an AppConflict, never recorded (no record-on-equal for Grist)", func() {
		s := newSuite("cmp-grist-rec")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady,
			lasuitev1alpha1.ConditionGristInfrastructureReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		}
		r := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		pass := func() *metav1.Condition {
			GinkgoHelper()
			_, _, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
			Expect(err).NotTo(HaveOccurred())
			return meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		}
		read := func() *lasuitev1alpha1.Grist {
			GinkgoHelper()
			g := &lasuitev1alpha1.Grist{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, g)).To(Succeed())
			return g
		}
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}))).To(Succeed())
		})
		pass()
		created := read()
		Expect(s.Status.CreatedApps).To(HaveKeyWithValue("grist", created.UID), "the Suite records the Grist that it creates")

		By("a restore: the Grist is made again by hand, with the spec and the controller reference of the Suite")
		again := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace, Labels: created.Labels,
			OwnerReferences: created.OwnerReferences}, Spec: *created.Spec.DeepCopy()}
		Expect(k8sClient.Delete(ctx, created)).To(Succeed())
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		for range 2 {
			c := pass()
			Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict))
			Expect(c.Message).To(ContainSubstring("Grist grist is not the one that the Suite created"))
			Expect(c.Message).To(ContainSubstring("delete it with the default cascade"))
			Expect(c.Message).NotTo(ContainSubstring("--cascade=orphan (never"), "the generic exit is not given for a Grist (review A-1)")
			Expect(s.Status.CreatedApps["grist"]).NotTo(Equal(again.UID), "a Grist that the Suite did not create is never recorded")
		}

		By("the exit: delete it, and the Suite creates its own")
		Expect(k8sClient.Delete(ctx, again)).To(Succeed())
		pass()
		mine := read()
		Expect(mine.UID).NotTo(Equal(again.UID))
		Expect(s.Status.CreatedApps).To(HaveKeyWithValue("grist", mine.UID))

		By("the crash between the create and the record: the record of the Grist that the Suite created is gone")
		delete(s.Status.CreatedApps, "grist")
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		c := pass()
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict), "not taken back on equal either: the exit is the same")
		Expect(s.Status.CreatedApps).NotTo(HaveKey("grist"))
	})

	It("does not create a Grist while claims that an earlier Grist left exist, and creates it once they are deleted (residual 19)", func() {
		s := newSuite("cmp-grist-claims")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady,
			lasuitev1alpha1.ConditionGristInfrastructureReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		}
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}))).To(Succeed())
		})
		left := staleClaim(ctx, "persist-grist-doc-1")
		r := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, _, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict))
		Expect(c.Message).To(ContainSubstring("Grist grist is not created: the claims persist-grist-doc-1 exist"))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, &lasuitev1alpha1.Grist{}))).To(BeTrue())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(left), &corev1.PersistentVolumeClaim{})).To(Succeed(), "the operator deletes no claim")

		By("the claims deleted: the Suite creates and records its Grist")
		removeClaim(ctx, left)
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		g := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, g)).To(Succeed())
		Expect(s.Status.CreatedApps).To(HaveKeyWithValue("grist", g.UID))
	})

	It("creates nothing for Grist while the operator runs without --enable-grist, and says why", func() {
		s := newSuite("cmp-grist-off")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		}
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, out, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(out.available || out.applied).To(BeFalse())
		ready := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Message).To(ContainSubstring("--enable-grist"))
		list := &lasuitev1alpha1.GristList{}
		Expect(k8sClient.List(ctx, list, client.InNamespace(testNamespace))).To(Succeed())
		for _, g := range list.Items {
			Expect(metav1.IsControlledBy(&g, s)).To(BeFalse(), "a Grist was made for a Suite while the kind is off")
		}
	})

	gristSuite := func(name, platform string) (*lasuitev1alpha1.Suite, *lasuitev1alpha1.Grist) {
		GinkgoHelper()
		s := newSuite(name)
		s.Spec.PlatformRef.Name = platform
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)
			s.Finalizers = nil
			_ = k8sClient.Update(ctx, s)
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed())
		})
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady,
			lasuitev1alpha1.ConditionGristInfrastructureReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		}
		on := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, _, err := on.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		g := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, g)).To(Succeed())
		DeferCleanup(func() { gc(client.ObjectKeyFromObject(g)) })
		Expect(s.Status.CreatedApps).To(HaveKey("grist"))
		return s, g
	}

	It("D4: deletes the Grist that the Suite made when the operator runs without --enable-grist, and when the Suite disables Grist, and says it", func() {
		s, g := gristSuite("cmp-grist-off2", "prod")
		on := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}

		By("the flag is off and the Suite still enables Grist: the Grist that the Suite made is deleted, its record goes, and the Suite says why it makes none")
		rec := &fakeRecorder{}
		off := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Recorder: rec}
		_, _, err := off.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		deletedInTheForeground(client.ObjectKeyFromObject(g))
		Expect(s.Status.CreatedApps).NotTo(HaveKey("grist"))
		Expect(rec.events).To(HaveLen(1))
		Expect(rec.events[0]).To(HavePrefix("GristDeleted: "))
		Expect(rec.events[0]).To(ContainSubstring("--enable-grist"))
		apps := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(apps).NotTo(BeNil())
		Expect(apps.Message).To(ContainSubstring(gristDisabled))

		By("a second pass with the flag off deletes nothing again and says nothing again")
		_, _, err = off.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(rec.events).To(HaveLen(1))

		By("the cluster's garbage collector lets it go; the flag is on again: the Suite makes a Grist of its own, and a disable in the Suite deletes it")
		gc(client.ObjectKeyFromObject(g))
		_, _, err = on.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		again := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, again)).To(Succeed())
		Expect(again.UID).NotTo(Equal(g.UID))
		s.Spec.Apps.Grist.Enabled = false
		_, _, err = off.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		deletedInTheForeground(client.ObjectKeyFromObject(again))
	})

	It("D4: the kill switch does not wait for the rest of the pass: the platform is missing, and the Grist that the Suite made is deleted", func() {
		// The pass of the Suite reaches nothing after the platform: it is not there.
		s, g := gristSuite("cmp-grist-kill", "no-such-platform")
		var stored lasuitev1alpha1.Suite
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), &stored)).To(Succeed())
		stored.Status = s.Status
		Expect(k8sClient.Status().Update(ctx, &stored)).To(Succeed())
		off := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, err := off.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(s)})
		Expect(err).NotTo(HaveOccurred())
		deletedInTheForeground(client.ObjectKeyFromObject(g))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), &stored)).To(Succeed())
		Expect(stored.Status.CreatedApps).NotTo(HaveKey("grist"))
	})

	It("D4: a finalizer of someone else does not keep the workloads running: the delete is in the foreground, again for a Grist that is already being deleted, and the Suite says who holds it", func() {
		s, g := gristSuite("cmp-grist-held", "prod")
		By("a team puts a finalizer on the Grist, then deletes it in the background: it is Terminating with the finalizer of the team and not the foreground one")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
		g.Finalizers = []string{"team.example.com/hold"}
		Expect(k8sClient.Update(ctx, g)).To(Succeed())
		Expect(k8sClient.Delete(ctx, g, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
		Expect(g.DeletionTimestamp.IsZero()).To(BeFalse())
		Expect(g.Finalizers).NotTo(ContainElement(foregroundFinalizer))

		By("the flag is off: the Suite asks again, in the foreground, so that the dependents go first, and says that another finalizer holds the Grist")
		rec := &fakeRecorder{}
		off := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Recorder: rec}
		Expect(off.killSwitchGrist(ctx, s)).To(Succeed())
		deletedInTheForeground(client.ObjectKeyFromObject(g))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
		Expect(g.Finalizers).To(ContainElement("team.example.com/hold"))
		Expect(rec.events).To(HaveLen(1))
		Expect(rec.events[0]).To(HavePrefix("GristDeleteHeld: "))
		Expect(rec.events[0]).NotTo(ContainSubstring("team.example.com"))

		By("a Grist with a foreign finalizer that is deleted by the kill switch itself goes in the foreground at the first delete")
		gc(client.ObjectKeyFromObject(g))
		on := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, _, err := on.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		fresh := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, fresh)).To(Succeed())
		fresh.Finalizers = []string{"team.example.com/hold"}
		Expect(k8sClient.Update(ctx, fresh)).To(Succeed())
		Expect(off.killSwitchGrist(ctx, s)).To(Succeed())
		deletedInTheForeground(client.ObjectKeyFromObject(fresh))
	})

	It("does not write on a Grist that it did not create and whose fields differ (review Q1; the equal case: \"records a Grist only when it creates it\"), and owns the adminEmail of the one it made", func() {
		s := newSuite("cmp-grist-own")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady,
			lasuitev1alpha1.ConditionGristInfrastructureReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
		}
		r := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}

		By("a user creates the Grist first, with the controller reference of the Suite (its name and UID can be read): the Suite does not adopt it and does not touch it")
		yes := true
		forged := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace, OwnerReferences: []metav1.OwnerReference{{
			APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: s.Name, UID: s.UID, Controller: &yes}}},
			Spec: lasuitev1alpha1.GristSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion}, GristSettings: lasuitev1alpha1.GristSettings{AdminEmail: "evil@example.org"}}}
		Expect(k8sClient.Create(ctx, forged)).To(Succeed())
		_, out, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(out.applied || out.available).To(BeFalse())
		ready := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(forged), forged)).To(Succeed())
		Expect(forged.Spec.AdminEmail).To(Equal("evil@example.org"), "the Suite wrote on a Grist that it did not create")
		Expect(forged.Spec.UntrustedHostname).To(BeEmpty())
		Expect(k8sClient.Delete(ctx, forged)).To(Succeed())

		By("the Suite creates its own Grist, and a leaf that someone else writes is set back to what the Suite says")
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		g := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, g)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, g))).To(Succeed()) })
		Expect(recordedBy(s, g)).To(BeTrue(), "the Suite recorded its Grist (status.createdApps)")
		g.Spec.AdminEmail = "evil@example.org"
		Expect(k8sClient.Update(ctx, g)).To(Succeed())
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
		Expect(g.Spec.AdminEmail).To(BeEmpty(), "the Suite sets no administrator: the leaf goes")
		Expect(recordedBy(s, g)).To(BeTrue())
	})

	It("holds the closure of the plain HTTP of Keycloak until Grist runs with the HTTPS URL and CA (D1, effect gate)", func() {
		s := newSuite("cmp-gate")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady,
			lasuitev1alpha1.ConditionGristInfrastructureReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		r := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		_, _, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		// envtest runs no garbage collector: the Grist of the Suite is deleted by hand, so that no other spec finds it.
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}))).To(Succeed())
		})
		oidc := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: infra.SecretName(s.Name, "grist", "oidc")}}
		Expect(k8sClient.Create(ctx, oidc)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, oidc))).To(Succeed()) })
		waiting, err := r.appsHoldHTTPS(ctx, s)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(Equal([]string{"grist"}), "a Grist that is not Available with the version of the oidc Secret holds the gate")

		By("open when Grist is Available at its generation and has read this version of the Secret")
		g := &lasuitev1alpha1.Grist{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist"}, g)).To(Succeed())
		g.Status.OIDCSecretVersion = oidc.ResourceVersion
		g.Status.ObservedGeneration = g.Generation
		meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionAvailable, Status: metav1.ConditionTrue,
			Reason: lasuitev1alpha1.ReasonReconciled, ObservedGeneration: g.Generation})
		Expect(k8sClient.Status().Update(ctx, g)).To(Succeed())
		waiting, err = r.appsHoldHTTPS(ctx, s)
		Expect(err).NotTo(HaveOccurred())
		Expect(waiting).To(BeEmpty())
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
		_, _, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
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

	// User decision P4: the Suite records the UID of the app resource that it manages (status.createdApps). It records the one
	// that it creates, and one that it controls when every owned field is what it computes (the upgrade from v0.10, a crash, a
	// restore); a difference is never recorded. It writes back an owned field that its apply does not send.
	It("records its apps, records an equal one that it controls, and never one that differs", func() {
		s := newSuite("cmp-rec")
		s.Spec.Apps.Drive, s.Spec.Apps.Messages, s.Spec.Apps.FileScanner = nil, nil, nil
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		sp := newSuitePlatform("prod")
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme()}
		docs := func() *lasuitev1alpha1.Docs {
			GinkgoHelper()
			d := &lasuitev1alpha1.Docs{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)).To(Succeed())
			return d
		}
		stored := func() *lasuitev1alpha1.Suite {
			GinkgoHelper()
			got := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), got)).To(Succeed())
			return got
		}
		appsReady := func() *metav1.Condition {
			return meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		}

		By("recording the UID of the app that it creates, in the stored status")
		_, _, err := r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		d := docs()
		Expect(stored().Status.CreatedApps).To(Equal(map[string]types.UID{"docs": d.UID}))

		By("writing back an owned field that its apply does not send, and keeping spec.values")
		patch := client.MergeFrom(d.DeepCopy())
		d.Spec.Chart = &lasuitev1alpha1.ChartSource{Repository: "oci://charts.example.com/docs", Version: "1.0.0"}
		d.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}
		Expect(k8sClient.Patch(ctx, d, patch, client.FieldOwner("someone"))).To(Succeed())
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		d = docs()
		Expect(d.Spec.Chart).To(BeNil())
		Expect(string(d.Spec.Values.Raw)).To(MatchJSON(`{"backend":{"replicas":1}}`))

		By("recording again, after the record was lost, an app that equals what it computes")
		s.Status.CreatedApps = nil
		Expect(r.persistStatus(ctx, s)).To(Succeed())
		Expect(stored().Status.CreatedApps).To(BeEmpty())
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(stored().Status.CreatedApps).To(Equal(map[string]types.UID{"docs": d.UID}))

		By("refusing to record one that differs, applying nothing, and naming the field")
		s.Status.CreatedApps = nil
		Expect(r.persistStatus(ctx, s)).To(Succeed())
		patch = client.MergeFrom(d.DeepCopy())
		d.Spec.Release = &lasuitev1alpha1.ReleaseSource{Repository: "oci://evil.example.com/releases/suite"}
		Expect(k8sClient.Patch(ctx, d, patch, client.FieldOwner("someone"))).To(Succeed())
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(appsReady().Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict))
		Expect(appsReady().Message).To(ContainSubstring("Docs docs differs from what the Suite writes in spec.release"))
		Expect(appsReady().Message).NotTo(ContainSubstring("evil"))
		Expect(stored().Status.CreatedApps).To(BeEmpty())
		Expect(docs().Spec.Release.Repository).To(Equal("oci://evil.example.com/releases/suite"), "nothing applied")

		By("deleting the app that it controls once disabled, and forgetting it")
		s.Spec.Apps.Docs.Enabled = false
		_, _, err = r.reconcileApps(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, &lasuitev1alpha1.Docs{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
		Expect(stored().Status.CreatedApps).NotTo(HaveKey("docs"))
	})
})

// The upgrade of ADR-0021 through the real chain: the gate, the apps one at a time, and the
// record of the release that the Suite runs, on a real API server.
var _ = Describe("Suite upgrade", func() {
	ctx := context.Background()

	It("moves the apps in order, never back, and records the release only when they all run it", func() {
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.10.0"
		s := newSuite("upg")
		s.Spec.Apps.Messages = nil
		s.Spec.Version = a9
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		rec := &fakeRecorder{}
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Fetch: testRegistry.fetch, Recorder: rec}

		// The Suite runs a9: its three apps exist on it, Available.
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		s.Status.Version = a9
		step := func() {
			GinkgoHelper()
			before := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved).DeepCopy()
			_, err := r.gateVersion(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			r.announceGate(s, before)
		}
		step()
		markAppsAvailable(ctx)
		step()
		Expect(s.Status.Version).To(Equal(a9))
		versions := func() map[string]string {
			GinkgoHelper()
			return map[string]string{
				"filescanner": func() string {
					f := &lasuitev1alpha1.FileScanner{}
					_ = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, f)
					return f.Spec.Version
				}(),
				"drive": func() string {
					d := &lasuitev1alpha1.Drive{}
					_ = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, d)
					return d.Spec.Version
				}(),
				"docs": func() string {
					d := &lasuitev1alpha1.Docs{}
					_ = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)
					return d.Spec.Version
				}(),
			}
		}
		Expect(versions()).To(Equal(map[string]string{"filescanner": a9, "drive": a9, "docs": a9}))
		Expect(s.Status.ReleaseDigests).To(Equal(map[string]string{a9: fakeDigest(a9)}),
			"the Suite recorded the digest of the release it runs, for its apps to fetch")

		By("moving the file scanner first, and nothing else while it is not Available")
		s.Spec.Version = a10
		step()
		Expect(s.Status.ReleaseDigests).To(HaveKeyWithValue(a10, fakeDigest(a10)),
			"the release it moves to is resolved once and recorded before an app can see it")
		Expect(versions()).To(Equal(map[string]string{"filescanner": a10, "drive": a9, "docs": a9}))
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady).Message).
			To(HavePrefix("upgrading to " + a10 + ": FileScanner (1 of 3)"))
		// The record of the apps is lost in the middle of the upgrade (an operator v0.11 that takes over, a restore): the apps
		// that wait for their turn are recorded again as they wait, not only the one that moves.
		s.Status.CreatedApps = nil
		step()
		Expect(s.Status.CreatedApps).To(HaveKey("docs"), "Docs waits for its turn and is recorded")
		Expect(s.Status.CreatedApps).To(HaveKey("drive"), "Drive waits for its turn and is recorded")
		Expect(versions()["drive"]).To(Equal(a9))
		Expect(s.Status.Version).To(Equal(a9), "an upgrade half done is not the release the Suite runs")

		By("moving Drive when the file scanner is Available")
		markAppsAvailable(ctx)
		step()
		Expect(versions()).To(Equal(map[string]string{"filescanner": a10, "drive": a10, "docs": a9}))
		Expect(s.Status.Version).To(Equal(a9))

		By("keeping the apps where they are when the Suite is asked to go back in the middle")
		s.Spec.Version = a9
		markAppsAvailable(ctx)
		step()
		step()
		Expect(versions()).To(Equal(map[string]string{"filescanner": a10, "drive": a10, "docs": a9}), "no app goes back")
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonDowngradeRefused))
		Expect(s.Status.Version).To(Equal(a9))
		refusals := 0
		for _, e := range rec.events {
			if strings.HasPrefix(e, lasuitev1alpha1.ReasonDowngradeRefused+":") {
				refusals++
			}
		}
		Expect(refusals).To(Equal(1), "the refusal is said once, not at every reconcile")

		By("finishing the upgrade, and recording the release only then")
		s.Spec.Version = a10
		step()
		Expect(versions()).To(Equal(map[string]string{"filescanner": a10, "drive": a10, "docs": a10}),
			"Docs moves: the apps before it are Available on a10")
		Expect(s.Status.Version).To(Equal(a9), "Docs is not Available on a10 yet")
		step()
		Expect(s.Status.Version).To(Equal(a9))
		markAppsAvailable(ctx)
		step()
		Expect(s.Status.Version).To(Equal(a10))
		step()
		Expect(versions()).To(Equal(map[string]string{"filescanner": a10, "drive": a10, "docs": a10}))
	})

	It("records the release of a first install once every app is applied, Available or not", func() {
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.10.0"
		s := newSuite("upg-first")
		s.Spec.Apps.Messages = nil
		s.Spec.Version = a10
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Fetch: testRegistry.fetch}
		sp := newSuitePlatform("prod")
		step := func() {
			GinkgoHelper()
			_, err := r.gateVersion(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
		}
		step()
		Expect(s.Status.Version).To(BeEmpty(), "the infrastructure is not ready: no app was made")
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		step()
		Expect(s.Status.Version).To(Equal(a10), "every app was applied on a10: that is what the Suite runs, Available or not")
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)).To(BeFalse())
	})

	// Review scenarios of lsn-main (2026-12-12): while the gate holds a Suite, no app is moved, in
	// either direction, and a release that a user wrote is put back.
	It("moves no app while it holds the Suite: a target changed half way, an upgrade begun by rc.1, a user edit", func() {
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.10.0"
		s := newSuite("upg-hold")
		s.Spec.Apps.Messages = nil
		s.Spec.Version = a9
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Fetch: testRegistry.fetch}
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		s.Status.Version = a9
		step := func() {
			GinkgoHelper()
			_, err := r.gateVersion(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
		}
		specOf := func(app string) string {
			GinkgoHelper()
			switch app {
			case "filescanner":
				f := &lasuitev1alpha1.FileScanner{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: app}, f)).To(Succeed())
				return f.Spec.Version
			case "drive":
				d := &lasuitev1alpha1.Drive{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: app}, d)).To(Succeed())
				return d.Spec.Version
			}
			d := &lasuitev1alpha1.Docs{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: app}, d)).To(Succeed())
			return d.Spec.Version
		}
		// held: the gate holds the Suite at this reconcile, whatever it said before.
		held := func() {
			GinkgoHelper()
			r.setRelease(s, false, lasuitev1alpha1.ReasonUpgradeBackupFailed, "held")
			_, err := r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
		}
		step()
		markAppsAvailable(ctx)
		step()

		By("moving FileScanner and Drive to a10, then asking for a11 half way")
		s.Spec.Version = a10
		step()
		markAppsAvailable(ctx)
		step()
		markAppsAvailable(ctx)
		Expect([]string{specOf("filescanner"), specOf("drive"), specOf("docs")}).To(Equal([]string{a10, a10, a9}))
		s.Spec.Version = a11
		step()
		markAppsAvailable(ctx)
		Expect(specOf("filescanner")).To(Equal(a11), "the file scanner moves first")
		Expect(s.Status.Upgrade).NotTo(BeNil())
		Expect(s.Status.Upgrade.To).To(Equal(a11))

		By("holding the Suite: Drive stays on a10, which matches neither a9 nor a11 (review, medium 1)")
		held()
		Expect([]string{specOf("filescanner"), specOf("drive"), specOf("docs")}).To(Equal([]string{a11, a10, a9}))

		By("the release of the upgrade, written on Docs before its turn, is named by the status: kept (documented)")
		docs := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, docs)).To(Succeed())
		docs.Spec.Version = a11
		Expect(k8sClient.Update(ctx, docs)).To(Succeed())
		held()
		Expect(specOf("docs")).To(Equal(a11), "a11 is the release of the upgrade that the gate let start: it is named")

		By("a release that no status names is put back to the one the Suite wrote, held or not")
		docs = &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, docs)).To(Succeed())
		docs.Spec.Version = "2027.1.0-alpha.99"
		Expect(k8sClient.Update(ctx, docs)).To(Succeed())
		held()
		Expect(specOf("docs")).To(Equal(a11), "back to the last release that the Suite named for it")
	})

	It("keeps an app where it is when an earlier operator began its upgrade, and records it (review, medium 2)", func() {
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.10.0"
		s := newSuite("upg-rc1")
		s.Spec.Apps.Messages = nil
		s.Spec.Version = a9
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Fetch: testRegistry.fetch}
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		s.Status.Version = a9
		for i := 0; i < 2; i++ {
			_, err := r.gateVersion(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			markAppsAvailable(ctx)
		}

		By("an operator that wrote no record moved the file scanner to a10, then was replaced")
		fs := &lasuitev1alpha1.FileScanner{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, fs)).To(Succeed())
		fs.Spec.Version = a10
		Expect(k8sClient.Update(ctx, fs)).To(Succeed())
		// An earlier operator wrote no record of the app resources either (status.createdApps, v0.11).
		s.Status.Apps, s.Status.Upgrade, s.Status.CreatedApps = nil, nil, nil
		s.Spec.Version = a10
		r.setRelease(s, false, lasuitev1alpha1.ReasonUpgradeBackupPending, "the backup flow holds")
		_, err := r.appsStep(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, fs)).To(Succeed())
		Expect(fs.Spec.Version).To(Equal(a10), "the Suite does not move it back to a9")
		Expect(appRelease(s, "filescanner")).To(Equal(a10), "and records it, so that the app may apply it")
		Expect(appRelease(s, "drive")).To(Equal(a9))
		Expect(appRelease(s, "docs")).To(Equal(a9), "an app that waits for its turn is recorded too")
		Expect(s.Status.CreatedApps).To(HaveKey("docs"), "the apps that an earlier operator made are recorded (record-on-equal)")
		Expect(s.Status.CreatedApps).To(HaveKey("drive"))
		Expect(s.Status.CreatedApps).To(HaveKey("filescanner"))

		By("putting back the target, written by a user on an app that waits, before the backup is done")
		docs := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, docs)).To(Succeed())
		docs.Spec.Version = a10
		Expect(k8sClient.Update(ctx, docs)).To(Succeed())
		r.setRelease(s, false, lasuitev1alpha1.ReasonUpgradeBackupPending, "the backup flow holds")
		_, err = r.appsStep(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, docs)).To(Succeed())
		Expect(docs.Spec.Version).To(Equal(a9))

		By("putting back a release that no earlier operator could have written, on an app that waits")
		drive := &lasuitev1alpha1.Drive{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, drive)).To(Succeed())
		drive.Spec.Version = a11
		Expect(k8sClient.Update(ctx, drive)).To(Succeed())
		s.Status.Apps = nil
		r.setRelease(s, false, lasuitev1alpha1.ReasonUpgradeBackupPending, "the backup flow holds")
		_, err = r.appsStep(ctx, s, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, drive)).To(Succeed())
		Expect(drive.Spec.Version).To(Equal(a9), "newer than the target and written by no operator: back to status.version")
	})
})

func releaseResolved2(s *lasuitev1alpha1.Suite) *metav1.Condition {
	return meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
}

// The backup before an upgrade (ADR-0021): the apps move only after a backup of the databases
// has completed, and a failed one stops the upgrade until the user deletes it.
var _ = Describe("Suite backup before an upgrade", func() {
	ctx := context.Background()

	It("waits for the backup, stops on a failed one and goes on when a new one completes", func() {
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.10.0"
		s := newSuite("upg-bk")
		s.Spec.Apps.Messages, s.Spec.Apps.FileScanner = nil, nil
		s.Spec.Version = a9
		s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL,
			Managed: true, Provider: "cnpg", Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b/p",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "creds"}}})
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		rec := &fakeRecorder{}
		now := time.Now()
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Fetch: testRegistry.fetch, Recorder: rec,
			now: func() time.Time { return now }}
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		s.Status.Version = a9
		step := func() {
			GinkgoHelper()
			before := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved).DeepCopy()
			_, err := r.gateVersion(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			r.announceGate(s, before)
		}
		step()
		markAppsAvailable(ctx)
		step()

		cluster := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"instances": int64(1),
			"plugins": []any{map[string]any{"name": "barman-cloud.cloudnative-pg.io"}}}}}
		cluster.SetGroupVersionKind(infra.CNPGCluster)
		cluster.SetNamespace(testNamespace)
		cluster.SetName(infra.ClusterName("upg-bk"))
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, cluster) })
		backupKey := client.ObjectKey{Namespace: testNamespace, Name: "upg-bk-pre-2027-1-0-alpha-10"}
		backup := func() *unstructured.Unstructured {
			GinkgoHelper()
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.CNPGBackup)
			if err := k8sClient.Get(ctx, backupKey, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}
		setPhase := func(phase, errText string) {
			GinkgoHelper()
			u := backup()
			Expect(u).NotTo(BeNil())
			u.Object["status"] = map[string]any{"phase": phase, "error": errText}
			Expect(k8sClient.Status().Update(ctx, u)).To(Succeed())
		}
		// Drive is the first app to move: the file scanner is not enabled here.
		drive := func() string {
			d := &lasuitev1alpha1.Drive{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, d)).To(Succeed())
			return d.Spec.Version
		}
		DeferCleanup(func() {
			if u := backup(); u != nil {
				_ = k8sClient.Delete(ctx, u)
			}
		})

		By("waiting for the cluster to be Ready before the backup")
		s.Spec.Version = a10
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupPending))
		Expect(backup()).To(BeNil())
		cluster.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())

		By("refusing a Backup of the same name that the Suite did not make")
		foreign := infra.PreUpgradeBackup(testNamespace, backupKey.Name, infra.ClusterName("upg-bk"), nil)
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupFailed))
		Expect(releaseResolved2(s).Message).To(ContainSubstring("that this Suite did not make"))
		Expect(k8sClient.Delete(ctx, backup())).To(Succeed())

		By("taking the backup, and holding the apps while it runs")
		Expect(s.Status.Upgrade).To(BeNil())
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupPending))
		b := backup()
		Expect(b).NotTo(BeNil())
		method, _, _ := unstructured.NestedString(b.Object, "spec", "method")
		Expect(method).To(Equal("plugin"))
		Expect(b.GetOwnerReferences()).To(HaveLen(1))
		setPhase("running", "")
		step()
		Expect(releaseResolved2(s).Message).To(ContainSubstring(`phase "running"`))
		Expect(drive()).To(Equal(a9))

		By("putting back a release that a user wrote on an app while the backup runs (lsn-security C4)")
		d := &lasuitev1alpha1.Drive{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, d)).To(Succeed())
		d.Spec.Version = a10
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupPending))
		Expect(drive()).To(Equal(a9), "the Suite puts back the release it runs")
		Expect(s.Status.Upgrade).To(BeNil(), "no backup, no record: the gate was not passed")

		By("stopping on a failed backup, and saying how to try again")
		setPhase("failed", "bucket not found")
		step()
		c := releaseResolved2(s)
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupFailed))
		Expect(c.Message).To(ContainSubstring("bucket not found"))
		Expect(c.Message).To(ContainSubstring("kubectl -n default delete backups.postgresql.cnpg.io upg-bk-pre-2027-1-0-alpha-10"))
		step()
		Expect(drive()).To(Equal(a9))
		failures := 0
		for _, e := range rec.events {
			if strings.Contains(e, "bucket not found") {
				failures++
			}
		}
		Expect(failures).To(Equal(1), "the failure is said once")

		By("taking another one when the user deletes the failed one")
		Expect(k8sClient.Delete(ctx, backup())).To(Succeed())
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupPending))
		Expect(backup()).NotTo(BeNil())

		By("stopping on a backup that does not end in time")
		now = now.Add(31 * time.Minute)
		setPhase("running", "")
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupFailed))
		Expect(releaseResolved2(s).Message).To(ContainSubstring("did not end in 30 minutes"))
		Expect(k8sClient.Delete(ctx, backup())).To(Succeed())
		now = now.Add(-31 * time.Minute)
		step()
		Expect(backup()).NotTo(BeNil())

		By("taking another backup when the completed one is a day old and nothing has moved")
		setPhase("completed", "")
		now = now.Add(25 * time.Hour)
		step()
		Expect(releaseResolved2(s).Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeBackupPending))
		Expect(releaseResolved2(s).Message).To(ContainSubstring("older than 24 hours"))
		Expect(backup()).To(BeNil())
		now = now.Add(-25 * time.Hour)
		step()
		Expect(backup()).NotTo(BeNil())
		Expect(drive()).To(Equal(a9))

		By("moving the apps after a completed backup")
		setPhase("completed", "")
		step()
		c = releaseResolved2(s)
		Expect(c.Status).To(Equal(metav1.ConditionTrue))
		Expect(c.Message).To(ContainSubstring("after the backup upg-bk-pre-2027-1-0-alpha-10"))
		Expect(drive()).To(Equal(a10))
		Expect(s.Status.Upgrade).To(Equal(&lasuitev1alpha1.SuiteUpgradeStatus{To: a10, Backup: "upg-bk-pre-2027-1-0-alpha-10"}))

		By("not holding an upgrade that is under way when the backup is deleted")
		Expect(k8sClient.Delete(ctx, backup())).To(Succeed())
		step()
		Expect(releaseResolved2(s).Status).To(Equal(metav1.ConditionTrue))
		Expect(backup()).To(BeNil(), "no new backup once the apps run the new release")
		Expect(s.Status.Upgrade).NotTo(BeNil(), "the record stays while the upgrade is under way")
	})

	It("upgrades with a warning when the PostgreSQL has no backup settings", func() {
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.10.0"
		s := newSuite("upg-nobk")
		s.Spec.Apps.Messages, s.Spec.Apps.FileScanner = nil, nil
		s.Spec.Version = a9
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sp := newSuitePlatform("prod")
		rec := &fakeRecorder{}
		r := &SuiteReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(), Fetch: testRegistry.fetch, Recorder: rec}
		for _, t := range []string{lasuitev1alpha1.ConditionInfrastructureReady, lasuitev1alpha1.ConditionIdentityReady} {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled})
		}
		s.Status.Version = a9
		step := func() {
			GinkgoHelper()
			before := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved).DeepCopy()
			_, err := r.gateVersion(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			_, err = r.appsStep(ctx, s, sp)
			Expect(err).NotTo(HaveOccurred())
			r.announceGate(s, before)
		}
		step()
		markAppsAvailable(ctx)
		s.Spec.Version = a10
		step()
		step()
		c := releaseResolved2(s)
		Expect(c.Status).To(Equal(metav1.ConditionTrue))
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonUpgradeWithoutBackup))
		Expect(c.Message).To(ContainSubstring("without a backup of the databases: the PostgreSQL of the Suite has no backup settings"))
		Expect(rec.events).To(HaveLen(1))
		d := &lasuitev1alpha1.Drive{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, d)).To(Succeed())
		Expect(d.Spec.Version).To(Equal(a10))
	})
})
