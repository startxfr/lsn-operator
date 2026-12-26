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
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// newSuitePlatform returns a valid SuitePlatform, the "prod" example of docs/architecture.md.
func newSuitePlatform(name string) *lasuitev1alpha1.SuitePlatform {
	return &lasuitev1alpha1.SuitePlatform{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: lasuitev1alpha1.SuitePlatformSpec{
			Namespace: "lasuite-" + name,
			Placement: &lasuitev1alpha1.Placement{
				NodeSelector: map[string]string{"node-role.kubernetes.io/lasuite-" + name: ""},
				Tolerations: []corev1.Toleration{{
					Key: "lasuite", Operator: corev1.TolerationOpEqual, Value: name,
					Effect: corev1.TaintEffectNoSchedule,
				}},
			},
			Identity: lasuitev1alpha1.PlatformIdentity{
				Keycloak: lasuitev1alpha1.KeycloakSpec{Managed: true, Hostname: "auth.apps.example.com", Instances: 1},
			},
			Components: []lasuitev1alpha1.Component{
				{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg"},
				{Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Provider: "builtin"},
			},
		},
	}
}

// envtest runs no garbage collector: the app resources that a Suite creates would outlive
// it and conflict with the Suites of the next specs (ADR-0017). They go after each spec.
var _ = AfterEach(func() {
	ctx := context.Background()
	for _, obj := range []client.Object{&lasuitev1alpha1.Docs{}, &lasuitev1alpha1.Drive{}, &lasuitev1alpha1.Messages{},
		&lasuitev1alpha1.FileScanner{}} {
		Expect(client.IgnoreNotFound(k8sClient.DeleteAllOf(ctx, obj, client.InNamespace(testNamespace)))).To(Succeed())
	}
})

// markAppsAvailable reports every app resource of the test namespace Available at its
// generation, as its controller would; envtest runs none.
func markAppsAvailable(ctx context.Context) {
	GinkgoHelper()
	for _, list := range []client.ObjectList{&lasuitev1alpha1.DocsList{}, &lasuitev1alpha1.DriveList{},
		&lasuitev1alpha1.MessagesList{}, &lasuitev1alpha1.FileScannerList{}} {
		Expect(k8sClient.List(ctx, list, client.InNamespace(testNamespace))).To(Succeed())
		items, err := meta.ExtractList(list)
		Expect(err).NotTo(HaveOccurred())
		for _, item := range items {
			a := item.(appObject)
			st := a.GetAppStatus()
			st.ObservedGeneration = a.GetGeneration()
			st.URL = "https://" + a.GetAppSpec().Hostname
			setState(&st.Conditions, a.GetGeneration(), stateAvailable, lasuitev1alpha1.ReasonReconciled, "")
			Expect(k8sClient.Status().Update(ctx, a)).To(Succeed())
		}
	}
}

// testNamespace and testVersion are the namespace and suite release of the test objects.
const (
	testNamespace = "default"
	testVersion   = "2027.1.0"
)

// newSuite returns a valid Suite in the default namespace on platform prod, the "acme" example of docs/architecture.md.
func newSuite(name string) *lasuitev1alpha1.Suite {
	return &lasuitev1alpha1.Suite{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: lasuitev1alpha1.SuiteSpec{
			PlatformRef: lasuitev1alpha1.PlatformReference{Name: "prod"},
			Version:     testVersion,
			Domain:      "acme.example.com",
			Identity: lasuitev1alpha1.SuiteIdentity{
				Mode: lasuitev1alpha1.IdentityPublicSector,
				ProConnect: &lasuitev1alpha1.ProConnectSpec{
					Environment:     "integration",
					ClientSecretRef: corev1.LocalObjectReference{Name: "proconnect-client"},
				},
			},
			Components: []lasuitev1alpha1.Component{{
				Kind:    lasuitev1alpha1.ComponentObjectStorage,
				Managed: false,
				External: &lasuitev1alpha1.ExternalComponent{
					Endpoint: "https://s3.example.com",
					Settings: map[string]string{"region": "eu-west-3", "bucket.docs": "acme-docs",
						"bucket.drive": "acme-drive", "bucket.messages": "acme-messages"},
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "acme-s3"},
				},
			}},
			Apps: lasuitev1alpha1.SuiteApps{
				Docs:        &lasuitev1alpha1.SuiteApp{Enabled: true},
				Drive:       &lasuitev1alpha1.SuiteApp{Enabled: true},
				FileScanner: &lasuitev1alpha1.SuiteApp{Enabled: true},
				Messages: &lasuitev1alpha1.SuiteMessagesApp{
					SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
					MessagesSettings: lasuitev1alpha1.MessagesSettings{
						MailDomains: []string{"acme.fr"},
						Relay:       &lasuitev1alpha1.SMTPRelay{Host: "smtp-relay.example.com", Port: 587},
					},
				},
			},
			DeletionPolicy: lasuitev1alpha1.DeletionPolicyRetain,
		},
	}
}

// sharedOpenSearchReady plays the OpenSearch operator for the shared cluster of a platform
// and the access of a Suite in it: the platform reconcile creates the cluster, which is
// then reported running; the Suite reconciles create its user, role and binding, which
// are reported created; and the CA Secret of the cluster is written.
func sharedOpenSearchReady(ctx context.Context, platformName string, r *SuiteReconciler, key client.ObjectKey) {
	GinkgoHelper()
	_, err := (&SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
		Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}).
		Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: platformName}})
	Expect(err).NotTo(HaveOccurred())
	ns, name := "lasuite-"+platformName, infra.OpenSearchClusterName(platformName)
	status := func(gvk schema.GroupVersionKind, objName string, value map[string]any) {
		GinkgoHelper()
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(gvk)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: objName}, u)).To(Succeed())
		u.Object["status"] = value
		Expect(k8sClient.Status().Update(ctx, u)).To(Succeed())
	}
	status(infra.OpenSearchCluster, name, map[string]any{"phase": "RUNNING", "health": "green"})
	user := infra.OpenSearchUserName(key.Namespace, key.Name)
	for _, gvk := range []schema.GroupVersionKind{infra.OpenSearchUser, infra.OpenSearchRole, infra.OpenSearchUserRoleBinding} {
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		status(gvk, user, map[string]any{"state": "CREATED"})
	}
	ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: infra.OpenSearchCASecretName(name)},
		Data: map[string][]byte{"ca.crt": []byte("OPENSEARCH CA"), "ca.key": []byte("OPENSEARCH CA KEY")}}
	if err := k8sClient.Create(ctx, ca); err != nil {
		Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
	}
}

// createPlatform makes the namespace of a SuitePlatform, as its cluster admin does (the operator does not create it,
// ADR-0028), then the platform. The namespace carries the label of the platform, as the first pass of the platform leaves it: a
// Suite reads that label live before any step (P1b). A namespace that exists gets that label only when it has none; the label of
// another platform is left as it is.
func createPlatform(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) {
	GinkgoHelper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace,
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: sp.Name}}}
	switch err := k8sClient.Create(ctx, ns); {
	case apierrors.IsAlreadyExists(err):
		current := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: sp.Spec.Namespace}, current)).To(Succeed())
		if _, labelled := current.Labels[lasuitev1alpha1.LabelPlatform]; !labelled {
			patch := client.MergeFrom(current.DeepCopy())
			if current.Labels == nil {
				current.Labels = map[string]string{}
			}
			current.Labels[lasuitev1alpha1.LabelPlatform] = sp.Name
			Expect(k8sClient.Patch(ctx, current, patch)).To(Succeed())
		}
	case err != nil:
		Fail("cannot create the namespace of the platform: " + err.Error())
	}
	Expect(k8sClient.Create(ctx, sp)).To(Succeed())
}

// suiteOIDC is the oidc connection data of an app of a Suite whose identity the operator manages, with the issuers that the platform
// decides (identity.Issuer, identity.InternalIssuer for the realm of the Suite): an app of such a Suite waits while its Secret holds
// others (R11 of lsn-security on 7a0343e..e64a7db, S1). extra adds or replaces keys.
func suiteOIDC(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, clientID string, extra map[string]string) map[string]string {
	realm := identity.RealmName(s)
	data := map[string]string{"issuer": identity.Issuer(sp, realm), "clientId": clientID, "clientSecret": "x"}
	if internal := identity.InternalIssuer(sp, realm); internal != "" {
		data["internalIssuer"] = internal
	}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

// staleClaim makes a claim of the doc workers of a Grist, as the StatefulSet of an earlier Grist of that name left it, and deletes it at the end of the spec
// (the protection finalizer of envtest removed, so that it goes).
func staleClaim(ctx context.Context, name string) *corev1.PersistentVolumeClaim {
	GinkgoHelper()
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		Spec: corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")}}}}
	Expect(k8sClient.Create(ctx, claim)).To(Succeed())
	DeferCleanup(func() { removeClaim(ctx, claim) })
	return claim
}

// removeClaim deletes a claim for good: envtest runs no controller that would release its protection finalizer.
func removeClaim(ctx context.Context, claim *corev1.PersistentVolumeClaim) {
	GinkgoHelper()
	Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, claim))).To(Succeed())
	current := &corev1.PersistentVolumeClaim{}
	if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), current); err == nil {
		current.Finalizers = nil
		Expect(client.IgnoreNotFound(k8sClient.Update(ctx, current))).To(Succeed())
	}
	Eventually(func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), &corev1.PersistentVolumeClaim{}))
	}).Should(BeTrue())
}
