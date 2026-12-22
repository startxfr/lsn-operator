/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

var _ = Describe("The transport that a Suite says about its apps", func() {
	ctx := context.Background()

	// platformOnHTTPS is a platform whose managed Keycloak serves HTTPS, with the ConfigMaps that OpenShift fills in its namespace.
	platformOnHTTPS := func(name string) *lasuitev1alpha1.SuitePlatform {
		GinkgoHelper()
		sp := newSuitePlatform(name)
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		for n, data := range map[string]map[string]string{
			"lsn-trusted-ca":           {"ca-bundle.crt": selfSignedPEM()},
			"openshift-service-ca.crt": {"service-ca.crt": selfSignedPEM()},
		} {
			Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: n},
				Data: data})).To(Succeed())
		}
		sp.Status.IdentityTransport = identity.TransportHTTPS
		return sp
	}
	newSuiteReady := func(name string) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		s := newSuite(name)
		s.Spec.PlatformRef.Name = name
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)
			if controllerutil.RemoveFinalizer(s, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, s)
			}
			_ = k8sClient.Delete(ctx, s)
		})
		return s
	}

	It("says https only once its apps run with the Secrets that hold the URL and the CA, and never goes back", func() {
		sp := platformOnHTTPS("tr-gate")
		s := newSuiteReady("tr-gate")
		r := suiteReconciler(allProviders)
		fake := keycloak.NewFake()
		realm := "default-tr-gate"
		fake.AddRealm(realm, nil, []string{keycloak.AdminScope})
		pass := func() (string, string) {
			GinkgoHelper()
			_, err := r.reconcileClients(ctx, fake, s, sp, realm, true, "")
			Expect(err).NotTo(HaveOccurred())
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(c).NotTo(BeNil())
			Expect(c.Status).To(Equal(metav1.ConditionTrue))
			return s.Status.IdentityTransport, c.Message
		}
		oidc := func() *corev1.Secret {
			GinkgoHelper()
			sec := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "tr-gate-docs-oidc"}, sec)).To(Succeed())
			return sec
		}

		By("the Secrets get the URL and the CA of HTTPS, and no app runs yet: nothing holds the old URL")
		transport, _ := pass()
		Expect(transport).To(Equal("https"))
		Expect(oidc().Data).To(HaveKey("ca.crt"))
		Expect(string(oidc().Data["internalIssuer"])).To(HavePrefix("https://tr-gate-keycloak-serving."))

		By("an app that runs on the old Secret does not hold it yet: the Suite says http, which keeps HTTP open")
		s.Status.IdentityTransport = ""
		docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: testNamespace},
			Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion,
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "docs.example.com"}}}}
		Expect(controllerutil.SetControllerReference(s, docs, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, docs)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, docs))).To(Succeed()) })
		setApp := func(available bool, version string, observed int64) {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(docs), docs)).To(Succeed())
			status := metav1.ConditionFalse
			if available {
				status = metav1.ConditionTrue
			}
			docs.Status = lasuitev1alpha1.AppStatus{ObservedGeneration: observed, OIDCSecretVersion: version,
				Conditions: []metav1.Condition{{Type: lasuitev1alpha1.ConditionAvailable, Status: status, Reason: "x",
					LastTransitionTime: metav1.Now()}}}
			Expect(k8sClient.Status().Update(ctx, docs)).To(Succeed())
		}
		current := oidc().ResourceVersion
		for name, tc := range map[string]struct {
			available bool
			version   string
			observed  int64
		}{
			"an app that is not Available":              {false, current, docs.Generation},
			"an app that read the Secret before":        {true, current + "0", docs.Generation},
			"an app that read no Secret":                {true, "", docs.Generation},
			"an app whose spec the status has not seen": {true, current, docs.Generation + 1},
		} {
			setApp(tc.available, tc.version, tc.observed)
			s.Status.IdentityTransport = ""
			transport, message := pass()
			Expect(transport).To(Equal("http"), name)
			Expect(message).To(ContainSubstring("docs do not use the URL and the CA of HTTPS yet"), name)
		}

		By("an app that is Available, and observed with the Secret that the Suite wrote: the Suite says https")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(docs), docs)).To(Succeed())
		setApp(true, current, docs.Generation)
		s.Status.IdentityTransport = ""
		transport, _ = pass()
		Expect(transport).To(Equal("https"))

		By("it does not go back when the app rolls again for another reason")
		setApp(false, "", docs.Generation)
		transport, message := pass()
		Expect(transport).To(Equal("https"))
		Expect(message).NotTo(ContainSubstring("do not use"))
	})

	It("says https and stays ready when the prune of the client Secrets fails: the prune is cleanup only (v0.11.3)", func() {
		sp := platformOnHTTPS("tr-prune")
		s := newSuiteReady("tr-prune")
		r := suiteReconciler(allProviders)
		listing, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		refused := 0
		r.Client = interceptor.NewClient(listing, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*corev1.SecretList); ok {
					refused++
					return apierrors.NewForbidden(corev1.Resource("secrets"), "",
						errors.New(`User "system:serviceaccount:lsn-operator-system:lsn-operator-controller-manager" cannot list`))
				}
				return c.List(ctx, list, opts...)
			}})
		recorder := events.NewFakeRecorder(10)
		r.Recorder = recorder
		fake := keycloak.NewFake()
		realm := "default-tr-prune"
		fake.AddRealm(realm, nil, []string{keycloak.AdminScope})
		_, err = r.reconcileClients(ctx, fake, s, sp, realm, true, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(refused).To(BeNumerically(">", 0), "the prune ran and its list failed")
		// The event says it, without the API error, which names the operator account.
		var event string
		Expect(recorder.Events).To(Receive(&event))
		Expect(event).To(ContainSubstring("ClientSecretPruneFailed"))
		Expect(event).To(ContainSubstring("the list of its Secrets failed"))
		Expect(event).NotTo(ContainSubstring("serviceaccount"))
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(s.Status.IdentityTransport).To(Equal(identity.TransportHTTPS), "the platform may still close HTTP")
	})

	It("never says https for a Keycloak whose HTTPS the operator did not record, nor without the CA", func() {
		sp := newSuitePlatform("tr-nohttps")
		s := newSuiteReady("tr-nohttps")
		r := suiteReconciler(allProviders)
		fake := keycloak.NewFake()
		realm := "default-tr-nohttps"
		fake.AddRealm(realm, nil, []string{keycloak.AdminScope})
		pass := func() string {
			GinkgoHelper()
			_, err := r.reconcileClients(ctx, fake, s, sp, realm, true, "")
			Expect(err).NotTo(HaveOccurred())
			return s.Status.IdentityTransport
		}
		Expect(pass()).To(Equal("http"), "the platform has recorded nothing")
		// A platform that moved to an external Keycloak after it recorded HTTPS: the operator's bundle is not for it.
		sp.Status.IdentityTransport = identity.TransportHTTPS
		sp.Spec.Identity.Keycloak.Managed = false
		s.Status.IdentityTransport = ""
		Expect(pass()).To(Equal("http"), "a Keycloak that is not the operator's has no CA bundle of the operator")
	})

	It("keeps the clients of its realm in step while it waits for the bundle, and leaves the Secrets as they are", func() {
		sp := platformOnHTTPS("tr-wait")
		Expect(k8sClient.Delete(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: "lsn-trusted-ca"}})).To(Succeed())
		s := newSuiteReady("tr-wait")
		r := suiteReconciler(allProviders)
		fake := keycloak.NewFake()
		realm := "default-tr-wait"
		fake.AddRealm(realm, nil, []string{keycloak.AdminScope})
		_, err := r.reconcileClients(ctx, fake, s, sp, realm, true, "")
		Expect(err).NotTo(HaveOccurred())
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Message).To(ContainSubstring("waiting for OpenShift to inject the trusted CA bundle"))
		Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil(), "the clients are reconciled while the Suite waits (N3)")
		sec := &corev1.Secret{}
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "tr-wait-docs-oidc"}, sec)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no Secret with the URL of HTTPS and no CA to validate it")
		Expect(s.Status.IdentityTransport).To(BeEmpty())
	})
})

// TestTheAppRecordsTheSecretOfTheSignIn checks that the app reconciler writes in its status the version of the oidc Secret that its
// render read, and moves it when the Secret is written to, with no change of what is rendered: the hash of the connections is of the
// data, so a write that changes none rolls no pod, and the Suite still sees the app catch up.
func TestTheAppRecordsTheSecretOfTheSignIn(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "oidc", ResourceVersion: "5"},
		Data: map[string][]byte{"clientId": []byte("docs"), "ca.crt": []byte("CA")}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()
	r := &appReconciler{Client: c}
	docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "docs"}}
	docs.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: "oidc"}
	first, err := r.connectionsHash(context.Background(), docs, []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	if docs.Status.OIDCSecretVersion != "5" {
		t.Errorf("recorded %q, want the version of the Secret", docs.Status.OIDCSecretVersion)
	}
	// A write that changes no data: the version moves, the hash does not.
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(secret), secret); err != nil {
		t.Fatal(err)
	}
	secret.Labels = map[string]string{"gitops": "touched"}
	if err := c.Update(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	second, err := r.connectionsHash(context.Background(), docs, []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	if docs.Status.OIDCSecretVersion != secret.ResourceVersion || docs.Status.OIDCSecretVersion == "5" {
		t.Errorf("recorded %q after a write, want %q", docs.Status.OIDCSecretVersion, secret.ResourceVersion)
	}
	if first != second {
		t.Error("a write that changes no data changed the hash of the connections: pods would roll for nothing")
	}
	// An app that signs nobody in records nothing, and forgets what it recorded.
	docs.Spec.Connections.OIDC = nil
	if _, err := r.connectionsHash(context.Background(), docs, []byte("key")); err != nil {
		t.Fatal(err)
	}
	if docs.Status.OIDCSecretVersion != "" {
		t.Errorf("recorded %q for an app with no sign-in", docs.Status.OIDCSecretVersion)
	}
}
