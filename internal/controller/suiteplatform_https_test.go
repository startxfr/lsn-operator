/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/pem"
	"errors"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// httpsEnv is a platform on OpenShift with a managed Keycloak, as the identity reconcile sees it.
type httpsEnv struct {
	sp               *lasuitev1alpha1.SuitePlatform
	r                *SuitePlatformReconciler
	ns               string
	fake             *keycloak.Fake
	urls, cas        []string
	reconcileOnce    func() time.Duration
	identityMessage  func() string
	keycloakResource func() *unstructured.Unstructured
	// probe is what the public URL of Keycloak answers through the router: nil is an answer, and probes counts the questions.
	probe  error
	probes []string
}

var _ = Describe("Keycloak over HTTPS on OpenShift", func() {
	ctx := context.Background()

	// serviceCA is the CA that OpenShift writes for its service certificates: a certificate, which is all that the Route and the operator take.
	var serviceCA string
	BeforeEach(func() { serviceCA = selfSignedPEM() })

	// newEnv creates the platform and brings its database up, as in the other platform specs.
	newEnv := func(name string) *httpsEnv {
		GinkgoHelper()
		e := &httpsEnv{sp: newSuitePlatform(name), ns: "lasuite-" + name, fake: keycloak.NewFake()}
		createPlatform(ctx, e.sp)
		key := client.ObjectKey{Name: name}
		DeferCleanup(func() {
			current := &lasuitev1alpha1.SuitePlatform{}
			if err := k8sClient.Get(ctx, key, current); err == nil {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, current))).To(Succeed())
				r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
					Detector: platform.Static(lasuitev1alpha1.PlatformOpenShift), Providers: allProviders}
				_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			}
		})
		e.fake.AddUser(keycloak.MasterRealm, "temp-admin")
		e.r = &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformOpenShift), Providers: allProviders, Identity: keycloakChecker{},
			RouteProbe: func(_ context.Context, url, issuer string, _ []byte) error {
				e.probes = append(e.probes, url+" "+issuer)
				return e.probe
			},
			NewKeycloakAdmin: func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
				e.urls, e.cas = append(e.urls, cfg.URL), append(e.cas, string(cfg.CA))
				Expect(cfg.OnlyCA).To(BeTrue(), "over HTTPS the operator trusts the service CA alone")
				return e.fake, nil
			}}
		e.reconcileOnce = func() time.Duration {
			GinkgoHelper()
			result, err := e.r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, e.sp)).To(Succeed())
			return result.RequeueAfter
		}
		e.identityMessage = func() string {
			GinkgoHelper()
			c := meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(c).NotTo(BeNil())
			return c.Message
		}
		e.keycloakResource = func() *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetAPIVersion("k8s.keycloak.org/v2beta1")
			u.SetKind("Keycloak")
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: name + "-keycloak"}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}
		e.reconcileOnce()
		db := &unstructured.Unstructured{}
		db.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: name + "-keycloak-db"}, db)).To(Succeed())
		Expect(unstructured.SetNestedSlice(db.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		for n, data := range map[string]map[string][]byte{
			name + "-keycloak-db-ca":  {"ca.crt": []byte("cert"), "ca.key": []byte("private key")},
			name + "-keycloak-db-app": {"username": []byte("keycloak"), "password": []byte("pg-generated")},
		} {
			Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: n}, Data: data})).To(Succeed())
		}
		return e
	}
	// certificate has OpenShift make the certificate and write the CA, as it does for the Service of the platform.
	certificate := func(e *httpsEnv) {
		GinkgoHelper()
		name := e.sp.Name + "-keycloak-serving"
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: name}, Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: []byte("leaf"), corev1.TLSPrivateKeyKey: []byte("key")}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: "openshift-service-ca.crt"},
			Data: map[string]string{"service-ca.crt": serviceCA}})).To(Succeed())
	}
	// admitRoute has the router write the status of the Route of the platform: admitted for its host, or refused because another Route has it.
	admitRoute := func(e *httpsEnv, admitted bool, forHost ...string) {
		GinkgoHelper()
		route := &unstructured.Unstructured{}
		route.SetAPIVersion("route.openshift.io/v1")
		route.SetKind("Route")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: e.sp.Name + "-keycloak"}, route)).To(Succeed())
		cond := map[string]any{"type": "Admitted", "status": "True"}
		if !admitted {
			cond = map[string]any{"type": "Admitted", "status": "False", "reason": "HostAlreadyClaimed"}
		}
		host := e.sp.Spec.Identity.Keycloak.Hostname
		if len(forHost) > 0 {
			host = forHost[0]
		}
		Expect(unstructured.SetNestedSlice(route.Object, []any{map[string]any{"host": host,
			"routerName": "default", "conditions": []any{cond}}}, "status", "ingress")).To(Succeed())
		Expect(k8sClient.Update(ctx, route)).To(Succeed())
	}
	// ready has the Keycloak operator report Keycloak ready.
	ready := func(e *httpsEnv) {
		GinkgoHelper()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: e.sp.Name + "-keycloak-initial-admin"},
			Data: map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")}})).To(Succeed())
		kc := e.keycloakResource()
		Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		admitRoute(e, true)
	}
	// keycloakPods plays the Keycloak operator and the StatefulSet controller for the pods of Keycloak: the StatefulSet of the Keycloak
	// resource, owned by it as RHBK 26.6.9 writes it (no controller, no blockOwnerDeletion), with KC_HTTP_ENABLED set to http in its
	// template, its one replica updated, ready and available, and the revisions given (the pods have rolled out when current is update).
	keycloakPods := func(e *httpsEnv, http, current, update string) {
		GinkgoHelper()
		kc := e.keycloakResource()
		sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: kc.GetName()}}
		_, err := controllerutil.CreateOrUpdate(ctx, k8sClient, sts, func() error {
			labels := map[string]string{"app": "keycloak"}
			sts.Spec.Selector = &metav1.LabelSelector{MatchLabels: labels}
			sts.Spec.Template.Labels = labels
			// The arguments that the Keycloak operator writes when the template has none (KeycloakOverHTTP takes only those).
			sts.Spec.Template.Spec.Containers = []corev1.Container{{Name: "keycloak", Image: "keycloak",
				Args: []string{"-Djgroups.bind.address=$(POD_IP)", "--verbose", "start"},
				Env:  []corev1.EnvVar{{Name: "KC_HTTP_ENABLED", Value: http}}}}
			sts.OwnerReferences = []metav1.OwnerReference{{APIVersion: kc.GetAPIVersion(), Kind: kc.GetKind(), Name: kc.GetName(),
				UID: kc.GetUID()}}
			return nil
		})
		Expect(err).NotTo(HaveOccurred())
		sts.Status = appsv1.StatefulSetStatus{ObservedGeneration: sts.Generation, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1,
			AvailableReplicas: 1, CurrentRevision: current, UpdateRevision: update}
		Expect(k8sClient.Status().Update(ctx, sts)).To(Succeed())
	}
	httpEnabled := func(e *httpsEnv) bool {
		GinkgoHelper()
		on, found, _ := unstructured.NestedBool(e.keycloakResource().Object, "spec", "http", "httpEnabled")
		Expect(found).To(BeTrue())
		return on
	}

	It("serves HTTPS with the certificate of its Service, records it once the Route answers, closes HTTP for good, and never goes back", func() {
		e := newEnv("ctl-https")
		sp := e.sp

		By("making the Service of the certificate, and going on with Keycloak as it was while OpenShift makes the certificate")
		Expect(e.reconcileOnce()).To(BeNumerically(">", 0))
		Expect(e.identityMessage()).To(ContainSubstring("waiting for OpenShift to make the certificate of the Service ctl-https-keycloak-serving"))
		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: "ctl-https-keycloak-serving"}, svc)).To(Succeed())
		Expect(svc.Annotations).To(HaveKeyWithValue("service.beta.openshift.io/serving-cert-secret-name", "ctl-https-keycloak-serving"))
		Expect(svc.Spec.Selector).To(Equal(map[string]string{"app": "keycloak", "app.kubernetes.io/instance": "ctl-https-keycloak"}))
		Expect(e.keycloakResource()).NotTo(BeNil(), "the other settings of the platform are not frozen while OpenShift works")
		_, found, _ := unstructured.NestedString(e.keycloakResource().Object, "spec", "http", "tlsSecret")
		Expect(found).To(BeFalse())
		By("asking OpenShift for the trusted CA bundle in the namespace of the platform, where the apps read it (S3)")
		bundle := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: "lsn-trusted-ca"}, bundle)).To(Succeed())
		Expect(bundle.Labels).To(HaveKeyWithValue("config.openshift.io/inject-trusted-cabundle", "true"))
		Expect(bundle.OwnerReferences).To(HaveLen(1))

		By("applying Keycloak with the certificate and HTTP still open, and the Route that re-encrypts")
		certificate(e)
		Expect(e.reconcileOnce()).To(BeNumerically(">", 0))
		Expect(e.identityMessage()).To(Equal("Keycloak ctl-https-keycloak is starting"))
		kc := e.keycloakResource()
		tlsSecret, _, _ := unstructured.NestedString(kc.Object, "spec", "http", "tlsSecret")
		strict, _, _ := unstructured.NestedBool(kc.Object, "spec", "hostname", "strict")
		Expect(tlsSecret).To(Equal("ctl-https-keycloak-serving"))
		Expect(httpEnabled(e)).To(BeTrue(), "HTTP stays open until HTTPS is recorded")
		Expect(strict).To(BeTrue())
		env, _, _ := unstructured.NestedSlice(kc.Object, "spec", "env")
		hasHash := false
		for _, v := range env {
			hasHash = hasHash || v.(map[string]any)["name"] == "LSN_TLS_HASH"
		}
		Expect(hasHash).To(BeTrue(), "a new certificate restarts Keycloak")
		route := &unstructured.Unstructured{}
		route.SetAPIVersion("route.openshift.io/v1")
		route.SetKind("Route")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: "ctl-https-keycloak"}, route)).To(Succeed())
		termination, _, _ := unstructured.NestedString(route.Object, "spec", "tls", "termination")
		destination, _, _ := unstructured.NestedString(route.Object, "spec", "tls", "destinationCACertificate")
		Expect(termination).To(Equal("reencrypt"))
		Expect(destination).To(Equal(serviceCA))
		Expect(route.GetAnnotations()).To(HaveKeyWithValue("haproxy.router.openshift.io/set-forwarded-headers", "replace"))
		Expect(sp.Status.IdentityTransport).To(BeEmpty())
		warning := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
		Expect(warning).NotTo(BeNil(), "until HTTPS is recorded, the Keycloak is reached over HTTP and the platform says so")
		policy, _, _ := unstructured.NestedMap(kc.Object, "spec", "networkPolicy")
		Expect(policy).To(HaveKey("https"))
		Expect(policy).To(HaveKey("management"))
		management, _ := policy["management"].([]any)
		monitoring := make([]string, 0, len(management))
		for _, peer := range management {
			selector, _, _ := unstructured.NestedString(peer.(map[string]any), "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name")
			monitoring = append(monitoring, selector)
		}
		Expect(monitoring).To(ConsistOf("openshift-monitoring", "openshift-user-workload-monitoring"),
			"the service monitor of Keycloak is scraped by the monitoring of the cluster and the one of the user workloads (S6)")

		By("not recording HTTPS while the Route does not answer through the router: the way of the users is not proven (S4)")
		ready(e)
		e.probe = errors.New("connection refused")
		e.urls, e.cas = nil, nil
		Expect(e.reconcileOnce()).To(BeNumerically(">", 0))
		Expect(sp.Status.IdentityTransport).To(BeEmpty())
		Expect(e.identityMessage()).To(ContainSubstring("waiting for the Route of Keycloak to answer through the router"))
		Expect(e.probes).NotTo(BeEmpty())
		Expect(e.probes[len(e.probes)-1]).To(Equal("https://" + sp.Spec.Identity.Keycloak.Hostname +
			"/realms/master/.well-known/openid-configuration https://" + sp.Spec.Identity.Keycloak.Hostname + "/realms/master"))

		By("recording HTTPS once the Route answers and the client works over HTTPS, with the CA of the service certificates only")
		e.probe = nil
		e.urls, e.cas = nil, nil
		Expect(e.reconcileOnce()).To(BeNumerically(">", 0))
		Expect(sp.Status.IdentityTransport).To(Equal("https"), e.identityMessage())
		Expect(e.urls).NotTo(BeEmpty())
		for i, u := range e.urls {
			Expect(u).To(Equal("https://ctl-https-keycloak-serving.lasuite-ctl-https.svc:8443"), "not once over HTTP")
			Expect(e.cas[i]).To(Equal(serviceCA))
		}
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).NotTo(BeNil(),
			"HTTP is still open: the Keycloak is not reached over HTTPS only, and ProConnect is not connected (N4)")
		Expect(e.identityMessage()).To(ContainSubstring("the lsn-operator client works"))
		Expect(e.identityMessage()).To(ContainSubstring("trustedProxies"), "the routers could not be read from this cluster, and it is said")
		options, _, _ := unstructured.NestedSlice(e.keycloakResource().Object, "spec", "additionalOptions")
		Expect(options).To(ConsistOf(map[string]any{"name": "proxy-trusted-addresses", "value": "127.0.0.1/32"}),
			"when the cluster does not say, Keycloak trusts the loopback alone, never every address (S2)")

		By("closing HTTP for good at the next pass: no Suite signs in through this Keycloak, and the closure is recorded first")
		e.reconcileOnce()
		Expect(httpEnabled(e)).To(BeFalse())
		Expect(sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)).To(BeNil())
		// The Ready of the Keycloak operator names no generation here: it does not tell which pods it measures (G1).
		closing := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
		Expect(closing).NotTo(BeNil(), "the pods that serve HTTP may still run")
		Expect(closing.Message).To(ContainSubstring("closing"))
		By("removing KeycloakOverHTTP once the Keycloak operator reports Ready for the generation that closed the port, and its pods rolled")
		keycloakPods(e, "false", "closed", "closed")
		closed := e.keycloakResource()
		Expect(unstructured.SetNestedSlice(closed.Object, []any{map[string]any{"type": "Ready", "status": "True",
			"observedGeneration": closed.GetGeneration()}}, "status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, closed)).To(Succeed())
		e.reconcileOnce()
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).To(BeNil())

		By("never going back to HTTP when the certificate goes: the platform waits and says so")
		Expect(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: "ctl-https-keycloak-serving"}})).
			To(Succeed())
		e.urls = nil
		Expect(e.reconcileOnce()).To(BeNumerically(">", 0))
		Expect(e.identityMessage()).To(ContainSubstring("waiting for OpenShift to make the certificate"))
		Expect(sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(e.urls).To(BeEmpty(), "the operator did not reach Keycloak over any URL while there is no certificate")
		Expect(httpEnabled(e)).To(BeFalse(), "HTTP did not open again")
	})

	// The two specs below put the Suite and the platform together, with no status.identityTransport written by hand: the Suite
	// controller code (reconcileClients) says what its apps hold, its status is written as the controller writes it at the end of its
	// pass, and the platform reads that status. Only what other controllers write is simulated: OpenShift fills the two ConfigMaps of
	// CAs, and the app controller reports its Deployment (Available, the generation and the version of the oidc Secret that it read).
	httpsRecorded := func(name string) *httpsEnv {
		GinkgoHelper()
		e := newEnv(name)
		e.reconcileOnce()
		certificate(e)
		e.reconcileOnce()
		ready(e)
		e.reconcileOnce() // HTTPS is recorded
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))
		for n, key := range map[string]string{identity.TrustedCAConfigMapName: identity.TrustedCAKey, identity.ServiceCAConfigMap: identity.ServiceCAKey} {
			cm := &corev1.ConfigMap{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: n}, cm)).To(Succeed())
			cm.Data = map[string]string{key: selfSignedPEM()}
			Expect(k8sClient.Update(ctx, cm)).To(Succeed())
		}
		return e
	}
	type chainSuite struct {
		s     *lasuitev1alpha1.Suite
		docs  *lasuitev1alpha1.Docs
		fake  *keycloak.Fake
		realm string
	}
	// newChainSuite is a Suite of the platform with a Docs app, as the Suite controller makes them, and the realm of the Suite in a fake
	// Keycloak.
	newChainSuite := func(e *httpsEnv, namespace, name string) *chainSuite {
		GinkgoHelper()
		c := &chainSuite{s: newSuite(name), fake: keycloak.NewFake()}
		c.s.Namespace = namespace
		if err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
		c.s.Spec.PlatformRef.Name = e.sp.Name
		Expect(k8sClient.Create(ctx, c.s)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(c.s), c.s)
			if controllerutil.RemoveFinalizer(c.s, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, c.s)
			}
			_ = k8sClient.Delete(ctx, c.s)
		})
		Expect(identity.UsesManagedIdentity(c.s, e.sp)).To(BeTrue(), "the fixture Suite signs in through the managed Keycloak")
		c.realm = identity.RealmName(c.s)
		c.fake.AddRealm(c.realm, nil, []string{keycloak.AdminScope})
		c.docs = &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: c.s.Namespace},
			Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion,
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "docs.example.com"}}}}
		Expect(controllerutil.SetControllerReference(c.s, c.docs, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, c.docs)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, c.docs))).To(Succeed()) })
		return c
	}
	// pass is one pass of the Suite controller over the identity of the Suite, then the write of its status, as at the end of its
	// Reconcile. It returns what the Suite says of its transport.
	pass := func(e *httpsEnv, c *chainSuite) string {
		GinkgoHelper()
		_, err := suiteReconciler(allProviders).reconcileClients(ctx, c.fake, c.s, e.sp, c.realm, true, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Status().Update(ctx, c.s)).To(Succeed())
		return c.s.Status.IdentityTransport
	}
	oidcSecret := func(c *chainSuite) *corev1.Secret {
		GinkgoHelper()
		sec := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: c.s.Namespace, Name: c.s.Name + "-docs-oidc"}, sec)).To(Succeed())
		return sec
	}
	// appRuns has the app controller report the Deployment of the app: Available, observed, and run with the version of the oidc Secret.
	appRuns := func(c *chainSuite, version string) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c.docs), c.docs)).To(Succeed())
		c.docs.Status = lasuitev1alpha1.AppStatus{ObservedGeneration: c.docs.Generation, OIDCSecretVersion: version,
			Conditions: []metav1.Condition{{Type: lasuitev1alpha1.ConditionAvailable, Status: metav1.ConditionTrue, Reason: "x",
				LastTransitionTime: metav1.Now()}}}
		Expect(k8sClient.Status().Update(ctx, c.docs)).To(Succeed())
	}
	blockedOf := func(e *httpsEnv) *metav1.Condition {
		return meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)
	}

	It("closes HTTP through the Suite controller and the platform controller, with no transport written by hand", func() {
		e := httpsRecorded("ctl-https-chain")
		c := newChainSuite(e, testNamespace, "chain-suite")

		By("the first pass of the Suite writes the Secrets of HTTPS: its app still runs on the old ones, so the Suite says http")
		Expect(pass(e, c)).To(Equal("http"))
		Expect(string(oidcSecret(c).Data["internalIssuer"])).To(HavePrefix("https://"), "the Secret has the URL of HTTPS")
		Expect(oidcSecret(c).Data).To(HaveKey("ca.crt"), "and the CA that validates it")
		e.reconcileOnce()
		Expect(blockedOf(e)).NotTo(BeNil(), "the platform sees that this Suite keeps HTTP open")
		Expect(blockedOf(e).Message).To(ContainSubstring(c.s.Namespace + "/" + c.s.Name))
		Expect(httpEnabled(e)).To(BeTrue())
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))

		By("the app runs on the Secret that the Suite wrote: the Suite says https and the platform closes HTTP")
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		e.reconcileOnce()
		Expect(httpEnabled(e)).To(BeFalse(), "no Suite keeps HTTP open any more")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(blockedOf(e)).To(BeNil())
	})

	It("does not open HTTP again for a Suite that is made after the closure", func() {
		e := httpsRecorded("ctl-https-late")
		first := newChainSuite(e, testNamespace, "late-first")
		Expect(pass(e, first)).To(Equal("http"))
		appRuns(first, oidcSecret(first).ResourceVersion)
		Expect(pass(e, first)).To(Equal("https"))
		e.reconcileOnce()
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())

		By("a Suite that comes later gets the URL of HTTPS from its first pass, whatever it says of its apps")
		late := newChainSuite(e, "late-team", "late-second")
		Expect(pass(e, late)).To(Equal("http"), "its app has not read the new Secret yet")
		Expect(string(oidcSecret(late).Data["internalIssuer"])).To(HavePrefix("https://"), "it is never given the URL of HTTP")
		Expect(oidcSecret(late).Data).To(HaveKey("ca.crt"))
		for range 3 {
			e.reconcileOnce()
			Expect(httpEnabled(e)).To(BeFalse(), "HTTP stays closed while the new Suite has not moved")
			Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
			Expect(blockedOf(e)).To(BeNil(), "the closure is not recomputed")
		}
		appRuns(late, oidcSecret(late).ResourceVersion)
		Expect(pass(e, late)).To(Equal("https"))
		e.reconcileOnce()
		Expect(httpEnabled(e)).To(BeFalse())
	})

	// closedPlatform is a platform whose HTTP port is closed, with a Suite that came after the closure and has not moved: the case in
	// which a pass that decides from a status that is one step behind would apply Keycloak with its HTTP port open again.
	closedPlatform := func(name string) *httpsEnv {
		GinkgoHelper()
		e := httpsRecorded(name)
		first := newChainSuite(e, testNamespace, name+"-first")
		Expect(pass(e, first)).To(Equal("http"))
		appRuns(first, oidcSecret(first).ResourceVersion)
		Expect(pass(e, first)).To(Equal("https"))
		e.reconcileOnce()
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())
		late := newChainSuite(e, name+"-team", name+"-late")
		Expect(pass(e, late)).To(Equal("http"))
		return e
	}
	reconcileWith := func(e *httpsEnv, mutate func(*SuitePlatformReconciler)) {
		GinkgoHelper()
		// A new reconciler with the same fields: the one of the environment holds a lock, which must not be copied.
		r := &SuitePlatformReconciler{Client: e.r.Client, APIReader: e.r.APIReader, Scheme: e.r.Scheme, Detector: e.r.Detector,
			Providers: e.r.Providers, Identity: e.r.Identity, RouteProbe: e.r.RouteProbe, NewKeycloakAdmin: e.r.NewKeycloakAdmin}
		mutate(r)
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: e.sp.Name}})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: e.sp.Name}, e.sp)).To(Succeed())
	}

	It("leaves the oidc Secrets of a Suite that runs on HTTPS as they are when the platform that it reads says nothing of its transport", func() {
		e := httpsRecorded("ctl-https-s1")
		c := newChainSuite(e, testNamespace, "s1-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		before := oidcSecret(c)

		By("the platform is read with no status (a restore that stripped it, or a stale read)")
		lost := e.sp.DeepCopy()
		lost.Status.IdentityTransport = ""
		_, err := suiteReconciler(allProviders).reconcileClients(ctx, c.fake, c.s, lost, c.realm, true, "")
		Expect(err).NotTo(HaveOccurred())
		after := oidcSecret(c)
		Expect(string(after.Data["internalIssuer"])).To(HavePrefix("https://"), "the URL of HTTPS is not taken away from running apps")
		Expect(after.Data).To(HaveKey("ca.crt"), "nor the CA")
		Expect(after.ResourceVersion).To(Equal(before.ResourceVersion), "the Secret is not written")
		Expect(c.s.Status.IdentityTransport).To(Equal("https"), "the Suite does not go back")
		ready := meta.FindStatusCondition(c.s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Message).To(ContainSubstring("does not say that HTTPS is recorded"))

		By("once the platform says it again, the Suite goes on")
		_, err = suiteReconciler(allProviders).reconcileClients(ctx, c.fake, c.s, e.sp, c.realm, true, "")
		Expect(err).NotTo(HaveOccurred())
		Expect(meta.IsStatusConditionTrue(c.s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)).To(BeTrue())
	})

	It("waits when the CA of the service certificates holds anything but certificates, and puts nothing else in the Route", func() {
		e := newEnv("ctl-https-badca")
		e.reconcileOnce()
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: e.sp.Name + "-keycloak-serving"},
			Type: corev1.SecretTypeTLS, Data: map[string][]byte{corev1.TLSCertKey: []byte("leaf"), corev1.TLSPrivateKeyKey: []byte("key")}})).To(Succeed())
		withKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("a body that is no key")})) + serviceCA
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: e.ns, Name: "openshift-service-ca.crt"},
			Data: map[string]string{"service-ca.crt": withKey}})).To(Succeed())
		e.reconcileOnce()
		Expect(e.identityMessage()).To(ContainSubstring("to hold certificates"))
		Expect(e.sp.Status.IdentityTransport).To(BeEmpty())

		By("with certificates only, it goes on and the Route carries them")
		cm := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: "openshift-service-ca.crt"}, cm)).To(Succeed())
		cm.Data["service-ca.crt"] = serviceCA
		Expect(k8sClient.Update(ctx, cm)).To(Succeed())
		e.reconcileOnce()
		Expect(e.identityMessage()).NotTo(ContainSubstring("to hold certificates"))
	})

	// restoreWithNoStatus makes the platform again as a restore does: the object comes back with no status, and what it owns is still there.
	restoreWithNoStatus := func(e *httpsEnv) {
		GinkgoHelper()
		restored := newSuitePlatform(e.sp.Name)
		Expect(controllerutil.RemoveFinalizer(e.sp, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(k8sClient.Update(ctx, e.sp)).To(Succeed())
		Expect(k8sClient.Delete(ctx, e.sp)).To(Succeed())
		Expect(k8sClient.Create(ctx, restored)).To(Succeed())
	}

	It("does not take an edit of the Keycloak resource for a closure, when the status is lost", func() {
		e := httpsRecorded("ctl-https-edit")
		Expect(httpEnabled(e)).To(BeTrue())
		restoreWithNoStatus(e)
		By("a person closes the HTTP port of the resource by hand: it is theirs, not the operator's, and says nothing of the Suites")
		kc := e.keycloakResource()
		Expect(unstructured.SetNestedField(kc.Object, false, "spec", "http", "httpEnabled")).To(Succeed())
		Expect(k8sClient.Update(ctx, kc)).To(Succeed())
		e.probe = errors.New("the Route does not answer")
		reconcileWith(e, func(*SuitePlatformReconciler) {})
		Expect(e.sp.Status.IdentityTransport).NotTo(Equal("httpsOnly"), "an edit is not recorded as the closure, for good")
		Expect(httpEnabled(e)).To(BeTrue(), "the operator applies what it wants again")
	})

	It("finds the closure again after a restore that makes the Keycloak resource again, and loses the status of the Suites too", func() {
		e := httpsRecorded("ctl-https-recreate")
		c := newChainSuite(e, testNamespace, "recreate-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		e.reconcileOnce()
		Expect(httpEnabled(e)).To(BeFalse())
		kc := e.keycloakResource()
		Expect(kc.GetAnnotations()).To(HaveKeyWithValue("lasuite.startx.fr/http-closed-by", e.sp.Name), "the apply that closed the port says so")

		By("a backup tool makes the resource again: its annotations come back, the managed fields do not")
		again := kc.DeepCopy()
		again.SetResourceVersion("")
		again.SetUID("")
		again.SetManagedFields(nil)
		again.SetOwnerReferences(nil) // the platform that owned it is gone, and the new one has another UID
		again.SetCreationTimestamp(metav1.Time{})
		Expect(k8sClient.Delete(ctx, kc)).To(Succeed())
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c.s), c.s)).To(Succeed())
		c.s.Status = lasuitev1alpha1.SuiteStatus{}
		Expect(k8sClient.Status().Update(ctx, c.s)).To(Succeed())
		restoreWithNoStatus(e)
		e.probe = errors.New("the Route does not answer")
		reconcileWith(e, func(*SuitePlatformReconciler) {})
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"), "the closure is found again from the resource")
		Expect(httpEnabled(e)).To(BeFalse(), "HTTP is not opened again")
	})

	It("does not close HTTP before the Route has answered in the life of the platform, whatever the Suites say", func() {
		e := httpsRecorded("ctl-https-noroute")
		c := newChainSuite(e, testNamespace, "noroute-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		restoreWithNoStatus(e)
		e.probe = errors.New("the Route does not answer")
		for range 3 {
			reconcileWith(e, func(*SuitePlatformReconciler) {})
			Expect(e.sp.Status.IdentityTransport).To(Equal("https"), "found again from the Suite")
			Expect(httpEnabled(e)).To(BeTrue(), "no Suite blocks, and HTTP is still open: the Route has not answered")
			Expect(meta.IsStatusConditionTrue(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakRouteAnswers)).To(BeFalse())
		}
		Expect(e.identityMessage()).To(ContainSubstring("before its HTTP port is closed"))

		By("once the Route answers, the closure follows")
		e.probe = nil
		reconcileWith(e, func(*SuitePlatformReconciler) {})
		Expect(meta.IsStatusConditionTrue(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakRouteAnswers)).To(BeTrue())
		reconcileWith(e, func(*SuitePlatformReconciler) {})
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())
	})

	It("keeps Keycloak on HTTPS when the status is lost and the platform is not detected as OpenShift: it waits, it does not go back", func() {
		e := httpsRecorded("ctl-https-k8s-evidence")
		c := newChainSuite(e, testNamespace, "k8s-evidence-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		restoreWithNoStatus(e)
		var urls []string
		reconcileWith(e, func(r *SuitePlatformReconciler) {
			r.Detector = platform.Static(lasuitev1alpha1.PlatformKubernetes)
			r.NewKeycloakAdmin = func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
				urls = append(urls, cfg.URL)
				return e.fake, nil
			}
		})
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"), "the Suite says that the platform had recorded https: it waits on it")
		tlsSecret, found, _ := unstructured.NestedString(e.keycloakResource().Object, "spec", "http", "tlsSecret")
		Expect(found).To(BeTrue(), "Keycloak is not applied again without its certificate")
		Expect(tlsSecret).NotTo(BeEmpty())
		for _, u := range urls {
			Expect(u).To(HavePrefix("https://"), "the Admin API is not reached over HTTP")
		}
		Expect(e.identityMessage()).To(ContainSubstring("does not go back to HTTP"))
	})

	It("takes a Suite that says https for the proof that the platform had recorded it, when the status is lost", func() {
		e := httpsRecorded("ctl-https-proof")
		c := newChainSuite(e, testNamespace, "proof-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		waiting := newChainSuite(e, "proof-team", "proof-waiting")
		Expect(pass(e, waiting)).To(Equal("http"), "another Suite that has not moved")
		restoreWithNoStatus(e)
		e.probe = errors.New("the Route does not answer") // the platform cannot record https again by itself
		reconcileWith(e, func(*SuitePlatformReconciler) {})
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"), "the platform finds that it had recorded https")
		Expect(httpEnabled(e)).To(BeTrue(), "HTTP is not closed by this: the Suite that has not moved is waited for")
		Expect(blockedOf(e)).NotTo(BeNil())

		By("a Suite that says nothing, or says http, proves nothing")
		other := httpsRecorded("ctl-https-noproof")
		d := newChainSuite(other, "noproof-team", "noproof-suite")
		Expect(pass(other, d)).To(Equal("http"))
		restoreWithNoStatus(other)
		other.probe = errors.New("the Route does not answer")
		reconcileWith(other, func(*SuitePlatformReconciler) {})
		Expect(other.sp.Status.IdentityTransport).To(BeEmpty())
	})

	It("asks nothing of Keycloak while a Suite that runs on HTTPS reads a platform that does not say that HTTPS is recorded", func() {
		e := httpsRecorded("ctl-https-hold")
		c := newChainSuite(e, testNamespace, "hold-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: identity.OperatorClientSecretName(e.sp.Name)}, &corev1.Secret{})).
			To(Succeed(), "the client of the operator is there: an Admin client would be made, and would log in")

		lost := e.sp.DeepCopy()
		lost.Status.IdentityTransport = ""
		var calls []string
		r := suiteReconciler(allProviders)
		r.NewKeycloakAdmin = func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
			calls = append(calls, cfg.URL)
			return c.fake, nil
		}
		after, err := r.reconcileIdentity(ctx, c.s, lost)
		Expect(err).NotTo(HaveOccurred())
		Expect(calls).To(BeEmpty(), "no Admin client is made, so no secret goes to the HTTP URL")
		Expect(after).To(BeNumerically(">", 0), "the Suite looks again")
		ready := meta.FindStatusCondition(c.s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Message).To(ContainSubstring("nothing is asked of Keycloak"))
		Expect(c.s.Status.IdentityTransport).To(Equal("https"))
	})

	It("makes no Admin client to delete the realm of a Suite that holds HTTPS, and waits", func() {
		e := httpsRecorded("ctl-https-delete")
		c := newChainSuite(e, testNamespace, "delete-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: identity.OperatorClientSecretName(e.sp.Name)}, &corev1.Secret{})).To(Succeed())

		var calls []string
		reconciler := func(cl client.Client) *SuiteReconciler {
			r := suiteReconciler(allProviders)
			r.Client = cl
			r.NewKeycloakAdmin = func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
				calls = append(calls, cfg.URL)
				return c.fake, nil
			}
			return r
		}
		// The record that the managed pass writes (pass reconciles the clients only): the deletion acts on it alone, and reads it from
		// the API server (S2 of lsn-main's review of 11fc4df1), so it is written there.
		stored := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c.s), stored)).To(Succeed())
		stored.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: e.sp.UID, Endpoint: identity.KeycloakKey(e.sp),
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: c.realm}}}
		Expect(k8sClient.Status().Update(ctx, stored)).To(Succeed())
		deleting := c.s.DeepCopy()
		deleting.Status.ManagedIdentity = stored.Status.ManagedIdentity.DeepCopy()
		deleting.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
		By("the platform is read with no status: the finalizer waits, and no secret goes to the HTTP URL")
		err := reconciler(noTransportClient{k8sClient}).cleanUpIdentity(ctx, deleting, nil)
		Expect(err).To(MatchError(errHoldHTTPS))
		Expect(calls).To(BeEmpty())

		By("the person who deletes the Suite reads why it waits: a Warning event, and the finalizer is kept")
		recorder := events.NewFakeRecorder(10)
		waiting := reconciler(noTransportClient{k8sClient})
		waiting.Recorder = recorder
		controllerutil.AddFinalizer(deleting, lasuitev1alpha1.Finalizer)
		_, err = waiting.reconcileDelete(ctx, deleting)
		Expect(err).To(MatchError(errHoldHTTPS))
		// Adapted (round 5 of decision I, M2 of round 4): the record leaves IdentitySyncRevoked unset, so the wait also warns
		// IdentityCleanupWaiting for the identity sync client of Messages, with the fixed class of the HTTPS hold.
		Expect(recorder.Events).To(HaveLen(2))
		got := []string{<-recorder.Events, <-recorder.Events}
		Expect(got).To(ConsistOf(
			And(ContainSubstring("Warning"), ContainSubstring("RealmDeleteWaiting"), ContainSubstring("nothing is asked of Keycloak")),
			And(ContainSubstring("Warning"), ContainSubstring("IdentityCleanupWaiting"), ContainSubstring("the HTTPS check holds"))))
		Expect(controllerutil.ContainsFinalizer(deleting, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(calls).To(BeEmpty())

		By("with the status that the platform has, the realm is looked at as before, over HTTPS")
		Expect(reconciler(k8sClient).cleanUpIdentity(ctx, deleting, nil)).To(Succeed())
		Expect(calls).To(HaveLen(1))
		Expect(calls[0]).To(HavePrefix("https://"))
	})

	It("reads the platform again without the cache before it makes an Admin client, when the cache gives it no transport", func() {
		e := httpsRecorded("ctl-https-fresh")
		c := newChainSuite(e, testNamespace, "fresh-suite")
		Expect(pass(e, c)).To(Equal("http"))
		appRuns(c, oidcSecret(c).ResourceVersion)
		Expect(pass(e, c)).To(Equal("https"))

		var calls []string
		r := suiteReconciler(allProviders)
		r.Client, r.APIReader = noTransportClient{k8sClient}, k8sClient
		r.NewKeycloakAdmin = func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
			calls = append(calls, cfg.URL)
			return c.fake, nil
		}

		By("the Suite that says nothing yet reads a cache that has no transport: the Admin client goes to the HTTPS URL")
		fresh := c.s.DeepCopy()
		fresh.Status.IdentityTransport = ""
		stale := e.sp.DeepCopy()
		stale.Status.IdentityTransport = ""
		_, why, err := r.realmAdmin(ctx, fresh, stale)
		Expect(err).NotTo(HaveOccurred())
		Expect(why).To(BeEmpty())
		Expect(calls).To(HaveLen(1))
		Expect(calls[0]).To(HavePrefix("https://"), "the secret of the client of the operator never goes to the HTTP URL")

		By("the finalizer does the same, and a Suite that says https is not held by a cache that is behind")
		calls = nil
		r2 := suiteReconciler(allProviders) // its own cache of Admin clients: the first one would answer
		r2.Client, r2.APIReader = noTransportClient{k8sClient}, k8sClient
		r2.NewKeycloakAdmin = r.NewKeycloakAdmin
		deleting := c.s.DeepCopy()
		deleting.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: e.sp.UID, Endpoint: identity.KeycloakKey(e.sp),
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: c.realm}}}
		deleting.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
		Expect(r2.cleanUpIdentity(ctx, deleting, nil)).To(Succeed())
		Expect(calls).To(HaveLen(1))
		Expect(calls[0]).To(HavePrefix("https://"))

		By("the pass of the Suite is not held either: the hold is decided on what the API says")
		calls = nil
		r3 := suiteReconciler(allProviders)
		r3.Client, r3.APIReader = noTransportClient{k8sClient}, k8sClient
		r3.NewKeycloakAdmin = r.NewKeycloakAdmin
		lost := e.sp.DeepCopy()
		lost.Status.IdentityTransport = ""
		_, err = r3.reconcileIdentity(ctx, c.s, lost)
		Expect(err).NotTo(HaveOccurred())
		Expect(calls).To(HaveLen(1), "the Suite goes on: the platform says that HTTPS is recorded")
		Expect(calls[0]).To(HavePrefix("https://"))
		Expect(meta.FindStatusCondition(c.s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady).Message).NotTo(ContainSubstring("nothing is asked of Keycloak"))

		By("a platform that the API does not find is not 'nothing to read': no Admin client, an error")
		calls = nil
		gone := suiteReconciler(allProviders)
		gone.APIReader = &countingReader{Reader: k8sClient, err: apierrors.NewNotFound(schema.GroupResource{Group: "lasuite.startx.fr", Resource: "suiteplatforms"}, e.sp.Name)}
		gone.NewKeycloakAdmin = r.NewKeycloakAdmin
		goneSP := e.sp.DeepCopy()
		goneSP.Status.IdentityTransport = ""
		_, _, err = gone.realmAdmin(ctx, c.s, goneSP)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
		Expect(calls).To(BeEmpty())

		By("a copy that says https is not read again, and an error of the read is an error")
		reads := &countingReader{Reader: k8sClient}
		r4 := suiteReconciler(allProviders)
		r4.APIReader = reads
		r4.NewKeycloakAdmin = r.NewKeycloakAdmin
		_, _, err = r4.realmAdmin(ctx, c.s, e.sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(reads.n).To(BeZero(), "the transport only goes forward: a copy that says https cannot be behind")
		r4.APIReader = &countingReader{Reader: k8sClient, err: errors.New("the API does not answer")}
		lostAgain := e.sp.DeepCopy()
		lostAgain.Status.IdentityTransport = ""
		_, _, err = r4.realmAdmin(ctx, c.s, lostAgain)
		Expect(err).To(MatchError(ContainSubstring("does not answer")))
	})

	It("never applies Keycloak with its HTTP port open again after the closure, whatever the cache says of the platform", func() {
		e := closedPlatform("ctl-https-stale")

		By("a pass that reads the status one step behind, with an API reader that is not: the closure is found again")
		reconcileWith(e, func(r *SuitePlatformReconciler) { r.Client, r.APIReader = staleTransportClient{r.Client}, k8sClient })
		Expect(httpEnabled(e)).To(BeFalse(), "HTTP stays closed")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))

		By("a pass that reads the platform one step behind through both readers, the resource closed by the operator: what runs is what counts")
		stale := staleTransportClient{e.r.Client}
		reconcileWith(e, func(r *SuitePlatformReconciler) { r.Client, r.APIReader = stale, stale })
		Expect(httpEnabled(e)).To(BeFalse(), "HTTP stays closed")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))

		By("a pass after a crash between the record and the apply: the record is there, the port is still open, and a late Suite has not moved")
		kc := e.keycloakResource()
		Expect(unstructured.SetNestedField(kc.Object, true, "spec", "http", "httpEnabled")).To(Succeed())
		Expect(k8sClient.Update(ctx, kc)).To(Succeed())
		Expect(httpEnabled(e)).To(BeTrue())
		reconcileWith(e, func(r *SuitePlatformReconciler) { r.Client, r.APIReader = staleTransportClient{r.Client}, k8sClient })
		Expect(httpEnabled(e)).To(BeFalse(), "the closure that was recorded is made, whatever the cache says")
	})

	It("does not go back to HTTP after a restore that strips the status, even when the platform is not detected as OpenShift", func() {
		e := httpsRecorded("ctl-https-lost")
		first := newChainSuite(e, testNamespace, "lost-first")
		Expect(pass(e, first)).To(Equal("http"))
		appRuns(first, oidcSecret(first).ResourceVersion)
		Expect(pass(e, first)).To(Equal("https"))
		e.reconcileOnce()
		Expect(httpEnabled(e)).To(BeFalse())

		By("the platform is made again with no status, the Keycloak resource is still there, and the platform is not detected as OpenShift")
		restoreWithNoStatus(e)
		var urls []string
		reconcileWith(e, func(r *SuitePlatformReconciler) {
			r.Detector = platform.Static(lasuitev1alpha1.PlatformKubernetes)
			r.NewKeycloakAdmin = func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
				urls = append(urls, cfg.URL)
				return e.fake, nil
			}
		})
		Expect(httpEnabled(e)).To(BeFalse(), "Keycloak is not applied with its HTTP port open again")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"), "the closure is found again from Keycloak")
		for _, u := range urls {
			Expect(u).To(HavePrefix("https://"), "the Admin API is not reached over HTTP")
		}
	})

	It("keeps HTTP open, and says which Suites keep it, until every Suite that may use the HTTP URL has moved", func() {
		e := newEnv("ctl-https-order")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-https-order"}, e.sp)).To(Succeed())
		e.sp.Spec.Identity.Keycloak.TrustedProxies = []string{"10.128.0.0/14", "192.168.10.0/24"}
		Expect(k8sClient.Update(ctx, e.sp)).To(Succeed())
		e.reconcileOnce()
		certificate(e)
		e.reconcileOnce()
		// The fields of the resource are those of the real Keycloak CRD (RHBK 26.6.9, loaded in envtest): one that is misspelled is pruned
		// and is not here to read back.
		kc := e.keycloakResource()
		options, _, _ := unstructured.NestedSlice(kc.Object, "spec", "additionalOptions")
		Expect(options).To(ConsistOf(map[string]any{"name": "proxy-trusted-addresses", "value": "10.128.0.0/14,192.168.10.0/24"}))
		hostname, _, _ := unstructured.NestedMap(kc.Object, "spec", "hostname")
		Expect(hostname).To(HaveKeyWithValue("strict", true))
		Expect(hostname).To(HaveKeyWithValue("backchannelDynamic", true))
		headers, _, _ := unstructured.NestedString(kc.Object, "spec", "proxy", "headers")
		Expect(headers).To(Equal("xforwarded"))
		policy, _, _ := unstructured.NestedMap(kc.Object, "spec", "networkPolicy")
		Expect(policy).To(And(HaveKey("http"), HaveKey("https"), HaveKey("management")))
		ready(e)

		// newSuiteOn is a Suite of this platform that signs in through its Keycloak, with the status that an operator left on it.
		newSuiteOn := func(name, transport string, withIdentity bool) *lasuitev1alpha1.Suite {
			GinkgoHelper()
			suite := newSuite(name)
			suite.Spec.PlatformRef.Name = "ctl-https-order"
			Expect(k8sClient.Create(ctx, suite)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, suite) })
			Expect(identity.UsesManagedIdentity(suite, e.sp)).To(BeTrue(), "the fixture Suite signs in through the managed Keycloak")
			suite.Status.IdentityTransport = transport
			if withIdentity {
				meta.SetStatusCondition(&suite.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
					Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled})
			}
			Expect(k8sClient.Status().Update(ctx, suite)).To(Succeed())
			return suite
		}
		blocked := func() *metav1.Condition {
			return meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)
		}
		// A Suite that a v0.10 operator reconciled has no transport and an IdentityReady condition: its oidc Secrets hold the HTTP URL.
		old := newSuiteOn("order-old", "", true)
		// A Suite that says http, and a new one, which has not been reconciled at all and blocks nothing.
		waiting := newSuiteOn("order-http", "http", true)
		fresh := newSuiteOn("order-fresh", "", false)

		e.reconcileOnce() // HTTPS recorded
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))
		for range 2 {
			Expect(e.reconcileOnce()).To(BeNumerically(">", 0), "the platform looks again while a Suite has not moved")
			Expect(httpEnabled(e)).To(BeTrue(), "HTTP is open while a Suite has not moved")
			Expect(e.sp.Status.IdentityTransport).To(Equal("https"))
		}
		Expect(blocked()).NotTo(BeNil())
		Expect(blocked().Status).To(Equal(metav1.ConditionTrue))
		Expect(blocked().Message).To(And(ContainSubstring(old.Namespace+"/order-old"), ContainSubstring(waiting.Namespace+"/order-http"),
			Not(ContainSubstring("order-fresh"))), "a Suite that was never reconciled blocks nothing")
		c := meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(c.Status).To(Equal(metav1.ConditionTrue), "IdentityReady stays True: a blocking Suite is a warning of its own")
		Expect(e.identityMessage()).To(ContainSubstring("HTTP stays open"))

		By("closing HTTP once the blocking Suites say https, and for good")
		for _, s := range []*lasuitev1alpha1.Suite{old, waiting} {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			s.Status.IdentityTransport = "https"
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		}
		e.reconcileOnce()
		Expect(httpEnabled(e)).To(BeFalse(), "every Suite that may use HTTP holds HTTPS: HTTP is closed")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(blocked()).To(BeNil())

		By("a Suite that goes back to http never opens it again (the review's reproduction; a Suite made later is in the next specs)")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fresh), fresh)).To(Succeed())
		fresh.Status.IdentityTransport = "http"
		Expect(k8sClient.Status().Update(ctx, fresh)).To(Succeed())
		for range 2 {
			e.reconcileOnce()
			Expect(httpEnabled(e)).To(BeFalse(), "HTTP stays closed")
			Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
			Expect(blocked()).To(BeNil())
		}

		By("a HTTPCloseBlocked that was left on the platform is removed once HTTP is closed")
		meta.SetStatusCondition(&e.sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionHTTPCloseBlocked,
			Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonSuitesNotMoved, Message: "left over"})
		Expect(k8sClient.Status().Update(ctx, e.sp)).To(Succeed())
		e.reconcileOnce()
		Expect(blocked()).To(BeNil())
		Expect(httpEnabled(e)).To(BeFalse())
	})

	It("closes HTTP only on the proof of the Route that the API holds, and only from the version of the platform that is current", func() {
		e := httpsRecorded("ctl-https-lag")
		Expect(meta.IsStatusConditionTrue(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakRouteAnswers)).To(BeTrue(), "the Route answered")
		Expect(httpEnabled(e)).To(BeTrue())

		By("a cache that shows a proof that the API does not hold (a restore took it away): HTTP stays open, and the transport stays https")
		stripped := e.sp.DeepCopy()
		meta.RemoveStatusCondition(&stripped.Status.Conditions, lasuitev1alpha1.ConditionKeycloakRouteAnswers)
		Expect(k8sClient.Status().Update(ctx, stripped)).To(Succeed())
		e.probe = errors.New("the Route does not answer")
		reconcileWith(e, func(r *SuitePlatformReconciler) {
			r.Client, r.APIReader = lagClient{Client: r.Client, proof: true}, k8sClient
		})
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: e.sp.Name}, e.sp)).To(Succeed())
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"), "no closure on the proof of a cache")
		Expect(httpEnabled(e)).To(BeTrue())
		Expect(e.identityMessage()).To(ContainSubstring("waiting for the API to hold the proof"), "the person who reads IdentityReady is told")

		By("the proof is there again, and the copy of the platform is one version behind: the patch is refused, and nothing is recorded")
		setRouteAnswers(e.sp)
		Expect(k8sClient.Status().Update(ctx, e.sp)).To(Succeed())
		behind := e.sp.DeepCopy()
		behind.ResourceVersion = "1"
		recorded, err := e.r.recordHTTPSOnly(ctx, behind)
		Expect(err).To(HaveOccurred())
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "the version of the copy is not the current one")
		Expect(recorded).To(BeFalse())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: e.sp.Name}, e.sp)).To(Succeed())
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))

		By("with the current version and the proof, the closure follows")
		e.probe = nil
		reconcileWith(e, func(*SuitePlatformReconciler) {})
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())
	})

	It("does not record HTTPS on the answer of a host that the Route of the platform does not hold (S-1, C3)", func() {
		e := newEnv("ctl-https-claimed")
		e.reconcileOnce()
		certificate(e)
		e.reconcileOnce()
		ready(e)
		By("the router refused the Route: another Route has the host, and something there answers as Keycloak does")
		admitRoute(e, false)
		for range 2 {
			e.reconcileOnce()
			Expect(e.sp.Status.IdentityTransport).To(BeEmpty(), "the probe answered, and that is not the Route of the platform")
			Expect(meta.IsStatusConditionTrue(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakRouteAnswers)).To(BeFalse())
			Expect(e.identityMessage()).To(ContainSubstring("has not admitted the Route"))
		}
		By("a router that admitted the Route for another host says nothing of this one")
		admitRoute(e, true, "other.example.com")
		e.reconcileOnce()
		Expect(e.sp.Status.IdentityTransport).To(BeEmpty())
		Expect(e.identityMessage()).To(ContainSubstring("has not admitted the Route"))

		By("a Route that has not been moved to re-encryption yet is not believed either")
		admitRoute(e, true)
		route := &unstructured.Unstructured{}
		route.SetAPIVersion("route.openshift.io/v1")
		route.SetKind("Route")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: e.sp.Name + "-keycloak"}, route)).To(Succeed())
		Expect(unstructured.SetNestedField(route.Object, "edge", "spec", "tls", "termination")).To(Succeed())
		Expect(k8sClient.Update(ctx, route)).To(Succeed())
		r := e.r
		Expect(r.routeIsOurs(ctx, e.sp, serviceCA)).To(ContainSubstring("does not re-encrypt"))

		By("admitted for the host, and the operator applies it again: HTTPS is recorded")
		e.reconcileOnce()
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))
	})

	It("keeps KeycloakOverHTTP until the pods of the closure have rolled out, and removes it then (S-2, F11)", func() {
		e := httpsRecorded("ctl-https-rolled")
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).NotTo(BeNil())
		readyAt := func(generation int64) {
			GinkgoHelper()
			kc := e.keycloakResource()
			Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": generation}},
				"status", "conditions")).To(Succeed())
			Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		}
		By("the Keycloak operator reports Ready for the generation before: the port is closed in the resource, and the condition stays")
		readyAt(0)
		Expect(e.reconcileOnce()).To(Equal(keycloakPoll), "it looks again soon, until the pods have rolled out")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())
		warning := meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
		Expect(warning).NotTo(BeNil(), "the pods may still serve HTTP: the condition measures the pods, not the apply")
		Expect(warning.Message).To(ContainSubstring("closing"))

		By("Ready for the current generation, and the pods rolled out with HTTP off: the condition goes")
		readyAt(e.keycloakResource().GetGeneration())
		keycloakPods(e, "false", "closed", "closed")
		e.reconcileOnce()
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).To(BeNil())
	})

	It("measures the rollout on the resource as the apply left it, not on a cache one generation behind (G1)", func() {
		// On the SNO gate of v0.11.0-rc.1, KeycloakOverHTTP went 20 to 30 s before the pods that served HTTP were replaced: the pass
		// that closed the port read the Keycloak resource from the cache, which still held the generation before, Ready for it.
		e := httpsRecorded("ctl-https-g1")
		readyAt := func(generation int64) {
			GinkgoHelper()
			kc := e.keycloakResource()
			Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": generation}},
				"status", "conditions")).To(Succeed())
			Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		}
		open := e.keycloakResource().GetGeneration()
		readyAt(open)
		stale := e.keycloakResource() // the pods that serve HTTP, Ready for their generation
		// The StatefulSet says closed already: here only the generation of the resource that is read holds the condition.
		keycloakPods(e, "false", "closed", "closed")
		DeferCleanup(func() { e.r.Client, e.r.APIReader = k8sClient, nil })

		By("the cache and the reader both lag the apply that closes the port: the condition stays, closing")
		e.r.Client = laggingCache{Client: k8sClient, stale: []client.Object{stale}}
		e.r.APIReader = laggingCache{Client: k8sClient, stale: []client.Object{stale}}
		Expect(e.reconcileOnce()).To(Equal(keycloakPoll), "it looks again soon, until the pods have rolled out")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())
		Expect(e.keycloakResource().GetGeneration()).To(BeNumerically(">", open))
		warning := meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
		Expect(warning).NotTo(BeNil(), "a resource older than the apply measures the pods that serve HTTP")
		Expect(warning.Message).To(ContainSubstring("closing"))

		By("the API server has the pods of the closure ready, the cache still lags: the condition goes in that pass")
		e.r.APIReader = k8sClient
		readyAt(e.keycloakResource().GetGeneration())
		e.reconcileOnce()
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).To(BeNil(),
			"the resource is read from the API server, not from the cache")
	})

	It("keeps KeycloakOverHTTP while the Keycloak operator reports Ready for the closure before its StatefulSet has rolled (G1)", func() {
		// The sequence of the SNO gate of v0.11.0-rc.1: the resource of the closure is reported Ready for its generation while the
		// StatefulSet still runs the pods that serve HTTP; the condition went then. It goes only when the pods have rolled.
		e := httpsRecorded("ctl-https-transient")
		readyAt := func(generation int64) {
			GinkgoHelper()
			kc := e.keycloakResource()
			Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": generation}},
				"status", "conditions")).To(Succeed())
			Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		}
		readyAt(e.keycloakResource().GetGeneration())
		keycloakPods(e, "true", "open", "open")
		e.reconcileOnce() // the closure
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())

		closing := func(step string) {
			GinkgoHelper()
			c := meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
			Expect(c).NotTo(BeNil(), step)
			Expect(c.Message).To(ContainSubstring("closing"), step)
		}
		By("Ready for the new generation, and the StatefulSet still makes its pods with HTTP on")
		readyAt(e.keycloakResource().GetGeneration())
		e.reconcileOnce()
		closing("the pods of the StatefulSet serve HTTP")

		By("the template has HTTP off, and the pods of the old revision still run")
		keycloakPods(e, "false", "open", "closed")
		e.reconcileOnce()
		closing("the old revision runs")

		By("a StatefulSet of the name that the Keycloak resource does not own is not the one of Keycloak")
		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: e.keycloakResource().GetName()}, sts)).To(Succeed())
		sts.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		sts.Status.CurrentRevision = sts.Status.UpdateRevision
		sts.Status.ObservedGeneration = sts.Generation
		Expect(k8sClient.Status().Update(ctx, sts)).To(Succeed())
		e.reconcileOnce()
		closing("a StatefulSet that the Keycloak resource does not own")
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP).Message).
			To(ContainSubstring("is not owned by the Keycloak resource, or another object controls it"), "the condition says why")

		By("no StatefulSet, or one that the operator may not read: the condition stays, with the reason of the API server")
		Expect(k8sClient.Delete(ctx, sts)).To(Succeed())
		e.reconcileOnce()
		closing("no StatefulSet")
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP).Message).
			To(ContainSubstring("cannot be read (NotFound)"))
		keycloakPods(e, "false", "closed", "closed")
		e.r.APIReader = forbiddenStatefulSets{Client: k8sClient}
		e.reconcileOnce()
		closing("a StatefulSet that the operator may not read")
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP).Message).
			To(ContainSubstring("cannot be read (Forbidden)"))
		e.r.APIReader = nil
		sts = &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.ns, Name: e.keycloakResource().GetName()}, sts)).To(Succeed())
		sts.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())

		By("rolled out, with HTTP off, while the cache still holds the StatefulSet from before: the condition goes, read from the API server")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sts), sts)).To(Succeed())
		stale := sts.DeepCopy() // a StatefulSet of the name that the Keycloak resource does not control
		keycloakPods(e, "false", "closed", "closed")
		DeferCleanup(func() { e.r.Client, e.r.APIReader = k8sClient, nil })
		e.r.Client = laggingCache{Client: k8sClient, stale: []client.Object{stale}}
		e.r.APIReader = k8sClient
		e.reconcileOnce()
		Expect(meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)).To(BeNil())
	})

	It("judges the Keycloak database on what the API server holds after the apply, not on a cache one generation behind (S3)", func() {
		e := httpsRecorded("ctl-https-dblag")
		db := &unstructured.Unstructured{}
		db.SetGroupVersionKind(infra.CNPGCluster)
		dbKey := client.ObjectKey{Namespace: e.ns, Name: e.sp.Name + "-keycloak-db"}
		Expect(k8sClient.Get(ctx, dbKey, db)).To(Succeed())
		Expect(unstructured.SetNestedSlice(db.Object, []any{map[string]any{"type": "Ready", "status": "True",
			"observedGeneration": db.GetGeneration()}}, "status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(k8sClient.Get(ctx, dbKey, db)).To(Succeed())
		stale := db.DeepCopy() // ready for its generation
		Expect(unstructured.SetNestedField(db.Object, "edited", "spec", "description")).To(Succeed())
		Expect(k8sClient.Update(ctx, db)).To(Succeed()) // a newer generation, that CloudNativePG has not reported on
		DeferCleanup(func() { e.r.Client, e.r.APIReader = k8sClient, nil })
		e.r.Client = laggingCache{Client: k8sClient, stale: []client.Object{stale}}
		e.r.APIReader = k8sClient
		e.reconcileOnce()
		c := meta.FindStatusCondition(e.sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Message).To(ContainSubstring("the Keycloak database is not ready"))
		Expect(c.Message).To(ContainSubstring("CloudNativePG has not reported on its generation"))
	})

	It("closes HTTP only once the closure is recorded: when the status cannot be written, Keycloak is left as it is", func() {
		e := newEnv("ctl-https-write")
		e.reconcileOnce()
		certificate(e)
		e.reconcileOnce()
		ready(e)
		e.reconcileOnce() // HTTPS recorded
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))
		Expect(httpEnabled(e)).To(BeTrue())

		e.r.Client = failingStatusPatch{k8sClient}
		_, err := e.r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "ctl-https-write"}})
		Expect(err).To(HaveOccurred())
		Expect(httpEnabled(e)).To(BeTrue(), "the status was not written: nothing was changed on Keycloak")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "ctl-https-write"}, e.sp)).To(Succeed())
		Expect(e.sp.Status.IdentityTransport).To(Equal("https"))

		e.r.Client = k8sClient
		e.reconcileOnce()
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())
	})

	It("does not go back to HTTP when the platform is not detected as OpenShift any more, and heals a lost status", func() {
		e := newEnv("ctl-https-back")
		e.reconcileOnce()
		certificate(e)
		e.reconcileOnce()
		ready(e)
		e.reconcileOnce() // recorded
		e.reconcileOnce() // closed
		Expect(httpEnabled(e)).To(BeFalse())
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))

		By("the API never lets the status lose it (S5): only a restore that brings the object back without its status can")
		e.sp.Status.IdentityTransport = ""
		Expect(k8sClient.Status().Update(ctx, e.sp)).NotTo(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(e.sp), e.sp)).To(Succeed())
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))

		By("a status that was lost does not open HTTP: a Keycloak that serves HTTPS only says so")
		restored := newSuitePlatform("ctl-https-back")
		Expect(controllerutil.RemoveFinalizer(e.sp, lasuitev1alpha1.Finalizer)).To(BeTrue())
		Expect(k8sClient.Update(ctx, e.sp)).To(Succeed())
		Expect(k8sClient.Delete(ctx, e.sp)).To(Succeed())
		Expect(k8sClient.Create(ctx, restored)).To(Succeed())
		e.reconcileOnce()
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
		Expect(httpEnabled(e)).To(BeFalse())

		By("a platform that is not detected as OpenShift any more is not put back behind a router that ends TLS")
		e.r.Detector = platform.Static(lasuitev1alpha1.PlatformKubernetes)
		Expect(e.reconcileOnce()).To(BeNumerically(">", 0))
		Expect(e.identityMessage()).To(ContainSubstring("does not go back to HTTP"))
		Expect(httpEnabled(e)).To(BeFalse())
		_, found, _ := unstructured.NestedString(e.keycloakResource().Object, "spec", "http", "tlsSecret")
		Expect(found).To(BeTrue(), "the resource still has its certificate")
		Expect(e.sp.Status.IdentityTransport).To(Equal("httpsOnly"))
	})
})

// failingStatusPatch is a client whose patches of the status fail, as an API server that does not answer would.
type failingStatusPatch struct{ client.Client }

func (f failingStatusPatch) Status() client.SubResourceWriter {
	return failingPatchWriter{f.Client.Status()}
}

type failingPatchWriter struct{ client.SubResourceWriter }

func (failingPatchWriter) Patch(context.Context, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
	return errors.New("the API server does not answer")
}

// staleTransportClient serves a SuitePlatform whose status is one step behind, as a cache that has not seen the last patch yet.
type staleTransportClient struct{ client.Client }

func (c staleTransportClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if sp, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok && sp.Status.IdentityTransport == "httpsOnly" {
		sp.Status.IdentityTransport = "https"
	}
	return nil
}

// noTransportClient serves a SuitePlatform with no transport in its status, as the platform that a restore made again.
type noTransportClient struct{ client.Client }

func (c noTransportClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if sp, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
		sp.Status.IdentityTransport = ""
	}
	return nil
}

// lagClient serves a SuitePlatform as a cache that is behind the API: with a proof of the Route that the API does not hold (proof), or
// with the version of an older state (version).
type lagClient struct {
	client.Client
	proof, version bool
}

func (c lagClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if sp, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
		if c.proof {
			setRouteAnswers(sp)
		}
		if c.version {
			sp.ResourceVersion = "1"
		}
	}
	return nil
}

// countingReader counts the reads that go through it, and fails them when err is set.
type countingReader struct {
	client.Reader
	n   int
	err error
}

func (c *countingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	c.n++
	if c.err != nil {
		return c.err
	}
	return c.Reader.Get(ctx, key, obj, opts...)
}

// forbiddenStatefulSets answers Forbidden to every Get of a StatefulSet, as an API server would to an operator without the right.
type forbiddenStatefulSets struct{ client.Client }

func (c forbiddenStatefulSets) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*appsv1.StatefulSet); ok {
		return apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "statefulsets"}, key.Name, errors.New("no right"))
	}
	return c.Client.Get(ctx, key, obj, opts...)
}
