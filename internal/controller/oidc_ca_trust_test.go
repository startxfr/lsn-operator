/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The M1 of lsn-security's R11 on 7a0343e..cc8f0fc: the metadata of the oidc Secret of an app are no proof of who wrote its ca.crt.
// Its reviewers showed four ways for a team to have its own CA mounted as the trust store of the pods; each is refused here. The app
// uses the ca.crt only when it is, byte for byte, the bundle that the platform gives (oidcCATrusted).
var _ = Describe("The ca.crt that an app trusts is the bundle of the platform", func() {
	ctx := context.Background()
	certPEM := selfSignedPEM()

	// setup makes a platform (HTTPS recorded or not) with the ConfigMaps that OpenShift fills in its namespace, a Suite on it, a Docs
	// that the Suite controls (in memory: oidcCATrusted reads only its controller), the Keycloak client of Docs and the reconcilers.
	setup := func(name string, https bool) (*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform, *SuiteReconciler, *appReconciler,
		appObject, keycloak.Admin, desiredClient, string, client.ObjectKey) {
		GinkgoHelper()
		sp := newSuitePlatform(name + "-sp")
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace}})).To(Succeed())
		for cm, key := range map[string]string{identity.TrustedCAConfigMapName: identity.TrustedCAKey,
			identity.ServiceCAConfigMap: identity.ServiceCAKey} {
			Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: cm},
				Data: map[string]string{key: certPEM}})).To(Succeed())
		}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sp) })
		if https {
			sp.Status.IdentityTransport = identity.TransportHTTPS
			Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
		}
		suite := newSuite(name)
		suite.Spec.PlatformRef.Name = sp.Name
		Expect(k8sClient.Create(ctx, suite)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, suite) })
		docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: testNamespace}}
		Expect(controllerutil.SetControllerReference(suite, docs, k8sClient.Scheme())).To(Succeed())
		fake := keycloak.NewFake()
		realm := identity.RealmName(suite)
		fake.AddRealm(realm, nil, []string{keycloak.AdminScope})
		id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Secret: "s"})
		Expect(err).NotTo(HaveOccurred())
		key := client.ObjectKey{Namespace: testNamespace, Name: name + "-docs-oidc"}
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}})
		})
		return suite, sp, suiteReconciler(allProviders), (&DocsReconciler{Client: k8sClient, APIReader: k8sClient}).app(), docs,
			fake, desiredClient{app: "docs", client: keycloak.OIDCClient{ClientID: "docs"}}, id, key
	}
	get := func(key client.ObjectKey) *corev1.Secret {
		GinkgoHelper()
		s := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s
	}
	bundleOf := func(r *SuiteReconciler, sp *lasuitev1alpha1.SuitePlatform) []byte {
		GinkgoHelper()
		bundle, wait, err := r.oidcTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(wait).To(BeEmpty())
		Expect(bundle).NotTo(BeEmpty())
		return bundle
	}

	It("trusts the bundle that the Suite wrote, and waits on one that a team edited", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-https", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(s).To(BeNil())
		Expect(trusted).To(BeTrue(), "the bundle of the platform, written by the Suite")

		team := get(key)
		team.Data["ca.crt"] = []byte(selfSignedPEM())
		Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
		trusted, s = app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse(), "a ca.crt that a team wrote over HTTPS")
		Expect(s).NotTo(BeNil())
		Expect(s.state).To(Equal(stateWaiting))
		Expect(s.message).To(ContainSubstring("is not the CA bundle of the platform"))

		By("the next apply of the Suite writes the bundle back, and it is trusted again")
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		trusted, s = app.oidcCATrusted(ctx, docs, get(key))
		Expect(s).To(BeNil())
		Expect(trusted).To(BeTrue())
	})

	It("refuses a ca.crt that a team edits and makes immutable, and the Suite makes the Secret again", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-immut", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		// C1 of lsn-security's R11 on 958a33f..4991d04: the hash that the pod templates carry holds the UID of the oidc Secret.
		docs.(*lasuitev1alpha1.Docs).Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: key.Name}
		hashKey := []byte("test key")
		before, err := app.connectionsHash(ctx, docs, hashKey)
		Expect(err).NotTo(HaveOccurred())
		team := get(key)
		team.Data["ca.crt"] = []byte(selfSignedPEM())
		yes := true
		team.Immutable = &yes
		Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse(), "an immutable ca.crt that a team wrote")
		Expect(s).NotTo(BeNil())

		err = r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)
		Expect(err).To(MatchError(ContainSubstring("was made immutable by someone else")))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &corev1.Secret{}))).To(BeTrue(), "the immutable Secret is deleted")
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		again := get(key)
		Expect(again.Immutable).To(BeNil())
		trusted, s = app.oidcCATrusted(ctx, docs, again)
		Expect(s).To(BeNil())
		Expect(trusted).To(BeTrue(), "the Secret that the Suite made again")
		after, err := app.connectionsHash(ctx, docs, hashKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(after).NotTo(Equal(before), "the same data in a Secret made again rolls the pods, which may hold the cached team copy")
	})

	It("trusts no ca.crt over HTTP: one that a team adds to the Secret of the Suite, or one in a Secret that it plants first", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-http", false)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, nil)).To(Succeed())
		team := get(key)
		team.Data["ca.crt"] = []byte(certPEM)
		Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, true, nil)).To(Succeed())
		live := get(key)
		Expect(live.Data).To(HaveKey("ca.crt"), "server-side apply keeps the field of another manager")
		trusted, s := app.oidcCATrusted(ctx, docs, live)
		Expect(s).To(BeNil())
		Expect(trusted).To(BeFalse(), "a ca.crt that a team added over HTTP")

		By("a Secret planted before the Suite, with its labels and its controller reference")
		Expect(k8sClient.Delete(ctx, live)).To(Succeed())
		s2 := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), s2)).To(Succeed())
		yes := true
		planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, Labels: infra.Labels(s2.Name),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: s2.Name,
				UID: s2.UID, Controller: &yes}}},
			Data: map[string][]byte{"ca.crt": []byte(certPEM)}}
		Expect(k8sClient.Create(ctx, planted, client.FieldOwner("kubectl-create"))).To(Succeed())
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, nil)).To(Succeed())
		live = get(key)
		Expect(string(live.Data["clientSecret"])).To(Equal("s"), "the Suite wrote its keys into the planted Secret")
		trusted, s = app.oidcCATrusted(ctx, docs, live)
		Expect(s).To(BeNil())
		Expect(trusted).To(BeFalse(), "a ca.crt in a Secret that a team planted, over HTTP")
	})

	It("trusts no planted ca.crt over HTTPS either, until the Suite writes the bundle", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-plant", true)
		bundle := bundleOf(r, sp)
		s2 := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), s2)).To(Succeed())
		yes := true
		planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, Labels: infra.Labels(s2.Name),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: s2.Name,
				UID: s2.UID, Controller: &yes}}},
			Data: map[string][]byte{"ca.crt": []byte(selfSignedPEM())}}
		Expect(k8sClient.Create(ctx, planted, client.FieldOwner("kubectl-create"))).To(Succeed())
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse(), "a planted ca.crt that is not the bundle")
		Expect(s).NotTo(BeNil())
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		trusted, s = app.oidcCATrusted(ctx, docs, get(key))
		Expect(s).To(BeNil())
		Expect(trusted).To(BeTrue(), "once the Suite wrote the bundle of the platform")
	})

	// R11 of lsn-security on 7a0343e..e64a7db, M1: a bundle that is not there for a moment, or a platform whose status says nothing of
	// HTTPS while the Suite holds its HTTPS Secrets, must not make the apps drop their CA: they wait.
	It("waits instead of dropping the CA while the bundle is missing, or while the Suite holds its HTTPS Secrets", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-wait", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())

		By("the ConfigMap of the service CA is gone for a moment")
		service := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: identity.ServiceCAConfigMap}}
		Expect(k8sClient.Delete(ctx, service)).To(Succeed())
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse())
		Expect(s).NotTo(BeNil(), "the app waits rather than run without its CA")
		Expect(s.state).To(Equal(stateWaiting))
		Expect(s.message).To(ContainSubstring("waiting for OpenShift to write the CA of its service certificates"))

		By("the platform no longer says that HTTPS is recorded, while the Suite says https")
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace,
			Name: identity.ServiceCAConfigMap}, Data: map[string]string{identity.ServiceCAKey: certPEM}})).To(Succeed())
		live := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), live)).To(Succeed())
		live.Status.IdentityTransport = identity.TransportHTTPS
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		// The API keeps identityTransport once it is set: the status is lost as in a restore, the SuitePlatform made again.
		Expect(k8sClient.Delete(ctx, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: sp.Name}})).To(Succeed())
		again := newSuitePlatform("ca-wait-sp")
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		trusted, s = app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse())
		Expect(s).NotTo(BeNil(), "the app waits while the Suite holds its HTTPS Secrets")
		Expect(s.state).To(Equal(stateWaiting))
	})

	// S1: the issuers are the platform's too; a URL edited to another host would send the tokens there, whatever the CA.
	It("waits while the issuers of the Secret are not those of the platform", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-iss", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		for _, k := range []string{"issuer", "internalIssuer"} {
			team := get(key)
			original := team.Data[k]
			team.Data[k] = []byte("https://evil.example.com/realms/x")
			Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
			trusted, s := app.oidcCATrusted(ctx, docs, get(key))
			Expect(trusted).To(BeFalse(), k)
			Expect(s).NotTo(BeNil(), k)
			Expect(s.message).To(ContainSubstring("are not those of the platform"), k)
			team = get(key)
			team.Data[k] = original
			Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
		}
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(s).To(BeNil())
		Expect(trusted).To(BeTrue())
	})

	// S2: only the exact bytes; a bundle with more, less, or another line ending is not the bundle.
	It("trusts only the exact bytes of the bundle", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-bytes", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		for name, ca := range map[string][]byte{
			"a superset":         append(append([]byte{}, bundle...), []byte(selfSignedPEM())...),
			"a team CA first":    append([]byte(selfSignedPEM()), bundle...),
			"a prefix":           bundle[:len(bundle)-10],
			"a trailing newline": append(append([]byte{}, bundle...), '\n'),
			"CRLF line endings":  bytes.ReplaceAll(bundle, []byte("\n"), []byte("\r\n")),
		} {
			team := get(key)
			team.Data["ca.crt"] = ca
			Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
			trusted, s := app.oidcCATrusted(ctx, docs, get(key))
			Expect(trusted).To(BeFalse(), name)
			Expect(s).NotTo(BeNil(), name)
		}
	})

	// S2: the bundle is read through the API reader, not through a cache that a namespace of the platform may not be in.
	It("reads the bundle through the API reader", func() {
		suite, sp, r, _, docs, fake, d, id, key := setup("ca-reader", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		app := (&DocsReconciler{Client: noConfigMaps{k8sClient}, APIReader: k8sClient}).app()
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(s).To(BeNil())
		Expect(trusted).To(BeTrue(), "the ConfigMaps of the platform come from the API reader")
	})

	// L1: over HTTPS, an app whose identity the operator manages waits for its CA rather than render without it.
	It("waits when the ca.crt or the labels of the operator are taken away over HTTPS", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-gone", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		team := get(key)
		delete(team.Data, "ca.crt")
		Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse())
		Expect(s).NotTo(BeNil(), "no ca.crt over HTTPS")
		Expect(s.message).To(ContainSubstring("has no ca.crt while the platform reaches Keycloak over HTTPS"))

		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		team = get(key)
		team.Labels = nil
		Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
		trusted, s = app.oidcCATrusted(ctx, docs, get(key))
		Expect(trusted).To(BeFalse())
		Expect(s).NotTo(BeNil(), "the labels of the operator taken away over HTTPS")
		Expect(s.message).To(ContainSubstring("is not the one that the operator writes for this app"))
	})

	// L3: the hold of the Suite on its own, with issuers that match the platform as it reads now (HTTP).
	It("waits while the Suite holds its HTTPS Secrets, whatever the issuers say", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-hold", true)
		bundle := bundleOf(r, sp)
		Expect(r.writeClientSecret(ctx, fake, suite, sp, identity.RealmName(suite), d, id, false, bundle)).To(Succeed())
		live := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), live)).To(Succeed())
		live.Status.IdentityTransport = identity.TransportHTTPS
		Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())
		Expect(k8sClient.Delete(ctx, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: sp.Name}})).To(Succeed())
		lost := newSuitePlatform("ca-hold-sp")
		Expect(k8sClient.Create(ctx, lost)).To(Succeed())
		for name, ca := range map[string][]byte{"with the bundle": bundle, "with no ca.crt": nil} {
			team := get(key)
			for k, v := range suiteOIDC(live, lost, "docs", nil) {
				team.Data[k] = []byte(v)
			}
			if ca == nil {
				delete(team.Data, "ca.crt")
			} else {
				team.Data["ca.crt"] = ca
			}
			Expect(k8sClient.Update(ctx, team, client.FieldOwner("kubectl-edit"))).To(Succeed())
			trusted, s := app.oidcCATrusted(ctx, docs, get(key))
			Expect(trusted).To(BeFalse(), name)
			Expect(s).NotTo(BeNil(), name)
			Expect(s.message).To(ContainSubstring("the platform does not say that HTTPS is recorded"), name)
		}
	})

	// F1 of lsn-main's review of 7a0343e..04ef54c: after a switch to an external Keycloak whose realms the operator manages, the status
	// of the platform still records https, the bundle is nil, and the oidc Secrets have no ca.crt. The apps must not wait for good.
	It("does not wait for a CA after a switch to an external Keycloak whose status still records https", func() {
		suite, sp, r, app, docs, fake, d, id, key := setup("ca-switch", true)
		live := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sp), live)).To(Succeed())
		live.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com/", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}}
		Expect(k8sClient.Update(ctx, live)).To(Succeed())
		Expect(identity.HTTPSRecorded(live)).To(BeTrue(), "the status still records https")
		Expect(identity.UsesManagedIdentity(suite, live)).To(BeTrue())
		Expect(r.writeClientSecret(ctx, fake, suite, live, identity.RealmName(suite), d, id, false, nil)).To(Succeed())
		Expect(get(key).Data).NotTo(HaveKey("ca.crt"))
		trusted, s := app.oidcCATrusted(ctx, docs, get(key))
		Expect(s).To(BeNil(), "the app renders, with no CA, against the external Keycloak")
		Expect(trusted).To(BeFalse())
	})

	// F3 of lsn-security on 7a0343e..04ef54c: a credential that the Suite generated once is not made again when someone makes its
	// Secret immutable; the Suite refuses and says so, and leaves the Secret.
	It("refuses an immutable Secret of a credential that the Suite generated once, without deleting it", func() {
		suite, _, r, _, _, _, _, _, _ := setup("ca-cred", false)
		s2 := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), s2)).To(Succeed())
		name := infra.SecretName(s2.Name, "docs", infra.ConnectionDatabase)
		yes := true
		cred := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name, Labels: infra.Labels(s2.Name)},
			Immutable: &yes, Data: map[string][]byte{"password": []byte("generated once")}}
		Expect(controllerutil.SetControllerReference(s2, cred, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, cred)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, cred) })
		want := &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name, Labels: infra.Labels(s2.Name)},
			Data:       map[string][]byte{"password": []byte("another")}}
		err := r.applyOwned(ctx, s2, want)
		Expect(err).To(MatchError(ContainSubstring("does not make again a credential that it generated once")))
		live := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, live)).To(Succeed())
		Expect(live.UID).To(Equal(cred.UID), "the Secret is not deleted")
		Expect(string(live.Data["password"])).To(Equal("generated once"))
	})

	// L2 of lsn-security's R11 on 958a33f..4991d04: a platform that manages the realms refuses spec.identity.clients, yet the Suite keeps
	// its existing apps in step with the Secrets that the team names. Such an app waits, over HTTPS and over HTTP, until the Suite drops
	// them; a platform that does not manage the realms still takes them.
	It("waits while the Suite gives client Secrets to a platform that manages the realms", func() {
		for _, https := range []bool{true, false} {
			name := "ca-l2-http"
			if https {
				name = "ca-l2-https"
			}
			suite, sp, _, app, docs, _, _, _, _ := setup(name, https)
			team := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name + "-team"},
				Data: map[string][]byte{"issuer": []byte("https://idp.example.com/realms/team"), "clientId": []byte("docs"),
					"clientSecret": []byte("team")}}
			Expect(k8sClient.Create(ctx, team)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, team) })
			live := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), live)).To(Succeed())
			// The API asks for the realm with clients, and no ProConnect.
			live.Spec.Identity.Realm, live.Spec.Identity.ProConnect = identity.RealmName(live), nil
			live.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: team.Name}}
			Expect(k8sClient.Update(ctx, live)).To(Succeed())

			trusted, s := app.oidcCATrusted(ctx, docs, get(client.ObjectKeyFromObject(team)))
			Expect(trusted).To(BeFalse(), name)
			Expect(s).NotTo(BeNil(), name)
			Expect(s.state).To(Equal(stateWaiting), name)
			Expect(s.message).To(ContainSubstring("gives spec.identity.clients while SuitePlatform %s manages the realms", sp.Name), name)

			By("the same wait comes first, before any connection Secret is read: " + name)
			Expect(app.clientsRefused(ctx, docs)).To(BeNil(), "an app with no oidc connection is not concerned")
			docs.GetAppSpec().Connections.OIDC = &corev1.LocalObjectReference{Name: name + "-missing"}
			early := app.clientsRefused(ctx, docs)
			Expect(early).NotTo(BeNil(), name)
			Expect(early.state).To(Equal(stateWaiting), name)
			Expect(early.message).To(Equal(s.message), name)

			By("clients with an external OIDC provider are taken on the same platform, by the Suite and by its apps: " + name)
			withExternal := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(suite), withExternal)).To(Succeed())
			withExternal.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{IssuerURL: "https://idp.example.com/realms/team"}
			Expect(identity.ClientsRefused(withExternal, sp)).To(BeFalse())
			Expect(k8sClient.Update(ctx, withExternal)).To(Succeed())
			trusted, s = app.oidcCATrusted(ctx, docs, get(client.ObjectKeyFromObject(team)))
			Expect(s).To(BeNil(), name)
			Expect(trusted).To(BeFalse(), name)
			Expect(app.clientsRefused(ctx, docs)).To(BeNil(), name)
			withExternal.Spec.Identity.External = nil
			Expect(k8sClient.Update(ctx, withExternal)).To(Succeed())

			By("a platform whose external Keycloak realms the operator does not manage takes the Secret of the team: " + name)
			p := &lasuitev1alpha1.SuitePlatform{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sp), p)).To(Succeed())
			p.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
				URL: "https://sso.example.com/", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
			Expect(k8sClient.Update(ctx, p)).To(Succeed())
			Expect(identity.RealmsManaged(p)).To(BeFalse())
			trusted, s = app.oidcCATrusted(ctx, docs, get(client.ObjectKeyFromObject(team)))
			Expect(s).To(BeNil(), name)
			Expect(trusted).To(BeFalse(), "a Secret of the team has no ca.crt that the app would use")
			Expect(app.clientsRefused(ctx, docs)).To(BeNil(), name)
		}
	})

	// A standalone app (no Suite controls it) is never held by the refusal of a Suite: it names its own Secrets.
	It("does not hold a standalone app", func() {
		_, _, _, app, _, _, _, _, _ := setup("ca-l2-alone", true)
		alone := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs-alone", Namespace: testNamespace}}
		alone.GetAppSpec().Connections.OIDC = &corev1.LocalObjectReference{Name: "team-oidc"}
		Expect(app.clientsRefused(ctx, alone)).To(BeNil())
		team := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "team-oidc"},
			Data: map[string][]byte{"issuer": []byte("https://idp.example.com/realms/team")}}
		trusted, s := app.oidcCATrusted(ctx, alone, team)
		Expect(s).To(BeNil())
		Expect(trusted).To(BeFalse())
	})
})

// noConfigMaps is a client that finds no ConfigMap, as a cache that does not hold the namespace of the platform.
type noConfigMaps struct{ client.Client }

func (c noConfigMaps) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*corev1.ConfigMap); ok {
		return apierrors.NewNotFound(corev1.Resource("configmaps"), key.Name)
	}
	return c.Client.Get(ctx, key, obj, opts...)
}
