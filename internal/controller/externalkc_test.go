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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

var _ = Describe("External Keycloak", func() {
	ctx := context.Background()

	platformWith := func(name string, kc lasuitev1alpha1.KeycloakSpec) *SuitePlatformReconciler {
		GinkgoHelper()
		sp := newSuitePlatform(name)
		sp.Spec.Identity.Keycloak = kc
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		return &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders, Identity: keycloakChecker{}}
	}
	reconcilePlatform := func(r *SuitePlatformReconciler, name string) *lasuitev1alpha1.SuitePlatform {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp)).To(Succeed())
		return sp
	}
	suiteOn := func(name, platformName string, identity lasuitev1alpha1.SuiteIdentity) client.ObjectKey {
		GinkgoHelper()
		s := newSuite(name)
		s.Spec.PlatformRef.Name = platformName
		s.Spec.Identity = identity
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			obj := &lasuitev1alpha1.Suite{}
			if k8sClient.Get(ctx, client.ObjectKeyFromObject(s), obj) == nil {
				if controllerutil.RemoveFinalizer(obj, lasuitev1alpha1.Finalizer) {
					_ = k8sClient.Update(ctx, obj)
				}
				_ = k8sClient.Delete(ctx, obj)
			}
		})
		return client.ObjectKeyFromObject(s)
	}
	reconcileSuite := func(r *SuiteReconciler, key client.ObjectKey) (*lasuitev1alpha1.Suite, int64) {
		GinkgoHelper()
		res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s, int64(res.RequeueAfter)
	}
	createSecret := func(ns, name string, data map[string]string) {
		GinkgoHelper()
		err := k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, StringData: data})
		if err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
	}
	BeforeEach(func() {
		createSecret(testNamespace, "acme-s3", map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"})
	})

	It("manages the realms of an external Keycloak with its admin, trusting its CA", func() {
		r := platformWith("ext-kc", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com/", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"},
			CASecretRef:    &corev1.LocalObjectReference{Name: "kc-ca"}}})
		fake := keycloak.NewFake()
		var seen []keycloak.Config
		newAdmin := func(cfg keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) {
			seen = append(seen, cfg)
			return fake, nil
		}
		r.NewKeycloakAdmin = newAdmin
		ns := "lasuite-ext-kc"

		sp := reconcilePlatform(r, "ext-kc")
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(Equal("waiting for the CA of the external Keycloak (Secret lasuite-ext-kc/kc-ca with ca.crt)"))
		createSecret(ns, "kc-ca", map[string]string{"ca.crt": "external CA"})
		sp = reconcilePlatform(r, "ext-kc")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(HavePrefix("waiting for the admin of the external Keycloak (Secret kc-admin)"))
		createSecret(ns, "kc-admin", map[string]string{"username": "admin", "password": "admin-password"})
		sp = reconcilePlatform(r, "ext-kc")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(c.Message).To(Equal("external Keycloak https://sso.example.com/: the lsn-operator client works"))
		Expect(fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-ext-kc")).NotTo(BeNil())
		Expect(seen).NotTo(BeEmpty())
		for _, cfg := range seen {
			Expect(cfg).To(Equal(keycloak.Config{URL: "https://sso.example.com", CA: []byte("external CA")}))
		}
		Expect(meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable).Status).To(Equal(metav1.ConditionTrue))

		By("giving a Suite its realm and clients there")
		key := suiteOn("ext-kc-suite", "ext-kc", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate})
		sr := suiteReconciler(allProviders)
		sr.NewKeycloakAdmin = newAdmin
		s, _ := reconcileSuite(sr, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		Expect(fake.HasRealm("default-ext-kc-suite")).To(BeTrue())
		oidc := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ext-kc-suite-docs-oidc"}, oidc)).To(Succeed())
		Expect(string(oidc.Data["issuer"])).To(Equal("https://sso.example.com/realms/default-ext-kc-suite"))
		Expect(oidc.Data).NotTo(HaveKey("internalIssuer"), "the pods reach an external Keycloak by its URL")
	})

	It("moves a platform from the client lsn-operator of v0.5 to its own, with its rights", func() {
		r := platformWith("ext-move", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso-move.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}})
		fake := keycloak.NewFake()
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return fake, nil }
		ns := "lasuite-ext-move"
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}))).To(Succeed())
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "ext-move-keycloak-operator-client",
			Annotations: map[string]string{"lasuite.startx.fr/bootstrapped-in": "url:https://sso-move.example.com"}},
			Data: map[string][]byte{"clientId": []byte("lsn-operator"), "clientSecret": []byte("old")}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		// The client of v0.5, which created the realm docs: Keycloak gave it the admin roles
		// of that realm.
		oldID, err := fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator",
			ServiceAccountsEnabled: true, Secret: "old", Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
		Expect(err).NotTo(HaveOccurred())
		Expect(fake.AddRealmRoles(ctx, keycloak.MasterRealm, "user-"+oldID, "create-realm")).To(Succeed())
		Expect(fake.AddClientRoles(ctx, keycloak.MasterRealm, "user-"+oldID, "docs-realm", "manage-realm", "view-realm")).To(Succeed())

		By("keeping the v0.5 client while no admin can create the new one")
		sp := reconcilePlatform(r, "ext-move")
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(c.Message).To(ContainSubstring("still on the client lsn-operator of the operator v0.5"))
		Expect(fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-ext-move")).To(BeNil())

		By("moving to its own client once the admin is there, then deleting the old one")
		createSecret(ns, "kc-admin", map[string]string{"username": "admin", "password": "admin-password"})
		sp = reconcilePlatform(r, "ext-move")
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(c.Message).To(Equal("external Keycloak https://sso-move.example.com: the lsn-operator client works"))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		Expect(string(creds.Data["clientId"])).To(Equal("lsn-operator-ext-move"))
		Expect(string(creds.Data["clientSecret"])).NotTo(Equal("old"))
		own := fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-ext-move")
		Expect(own).NotTo(BeNil())
		Expect(own.Owner()).To(Equal("ext-move"))
		Expect(own.Secret).To(Equal(string(creds.Data["clientSecret"])))
		Expect(fake.RealmRoles(keycloak.MasterRealm, "user-"+own.ID)).To(ContainElement("create-realm"))
		Expect(fake.ClientRoles(keycloak.MasterRealm, "user-"+own.ID)).To(ContainElements("docs-realm/manage-realm",
			"docs-realm/view-realm"), "the admin roles of the realms that the old client created")
		Expect(fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator")).To(BeNil())
	})

	It("connects the Suites to a connection-only Keycloak with their own clients", func() {
		r := platformWith("ext-none", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}})
		sp := reconcilePlatform(r, "ext-none")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonConnectionOnly)

		ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
		key := suiteOn("ext-none-suite", "ext-none", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: ref("en-docs"), Drive: ref("en-drive")}})
		sr := suiteReconciler(allProviders)
		s, requeue := reconcileSuite(sr, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsRequired)
		Expect(c.Message).To(ContainSubstring("Secret en-docs"))
		Expect(c.Message).To(ContainSubstring("spec.identity.clients.messages"), "Messages is enabled in the fixture")
		Expect(requeue).To(BeNumerically(">", 0), "the Secrets of the customer are not watched")
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeFalse())

		createSecret(testNamespace, "en-docs", map[string]string{"clientId": "docs", "clientSecret": "d"})
		createSecret(testNamespace, "en-drive", map[string]string{"clientId": "drive", "clientSecret": "d"})
		createSecret(testNamespace, "en-messages", map[string]string{"clientId": "messages", "clientSecret": "m"})
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.Clients.Messages = ref("en-messages")
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(sr, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonConnectionOnly)
		Expect(c.Message).To(ContainSubstring("connection only to the realm acme"))
		Expect(c.Message).To(ContainSubstring("the Messages identity sync"))
	})

	It("refuses the clients of a Suite when the operator manages the realms", func() {
		platformWith("ext-man", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}})
		key := suiteOn("ext-man-suite", "ext-man", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "x"}}})
		s, _ := reconcileSuite(suiteReconciler(allProviders), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsNotAllowed)
		Expect(c.Message).To(ContainSubstring("remove spec.identity.clients"))
	})

	// connection-only, with the prune of v0.11.3 (lsn-security's R11 on f97402e): spec.identity.clients has no field for Grist, so the TEAM writes
	// <suite>-grist-oidc. The prune runs only where the operator manages the clients, and a Secret that the Suite does not control is never
	// deleted, so the Secret stays with the flag on and off, and the Suite writes nothing into it.
	It("keeps the Secret that the team wrote for Grist in connection-only mode, flag on or off", func() {
		r := platformWith("ext-none-g", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com/", RealmManagement: lasuitev1alpha1.RealmManagementNone}})
		reconcilePlatform(r, "ext-none-g")
		createSecret(testNamespace, "eg-docs", map[string]string{"clientId": "docs", "clientSecret": "d"})
		createSecret(testNamespace, "ext-none-g-suite-grist-oidc", map[string]string{"clientId": "grist", "clientSecret": "team-grist",
			"issuer": "https://sso.example.com/realms/acme"})
		key := suiteOn("ext-none-g-suite", "ext-none-g", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "eg-docs"}}})
		suite := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true},
			Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}}
		Expect(k8sClient.Update(ctx, suite)).To(Succeed())
		team := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ext-none-g-suite-grist-oidc"}, team)).To(Succeed())

		sr := suiteReconciler(allProviders)
		for _, flag := range []bool{true, false, true} {
			sr.EnableGrist = flag
			s, _ := reconcileSuite(sr, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonConnectionOnly)
			got := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(team), got)).To(Succeed(), "flag %v", flag)
			Expect(got.UID).To(Equal(team.UID), "flag %v", flag)
			Expect(string(got.Data["clientSecret"])).To(Equal("team-grist"), "flag %v", flag)
			Expect(metav1.GetControllerOf(got)).To(BeNil(), "flag %v", flag)
		}
		By("with the flag on and no Secret, the Suite says what it needs")
		sr.EnableGrist = true
		Expect(k8sClient.Delete(ctx, team)).To(Succeed())
		s, _ := reconcileSuite(sr, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse, lasuitev1alpha1.ReasonClientsRequired)
		Expect(c.Message).To(ContainSubstring("Secret ext-none-g-suite-grist-oidc"))
	})

	// The fail-open of connection-only mode (lsn-security's R11 on fb02f7b, MEDIUM 1, then on 8d9967c): the Secret <suite>-grist-oidc that the operator made while it managed the
	// realm must not be taken for the team's own when the Suite goes to its own provider: Grist would go on signing users in against the old realm while IdentityReady says
	// ConnectionOnly. The team replaces it with a Secret of its own, which needs the issuer too. The same test makes the Grist that a Suite owns wait (gate).
	leftoverShapes := func(suite *lasuitev1alpha1.Suite, holder *corev1.ConfigMap) map[string]func(*corev1.Secret) {
		return map[string]func(*corev1.Secret){
			"controlled by the Suite": func(sec *corev1.Secret) {
				Expect(controllerutil.SetControllerReference(suite, sec, k8sClient.Scheme())).To(Succeed())
			},
			"labelled with the Suite and no controller (released with Retain)": func(sec *corev1.Secret) {
				sec.Labels = map[string]string{"lasuite.startx.fr/suite": suite.Name}
			},
			"labelled with another Suite, no controller (the Secret of foo-bar next to the extra client bar-grist of foo)": func(sec *corev1.Secret) {
				sec.Labels = map[string]string{"lasuite.startx.fr/suite": "another-suite"}
			},
			"controlled by a Suite of the same name that was made again (another UID)": func(sec *corev1.Secret) {
				yes := true
				sec.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: suite.Name,
					UID: "00000000-0000-0000-0000-000000000001", Controller: &yes, BlockOwnerDeletion: &yes}}
			},
			"being deleted (a finalizer holds it)": func(sec *corev1.Secret) {
				sec.Finalizers = []string{"example.com/hold"}
			},
		}
	}
	setupLeftover := func(name string) (client.ObjectKey, *lasuitev1alpha1.Suite, *corev1.ConfigMap) {
		GinkgoHelper()
		r := platformWith(name, lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com/", RealmManagement: lasuitev1alpha1.RealmManagementNone}})
		reconcilePlatform(r, name)
		createSecret(testNamespace, name+"-docs", map[string]string{"clientId": "docs", "clientSecret": "d"})
		key := suiteOn(name+"-suite", name, lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: name + "-docs"}}})
		suite := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true},
			Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}}
		Expect(k8sClient.Update(ctx, suite)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		holder := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name + "-holder"}}
		Expect(k8sClient.Create(ctx, holder)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, holder) })
		return key, suite, holder
	}
	putSecret := func(name string, data map[string][]byte, shape func(*corev1.Secret)) {
		GinkgoHelper()
		old := &corev1.Secret{}
		if k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, old) == nil {
			old.Finalizers = nil
			_ = k8sClient.Update(ctx, old)
			_ = k8sClient.Delete(ctx, old)
		}
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name}, Data: data}
		shape(sec)
		Eventually(func() error { return k8sClient.Create(ctx, sec) }, "10s", "100ms").Should(Succeed())
		if len(sec.Finalizers) > 0 {
			Expect(k8sClient.Delete(ctx, sec)).To(Succeed(), "it stays, with a deletion timestamp")
		}
		DeferCleanup(func() {
			cur := &corev1.Secret{}
			if k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, cur) == nil {
				cur.Finalizers = nil
				_ = k8sClient.Update(ctx, cur)
				_ = k8sClient.Delete(ctx, cur)
			}
		})
	}
	good := map[string][]byte{"clientId": []byte("grist"), "clientSecret": []byte("s"), "issuer": []byte("https://sso.example.com/realms/old")}

	It("refuses, in connection-only mode, an oidc Secret of Grist that the operator made, whatever its shape, until the team writes its own", func() {
		key, suite, holder := setupLeftover("ext-none-h")
		name := "ext-none-h-suite-grist-oidc"
		sr := suiteReconciler(allProviders)
		sr.EnableGrist = true
		for shape, build := range leftoverShapes(suite, holder) {
			putSecret(name, good, build)
			s, _ := reconcileSuite(sr, key)
			c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse, lasuitev1alpha1.ReasonClientsRequired)
			Expect(c.Message).To(ContainSubstring("without the label lasuite.startx.fr/suite and not owned by the Suite"), shape)
			Expect(c.Message).To(ContainSubstring(name), shape)
		}
		By("a Secret that another controller owns (External Secrets, Sealed Secrets) is the team's own, with its issuer")
		putSecret(name, good, func(sec *corev1.Secret) {
			Expect(controllerutil.SetControllerReference(holder, sec, k8sClient.Scheme())).To(Succeed())
		})
		s, _ := reconcileSuite(sr, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonConnectionOnly)
		By("without an issuer it is not enough: the app would fail later")
		putSecret(name, map[string][]byte{"clientId": []byte("grist"), "clientSecret": []byte("s")}, func(*corev1.Secret) {})
		s, _ = reconcileSuite(sr, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse, lasuitev1alpha1.ReasonClientsRequired)
		Expect(c.Message).To(ContainSubstring("issuer in Secret " + name))
		By("a Secret of the team's own, with no label and no controller, is accepted")
		putSecret(name, good, func(*corev1.Secret) {})
		s, _ = reconcileSuite(sr, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonConnectionOnly)
	})

	// The app side of the same test (gristApp.noLeftoverOIDC, the pairing of connectionOnly with the app, as L2's clientsRefused): the Grist that a Suite owns waits, with nothing
	// applied, while its oidc Secret is a leftover and the Suite no longer manages the identity; a platform that manages the realms is not concerned, and neither is a Grist with no Suite.
	It("makes the Grist of a Suite wait while its oidc Secret is one that the operator made and the Suite no longer manages the identity", func() {
		_, suite, holder := setupLeftover("ext-none-w")
		name := "ext-none-w-suite-grist-oidc"
		app := (&GristReconciler{Client: k8sClient, APIReader: k8sClient, Enabled: true}).app()
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}
		Expect(controllerutil.SetControllerReference(suite, g, k8sClient.Scheme())).To(Succeed())
		g.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: name}
		waits := func(shape string) {
			GinkgoHelper()
			// Through the gate that run() calls before the release is read: the call site is part of what is tested.
			stop := app.refusal(ctx, g)
			Expect(stop).NotTo(BeNil(), shape)
			Expect(stop.state).To(Equal(stateWaiting), shape)
			Expect(stop.reason).To(Equal(lasuitev1alpha1.ReasonComponentNotReady), shape)
			Expect(stop.message).To(ContainSubstring("was made by the operator for a realm that the Suite"), shape)
			Expect(stop.message).NotTo(ContainSubstring("example.com/realms/old"), shape+": no issuer or value of the Secret in the message")
		}
		for shape, build := range leftoverShapes(suite, holder) {
			putSecret(name, good, build)
			waits(shape)
		}
		By("the Secret of the team, or one that another controller owns, does not make it wait")
		putSecret(name, good, func(*corev1.Secret) {})
		Expect(gristApp{enabled: true}.noLeftoverOIDC(ctx, app, g)).To(BeNil())
		putSecret(name, good, func(sec *corev1.Secret) {
			Expect(controllerutil.SetControllerReference(holder, sec, k8sClient.Scheme())).To(Succeed())
		})
		Expect(gristApp{enabled: true}.noLeftoverOIDC(ctx, app, g)).To(BeNil())
		By("a Secret that is not there is the business of the connection check")
		_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name}})
		Eventually(func() *step { return gristApp{enabled: true}.noLeftoverOIDC(ctx, app, g) }, "5s", "100ms").Should(BeNil())
		By("a Grist that no Suite owns names its own Secret")
		putSecret(name, good, func(sec *corev1.Secret) {
			Expect(controllerutil.SetControllerReference(suite, sec, k8sClient.Scheme())).To(Succeed())
		})
		alone := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist-alone", Namespace: testNamespace}}
		alone.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: name}
		Expect(gristApp{enabled: true}.noLeftoverOIDC(ctx, app, alone)).To(BeNil())
	})

	It("does not make the Grist of a Suite wait on a platform that manages the realms, where the operator makes the Secret", func() {
		platformWith("ext-man-w", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}})
		key := suiteOn("ext-man-w-suite", "ext-man-w", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate, Realm: "acme"})
		suite := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}}
		Expect(k8sClient.Update(ctx, suite)).To(Succeed())
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		name := "ext-man-w-suite-grist-oidc"
		putSecret(name, good, func(sec *corev1.Secret) {
			Expect(controllerutil.SetControllerReference(suite, sec, k8sClient.Scheme())).To(Succeed())
		})
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}
		Expect(controllerutil.SetControllerReference(suite, g, k8sClient.Scheme())).To(Succeed())
		g.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: name}
		app := (&GristReconciler{Client: k8sClient, APIReader: k8sClient}).app()
		Expect(gristApp{enabled: true}.noLeftoverOIDC(ctx, app, g)).To(BeNil())
	})

	// L2 pairing (lsn-security's R11 on 1ac1b77, and the L6 of the Grist chain): a Suite that enables only Grist, gives spec.identity.clients to a
	// platform that manages the realms, is refused by its identity (ClientsNotAllowed), and the Grist that it made earlier waits on the same test
	// before any connection Secret is read, so it never renders the Secret of a team against the refusal. Dropping the clients ends the wait.
	It("holds the Grist of a Grist-only Suite that gives clients to a platform that manages the realms", func() {
		platformWith("ext-man-g", lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}})
		key := suiteOn("ext-man-g-suite", "ext-man-g", lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate,
			Realm: "acme", Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "x"}}})
		suite := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}}
		Expect(k8sClient.Update(ctx, suite)).To(Succeed())

		s, _ := reconcileSuite(suiteReconciler(allProviders), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsNotAllowed)
		Expect(c.Message).To(ContainSubstring("remove spec.identity.clients"))

		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}
		Expect(controllerutil.SetControllerReference(s, g, k8sClient.Scheme())).To(Succeed())
		g.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: key.Name + "-grist-oidc"}
		app := (&GristReconciler{Client: k8sClient, APIReader: k8sClient}).app()

		_, st := app.values(ctx, g, nil, release.App{})
		Expect(st).NotTo(BeNil(), "the Grist waits")
		Expect(st.state).To(Equal(stateWaiting))
		Expect(st.reason).To(Equal(lasuitev1alpha1.ReasonComponentNotReady))
		Expect(st.message).To(ContainSubstring("gives spec.identity.clients while SuitePlatform ext-man-g manages the realms"))

		By("the wait ends when the Suite drops its clients")
		Expect(k8sClient.Get(ctx, key, suite)).To(Succeed())
		suite.Spec.Identity.Clients = nil
		Expect(k8sClient.Update(ctx, suite)).To(Succeed())
		Expect(app.clientsRefused(ctx, g)).To(BeNil())
	})
})
