/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// The cleanup of the identity that a Suite leaves (F20/F24, v0.12): lsn-security's M1-M11 and C1-C5 on plan v3, and the user decisions
// A-H of 2026-12-22. Each spec names what it holds.
var _ = Describe("Suite left identity", func() {
	ctx := context.Background()

	// setup creates a platform with a ready managed Keycloak, the operator's client Secret, and a Suite with apps that sign users in,
	// in namespace ns.
	setup := func(name, ns string, edit ...func(*lasuitev1alpha1.Suite)) (client.ObjectKey, *keycloak.Fake, *SuiteReconciler) {
		GinkgoHelper()
		s3 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "acme-s3"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"}}
		if err := k8sClient.Create(ctx, s3); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
		sp := newSuitePlatform(name)
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		_, err := (&SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}).
			Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp)).To(Succeed())
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
			Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled, Message: "Keycloak is ready"})
		Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: identity.OperatorClientSecretName(name)},
			Data:       map[string][]byte{"clientId": []byte("lsn-operator"), "clientSecret": []byte("op-secret")},
		})).To(Succeed())
		s := newSuite(name)
		s.Namespace = ns
		s.Spec.PlatformRef.Name = name
		for _, e := range edit {
			e(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		key := client.ObjectKeyFromObject(s)
		fake := keycloak.NewFake()
		r := suiteReconciler(allProviders)
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return fake, nil }
		DeferCleanup(func() {
			obj := &lasuitev1alpha1.Suite{}
			if k8sClient.Get(ctx, key, obj) == nil {
				if controllerutil.RemoveFinalizer(obj, lasuitev1alpha1.Finalizer) {
					_ = k8sClient.Update(ctx, obj)
				}
				_ = k8sClient.Delete(ctx, obj)
			}
		})
		return key, fake, r
	}
	reconcileSuite := func(r *SuiteReconciler, key client.ObjectKey) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s
	}
	platformOf := func(name string) *lasuitev1alpha1.SuitePlatform {
		GinkgoHelper()
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp)).To(Succeed())
		return sp
	}
	secret := func(ns, name string) *corev1.Secret {
		GinkgoHelper()
		sec := &corev1.Secret{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, sec); err != nil {
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
			return nil
		}
		return sec
	}
	clientOf := func(fake *keycloak.Fake, realm, id string) *keycloak.OIDCClient {
		GinkgoHelper()
		if !fake.HasRealm(realm) {
			return nil
		}
		return fake.ClientByClientID(realm, id)
	}
	// teamSecret writes a Secret of the team, with no label and no owner.
	teamSecret := func(name string, data map[string]string) *corev1.LocalObjectReference {
		GinkgoHelper()
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name}, StringData: data}
		Expect(k8sClient.Create(ctx, sec)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sec) })
		return &corev1.LocalObjectReference{Name: name}
	}
	// toTeam moves a Suite to an external provider with the clients of the team: the main F24 route.
	toTeam := func(key client.ObjectKey, issuer string, clients *lasuitev1alpha1.SuiteClients) {
		GinkgoHelper()
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.ProConnect = nil
		s.Spec.Identity.ExtraClients = nil
		s.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{IssuerURL: issuer}
		s.Spec.Identity.Clients = clients
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
	}
	teamClients := func(prefix string) *lasuitev1alpha1.SuiteClients {
		GinkgoHelper()
		return &lasuitev1alpha1.SuiteClients{
			Docs:     teamSecret(prefix+"-team-docs", map[string]string{"clientId": "team-docs", "clientSecret": "t1"}),
			Drive:    teamSecret(prefix+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t2"}),
			Messages: teamSecret(prefix+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t3"}),
		}
	}
	ownedBy := func(fake *keycloak.Fake, realm, owner string) []string {
		GinkgoHelper()
		list, err := fake.ListClients(ctx, realm)
		Expect(err).NotTo(HaveOccurred())
		var out []string
		for _, c := range list {
			if c.Owner() == owner {
				out = append(out, c.ClientID)
			}
		}
		return out
	}
	// docsApp makes the Docs of a Suite, controlled by it and recorded in status.createdApps, naming the oidc Secret ref.
	docsApp := func(key client.ObjectKey, ref string) *lasuitev1alpha1.Docs {
		GinkgoHelper()
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: s.Namespace},
			Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion,
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "docs.acme.example.com"},
				Connections: lasuitev1alpha1.AppConnections{OIDC: &corev1.LocalObjectReference{Name: ref}}}}}
		Expect(controllerutil.SetControllerReference(s, d, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, d) })
		if s.Status.CreatedApps == nil {
			s.Status.CreatedApps = map[string]types.UID{}
		}
		s.Status.CreatedApps["docs"] = d.UID
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		return d
	}
	// docsAvailable sets Available on the Docs at its generation, with its spec naming ref, as the app controller would: its
	// status names the version of ref that its last render read (OIDCSecretVersion), the one that is there now.
	docsAvailable := func(ns, ref string, available bool) {
		GinkgoHelper()
		d := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "docs"}, d)).To(Succeed())
		if d.Spec.Connections.OIDC == nil || d.Spec.Connections.OIDC.Name != ref {
			d.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: ref}
			Expect(k8sClient.Update(ctx, d)).To(Succeed())
		}
		status := metav1.ConditionFalse
		if available {
			status = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&d.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionAvailable, Status: status,
			ObservedGeneration: d.Generation, Reason: "Test", Message: "set by the spec"})
		d.Status.ObservedGeneration = d.Generation
		d.Status.OIDCSecretVersion = ""
		if sec := (&corev1.Secret{}); k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: ref}, sec) == nil {
			d.Status.OIDCSecretVersion = sec.ResourceVersion
		}
		Expect(k8sClient.Status().Update(ctx, d)).To(Succeed())
	}
	issuerOf := func(name, realm string) string { return identity.Issuer(platformOf(name), realm) }

	It("C1: touches no realm recorded on another platform UID, or on another Keycloak endpoint", func() {
		for _, change := range []string{"uid", "endpoint"} {
			name := "lft-c1-" + change
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			if change == "uid" {
				s.Status.ManagedIdentity.PlatformUID = "another-uid"
			} else {
				s.Status.ManagedIdentity.Endpoint = "https://another-keycloak.example.org"
			}
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
			fake.Calls = nil
			s = reconcileSuite(r, key)
			c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonRecordMismatch)
			Expect(c.Message).To(ContainSubstring(realm))
			Expect(fake.Calls).To(BeEmpty(), "%s: no call to Keycloak", change)
			Expect(ownedBy(fake, realm, "default/"+name)).To(ConsistOf("docs", "drive", "messages"))
		}
	})

	It("M5 M8 C3: revokes the clients of a Suite that moved to its own provider, then its Secrets, keeps the realm, and calls Keycloak no more",
		func() {
			key, fake, r := setup("lft-move", testNamespace)
			realm := "default-lft-move"
			s := reconcileSuite(r, key)
			Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm}}))
			fake.AddUser(realm, "alice")
			toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-move"))
			s = reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonConnectionOnly)
			Expect(ownedBy(fake, realm, "default/lft-move")).To(BeEmpty(), "every client of the Suite is revoked")
			Expect(fake.HasRealm(realm)).To(BeTrue(), "never the realm")
			Expect(fake.UserDisabled(realm, "alice")).To(BeFalse())
			for _, app := range []string{"docs", "drive", "messages"} {
				Expect(secret(testNamespace, "lft-move-"+app+"-oidc")).To(BeNil(), "the Secret of %s goes", app)
			}
			Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}))
			Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)).To(BeNil())

			By("no Admin call once it is done")
			fake.Calls = nil
			reconcileSuite(r, key)
			Expect(fake.Calls).To(BeEmpty())
		})

	It("M3 M4 C3: an app client waits for its app on the team's Secret, IdentityReady stays True, the others go at once", func() {
		key, fake, r := setup("lft-gate", testNamespace)
		realm := "default-lft-gate"
		s := reconcileSuite(r, key)
		s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{{ClientID: "wiki", DisplayName: "Wiki",
			RootURL: "https://wiki.example.com/", RedirectURIs: []string{"https://wiki.example.com/oidc/*"}}}
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "wiki")).NotTo(BeNil())
		docsApp(key, "lft-gate-docs-oidc")
		docsAvailable(testNamespace, "lft-gate-docs-oidc", true)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-gate"))
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "Docs still names the Secret of the operator: its client waits")
		Expect(secret(testNamespace, "lft-gate-docs-oidc")).NotTo(BeNil())
		Expect(clientOf(fake, realm, "wiki")).To(BeNil(), "the removed extra client goes at once")
		Expect(clientOf(fake, realm, "drive")).To(BeNil(), "no Drive runs: its client goes")
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationPending)
		Expect(c.Message).To(ContainSubstring("docs in realm " + realm))
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonConnectionOnly)

		By("Docs on the team's Secret but not Available at its generation: it still waits")
		docsAvailable(testNamespace, "lft-gate-team-docs", false)
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())

		By("Docs Available on the team's Secret: its client and its Secret go")
		docsAvailable(testNamespace, "lft-gate-team-docs", true)
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil())
		Expect(secret(testNamespace, "lft-gate-docs-oidc")).To(BeNil())
		Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeTrue())
	})

	It("MF2 of the review: an app that keeps the name of a Secret of the operator holds its client, Available or not", func() {
		key, fake, r := setup("lft-same", testNamespace)
		realm := "default-lft-same"
		reconcileSuite(r, key)
		docsApp(key, "lft-same-docs-oidc")
		docsAvailable(testNamespace, "lft-same-docs-oidc", true)
		// No entry for Docs in spec.identity.clients: appConnections falls back to the Secret of the operator, whose name does not
		// change, and a waiting Docs keeps the Available that it had.
		toTeam(key, "https://idp.example.org/realms/team", &lasuitev1alpha1.SuiteClients{
			Drive:    teamSecret("lft-same-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t"}),
			Messages: teamSecret("lft-same-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t"}),
		})
		s := reconcileSuite(r, key)
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "Docs still runs on the Secret of the operator")
		Expect(secret(testNamespace, "lft-same-docs-oidc")).NotTo(BeNil())
		Expect(clientOf(fake, realm, "drive")).To(BeNil())
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationPending)
	})

	It("MF2 of the review: an app on the team's Secret holds its client until its last render read that very version", func() {
		key, fake, r := setup("lft-ver", testNamespace)
		realm := "default-lft-ver"
		reconcileSuite(r, key)
		docsApp(key, "lft-ver-docs-oidc")
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-ver"))
		docsAvailable(testNamespace, "lft-ver-team-docs", true)
		// The team changes its Secret: the pods have not rolled onto this version yet.
		team := secret(testNamespace, "lft-ver-team-docs")
		team.StringData = map[string]string{"clientSecret": "t1-rotated"}
		Expect(k8sClient.Update(ctx, team)).To(Succeed())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())
		docsAvailable(testNamespace, "lft-ver-team-docs", true)
		// The spec of Docs moves on before its controller observed it: its status is one generation behind.
		d := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)).To(Succeed())
		d.Spec.Hostname = "docs2.acme.example.com"
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "a status of an older generation proves nothing")
		docsAvailable(testNamespace, "lft-ver-team-docs", true)
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil())
	})

	It("F28: a managed Suite deletes the identity sync Secret whose client is already gone", func() {
		key, fake, r := setup("lft-syncorphan", testNamespace)
		s := reconcileSuite(r, key)
		Expect(clientOf(fake, "default-lft-syncorphan", identity.IdentitySyncClientID)).To(BeNil())
		sync := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "lft-syncorphan-messages-identity-sync",
			Labels: map[string]string{infra.LabelSuite: "lft-syncorphan"}}, StringData: map[string]string{"clientSecret": "dead"}}
		Expect(controllerutil.SetControllerReference(s, sync, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, sync)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sync) })
		reconcileSuite(r, key)
		Expect(secret(testNamespace, "lft-syncorphan-messages-identity-sync")).To(BeNil())
	})

	It("M3: an app that runs on another Secret of the team than the one that the Suite gives now holds its client", func() {
		key, fake, r := setup("lft-name", testNamespace)
		realm := "default-lft-name"
		reconcileSuite(r, key)
		teamSecret("lft-name-team-docs-old", map[string]string{"clientId": "team-docs", "clientSecret": "old"})
		docsApp(key, "lft-name-team-docs-old")
		docsAvailable(testNamespace, "lft-name-team-docs-old", true)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-name"))
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "Docs does not run on the Secret that the Suite gives now")
		docsAvailable(testNamespace, "lft-name-team-docs", true)
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil())
	})

	It("MF1 of the review: a Suite refused for spec.identity.clients on a platform that manages the realms revokes nothing", func() {
		key, fake, r := setup("lft-refusedcl", testNamespace)
		realm := "default-lft-refusedcl"
		reconcileSuite(r, key)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.ProConnect = nil
		s.Spec.Identity.Realm = realm // required with clients, and the same realm
		s.Spec.Identity.Clients = teamClients("lft-refusedcl")
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		fake.Calls = nil
		s = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsNotAllowed)
		Expect(fake.Calls).To(BeEmpty(), "the refusal changes nothing")
		Expect(ownedBy(fake, realm, "default/lft-refusedcl")).To(ConsistOf("docs", "drive", "messages"))
		Expect(secret(testNamespace, "lft-refusedcl-docs-oidc")).NotTo(BeNil())
		Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm}}))
	})

	It("M2 C3: keeps only the client of the same app that the team reuses with its very secret, never the identity sync client", func() {
		key, fake, r := setup("lft-keep", testNamespace)
		realm := "default-lft-keep"
		s := reconcileSuite(r, key)
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
		Expect(err).NotTo(HaveOccurred())
		secretOf := func(id string) string { return clientOf(fake, realm, id).Secret }
		issuer := issuerOf("lft-keep", realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			// The same client and secret, copied by the team: kept.
			Docs: teamSecret("lft-keep-team-docs", map[string]string{"clientId": "docs", "clientSecret": secretOf("docs")}),
			// The client of Drive with another secret: revoked.
			Drive: teamSecret("lft-keep-team-drive", map[string]string{"clientId": "drive", "clientSecret": "not-the-secret"}),
			// The identity sync client and its secret in the slot of Messages: never kept.
			Messages: teamSecret("lft-keep-team-messages", map[string]string{"clientId": identity.IdentitySyncClientID,
				"clientSecret": secretOf(identity.IdentitySyncClientID)}),
		})
		s = reconcileSuite(r, key)
		Expect(ownedBy(fake, realm, "default/lft-keep")).To(ConsistOf("docs"))
		Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true,
			Kept: []string{"docs"}}}))
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsKept)
		Expect(c.Message).To(ContainSubstring("docs in realm " + realm))
		Expect(c.Message).NotTo(ContainSubstring(secretOf("docs")), "no secret in a condition")

		By("C3: keep at Retain is a mutant: the deletion revokes the kept client too")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(k8sClient.Delete(ctx, s)).To(Succeed())
		reconcileSuite := func() {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
		}
		reconcileSuite()
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, s))).To(BeTrue())
		Expect(ownedBy(fake, realm, "default/lft-keep")).To(BeEmpty())
		Expect(fake.HasRealm(realm)).To(BeTrue(), "Retain keeps the realm")
	})

	It("M2: a client whose secret matches but whose issuer names another realm is not kept", func() {
		key, fake, r := setup("lft-iss", testNamespace)
		realm := "default-lft-iss"
		reconcileSuite(r, key)
		docsSecret := clientOf(fake, realm, "docs").Secret
		toTeam(key, issuerOf("lft-iss", "another-realm"), &lasuitev1alpha1.SuiteClients{
			Docs:     teamSecret("lft-iss-team-docs", map[string]string{"clientId": "docs", "clientSecret": docsSecret}),
			Drive:    teamSecret("lft-iss-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t"}),
			Messages: teamSecret("lft-iss-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t"}),
		})
		reconcileSuite(r, key)
		Expect(ownedBy(fake, realm, "default/lft-iss")).To(BeEmpty())
	})

	It("M5 C3: is not done while the clients are still listed, whatever Keycloak answered to the delete", func() {
		key, fake, r := setup("lft-relist", testNamespace)
		realm := "default-lft-relist"
		reconcileSuite(r, key)
		// A Keycloak that answers 204 to a delete and keeps the client (a replica behind, a delete that is lost).
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return lyingDeleteAdmin{Admin: fake}, nil
		}
		r.admins = adminCache{}
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-relist"))
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse())
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationFailed)
		Expect(ownedBy(fake, realm, "default/lft-relist")).To(ConsistOf("docs", "drive", "messages"))
	})

	It("M8 D6 C3: a refused delete (403) is a failure, never done, and the Secret of that client stays", func() {
		key, fake, r := setup("lft-refuse", testNamespace)
		realm := "default-lft-refuse"
		reconcileSuite(r, key)
		docs := clientOf(fake, realm, "docs").ID
		fake.Fail = func(op string) error {
			if op == "delete client "+docs+" in realm "+realm {
				return &keycloak.Error{Op: op, Status: http.StatusForbidden}
			}
			return nil
		}
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-refuse"))
		s := reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())
		Expect(secret(testNamespace, "lft-refuse-docs-oidc")).NotTo(BeNil(), "the Secret of a client that still works stays")
		Expect(clientOf(fake, realm, "drive")).To(BeNil(), "the other clients are revoked in the same pass")
		Expect(secret(testNamespace, "lft-refuse-drive-oidc")).To(BeNil())
		Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse())
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationFailed)
		Expect(c.Message).NotTo(ContainSubstring("403"), "no error text in a condition (M9)")
	})

	It("M7: a realm that Keycloak gives without its attributes, or refuses to read, cannot be verified: nothing is revoked", func() {
		for _, how := range []string{"stripped", "forbidden"} {
			name := "lft-unv-" + how
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			if how == "stripped" {
				fake.Stripped = map[string]bool{realm: true}
			} else {
				fake.Fail = func(op string) error {
					if op == "read realm "+realm {
						return &keycloak.Error{Op: op, Status: http.StatusForbidden}
					}
					return nil
				}
			}
			toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
			s := reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonCannotVerify)
			Expect(ownedBy(fake, realm, "default/"+name)).To(ConsistOf("docs", "drive", "messages"), how)
			Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse(), how)
		}
	})

	It("M10 C3: revokes the clients of a realm that the Suite left while its hosts are refused", func() {
		key, fake, r := setup("lft-refused", testNamespace)
		realm := "default-lft-refused"
		reconcileSuite(r, key)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-refused"))
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Apps.Docs.Hostname = "Docs.example.org"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonDomainNotAllowed)
		Expect(ownedBy(fake, realm, "default/lft-refused")).To(BeEmpty(), "the refusal does not keep the clients alive")
	})

	It("M1: an unset realm that is set later: the clients of the former realm go once the new one is reconciled, its Secrets stay", func() {
		key, fake, r := setup("lft-rename", testNamespace)
		old := "default-lft-rename"
		reconcileSuite(r, key)
		docsApp(key, "lft-rename-docs-oidc")
		docsAvailable(testNamespace, "lft-rename-docs-oidc", true)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.Realm = "lft-renamed"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s = reconcileSuite(r, key)
		Expect(ownedBy(fake, old, "default/lft-rename")).To(ConsistOf("docs", "drive", "messages"),
			"the former clients wait until the new realm is reconciled at this generation")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationPending)
		reconcileSuite(r, key)
		Expect(ownedBy(fake, old, "default/lft-rename")).To(ConsistOf("docs"),
			"Docs has not rolled onto the Secret of the new realm, whose name is the same: its former client stays")
		docsAvailable(testNamespace, "lft-rename-docs-oidc", true)
		before := secret(testNamespace, "lft-rename-docs-oidc").UID
		s = reconcileSuite(r, key)
		Expect(ownedBy(fake, old, "default/lft-rename")).To(BeEmpty())
		Expect(secret(testNamespace, "lft-rename-docs-oidc").UID).To(Equal(before),
			"the revocation of the former clients leaves the Secrets of the new realm alone: not even deleted and written again")
		Expect(fake.HasRealm(old)).To(BeTrue(), "never the realm")
		Expect(ownedBy(fake, "lft-renamed", "default/lft-rename")).To(ConsistOf("docs", "drive", "messages"))
		sec := secret(testNamespace, "lft-rename-docs-oidc")
		Expect(sec).NotTo(BeNil(), "the Secrets are the ones of the new realm now")
		Expect(string(sec.Data["issuer"])).To(HaveSuffix("/realms/lft-renamed"))
		Expect(s.Status.ManagedIdentity.Realms).To(ConsistOf(lasuitev1alpha1.RecordedRealm{Name: old, Revoked: true},
			lasuitev1alpha1.RecordedRealm{Name: "lft-renamed"}))
	})

	It("M1 D2 C3: with no record, revokes only the clients tagged with the Suite exactly in the realm of its spec, and never deletes that realm",
		func() {
			key, fake, r := setup("lft-norec", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				s.Spec.Identity.ProConnect = nil
				s.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{IssuerURL: "https://idp.example.org/realms/team"}
				s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{
					Docs:     &corev1.LocalObjectReference{Name: "lft-norec-team-docs"},
					Drive:    &corev1.LocalObjectReference{Name: "lft-norec-team-drive"},
					Messages: &corev1.LocalObjectReference{Name: "lft-norec-team-messages"},
				}
			})
			realm := "default-lft-norec"
			// What an operator before v0.12 left: the realm, the client of the Suite, one of v0.5, and one of another Suite.
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, "default/lft-norec"))).To(Succeed())
			for id, owner := range map[string]string{"docs": "default/lft-norec", "legacy": keycloak.LegacyOwner,
				"other": "other-ns/lft-norec"} {
				_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: id,
					Attributes: map[string]string{keycloak.ManagedAttribute: owner}})
				Expect(err).NotTo(HaveOccurred())
			}
			s := reconcileSuite(r, key)
			Expect(clientOf(fake, realm, "docs")).To(BeNil())
			Expect(clientOf(fake, realm, "legacy")).NotTo(BeNil(), "no LegacyOwner")
			Expect(clientOf(fake, realm, "other")).NotTo(BeNil(), "never another owner")
			Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true,
				Revoked: true}}))

			By("the deletion with Delete leaves a realm that the record only derived from the spec")
			Expect(k8sClient.Delete(ctx, s)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, s))).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue())
		})

	It("F24: connectionOnly refuses a Secret of the operator that spec.identity.clients names, for any app", func() {
		key, _, r := setup("lft-f24", testNamespace)
		reconcileSuite(r, key)
		// A Docs that runs on the Secret of the operator holds its client, and so that Secret.
		docsApp(key, "lft-f24-docs-oidc")
		docsAvailable(testNamespace, "lft-f24-docs-oidc", false)
		toTeam(key, "https://idp.example.org/realms/team", &lasuitev1alpha1.SuiteClients{
			Docs:     &corev1.LocalObjectReference{Name: "lft-f24-docs-oidc"},
			Drive:    teamSecret("lft-f24-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t"}),
			Messages: teamSecret("lft-f24-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t"}),
		})
		s := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsRequired)
		Expect(c.Message).To(ContainSubstring("a Secret of your own named lft-f24-docs-oidc for docs"))
	})

	It("A: on a platform that no longer manages the realms, revokes nothing, says so, and the platform lists the Suite", func() {
		key, fake, r := setup("lft-none", testNamespace)
		reconcileSuite(r, key)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-none"))
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		sp := platformOf("lft-none")
		// The None route keeps the Keycloak: an external one whose realms are no longer managed, recorded as such.
		none := sp.DeepCopy()
		none.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		s.Status.ManagedIdentity.Endpoint = identity.KeycloakKey(none)
		fake.Calls = nil
		_, err := r.reconcileLeftIdentity(ctx, s, none)
		Expect(err).NotTo(HaveOccurred())
		Expect(fake.Calls).To(BeEmpty())
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRealmsNotManaged)
		Expect(c.Message).To(ContainSubstring("default-lft-none"))
		Expect(secret(testNamespace, "lft-none-docs-oidc")).To(BeNil(), "no app uses the copies of the operator: they go")
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		_, err = (&SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}).
			Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "lft-none"}})
		Expect(err).NotTo(HaveOccurred())
		c = expectCondition(platformOf("lft-none").Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers,
			metav1.ConditionTrue, lasuitev1alpha1.ReasonLeftovers)
		Expect(c.Message).To(ContainSubstring("default/lft-none"))
	})

	Describe("deletion", func() {
		deleteSuite := func(r *SuiteReconciler, key client.ObjectKey) error {
			GinkgoHelper()
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			if s.DeletionTimestamp.IsZero() {
				Expect(k8sClient.Delete(ctx, s)).To(Succeed())
			}
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			return err
		}
		gone := func(key client.ObjectKey) bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, key, &lasuitev1alpha1.Suite{}))
		}
		failOn := func(fake *keycloak.Fake, op string, status int) {
			fake.Fail = func(got string) error {
				if got == op {
					return &keycloak.Error{Op: got, Status: status}
				}
				return nil
			}
		}

		It("M7 B: a refused revocation at Retain is a residual of the platform and a Warning, and the Suite is released", func() {
			key, fake, r := setup("del-403", testNamespace)
			realm := "default-del-403"
			reconcileSuite(r, key)
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			failOn(fake, "delete client "+clientOf(fake, realm, "docs").ID+" in realm "+realm, http.StatusForbidden)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue(), "released")
			Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())
			residuals := platformOf("del-403").Status.IdentityResiduals
			Expect(residuals).To(HaveLen(1))
			Expect(residuals[0].Suite).To(Equal("default/del-403"))
			Expect(residuals[0].Realm).To(Equal(realm))
			Expect(residuals[0].Reason).To(Equal(residualForbidden))
			Expect(recorder.Events).To(Receive(ContainSubstring("IdentityLeftInKeycloak")))
			sec := secret(testNamespace, "del-403-docs-oidc")
			Expect(sec).NotTo(BeNil())
			Expect(sec.OwnerReferences).To(HaveLen(1), "M6: the client Secrets are not released: they go with the Suite")

			By("A: the platform says so")
			_, err := (&SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
				Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}).
				Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "del-403"}})
			Expect(err).NotTo(HaveOccurred())
			c := expectCondition(platformOf("del-403").Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers,
				metav1.ConditionTrue, lasuitev1alpha1.ReasonLeftovers)
			Expect(c.Message).To(ContainSubstring("1 entries in status.identityResiduals"))
		})

		It("M7 C3: a refused realm delete at Delete is a residual too, never a silent success", func() {
			key, fake, r := setup("del-realm403", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-realm403"
			reconcileSuite(r, key)
			failOn(fake, "delete realm "+realm, http.StatusForbidden)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue())
			residuals := platformOf("del-realm403").Status.IdentityResiduals
			Expect(residuals).To(HaveLen(1))
			Expect(residuals[0].Reason).To(Equal(residualForbidden))
		})

		It("M6 D C3: at Retain the infrastructure is released before Keycloak, and a Keycloak that fails holds the Suite", func() {
			key, fake, r := setup("del-order", testNamespace)
			realm := "default-del-order"
			s := reconcileSuite(r, key)
			// A Secret of the infrastructure of the Suite, as reconcileInfra makes it.
			data := secret(testNamespace, "del-order-docs-database")
			if data == nil {
				data = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "del-order-docs-database",
					Labels: map[string]string{infra.LabelSuite: "del-order"}}, StringData: map[string]string{"password": "p"}}
				Expect(controllerutil.SetControllerReference(s, data, k8sClient.Scheme())).To(Succeed())
				Expect(k8sClient.Create(ctx, data)).To(Succeed())
			}
			Expect(metav1.IsControlledBy(data, s)).To(BeTrue())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, data) })
			failOn(fake, "list the clients of realm "+realm, http.StatusServiceUnavailable)
			Expect(deleteSuite(r, key)).NotTo(Succeed(), "retried through the finalizer")
			Expect(gone(key)).To(BeFalse())
			Expect(secret(testNamespace, "del-order-docs-database").OwnerReferences).To(BeEmpty(), "the data is released first")
			Expect(secret(testNamespace, "del-order-docs-oidc").OwnerReferences).To(HaveLen(1))
			Expect(platformOf("del-order").Status.IdentityResiduals).To(BeEmpty())

			fake.Fail = nil
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(ownedBy(fake, realm, "default/del-order")).To(BeEmpty())
		})

		It("C1: a record of another platform UID or endpoint asks nothing of Keycloak at deletion: a residual, and the Suite is released",
			func() {
				for _, change := range []string{"uid", "endpoint"} {
					name := "del-c1-" + change
					key, fake, r := setup(name, testNamespace)
					reconcileSuite(r, key)
					s := &lasuitev1alpha1.Suite{}
					Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
					if change == "uid" {
						s.Status.ManagedIdentity.PlatformUID = "another-uid"
					} else {
						s.Status.ManagedIdentity.Endpoint = "https://another-keycloak.example.org"
					}
					Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
					fake.Calls = nil
					Expect(deleteSuite(r, key)).To(Succeed())
					Expect(gone(key)).To(BeTrue())
					Expect(fake.Calls).To(BeEmpty(), change)
					Expect(platformOf(name).Status.IdentityResiduals[0].Reason).To(Equal(residualRecordMismatch))
				}
			})

		It("SF3 of the review: a Suite with no record revokes its clients in the realm of its spec at deletion, and never deletes it", func() {
			for _, policy := range []lasuitev1alpha1.DeletionPolicy{lasuitev1alpha1.DeletionPolicyRetain, lasuitev1alpha1.DeletionPolicyDelete} {
				name := "del-norec-" + strings.ToLower(string(policy))
				key, fake, r := setup(name, testNamespace, func(s *lasuitev1alpha1.Suite) { s.Spec.DeletionPolicy = policy })
				realm := "default-" + name
				reconcileSuite(r, key)
				s := &lasuitev1alpha1.Suite{}
				Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
				s.Status.ManagedIdentity = nil // a status that was lost, or never written by v0.12
				Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
				Expect(deleteSuite(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue())
				Expect(fake.HasRealm(realm)).To(BeTrue(), "%s: never deleted on the fallback", policy)
				Expect(ownedBy(fake, realm, "default/"+name)).To(BeEmpty(), policy)
				Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty())
			}
		})

		It("SF3 of the review: the fallback never holds the Suite: a refusal is a Warning, and no entry", func() {
			key, fake, r := setup("del-norec403", testNamespace)
			realm := "default-del-norec403"
			reconcileSuite(r, key)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Status.ManagedIdentity = nil
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			failOn(fake, "read realm "+realm, http.StatusForbidden)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(platformOf("del-norec403").Status.IdentityResiduals).To(BeEmpty())
			Expect(recorder.Events).To(Receive(ContainSubstring("IdentityNotChecked")))
		})

		It("SF4 of the review: a full list of residuals drops its oldest entries, and says so", func() {
			key, fake, r := setup("del-full", testNamespace)
			realm := "default-del-full"
			reconcileSuite(r, key)
			sp := platformOf("del-full")
			for i := 0; i < maxIdentityResiduals; i++ {
				sp.Status.IdentityResiduals = append(sp.Status.IdentityResiduals, lasuitev1alpha1.IdentityResidual{
					Suite: "old/suite", Realm: "r" + strings.Repeat("x", i%3), Reason: residualForbidden,
					Time: metav1.NewTime(time.Unix(int64(1000+i), 0))})
			}
			Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			failOn(fake, "delete client "+clientOf(fake, realm, "docs").ID+" in realm "+realm, http.StatusForbidden)
			Expect(deleteSuite(r, key)).To(Succeed())
			residuals := platformOf("del-full").Status.IdentityResiduals
			Expect(residuals).To(HaveLen(maxIdentityResiduals))
			Expect(residuals[0].Suite).To(Equal("default/del-full"), "the newest first")
			Expect(recorder.Events).To(Receive(ContainSubstring("IdentityLeftInKeycloak")))
			Expect(recorder.Events).To(Receive(ContainSubstring("IdentityResidualsFull")))
		})

		It("G: another Suite of the namespace that names the realm keeps it, and only the clients of the deleted Suite go", func() {
			key, fake, r := setup("del-g", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-g"
			reconcileSuite(r, key)
			near := newSuite("del-g-near")
			near.Spec.PlatformRef.Name = "del-g"
			near.Spec.Identity.Realm = realm
			Expect(k8sClient.Create(ctx, near)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, near) })
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue())
			Expect(ownedBy(fake, realm, "default/del-g")).To(BeEmpty())
			Expect(recorder.Events).To(Receive(And(ContainSubstring("RealmKept"), ContainSubstring("default/del-g-near"))))
		})

		It("E: in a namespace that goes away, a Keycloak that does not answer is waited for a bounded time, then a residual", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "del-e-ns"}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			key, fake, r := setup("del-e", ns.Name, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "del-e-ns-del-e"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// The record of a managed pass, and the finalizer (this namespace has no infrastructure for a full pass).
			controllerutil.AddFinalizer(s, lasuitev1alpha1.Finalizer)
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			sp := platformOf("del-e")
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}}}
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(s)))).To(Succeed())
			Expect(k8sClient.Delete(ctx, ns)).To(Succeed()) // envtest has no namespace controller: it stays Terminating
			failOn(fake, "read realm "+realm, http.StatusServiceUnavailable)
			Expect(deleteSuite(r, key)).NotTo(Succeed(), "within the bound, retried")
			Expect(gone(key)).To(BeFalse())

			bound := identityCleanupBound
			identityCleanupBound = 0
			DeferCleanup(func() { identityCleanupBound = bound })
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			residuals := platformOf("del-e").Status.IdentityResiduals
			Expect(residuals).To(HaveLen(1))
			Expect(residuals[0].Reason).To(Equal(residualUnreachable))
		})
	})
})

// TestIdentityWork holds the guard of a realm recorded from the spec only: never deleted, so out of the work once its clients are
// revoked and none kept, whatever the policy; any other recorded realm is in the work of a Delete.
func TestIdentityWork(t *testing.T) {
	s, _ := kindsSuite()
	rec := &lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{
		{Name: "spec-done", FromSpec: true, Revoked: true},
		{Name: "spec-pending", FromSpec: true},
		{Name: "managed-done", Revoked: true},
		{Name: "managed-kept", Revoked: true, Kept: []string{"docs"}},
	}}
	names := func() []string {
		work := identityWork(s, rec)
		out := make([]string, 0, len(work))
		for _, x := range work {
			out = append(out, x.Name)
		}
		return out
	}
	s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
	if got := names(); !slices.Equal(got, []string{"spec-pending", "managed-done", "managed-kept"}) {
		t.Errorf("Delete: %v", got)
	}
	s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyRetain
	if got := names(); !slices.Equal(got, []string{"spec-pending", "managed-kept"}) {
		t.Errorf("Retain: %v", got)
	}
}

// lyingDeleteAdmin answers every client delete with success, and deletes nothing.
type lyingDeleteAdmin struct {
	keycloak.Admin
}

func (lyingDeleteAdmin) DeleteClient(context.Context, string, string) error { return nil }

// TestSameClientSecretComparesInConstantTime holds C4 of lsn-security: the secret of the team is compared with the one of Keycloak with
// subtle.ConstantTimeCompare, never with == or !=, and neither value reaches an error or a log. An == would answer the same in a test:
// the source is what tells it.
func TestSameClientSecretComparesInConstantTime(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "suite_identity_left.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if x, ok := d.(*ast.FuncDecl); ok && x.Name.Name == "sameClientSecret" {
			fn = x
		}
	}
	if fn == nil {
		t.Fatal("no func sameClientSecret")
	}
	constant := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "subtle" && sel.Sel.Name == "ConstantTimeCompare" {
					constant = true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && slices.Contains([]string{"fmt", "errors", "logf", "log"}, pkg.Name) {
					for _, arg := range x.Args {
						if id, ok := arg.(*ast.Ident); ok && (id.Name == "current" || id.Name == "given") {
							t.Errorf("a secret goes to %s.%s", pkg.Name, sel.Sel.Name)
						}
					}
				}
			}
		case *ast.BinaryExpr:
			if x.Op == token.EQL || x.Op == token.NEQ {
				for _, side := range []ast.Expr{x.X, x.Y} {
					// The result of ConstantTimeCompare is compared with 1: that is no comparison of the secrets.
					if call, ok := side.(*ast.CallExpr); ok && isConstantTimeCompare(call) {
						continue
					}
					if mentions(side, "current") || mentions(side, "given") {
						t.Errorf("a secret is compared with %s at %s", x.Op, fset.Position(x.Pos()))
					}
				}
			}
		}
		return true
	})
	if !constant {
		t.Error("sameClientSecret does not call subtle.ConstantTimeCompare")
	}
}

// isConstantTimeCompare tells a call of subtle.ConstantTimeCompare.
func isConstantTimeCompare(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "subtle" && sel.Sel.Name == "ConstantTimeCompare"
}

// mentions tells whether an expression names the identifier name.
func mentions(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}

// TestRecordRealm holds the record of M1 and C1: a realm is recorded on the Keycloak of the platform, opened again when the Suite
// manages it again, and a record of another Keycloak is replaced with a Warning.
func TestRecordRealm(t *testing.T) {
	s, sp := kindsSuite()
	sp.UID = "p1"
	rec := events.NewFakeRecorder(5)
	r := &SuiteReconciler{Recorder: rec}
	r.recordRealm(s, sp, "a")
	want := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatal(diff)
	}
	s.Status.ManagedIdentity.Realms[0] = lasuitev1alpha1.RecordedRealm{Name: "a", Revoked: true, Kept: []string{"docs"}}
	r.recordRealm(s, sp, "b")
	r.recordRealm(s, sp, "a")
	want.Realms = []lasuitev1alpha1.RecordedRealm{{Name: "a"}, {Name: "b"}}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatalf("managed again: %s", diff)
	}
	if len(rec.Events) != 0 {
		t.Fatalf("no event: %v", <-rec.Events)
	}
	other := sp.DeepCopy()
	other.UID = "p2"
	r.recordRealm(s, other, "c")
	want = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p2", Endpoint: identity.KeycloakKey(other),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "c"}}}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatalf("another platform: %s", diff)
	}
	select {
	case e := <-rec.Events:
		if !strings.Contains(e, "IdentityRecordReplaced") || !strings.Contains(e, "a, b") {
			t.Fatalf("event %q", e)
		}
	default:
		t.Fatal("no Warning for the realms that the record forgets")
	}
	// The key of a managed Keycloak does not change when HTTPS is recorded: its Admin URL does.
	https := other.DeepCopy()
	https.Status.IdentityTransport = identity.TransportHTTPS
	if identity.KeycloakKey(https) != identity.KeycloakKey(other) || identity.AdminURL(https) == identity.AdminURL(other) {
		t.Fatal("the key of a managed Keycloak must not follow its transport")
	}
}

func cmpRecord(got, want *lasuitev1alpha1.IdentityRecord) string {
	if got == nil || got.PlatformUID != want.PlatformUID || got.Endpoint != want.Endpoint || len(got.Realms) != len(want.Realms) {
		return "got " + recordString(got) + ", want " + recordString(want)
	}
	for i := range got.Realms {
		g, w := got.Realms[i], want.Realms[i]
		if g.Name != w.Name || g.Revoked != w.Revoked || g.FromSpec != w.FromSpec || !slices.Equal(g.Kept, w.Kept) {
			return "got " + recordString(got) + ", want " + recordString(want)
		}
	}
	return ""
}

func recordString(r *lasuitev1alpha1.IdentityRecord) string {
	if r == nil {
		return "nil"
	}
	var b strings.Builder
	b.WriteString(string(r.PlatformUID) + " " + r.Endpoint + " [")
	for _, x := range r.Realms {
		b.WriteString(x.Name)
		if x.Revoked {
			b.WriteString(" revoked")
		}
		b.WriteString(";")
	}
	return b.String() + "]"
}

// TestAdoptsLegacyRealm holds decision F: only an entry namespace/name=realm of the platform annotation adopts a realm of v0.5.
func TestAdoptsLegacyRealm(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if identity.AdoptsLegacyRealm(sp, "ns/a", "r") {
		t.Fatal("no annotation adopts nothing")
	}
	sp.Annotations = map[string]string{identity.AnnotationAdoptLegacyRealms: "ns/b=r, ns/a=other\tns/aa=r,ns/a=r2"}
	for _, c := range []struct {
		owner, realm string
		want         bool
	}{{"ns/a", "r", false}, {"ns/b", "r", true}, {"ns/a", "other", true}, {"ns/aa", "r", true}, {"ns/a", "r2", true},
		{"ns/a", "r2,", false}, {"ns", "b=r", false}} {
		if got := identity.AdoptsLegacyRealm(sp, c.owner, c.realm); got != c.want {
			t.Errorf("%s=%s: %v, want %v", c.owner, c.realm, got, c.want)
		}
	}
}

// TestEveryAppWaitsOnALeftoverOIDCSecret holds F24: Docs, Drive and Messages wait, as Grist does, on an oidc Secret that the operator
// made once their Suite no longer manages the identity, and render a Secret of the team.
func TestEveryAppWaitsOnALeftoverOIDCSecret(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	suite := newSuite("acme")
	suite.Namespace, suite.UID = "ns", "u1"
	suite.Spec.PlatformRef.Name = "p"
	suite.Spec.Identity = lasuitev1alpha1.SuiteIdentity{External: &lasuitev1alpha1.ExternalOIDC{IssuerURL: "https://idp.example.org/realms/team"},
		Clients: &lasuitev1alpha1.SuiteClients{}}
	sp := newSuitePlatform("p")
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true}
	suiteOwned := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: "u1",
		Controller: &yes}}
	for _, kind := range []struct {
		name string
		app  appKind
		obj  appObject
	}{
		{"docs", docsApp{}, &lasuitev1alpha1.Docs{}},
		{"drive", driveApp{}, &lasuitev1alpha1.Drive{}},
		{"messages", messagesApp{}, &lasuitev1alpha1.Messages{}},
	} {
		for _, leftover := range []bool{true, false} {
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-" + kind.name + "-oidc", Namespace: "ns"},
				Data: map[string][]byte{"clientId": []byte(kind.name), "clientSecret": []byte("x")}}
			if leftover {
				sec.OwnerReferences = suiteOwned
			}
			obj := kind.obj.DeepCopyObject().(appObject)
			obj.SetName(kind.name)
			obj.SetNamespace("ns")
			obj.SetOwnerReferences(suiteOwned)
			rec := &fakeRecorder{}
			r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(suite, sp, sec).Build(),
				app: kind.app, recorder: rec}
			_, stop := r.oidcCATrusted(context.Background(), obj, sec)
			switch {
			case leftover && (stop == nil || stop.state != stateWaiting || !strings.Contains(stop.message, sec.Name)):
				t.Errorf("%s: a leftover Secret: got %+v, want a wait that names it", kind.name, stop)
			case leftover && (len(rec.events) != 1 || !strings.HasPrefix(rec.events[0], "OIDCSecretWaiting: ")):
				t.Errorf("%s: events %v", kind.name, rec.events)
			case !leftover && stop != nil:
				t.Errorf("%s: the team's Secret: got %+v, want no step", kind.name, stop)
			}
		}
	}
}
