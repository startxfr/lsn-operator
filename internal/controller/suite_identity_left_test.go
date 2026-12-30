/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	sigsyaml "sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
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
		// The marking of decision I has begun on this Keycloak and is not complete, and began after every Suite of the specs: an
		// unmarked realm of a Suite is taken as before v0.12. The specs of the marking set their own state.
		began := metav1.NewTime(time.Now().Add(time.Hour))
		sp.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(sp), Since: began}
		sp.Status.IdentityFirstStart = &began // the status wins over the annotation that the pass of the platform wrote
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
	// withFinalizer gives a Suite its finalizer, as a Suite that an operator before v0.12 reconciled has it.
	withFinalizer := func(key client.ObjectKey) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		controllerutil.AddFinalizer(s, lasuitev1alpha1.Finalizer)
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		return s
	}
	// v0.11 is what an operator before v0.12 left for a Suite that it managed: the finalizer, the realm and the identity sync client
	// of Messages, tagged with the Suite, and the Secret of that client, controlled by it. No record.
	v011State := func(key client.ObjectKey, fake *keycloak.Fake, realm string) client.ObjectKey {
		GinkgoHelper()
		s := withFinalizer(key)
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(s)))).To(Succeed())
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
		Expect(err).NotTo(HaveOccurred())
		sync := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: s.Name + "-messages-identity-sync",
			Labels: map[string]string{infra.LabelSuite: s.Name}}, StringData: map[string]string{"clientSecret": "sa"}}
		Expect(controllerutil.SetControllerReference(s, sync, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, sync)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sync) })
		return client.ObjectKeyFromObject(sync)
	}
	// recordOnly gives a Suite the record that a managed pass writes, for a realm made in the fake, when the namespace has no
	// infrastructure for a whole pass.
	recordOnly := func(key client.ObjectKey, fake *keycloak.Fake, platform string, realms ...string) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		s := withFinalizer(key)
		sp := platformOf(platform)
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp)}
		for _, realm := range realms {
			s.Status.ManagedIdentity.Realms = append(s.Status.ManagedIdentity.Realms, lasuitev1alpha1.RecordedRealm{Name: realm})
			if !fake.HasRealm(realm) {
				Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(s)))).To(Succeed())
			}
		}
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		return s
	}
	// failingClient is the API server with one call refused.
	failingClient := func(funcs interceptor.Funcs) client.Client {
		GinkgoHelper()
		c, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		return interceptor.NewClient(c, funcs)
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

	It("M10 M11 of the R11: the API server refuses a realm name that the record cannot hold, and a Keycloak URL with user information",
		func() {
			s := newSuite("lft-long")
			s.Spec.Identity.Realm = strings.Repeat("a", 256)
			err := k8sClient.Create(ctx, s)
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%v", err)
			s.Spec.Identity.Realm = strings.Repeat("a", 255)
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, s) })

			for url, ok := range map[string]bool{"https://user:pa55@sso.example.org": false, "https://user@sso.example.org/auth": false,
				"https://sso.example.org/auth?next=a@b": true, "https://sso.example.org": true,
				"https://sso.example.org/" + strings.Repeat("a", 2048): false} {
				sp := newSuitePlatform("lft-url-" + map[bool]string{true: "ok", false: "ko"}[ok] + fmt.Sprint(len(url)))
				sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{URL: url,
					RealmManagement: lasuitev1alpha1.RealmManagementNone}}
				err := k8sClient.Create(ctx, sp)
				if ok {
					Expect(err).NotTo(HaveOccurred(), url)
					DeferCleanup(func() { _ = k8sClient.Delete(ctx, sp) })
				} else {
					Expect(apierrors.IsInvalid(err)).To(BeTrue(), "%s: %v", url, err)
				}
			}
		})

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
			// The residual of the other Keycloak, nothing through a former URL (the user's decision of 2026-12-26).
			Expect(c.Message).To(ContainSubstring("the operator touches none of them; their clients there are a residual for the " +
				"owner of that Keycloak, nothing through a former URL (identity.md, Cleaning up by hand)"))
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

	for _, tc := range []struct {
		name   string
		err    *keycloak.Error
		create bool
	}{
		{"listed", &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true}, false},
		{"unanswered", &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnanswered: true}, false},
		{"refused", &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}, true},
	} {
		It("F2 of lsn-security's review of d8d13f21: a 404 of the realm in use whose list is "+tc.name+", under a changed "+
			"endpoint, gives no RecordMismatch and no text to revoke by hand", func() {
			name := "f2-" + tc.name
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			s := reconcileSuite(r, key)
			Expect(fake.HasRealm(realm)).To(BeTrue())
			s.Status.ManagedIdentity.Endpoint = "https://former.example.org"
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			recorder := events.NewFakeRecorder(50)
			r.Recorder = recorder
			fake.Calls = nil
			fake.Fail = func(op string) error {
				if op == "read realm "+realm {
					e := *tc.err
					e.Op = op
					return &e
				}
				return nil
			}
			s = reconcileSuite(r, key)
			Expect(slices.Contains(fake.Calls, "create realm "+realm)).To(Equal(tc.create))
			for _, e := range platformOf(name).Status.IdentityResiduals {
				Expect(e.Reason).NotTo(Equal(residualRecordMismatch), "the realm in use is no RecordMismatch")
			}
			var got []string
			for len(recorder.Events) > 0 {
				got = append(got, <-recorder.Events)
			}
			Expect(got).NotTo(ContainElement(ContainSubstring("IdentityRecordReplaced")))
			if tc.create {
				Expect(platformOf(name).Status.IdentityResiduals).To(ContainElement(HaveField("Reason", residualEndpointChanged)))
				return
			}
			Expect(s.Status.ManagedIdentity.Endpoint).To(Equal("https://former.example.org"), "the record is not touched")
			Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty())
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(c).NotTo(BeNil())
			Expect(c.Status).To(Equal(metav1.ConditionFalse))
		})
	}

	It("F6 of lsn-security's review of d8d13f21: in a realm that the Suite left, the Secret of a client goes only once a new "+
		"list no longer shows it", func() {
		key, fake, r := setup("lft-f6", testNamespace)
		realm := "default-lft-f6"
		reconcileSuite(r, key)
		Expect(secret(testNamespace, "lft-f6-drive-oidc")).NotTo(BeNil())
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return lyingDeleteAdmin{Admin: fake}, nil
		}
		r.admins = adminCache{}
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-f6"))
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "drive")).NotTo(BeNil(), "the delete did not take")
		Expect(secret(testNamespace, "lft-f6-drive-oidc")).NotTo(BeNil(), "so its Secret stays")
		By("the control: a Keycloak that deletes it, and the Secret goes")
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return fake, nil }
		r.admins = adminCache{}
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "drive")).To(BeNil())
		Expect(secret(testNamespace, "lft-f6-drive-oidc")).To(BeNil())
	})

	It("F6 of lsn-security's review of d8d13f21: on the failure path too, the Secret of a client goes only once a new list no "+
		"longer shows it", func() {
		key, fake, r := setup("lft-f6b", testNamespace)
		realm := "default-lft-f6b"
		reconcileSuite(r, key)
		docs := clientOf(fake, realm, "docs").ID
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return refusingLyingAdmin{Admin: fake, refused: docs}, nil
		}
		r.admins = adminCache{}
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-f6b"))
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "refused")
		Expect(clientOf(fake, realm, "drive")).NotTo(BeNil(), "the delete did not take")
		Expect(secret(testNamespace, "lft-f6b-drive-oidc")).NotTo(BeNil(), "so its Secret stays")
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
		s := withFinalizer(key)
		sync := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "lft-syncorphan-messages-identity-sync",
			Labels: map[string]string{infra.LabelSuite: "lft-syncorphan"}}, StringData: map[string]string{"clientSecret": "dead"}}
		Expect(controllerutil.SetControllerReference(s, sync, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, sync)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sync) })
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, "default-lft-syncorphan", identity.IdentitySyncClientID)).To(BeNil())
		Expect(secret(testNamespace, "lft-syncorphan-messages-identity-sync")).To(BeNil())
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())
	})

	It("M1 of the R11: an identity sync client tagged with another Suite is never revoked", func() {
		key, fake, r := setup("lft-saother", testNamespace)
		realm := "default-lft-saother"
		withFinalizer(key)
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, "default/lft-saother"))).To(Succeed())
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: "other-ns/lft-saother"}})
		Expect(err).NotTo(HaveOccurred())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).NotTo(BeNil())
	})

	It("M6 of the R11: a Secret of the operator named for an app keeps no client, even with the right secret", func() {
		key, fake, r := setup("lft-m6", testNamespace)
		realm := "default-lft-m6"
		reconcileSuite(r, key)
		// The Secret of the operator holds the client, its secret and the issuer of the realm: still not the team's.
		op := secret(testNamespace, "lft-m6-docs-oidc")
		Expect(string(op.Data["issuer"])).To(HaveSuffix("/realms/" + realm))
		toTeam(key, "https://idp.example.org/realms/team", &lasuitev1alpha1.SuiteClients{
			Docs:     &corev1.LocalObjectReference{Name: "lft-m6-docs-oidc"},
			Drive:    teamSecret("lft-m6-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t"}),
			Messages: teamSecret("lft-m6-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t"}),
		})
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil())
	})

	It("M7 of the R11: the identity sync Secret stays while its client lives in the realm that the Suite left", func() {
		key, fake, r := setup("lft-m7", testNamespace)
		old := "default-lft-m7"
		sync := v011State(key, fake, old)
		sa := clientOf(fake, old, identity.IdentitySyncClientID).ID
		fake.Fail = func(op string) error {
			if op == "delete client "+sa+" in realm "+old {
				return &keycloak.Error{Op: op, Status: http.StatusForbidden}
			}
			return nil
		}
		reconcileSuite(r, key)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.Realm = "lft-m7-new"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		reconcileSuite(r, key)
		reconcileSuite(r, key)
		Expect(ownedBy(fake, "lft-m7-new", "default/lft-m7")).NotTo(ContainElement(identity.IdentitySyncClientID))
		Expect(clientOf(fake, old, identity.IdentitySyncClientID)).NotTo(BeNil())
		Expect(k8sClient.Get(ctx, sync, &corev1.Secret{})).To(Succeed(), "its client still works in the former realm")
		fake.Fail = nil
		reconcileSuite(r, key)
		Expect(clientOf(fake, old, identity.IdentitySyncClientID)).To(BeNil())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, sync, &corev1.Secret{}))).To(BeTrue())
	})

	It("the gate reads the generation of Available itself, not only the one of the status", func() {
		key, fake, r := setup("lft-avgen", testNamespace)
		realm := "default-lft-avgen"
		reconcileSuite(r, key)
		docsApp(key, "lft-avgen-docs-oidc")
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-avgen"))
		docsAvailable(testNamespace, "lft-avgen-team-docs", true)
		d := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)).To(Succeed())
		c := meta.FindStatusCondition(d.Status.Conditions, lasuitev1alpha1.ConditionAvailable)
		c.ObservedGeneration = d.Generation - 1 // an Available of the spec before
		Expect(k8sClient.Status().Update(ctx, d)).To(Succeed())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())
	})

	It("the gate reads the observedGeneration of the status too, not only the one of Available", func() {
		key, fake, r := setup("lft-stgen", testNamespace)
		realm := "default-lft-stgen"
		reconcileSuite(r, key)
		docsApp(key, "lft-stgen-docs-oidc")
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-stgen"))
		reconcileSuite(r, key)
		docsAvailable(testNamespace, "lft-stgen-team-docs", true)
		d := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)).To(Succeed())
		Expect(meta.FindStatusCondition(d.Status.Conditions, lasuitev1alpha1.ConditionAvailable).ObservedGeneration).
			To(Equal(d.Generation))
		generation := d.Generation
		d.Status.ObservedGeneration = d.Generation - 1 // a status that the spec before wrote
		Expect(k8sClient.Status().Update(ctx, d)).To(Succeed())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())

		By("revoking the client once the status reads that generation")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "docs"}, d)).To(Succeed())
		Expect(d.Generation).To(Equal(generation), "the pass did not change the Docs: only the status held the client")
		d.Status.ObservedGeneration = d.Generation
		Expect(k8sClient.Status().Update(ctx, d)).To(Succeed())
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil())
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

	It("X4 MX10 of the R11: a realm that the Suite left and that someone else made again is left alone", func() {
		key, fake, r := setup("lft-x4", testNamespace)
		realm := "default-lft-x4"
		reconcileSuite(r, key)
		fake.SetRealmSettings(realm, func(x *keycloak.Realm) { x.Attributes[keycloak.ManagedAttribute] = "other-ns/lft-x4" })
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-x4"))
		reconcileSuite(r, key)
		Expect(ownedBy(fake, realm, "default/lft-x4")).To(ConsistOf("docs", "drive", "messages"),
			"the owner of the realm is read again before any revocation")
	})

	It("MX2 of the R11: a Keycloak that does not answer stops the pass: the next realm is not asked", func() {
		key, fake, r := setup("lft-hung", testNamespace)
		first := "default-lft-hung"
		reconcileSuite(r, key)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm("lft-hung-second", identity.Owner(s)))).To(Succeed())
		s.Status.ManagedIdentity.Realms = append(s.Status.ManagedIdentity.Realms, lasuitev1alpha1.RecordedRealm{Name: "lft-hung-second"})
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-hung"))
		failOn := func(op string) error {
			if op == "read realm "+first {
				return &keycloak.Error{Op: op, Status: http.StatusGatewayTimeout}
			}
			return nil
		}
		fake.Fail, fake.Calls = failOn, nil
		s = reconcileSuite(r, key)
		Expect(fake.Calls).NotTo(ContainElement("read realm lft-hung-second"))
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationFailed)
		Expect(c.Message).To(ContainSubstring("the realms lft-hung-second were not reached"),
			"lsn-main's review of 11fc4df1: the realms after the one that hung are named too")
	})

	It("MX4 of the R11: the left path waits for the Keycloak of the platform, and asks nothing meanwhile", func() {
		key, fake, r := setup("lft-notready", testNamespace)
		reconcileSuite(r, key)
		sp := platformOf("lft-notready")
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
			Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonDatabaseUnavailable, Message: "down"})
		Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-notready"))
		fake.Calls = nil
		s := reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonPlatformIdentityNotReady)
		Expect(fake.Calls).To(BeEmpty())
	})

	It("X6 of the R11: an app of that name that the Suite does not control holds no client", func() {
		key, fake, r := setup("lft-x6", testNamespace)
		realm := "default-lft-x6"
		reconcileSuite(r, key)
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: testNamespace},
			Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion,
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "docs.acme.example.com"},
				Connections: lasuitev1alpha1.AppConnections{OIDC: &corev1.LocalObjectReference{Name: "lft-x6-docs-oidc"}}}}}
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, d) })
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-x6"))
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil())
	})

	It("T1 of the R11 re-check: a recorded app whose controller reference the team removed is an orphan and holds no client", func() {
		key, fake, r := setup("lft-t1", testNamespace)
		realm := "default-lft-t1"
		reconcileSuite(r, key)
		// Recorded in status.createdApps with its very UID, on the Secret that the operator made: only the controller reference goes.
		d := docsApp(key, "lft-t1-docs-oidc")
		docsAvailable(testNamespace, "lft-t1-docs-oidc", true)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d)).To(Succeed())
		d.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(s.Status.CreatedApps["docs"]).To(Equal(d.UID))
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-t1"))
		reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).To(BeNil(), "an app that the Suite does not control keeps no client of the operator alive")
	})

	It("MX12 of the R11: a Secret of the team that cannot be read revokes nothing in that pass", func() {
		key, fake, r := setup("lft-mx12", testNamespace)
		realm := "default-lft-mx12"
		reconcileSuite(r, key)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-mx12"))
		r.Client = failingClient(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey,
			obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && k.Name == "lft-mx12-team-docs" {
				return apierrors.NewServiceUnavailable("the API server is busy")
			}
			return c.Get(ctx, k, obj, opts...)
		}})
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(ownedBy(fake, realm, "default/lft-mx12")).To(ConsistOf("docs", "drive", "messages"))
	})

	It("MX13 of the R11: an app that cannot be read stops the revocation, and the pass says so", func() {
		key, fake, r := setup("lft-mx13", testNamespace)
		realm := "default-lft-mx13"
		reconcileSuite(r, key)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-mx13"))
		r.Client = failingClient(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey,
			obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*lasuitev1alpha1.Docs); ok && k.Namespace == testNamespace {
				return apierrors.NewServiceUnavailable("the API server is busy")
			}
			return c.Get(ctx, k, obj, opts...)
		}})
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).To(HaveOccurred())
		Expect(ownedBy(fake, realm, "default/lft-mx13")).To(ConsistOf("docs", "drive", "messages"))
	})

	It("M5 of the R11: a kept client goes once the team no longer reuses it", func() {
		key, fake, r := setup("lft-m5", testNamespace)
		realm := "default-lft-m5"
		reconcileSuite(r, key)
		issuer := issuerOf("lft-m5", realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			Docs: teamSecret("lft-m5-team-docs", map[string]string{"clientId": "docs",
				"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
			Drive:    teamSecret("lft-m5-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
			Messages: teamSecret("lft-m5-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
		})
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}))
		retry, err := r.leftRealms(ctx, s, platformOf("lft-m5"), "")
		Expect(err).NotTo(HaveOccurred())
		Expect(retry).To(Equal(identityRecheck), "M5b: a kept client is checked again on a schedule")
		Expect(ownedBy(fake, realm, "default/lft-m5")).To(ConsistOf("docs"), "and kept while the team reuses it")
		Expect(k8sClient.Delete(ctx, secret(testNamespace, "lft-m5-team-docs"))).To(Succeed())
		s = reconcileSuite(r, key)
		Expect(ownedBy(fake, realm, "default/lft-m5")).To(BeEmpty(), "the Secret that reused it is gone")
		Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}))
	})

	It("T3 M5b of the R11 re-check: a kept client goes once its team Secret names another client or provider, has no issuer or "+
		"another secret, or says the operator made it",
		func() {
			changes := []func(*corev1.Secret, string){
				func(sec *corev1.Secret, _ string) { sec.Data["clientId"] = []byte("team-docs") },
				func(sec *corev1.Secret, _ string) { delete(sec.Data, "issuer") },
				func(sec *corev1.Secret, _ string) {
					if sec.Labels == nil {
						sec.Labels = map[string]string{}
					}
					sec.Labels[lasuitev1alpha1.LabelManagedBy] = lasuitev1alpha1.ManagedByValue
				},
				// The probe of the reviewer: the provider of the team, with a realm of the same name, and its own secret.
				func(sec *corev1.Secret, realm string) {
					sec.Data["issuer"] = []byte("https://idp.example.org/realms/" + realm)
					sec.Data["clientSecret"] = []byte("own")
				},
				// The provider of the team with a realm of the same name, and the very secret: only the issuer tells it.
				func(sec *corev1.Secret, realm string) {
					sec.Data["issuer"] = []byte("https://idp.example.org/realms/" + realm)
				},
				// The same issuer, another secret: only Keycloak tells it.
				func(sec *corev1.Secret, _ string) { sec.Data["clientSecret"] = []byte("rotated") },
			}
			for i, change := range changes {
				name := fmt.Sprintf("lft-t3-%d", i)
				key, fake, r := setup(name, testNamespace)
				realm := "default-" + name
				reconcileSuite(r, key)
				issuer := issuerOf(name, realm)
				toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
					Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
						"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
					Drive: teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t",
						"issuer": issuer}),
					Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t",
						"issuer": issuer}),
				})
				s := reconcileSuite(r, key)
				Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), name)
				sec := secret(testNamespace, name+"-team-docs")
				change(sec, realm)
				Expect(k8sClient.Update(ctx, sec)).To(Succeed())
				s = reconcileSuite(r, key)
				Expect(ownedBy(fake, realm, "default/"+name)).To(BeEmpty(), name)
				Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}), name)
			}
		})

	It("S8 of the R11 re-check: a realm opened only to check its kept clients is never said to need a revocation by hand", func() {
		for _, change := range []string{"none", "not-ready", "keycloak-503"} {
			name := "lft-s8-" + change
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			issuer := issuerOf(name, realm)
			toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
				Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
					"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
				Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
				Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
			})
			s := reconcileSuite(r, key)
			Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), name)
			sp := platformOf(name)
			switch change {
			case "none":
				sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
					URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
				Expect(k8sClient.Update(ctx, sp)).To(Succeed())
				s.Status.ManagedIdentity.Endpoint = identity.KeycloakKey(sp)
				Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			case "not-ready":
				meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
					Status: metav1.ConditionFalse, Reason: "Test", Message: "set by the spec"})
				Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
			default:
				// The re-check itself fails: the realm is put back as recorded (S8 of the R11 re-check of 7df66767).
				fake.Fail = func(op string) error {
					if op == "read realm "+realm {
						return &keycloak.Error{Op: op, Status: 503, Message: "no answer"}
					}
					return nil
				}
			}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
			Expect(c).NotTo(BeNil(), name)
			Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonClientsKept), name)
			Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), "%s: left as recorded", name)
			Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeTrue(), "%s: left as recorded", name)
		}
	})

	It("a re-check that reached a verdict is never hidden: a refused delete of a client no longer reused, and a realm that turned "+
		"unreadable, stay visible (lsn-main's review of cf8e5251)", func() {
		for _, change := range []string{"refused", "cannot-verify", "secret-403"} {
			name := "lft-judged-" + change
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			issuer := issuerOf(name, realm)
			toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
				Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
					"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
				Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
				Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
			})
			s := reconcileSuite(r, key)
			Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), name)
			want := lasuitev1alpha1.ReasonCannotVerify
			switch change {
			case "refused":
				// The team moves to its own provider: the operator's client must go, and Keycloak refuses its delete.
				sec := secret(testNamespace, name+"-team-docs")
				sec.Data["issuer"] = []byte("https://idp.example.org/realms/" + realm)
				Expect(k8sClient.Update(ctx, sec)).To(Succeed())
				id := clientOf(fake, realm, "docs").ID
				fake.Fail = func(op string) error {
					if op == "delete client "+id+" in realm "+realm {
						return &keycloak.Error{Op: op, Status: 403, Message: "refused by the spec"}
					}
					return nil
				}
				want = lasuitev1alpha1.ReasonRevocationFailed
			case "cannot-verify":
				fake.Fail = func(op string) error {
					if op == "read realm "+realm {
						return &keycloak.Error{Op: op, Status: 403, Message: "refused by the spec"}
					}
					return nil
				}
			default:
				// The operator loses the right to read the client secrets of the realm (lsn-main's review of b850bea1).
				id := clientOf(fake, realm, "docs").ID
				fake.Fail = func(op string) error {
					if op == "read the secret of client "+id+" in realm "+realm {
						return &keycloak.Error{Op: op, Status: 403, Message: "refused by the spec"}
					}
					return nil
				}
			}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
			Expect(c).NotTo(BeNil(), name)
			Expect(c.Reason).To(Equal(want), name)
			Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(BeEmpty(), "%s: no longer shown as kept", name)
		}
	})

	It("T7 to T10 of the R11 verdict on 11fc4df1: the re-check of a kept client ends as Keycloak shows it, never kept for ever by "+
		"a delete that did not take, and is put back only when it reached no verdict", func() {
		type variant struct {
			name    string
			leaves  bool   // the team moves to its own provider: the client of the operator is judged to go
			reason  string // the IdentityLeftover reason, "" for none
			kept    []string
			revoked bool
		}
		variants := []variant{
			// T7 (J3): Keycloak answers 204 to the delete and still lists the client.
			{name: "still-listed", leaves: true, reason: lasuitev1alpha1.ReasonRevocationFailed},
			// T7 (J6): the delete does not answer.
			{name: "hung-delete", leaves: true, reason: lasuitev1alpha1.ReasonRevocationFailed},
			// T8 (J2): the list after the deletes fails.
			{name: "relist-503", leaves: true, reason: lasuitev1alpha1.ReasonRevocationFailed},
			// T9 (R4): the realm is gone from Keycloak: nothing is left to keep.
			{name: "realm-404", revoked: true},
			// T10 (J4r, K2): the secret of the client cannot be read, for a reason that is not a refusal: no verdict, put back.
			{name: "secret-503", reason: lasuitev1alpha1.ReasonClientsKept, kept: []string{"docs"}, revoked: true},
			{name: "secret-500", reason: lasuitev1alpha1.ReasonClientsKept, kept: []string{"docs"}, revoked: true},
		}
		for _, v := range variants {
			name := "lft-t7-" + v.name
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			issuer := issuerOf(name, realm)
			toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
				Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
					"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
				Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
				Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
			})
			s := reconcileSuite(r, key)
			Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), name)
			if v.leaves {
				sec := secret(testNamespace, name+"-team-docs")
				sec.Data["issuer"] = []byte("https://idp.example.org/realms/" + realm)
				Expect(k8sClient.Update(ctx, sec)).To(Succeed())
			}
			id := clientOf(fake, realm, "docs").ID
			deleteOp := "delete client " + id + " in realm " + realm
			secretOp := "read the secret of client " + id + " in realm " + realm
			switch v.name {
			case "still-listed":
				r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
					return lyingDeleteAdmin{Admin: fake}, nil
				}
				r.admins = adminCache{}
			case "hung-delete":
				fake.Fail = func(op string) error {
					if op == deleteOp {
						return &keycloak.Error{Op: op, Status: http.StatusGatewayTimeout}
					}
					return nil
				}
			case "relist-503":
				deleted := false
				fake.Fail = func(op string) error {
					switch {
					case op == deleteOp:
						deleted = true
					case deleted && op == "list the clients of realm "+realm:
						return &keycloak.Error{Op: op, Status: http.StatusServiceUnavailable, Message: "no answer"}
					}
					return nil
				}
			case "realm-404":
				fake.RemoveRealm(realm)
			case "secret-503", "secret-500":
				status := http.StatusServiceUnavailable
				if v.name == "secret-500" {
					status = http.StatusInternalServerError
				}
				fake.Fail = func(op string) error {
					if op == secretOp {
						return &keycloak.Error{Op: op, Status: status, Message: "set by the spec"}
					}
					return nil
				}
			}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
			if v.reason == "" {
				Expect(c).To(BeNil(), name)
			} else {
				Expect(c).NotTo(BeNil(), name)
				Expect(c.Reason).To(Equal(v.reason), name)
			}
			Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal(v.kept), "%s: kept", name)
			Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(Equal(v.revoked), "%s: revoked", name)
		}
	})

	It("T11 of the R11 verdict on 11fc4df1: a Keycloak that does not answer for an earlier realm leaves a later kept realm as "+
		"recorded", func() {
		name := "lft-t11"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		first := name + "-first"
		reconcileSuite(r, key)
		issuer := issuerOf(name, realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
				"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
			Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
			Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
		})
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms).To(HaveLen(1))
		Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}))
		// An earlier realm of the record whose clients are still to revoke, on a Keycloak that does not answer for it.
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm(first, identity.Owner(s)))).To(Succeed())
		s.Status.ManagedIdentity.Realms = append([]lasuitev1alpha1.RecordedRealm{{Name: first}}, s.Status.ManagedIdentity.Realms...)
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		fake.Fail, fake.Calls = func(op string) error {
			if op == "read realm "+first {
				return &keycloak.Error{Op: op, Status: http.StatusGatewayTimeout}
			}
			return nil
		}, nil
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(fake.Calls).NotTo(ContainElement("read realm "+realm), "the pass stops at the realm that does not answer")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationFailed)
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
		Expect(c.Message).NotTo(ContainSubstring(realm+","), "the kept realm is not one whose clients go")
		Expect(s.Status.ManagedIdentity.Realms[1].Name).To(Equal(realm))
		Expect(s.Status.ManagedIdentity.Realms[1].Kept).To(Equal([]string{"docs"}), "left as recorded")
		Expect(s.Status.ManagedIdentity.Realms[1].Revoked).To(BeTrue(), "left as recorded")
	})

	It("lsn-main's review of 11fc4df1: a client kept on a Keycloak that the platform no longer names is not said to be revoked "+
		"at deletion", func() {
		name := "lft-keptel"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		reconcileSuite(r, key)
		issuer := issuerOf(name, realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
				"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
			Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
			Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
		})
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}))
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsKept)
		Expect(c.Message).To(ContainSubstring("revoked when the Suite is deleted"))
		s.Status.ManagedIdentity.Endpoint = "https://former.example.org"
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		s = reconcileSuite(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsKept)
		Expect(c.Message).NotTo(ContainSubstring("revoked when the Suite is deleted"))
		Expect(c.Message).To(ContainSubstring("no longer names"))
		Expect(c.Message).To(ContainSubstring("RecordMismatch"))
	})

	It("the 404 rule: the first realm on a new Keycloak is made even when the list of the realms is refused (the client sees no "+
		"realm yet)", func() {
		for _, variant := range []string{"probe-403", "unconfirmed", "login-404"} {
			name := "lft-first-" + variant
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			first := true
			fake.Fail = func(op string) error {
				if op != "read realm "+realm || !first {
					return nil
				}
				first = false
				switch variant {
				case "probe-403":
					return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
				case "unconfirmed":
					return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true}
				}
				return &keycloak.Error{Op: "log in to the master realm", Status: http.StatusNotFound, Login: true}
			}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			if variant == "login-404" {
				Expect(fake.HasRealm(realm)).To(BeFalse(), "%s: a login error makes nothing", name)
				c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
				Expect(c).NotTo(BeNil(), name)
				Expect(c.Reason).NotTo(Equal(lasuitev1alpha1.ReasonRealmConflict), name)
				continue
			}
			if variant == "unconfirmed" {
				// The list of the realms shows it: it is there, and nothing is made or recorded on that 404 (F2 of lsn-security's
				// review of d8d13f21). The next pass, which gets Keycloak's own 404, makes it.
				Expect(fake.HasRealm(realm)).To(BeFalse(), "%s: nothing is made on a listed 404", name)
				Expect(s.Status.ManagedIdentity == nil || len(s.Status.ManagedIdentity.Realms) == 0).To(BeTrue(),
					"%s: nor recorded", name)
				c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
				Expect(c).NotTo(BeNil(), name)
				Expect(c.Message).To(ContainSubstring("although Keycloak lists it"), name)
				s = reconcileSuite(r, key)
			}
			Expect(fake.HasRealm(realm)).To(BeTrue(), "%s: the realm is made", name)
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(c == nil || c.Reason != lasuitev1alpha1.ReasonRealmConflict).To(BeTrue(), name)
		}
	})

	It("lsn-main's review of 319b59d1: a 404 whose list is refused, then a 409, records a realm of another Suite, which stays "+
		"untouched, gives no entry, and the next pass reports RealmConflict", func() {
		name := "lft-proxy409"
		key, fake, r := setup(name, testNamespace, func(s *lasuitev1alpha1.Suite) {
			s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
		})
		realm := "default-" + name
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, "other-ns/other"))).To(Succeed())
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: "other-ns/other"}})
		Expect(err).NotTo(HaveOccurred())
		first := true
		fake.Fail = func(op string) error {
			if op == "read realm "+realm && first {
				first = false
				return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
			}
			return nil
		}
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(s.Status.ManagedIdentity.Realms).To(ContainElement(lasuitev1alpha1.RecordedRealm{Name: realm, FromSpec: true}),
			"S3 recorded it, and the 409 of a realm of another owner made it a look")
		s = reconcileSuite(r, key)
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonRealmConflict), "the next pass reads the owner")
		Expect(k8sClient.Delete(ctx, s)).To(Succeed())
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &lasuitev1alpha1.Suite{}))).To(BeTrue(), "released")
		Expect(fake.HasRealm(realm)).To(BeTrue(), "never the realm of another Suite")
		Expect(ownedBy(fake, realm, "other-ns/other")).To(ConsistOf("docs"), "nor its clients")
		Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty(), "and no entry")
	})

	It("lsn-security's review of 72625407: a 404 that the operator cannot confirm (it sees no realm) is no verdict on the left path "+
		"and for the identity sync client: nothing for good, no Warning", func() {
		name := "lft-unseen"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		reconcileSuite(r, key)
		toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
		// The first pass found no identity sync client: the flag is set. It is opened again, as a new client of it would.
		fresh := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, fresh)).To(Succeed())
		fresh.Status.ManagedIdentity.IdentitySyncRevoked = false
		Expect(k8sClient.Status().Update(ctx, fresh)).To(Succeed())
		recorder := events.NewFakeRecorder(20)
		r.Recorder = recorder
		fake.Fail = func(op string) error {
			if op == "read realm "+realm || op == "list the clients of realm "+realm {
				return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
			}
			return nil
		}
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse())
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeFalse())
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationPending)
		Expect(c.Message).To(ContainSubstring("cannot confirm it"))
		Expect(c.Message).NotTo(ContainSubstring("right"))
		fake.Fail = nil
		Expect(ownedBy(fake, realm, "default/"+name)).To(ConsistOf("docs", "drive", "messages"))
		Expect(recorder.Events).NotTo(Receive(ContainSubstring("IdentitySyncRevokeFailed")))
	})

	It("MUST-2 of lsn-security's review of 72625407: the identity sync client is revoked for good only once a new list no longer "+
		"shows it", func() {
		name := "lft-must2"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue(), "the first pass found no identity sync client")
		// A client of it shows up again, as an operator before v0.12 made it, and the flag is opened again.
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
		Expect(err).NotTo(HaveOccurred())
		s.Status.ManagedIdentity.IdentitySyncRevoked = false
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		// Something in front of Keycloak answers the delete with success, and the client stays.
		recorder := events.NewFakeRecorder(50)
		r.Recorder = recorder
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return lyingDeleteAdmin{Admin: fake}, nil
		}
		r.admins = adminCache{}
		s = reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeFalse())
		Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).NotTo(BeNil())
		var got []string
		for len(recorder.Events) > 0 {
			got = append(got, <-recorder.Events)
		}
		Expect(got).To(ContainElement(ContainSubstring("IdentitySyncRevokeFailed")))
		// The control: the same pass with a Keycloak that deletes it sets the flag, so the pass above did reach the revocation.
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return fake, nil }
		r.admins = adminCache{}
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).To(BeNil())
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())
	})

	for _, variant := range []string{"500", "unconfirmed"} {
		It("T5 of lsn-security's R11 verdict on d8d13f21: the identity sync client stays pending when the check after its delete "+
			"fails ("+variant+")", func() {
			name := "lft-t5-" + variant
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			s := reconcileSuite(r, key)
			_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			s.Status.ManagedIdentity.IdentitySyncRevoked = false
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			failure := &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusInternalServerError}
			if variant == "unconfirmed" {
				failure = &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusNotFound, Unconfirmed: true}
			}
			admin := &failListAfterDelete{Admin: fake, err: failure}
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return admin, nil }
			r.admins = adminCache{}
			s = reconcileSuite(r, key)
			Expect(admin.failed).To(BeTrue(), "the check after the delete ran")
			Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeFalse())
		})
	}

	It("M2 of lsn-main's review of a979a23f: a Suite never uses the master realm of Keycloak", func() {
		key, fake, r := setup("lft-master", testNamespace, func(s *lasuitev1alpha1.Suite) { s.Spec.Identity.Realm = "master" })
		fake.Calls = nil
		s := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)
		Expect(c.Message).To(ContainSubstring("the one of Keycloak itself"))
		Expect(fake.Calls).NotTo(ContainElement(ContainSubstring("realm master")), "nothing asked about master")
	})

	It("S8 of lsn-main's review of a979a23f: a realm that the record follows and that is tagged with another owner cannot be "+
		"verified, never done", func() {
		name := "lft-s8"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		reconcileSuite(r, key)
		fake.SetRealmSettings(realm, func(x *keycloak.Realm) { x.Attributes[keycloak.ManagedAttribute] = "other-ns/other" })
		toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse())
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonCannotVerify)
	})

	It("the reviews of 2cfb85af: the identity sync client stays pending when the list of all the clients is hidden (NoView)", func() {
		name := "lft-sync-hidden"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		s := reconcileSuite(r, key)
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
		Expect(err).NotTo(HaveOccurred())
		s.Status.ManagedIdentity.IdentitySyncRevoked = false
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		fake.Hidden = map[string]bool{realm: true}
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeFalse())
		fake.Hidden = nil
		Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).NotTo(BeNil())
	})

	It("S4 of lsn-security's review of 2cfb85af: a create whose read again fails writes nothing in the realm", func() {
		for _, variant := range []string{"503", "unconfirmed", "no answer"} {
			name := "lft-reread-" + strings.ReplaceAll(variant, " ", "-")
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reads := 0
			fake.Fail = func(op string) error {
				if op != "read realm "+realm {
					return nil
				}
				switch reads++; reads {
				case 1:
					return &keycloak.Error{Op: op, Status: http.StatusNotFound}
				case 2:
					switch variant {
					case "503":
						return &keycloak.Error{Op: op, Status: http.StatusServiceUnavailable}
					case "unconfirmed":
						return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeStatus: 500}
					}
					return errors.New("dial tcp: i/o timeout")
				}
				return nil
			}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(c).NotTo(BeNil(), name)
			Expect(c.Message).To(ContainSubstring("again after its create"), name)
			Expect(ownedBy(fake, realm, identity.Owner(s))).To(BeEmpty(), "%s: nothing written in the realm", name)
		}
	})

	It("S1 of the reviews of 2cfb85af: a 404 whose list answered another status holds, and names that status", func() {
		name := "lft-probe-status"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		fake.Fail = func(op string) error {
			if op == "read realm "+realm {
				return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeStatus: http.StatusInternalServerError}
			}
			return nil
		}
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(fake.HasRealm(realm)).To(BeFalse(), "nothing made")
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Message).To(ContainSubstring("the list of the realms answered 500"))
		Expect(c.Message).NotTo(ContainSubstring("although Keycloak lists it"))
	})

	It("S2 of the reviews of f684f820: the identity sync client is judged on the list of all the clients, never on an empty "+
		"list of its clientId", func() {
		name := "lft-s2"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		s := reconcileSuite(r, key)
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
		Expect(err).NotTo(HaveOccurred())
		s.Status.ManagedIdentity.IdentitySyncRevoked = false
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		// Something answers an empty list to the clientId of the sync client, and lies to its delete: it stays, the flag stays off.
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return emptySyncFind{Admin: lyingDeleteAdmin{Admin: fake}}, nil
		}
		r.admins = adminCache{}
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).NotTo(BeNil())
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeFalse())
		By("the control: the delete takes, the list no longer shows it, and the flag is set")
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return emptySyncFind{Admin: fake}, nil
		}
		r.admins = adminCache{}
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).To(BeNil())
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())
	})

	It("n6 of lsn-main's review of f684f820: a realm that answers its create and then shows another owner gets nothing written", func() {
		name := "lft-n6"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, "other-ns/other"))).To(Succeed())
		first := true
		fake.Fail = func(op string) error {
			if op == "read realm "+realm && first {
				first = false
				return &keycloak.Error{Op: op, Status: http.StatusNotFound}
			}
			return nil
		}
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return lyingCreateAdmin{Admin: fake}, nil
		}
		r.admins = adminCache{}
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)
		Expect(c.Message).To(ContainSubstring("does not show this Suite as its owner"))
		Expect(ownedBy(fake, realm, identity.Owner(s))).To(BeEmpty(), "no client of this Suite in a realm of another")
	})

	It("T6 of lsn-security's R11 verdict on d8d13f21: a realm made again on a changed Keycloak, after a confirmed 404, is "+
		"RecordMismatch for the former one, never EndpointChanged", func() {
		name := "lft-t6"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		s := reconcileSuite(r, key)
		s.Status.ManagedIdentity.Endpoint = "https://former.example.org"
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		fake.RemoveRealm(realm)
		reconcileSuite(r, key)
		Expect(fake.HasRealm(realm)).To(BeTrue(), "made again")
		Expect(platformOf(name).Status.IdentityResiduals).To(ContainElement(SatisfyAll(
			HaveField("Realm", realm), HaveField("Reason", residualRecordMismatch))))
		Expect(platformOf(name).Status.IdentityResiduals).NotTo(ContainElement(HaveField("Reason", residualEndpointChanged)))
	})

	It("S-a of lsn-security's review of 72625407: a 404 on the secret of a kept client is no verdict: the client stays kept", func() {
		name := "lft-sa"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		reconcileSuite(r, key)
		issuer := issuerOf(name, realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
				"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
			Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
			Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
		})
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}))
		id := clientOf(fake, realm, "docs").ID
		fake.Fail = func(op string) error {
			if op == "read the secret of client "+id+" in realm "+realm {
				return &keycloak.Error{Op: op, Status: http.StatusNotFound, Message: "set by the spec"}
			}
			return nil
		}
		s = reconcileSuite(r, key)
		Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "never revoked on that 404")
		Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), "put back as recorded")
	})

	It("S-b of lsn-security's review of 72625407: the Secret of an unwanted client goes only once a new list no longer shows it",
		func() {
			name := "lft-sb"
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			Expect(secret(testNamespace, name+"-drive-oidc")).NotTo(BeNil())
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return lyingDeleteAdmin{Admin: fake}, nil
			}
			r.admins = adminCache{}
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Apps.Drive.Enabled = false
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(clientOf(fake, realm, "drive")).NotTo(BeNil(), "the delete did not take")
			Expect(secret(testNamespace, name+"-drive-oidc")).NotTo(BeNil(), "so its Secret stays (M8)")
		})

	It("S-f of lsn-security's review of 72625407: a full record makes no realm", func() {
		name := "lft-sf"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		s := withFinalizer(key)
		rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: platformOf(name).UID, Endpoint: identity.KeycloakKey(platformOf(name))}
		for i := range maxRecordedRealms {
			rec.Realms = append(rec.Realms, lasuitev1alpha1.RecordedRealm{Name: fmt.Sprintf("former-%d", i)})
		}
		s.Status.ManagedIdentity = rec
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(fake.HasRealm(realm)).To(BeFalse(), "no record, no realm")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Message).To(ContainSubstring("the record of the realms of this Suite is full"))
	})

	It("S-j of the reviews of 72625407: once the record is written, no status write of the pass takes it back from a stale cache",
		func() {
			name := "lft-sj"
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			var sent []bool
			r.APIReader = k8sClient
			r.Client = failingClient(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey, obj client.Object,
					opts ...client.GetOption) error {
					if err := c.Get(ctx, k, obj, opts...); err != nil {
						return err
					}
					if x, ok := obj.(*lasuitev1alpha1.Suite); ok && k == key {
						x.Status.ManagedIdentity = nil // a cache that has not seen the write of the record yet
					}
					return nil
				},
				SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
					opts ...client.SubResourceUpdateOption) error {
					if x, ok := obj.(*lasuitev1alpha1.Suite); ok && x.Name == name && fake.HasRealm(realm) {
						sent = append(sent, x.Status.ManagedIdentity != nil)
					}
					return c.SubResource(sub).Update(ctx, obj, opts...)
				},
			})
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(fake.HasRealm(realm)).To(BeTrue())
			Expect(sent).NotTo(ContainElement(false), "every write after the record carries it")
			// persistStatus, which the apps step calls mid-pass, reads the Suite from that cache too.
			live := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, live)).To(Succeed())
			Expect(live.Status.ManagedIdentity).NotTo(BeNil())
			live.Status.Version = "2027.1.0-sj"
			Expect(r.persistStatus(ctx, live)).To(Succeed())
			Expect(k8sClient.Get(ctx, key, live)).To(Succeed())
			Expect(live.Status.ManagedIdentity).NotTo(BeNil(), "persistStatus keeps the record of the pass")
		})

	It("R6 of the R11 verdict on 11fc4df1: a Suite that manages another realm never puts a reopened realm back: a Keycloak that "+
		"fails there shows RevocationFailed, not ClientsKept", func() {
		name := "lft-r6"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		reconcileSuite(r, key)
		issuer := issuerOf(name, realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
				"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
			Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
			Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
		})
		s := reconcileSuite(r, key)
		Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}))
		// Back to a realm that the operator manages, under another name: the kept client of the former realm must go.
		s.Spec.Identity.External, s.Spec.Identity.Clients, s.Spec.Identity.Realm = nil, nil, name+"-new"
		s.Spec.Identity.Mode = lasuitev1alpha1.IdentityPrivate
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		fake.Fail = func(op string) error {
			if op == "read realm "+realm {
				return &keycloak.Error{Op: op, Status: http.StatusServiceUnavailable, Message: "no answer"}
			}
			return nil
		}
		for range 3 {
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(fake.HasRealm(name + "-new")).To(BeTrue())
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRevocationFailed)
		i := slices.IndexFunc(s.Status.ManagedIdentity.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == realm })
		Expect(i).To(BeNumerically(">=", 0))
		Expect(s.Status.ManagedIdentity.Realms[i].Kept).To(BeEmpty())
		Expect(s.Status.ManagedIdentity.Realms[i].Revoked).To(BeFalse())
	})

	It("the 404 rule of lsn-main's review of 11fc4df1: a login error or an unconfirmed 404 never ends a revocation", func() {
		for variant := range notGone("") {
			name := "lft-404-" + variant
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			reconcileSuite(r, key)
			toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
			errs := notGone("read realm " + realm)
			fake.Fail = func(op string) error {
				if op == "read realm "+realm {
					return errs[variant]
				}
				return nil
			}
			s := reconcileSuite(r, key)
			Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse(), name)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonRevocationFailed)
			Expect(ownedBy(fake, realm, "default/"+name)).To(ConsistOf("docs", "drive", "messages"), name)
			Expect(secret(testNamespace, name+"-docs-oidc")).NotTo(BeNil(), "%s: the Secrets stay", name)
		}
	})

	It("the 404 rule of lsn-main's review of 11fc4df1: a login error or an unconfirmed 404 never ends the revocation of the "+
		"identity sync client", func() {
		for variant := range notGone("") {
			for _, step := range []string{"find", "delete"} {
				name := "lft-404s-" + step + "-" + variant
				key, fake, r := setup(name, testNamespace)
				realm := "default-" + name
				s := withFinalizer(key)
				Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(s)))).To(Succeed())
				id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID, Enabled: true,
					Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
				Expect(err).NotTo(HaveOccurred())
				op := "list the clients of realm " + realm // the sync client is judged on the list of all the clients (S2)
				if step == "delete" {
					op = "delete client " + id + " in realm " + realm
				}
				errs := notGone(op)
				fake.Fail = func(got string) error {
					if got == op {
						return errs[variant]
					}
					return nil
				}
				_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
				// The managed pass of the same reconcile prunes the client in the realm that the Suite manages; what must hold is
				// that the revocation is not recorded as done for good.
				Expect(s.Status.ManagedIdentity == nil || !s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue(), name)
			}
		}
	})

	It("S1 of lsn-main's review of 11fc4df1: the full Reconcile asks again as soon as the left path does, whatever the "+
		"infrastructure step returns", func() {
		name := "lft-s1"
		key, fake, r := setup(name, testNamespace)
		realm := "default-" + name
		reconcileSuite(r, key)
		issuer := issuerOf(name, realm)
		toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
			Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
				"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
			Drive:    teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t", "issuer": issuer}),
			Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t", "issuer": issuer}),
		})
		reconcileSuite(r, key)
		res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(res.RequeueAfter).To(BeNumerically(">", 0))
		Expect(res.RequeueAfter).To(BeNumerically("<=", identityRecheck), "M5b: a kept client is checked again on a schedule")
	})

	It("S3 of lsn-main's review of 11fc4df1: a realm is recorded before it is made, and not made when that write fails", func() {
		for _, step := range []string{"last-write-conflicts", "record-write-fails"} {
			name := "lft-s3-" + step
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			writes := 0
			refuse := func(obj client.Object) error {
				if x, ok := obj.(*lasuitev1alpha1.Suite); ok && x.Name == name {
					writes++
					if step == "record-write-fails" && !fake.HasRealm(realm) ||
						step == "last-write-conflicts" && fake.HasRealm(realm) {
						return apierrors.NewConflict(lasuitev1alpha1.GroupVersion.WithResource("suites").GroupResource(), name,
							errors.New("set by the spec"))
					}
				}
				return nil
			}
			r.Client = failingClient(interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
					opts ...client.SubResourceUpdateOption) error {
					if err := refuse(obj); err != nil {
						return err
					}
					return c.SubResource(sub).Update(ctx, obj, opts...)
				},
				SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
					opts ...client.SubResourcePatchOption) error {
					if err := refuse(obj); err != nil {
						return err
					}
					return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
				},
			})
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(writes).To(BeNumerically(">", 0), name)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			if step == "record-write-fails" {
				Expect(fake.HasRealm(realm)).To(BeFalse(), "%s: no record, no realm", name)
				continue
			}
			Expect(fake.HasRealm(realm)).To(BeTrue(), name)
			Expect(s.Status.ManagedIdentity).NotTo(BeNil(), "%s: the record is on the API server", name)
			Expect(s.Status.ManagedIdentity.Realms).To(ContainElement(lasuitev1alpha1.RecordedRealm{Name: realm}), name)
		}
	})

	It("M8 of the R11: a Secret delete that failed when the revocation was done is tried again", func() {
		key, fake, r := setup("lft-m8retry", testNamespace)
		realm := "default-lft-m8retry"
		reconcileSuite(r, key)
		toTeam(key, "https://idp.example.org/realms/team", teamClients("lft-m8retry"))
		r.Client = failingClient(interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object,
			opts ...client.DeleteOption) error {
			if _, ok := obj.(*corev1.Secret); ok && obj.GetName() == "lft-m8retry-docs-oidc" {
				return apierrors.NewServiceUnavailable("the API server is busy")
			}
			return c.Delete(ctx, obj, opts...)
		}})
		s := reconcileSuite(r, key)
		Expect(ownedBy(fake, realm, "default/lft-m8retry")).To(BeEmpty())
		Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeTrue())
		Expect(secret(testNamespace, "lft-m8retry-docs-oidc")).NotTo(BeNil())
		r.Client = k8sClient
		fake.Calls = nil
		reconcileSuite(r, key)
		Expect(secret(testNamespace, "lft-m8retry-docs-oidc")).To(BeNil(), "tried again, with no Admin call")
		Expect(fake.Calls).To(BeEmpty())
	})

	It("the keep and gate rules on the slot of Grist: a Secret without issuer keeps nothing, a Grist on a leftover holds its client",
		func() {
			gristOn := func(s *lasuitev1alpha1.Suite) {
				s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
			}
			for _, how := range []string{"kept", "no-issuer", "gate"} {
				name := "lft-grist-" + how
				key, fake, r := setup(name, testNamespace, gristOn)
				r.EnableGrist = true
				realm := name + "-realm"
				s := recordOnly(key, fake, name, realm)
				Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
				s.Spec.Identity.Realm = realm
				Expect(k8sClient.Update(ctx, s)).To(Succeed())
				id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "grist",
					Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
				Expect(err).NotTo(HaveOccurred())
				gristSecret, _ := fake.ClientSecret(ctx, realm, id)
				issuer := issuerOf(name, realm)
				switch how {
				case "kept", "no-issuer":
					data := map[string]string{"clientId": "grist", "clientSecret": gristSecret}
					if how == "kept" {
						data["issuer"] = issuer
					}
					teamSecret(name+"-grist-oidc", data)
				case "gate":
					// The Secret that the operator made, and a Grist that still runs on it.
					sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name + "-grist-oidc",
						Labels: map[string]string{infra.LabelSuite: name}}, StringData: map[string]string{"clientId": "grist",
						"clientSecret": gristSecret, "issuer": issuer}}
					Expect(controllerutil.SetControllerReference(s, sec, k8sClient.Scheme())).To(Succeed())
					Expect(k8sClient.Create(ctx, sec)).To(Succeed())
					DeferCleanup(func() { _ = k8sClient.Delete(ctx, sec) })
					g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: testNamespace}}
					g.Spec.Version = testVersion
					g.Spec.Connections.OIDC = &corev1.LocalObjectReference{Name: name + "-grist-oidc"}
					Expect(controllerutil.SetControllerReference(s, g, k8sClient.Scheme())).To(Succeed())
					Expect(k8sClient.Create(ctx, g)).To(Succeed())
					DeferCleanup(func() { _ = k8sClient.Delete(ctx, g) })
					Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
					s.Status.CreatedApps = map[string]types.UID{"grist": g.UID}
					Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
					meta.SetStatusCondition(&g.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionAvailable,
						Status: metav1.ConditionTrue, ObservedGeneration: g.Generation, Reason: "Test", Message: "kept from before"})
					g.Status.ObservedGeneration = g.Generation
					g.Status.OIDCSecretVersion = sec.ResourceVersion
					Expect(k8sClient.Status().Update(ctx, g)).To(Succeed())
				}
				toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
				_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				stays := how != "no-issuer"
				Expect(clientOf(fake, realm, "grist") != nil).To(Equal(stays), how)
			}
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
			Docs: teamSecret("lft-keep-team-docs", map[string]string{"clientId": "docs", "clientSecret": secretOf("docs"),
				"issuer": issuer}),
			// The client of Drive with another secret: revoked.
			Drive: teamSecret("lft-keep-team-drive", map[string]string{"clientId": "drive", "clientSecret": "not-the-secret",
				"issuer": issuer}),
			// The identity sync client and its secret in the slot of Messages: never kept.
			Messages: teamSecret("lft-keep-team-messages", map[string]string{"clientId": identity.IdentitySyncClientID,
				"clientSecret": secretOf(identity.IdentitySyncClientID), "issuer": issuer}),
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
		drive, messages := secret(testNamespace, "lft-rename-drive-oidc").UID, secret(testNamespace, "lft-rename-messages-oidc").UID
		reconcileSuite(r, key)
		Expect(secret(testNamespace, "lft-rename-drive-oidc").UID).To(Equal(drive),
			"a Suite that manages another realm deletes no Secret of the clients that it revokes, on the waiting path too")
		Expect(secret(testNamespace, "lft-rename-messages-oidc").UID).To(Equal(messages))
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
			// What an operator before v0.12 left: the realm, the client of the Suite, one of v0.5, and one of another Suite. The realm
			// carries the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			made := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, made)).To(Succeed())
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, made))).To(Succeed())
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
				Revoked: true, Verified: true}}), "Keycloak showed the realm tagged with the Suite: the record follows it")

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
		sync := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "lft-none-messages-identity-sync",
			Labels: map[string]string{infra.LabelSuite: "lft-none"}}, StringData: map[string]string{"clientSecret": "sa"}}
		owner := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, owner)).To(Succeed())
		Expect(controllerutil.SetControllerReference(owner, sync, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, sync)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sync) })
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
		Expect(secret(testNamespace, "lft-none-messages-identity-sync")).To(BeNil(), "the copy of the identity sync secret too")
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

		It("S4 and MUST-3 of the reviews of 11fc4df1 and 72625407: every write that holds the Suite asks the API server for strict "+
			"field validation, so CRDs older than the operator refuse it rather than prune it", func() {
			name := "del-s4"
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			var writes []string
			strict := func(kind string, validation string) {
				writes = append(writes, kind+"="+validation)
			}
			r.Client = failingClient(interceptor.Funcs{
				SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch,
					opts ...client.SubResourcePatchOption) error {
					o := &client.SubResourcePatchOptions{}
					o.ApplyOptions(opts)
					switch obj.(type) {
					case *lasuitev1alpha1.Suite:
						strict("suite-patch", o.FieldValidation)
					case *lasuitev1alpha1.SuitePlatform:
						strict("platform-patch", o.FieldValidation)
					}
					return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
				},
				SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
					opts ...client.SubResourceUpdateOption) error {
					o := &client.SubResourceUpdateOptions{}
					o.ApplyOptions(opts)
					if _, ok := obj.(*lasuitev1alpha1.Suite); ok {
						strict("suite-update", o.FieldValidation)
					}
					return c.SubResource(sub).Update(ctx, obj, opts...)
				},
			})
			reconcileSuite(r, key)
			Expect(fake.HasRealm(realm)).To(BeTrue())
			failOn(fake, "delete client "+clientOf(fake, realm, "docs").ID+" in realm "+realm, http.StatusForbidden)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(writes).To(ContainElements("suite-patch=Strict", "suite-update=Strict", "platform-patch=Strict"))
			for _, w := range writes {
				Expect(w).To(HaveSuffix("=Strict"), "every status write of the Suite and of the platform")
			}
		})

		It("F1 of lsn-security's review of d8d13f21: a realm delete answered with success while the realm stays holds the Suite",
			func() {
				key, fake, r := setup("del-f1", testNamespace, func(s *lasuitev1alpha1.Suite) {
					s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				})
				realm := "default-del-f1"
				reconcileSuite(r, key)
				r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
					return lyingRealmDeleteAdmin{Admin: fake}, nil
				}
				r.admins = adminCache{}
				Expect(deleteSuite(r, key)).NotTo(Succeed())
				Expect(gone(key)).To(BeFalse(), "never released on that answer")
				Expect(fake.HasRealm(realm)).To(BeTrue())
				Expect(platformOf("del-f1").Status.IdentityResiduals).To(BeEmpty())
				By("the control: a Keycloak that deletes it releases the Suite")
				r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return fake, nil }
				r.admins = adminCache{}
				Expect(deleteSuite(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue())
				Expect(fake.HasRealm(realm)).To(BeFalse())
			})

		It("T2 of lsn-security's R11 verdict on d8d13f21: a realm delete that answers 404 while the list of the realms is "+
			"refused is a refusal with an entry, never done", func() {
			key, fake, r := setup("del-t2", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-t2"
			reconcileSuite(r, key)
			recorder := events.NewFakeRecorder(50)
			r.Recorder = recorder
			fake.Fail = func(op string) error {
				if op == "delete realm "+realm {
					return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
				}
				return nil
			}
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue(), "released, with an entry")
			Expect(platformOf("del-t2").Status.IdentityResiduals).To(ContainElement(SatisfyAll(
				HaveField("Realm", realm), HaveField("Reason", residualForbidden))))
			var got []string
			for len(recorder.Events) > 0 {
				got = append(got, <-recorder.Events)
			}
			Expect(got).To(ContainElement(ContainSubstring("IdentityRealmNotConfirmed")))
		})

		It("F1 of lsn-security's review of d8d13f21: a realm read again after its delete whose 404 has its list refused is a "+
			"refusal with an entry, never done", func() {
			key, fake, r := setup("del-f1b", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-f1b"
			reconcileSuite(r, key)
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return lyingRealmDeleteAdmin{Admin: fake}, nil
			}
			r.admins = adminCache{}
			reads := 0
			fake.Fail = func(op string) error {
				if op != "read realm "+realm {
					return nil
				}
				if reads++; reads < 2 {
					return nil
				}
				return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
			}
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(reads).To(BeNumerically(">=", 2), "read again after the delete")
			Expect(gone(key)).To(BeTrue(), "released, with an entry")
			Expect(platformOf("del-f1b").Status.IdentityResiduals).To(ContainElement(SatisfyAll(
				HaveField("Realm", realm), HaveField("Reason", residualForbidden))))
		})

		for _, variant := range []string{"confirmed 404 on the delete", "listed 404", "unanswered 404", "503", "500"} {
			It("S4 of lsn-main's review of f684f820: a realm delete whose effect is not shown ("+variant+") holds the Suite, "+
				"with no entry", func() {
				name := "del-s4-" + strings.ReplaceAll(strings.ReplaceAll(variant, " ", "-"), "404-on-the-delete", "del")
				key, fake, r := setup(name, testNamespace, func(s *lasuitev1alpha1.Suite) {
					s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				})
				realm := "default-" + name
				reconcileSuite(r, key)
				if variant == "confirmed 404 on the delete" {
					failOn(fake, "delete realm "+realm, http.StatusNotFound)
				} else {
					r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
						return lyingRealmDeleteAdmin{Admin: fake}, nil
					}
					r.admins = adminCache{}
					reads := 0
					fake.Fail = func(op string) error {
						if op != "read realm "+realm {
							return nil
						}
						if reads++; reads < 2 {
							return nil
						}
						switch variant {
						case "listed 404":
							return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true}
						case "unanswered 404":
							return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeUnanswered: true}
						case "503":
							return &keycloak.Error{Op: op, Status: http.StatusServiceUnavailable}
						}
						return &keycloak.Error{Op: op, Status: http.StatusInternalServerError}
					}
				}
				Expect(deleteSuite(r, key)).NotTo(Succeed())
				Expect(gone(key)).To(BeFalse(), "never released on that answer")
				Expect(fake.HasRealm(realm)).To(BeTrue())
				Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty())
			})
		}

		It("F5 and S3 of the reviews of f684f820: an empty list of all the clients at deletion is a refusal: an entry, and the "+
			"Suite is released", func() {
			key, fake, r := setup("del-f5", testNamespace)
			realm := "default-del-f5"
			reconcileSuite(r, key)
			fake.Hidden = map[string]bool{realm: true}
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(platformOf("del-f5").Status.IdentityResiduals).To(ContainElement(SatisfyAll(
				HaveField("Realm", realm), HaveField("Reason", residualForbidden))))
		})

		It("n5 of the reviews of 2cfb85af: a read refused (403) after a realm delete holds the Suite for one pass, then gives an "+
			"entry", func() {
			key, fake, r := setup("del-n5", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-n5"
			reconcileSuite(r, key)
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return lyingRealmDeleteAdmin{Admin: fake}, nil
			}
			r.admins = adminCache{}
			reads := 0
			fake.Fail = func(op string) error {
				if op != "read realm "+realm {
					return nil
				}
				if reads++; reads < 2 {
					return nil
				}
				return &keycloak.Error{Op: op, Status: http.StatusForbidden}
			}
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(gone(key)).To(BeFalse(), "held one pass")
			Expect(platformOf("del-n5").Status.IdentityResiduals).To(BeEmpty())
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue(), "then released")
			Expect(platformOf("del-n5").Status.IdentityResiduals).To(ContainElement(SatisfyAll(
				HaveField("Realm", realm), HaveField("Reason", residualForbidden))))
		})

		It("S4 of lsn-security's review of 2cfb85af: a record emptied between the live read of the deletion and its write is "+
			"never written back", func() {
			key, fake, r := setup("del-s4e", testNamespace)
			realm := "default-del-s4e"
			s := reconcileSuite(r, key)
			s.Status.ManagedIdentity.Realms = []lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true}}
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			emptied := false
			fake.Fail = func(op string) error {
				if op == "read realm "+realm && !emptied {
					emptied = true
					fresh := &lasuitev1alpha1.Suite{}
					Expect(k8sClient.Get(ctx, key, fresh)).To(Succeed())
					fresh.Status.ManagedIdentity.Realms = nil
					Expect(k8sClient.Status().Update(ctx, fresh)).To(Succeed())
				}
				return nil
			}
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(emptied).To(BeTrue())
			got := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
			Expect(got.Status.ManagedIdentity == nil || len(got.Status.ManagedIdentity.Realms) == 0).To(BeTrue(),
				"the record that the admin emptied is not written back")
		})

		It("S8 of lsn-main's review of a979a23f: at deletion, a recorded realm tagged with another owner gives an entry, and "+
			"nothing is deleted", func() {
			key, fake, r := setup("del-s8", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-s8"
			reconcileSuite(r, key)
			fake.SetRealmSettings(realm, func(x *keycloak.Realm) { x.Attributes[keycloak.ManagedAttribute] = "other-ns/other" })
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue(), "never deleted")
			Expect(platformOf("del-s8").Status.IdentityResiduals).To(ContainElement(SatisfyAll(
				HaveField("Realm", realm), HaveField("Reason", residualCannotVerify))))
		})

		It("T5 of lsn-main's review of 374d9fdb: with Retain, a recorded realm tagged with another owner gives an entry too, and "+
			"its clients are left alone", func() {
			key, fake, r := setup("del-s8r", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyRetain
			})
			realm := "default-del-s8r"
			reconcileSuite(r, key)
			fake.SetRealmSettings(realm, func(x *keycloak.Realm) { x.Attributes[keycloak.ManagedAttribute] = "other-ns/other" })
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue(), "never deleted")
			Expect(ownedBy(fake, realm, key.Namespace+"/"+key.Name)).NotTo(BeEmpty(), "its clients are not revoked")
			Expect(platformOf("del-s8r").Status.IdentityResiduals).To(ContainElement(SatisfyAll(
				HaveField("Realm", realm), HaveField("Reason", residualCannotVerify))))
		})

		It("T3 of lsn-security's R11 verdict on d8d13f21: a realm that only the spec names, whose 404 has its list refused, is "+
			"not checked: no entry, and the Suite is released", func() {
			key, fake, r := setup("del-t3", testNamespace)
			realm := "default-del-t3"
			withFinalizer(key)
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, key.Namespace+"/"+key.Name))).To(Succeed())
			recorder := events.NewFakeRecorder(50)
			r.Recorder = recorder
			fake.Fail = func(op string) error {
				if op == "read realm "+realm {
					return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
				}
				return nil
			}
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(platformOf("del-t3").Status.IdentityResiduals).To(BeEmpty())
			var got []string
			for len(recorder.Events) > 0 {
				got = append(got, <-recorder.Events)
			}
			Expect(got).To(ContainElement(ContainSubstring("IdentityNotChecked")))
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
				recorder := events.NewFakeRecorder(20)
				r.Recorder = recorder
				Expect(deleteSuite(r, key)).To(Succeed())
				if policy == lasuitev1alpha1.DeletionPolicyDelete {
					Expect(recorder.Events).To(Receive(ContainSubstring("RealmKeptNoRecord")), "the realm of the Suite is said to stay")
				}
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

			By("S5 of lsn-main's review of 11fc4df1: the platform says so too, and keeps the count until the cluster admin clears it")
			Expect(recorder.Events).To(Receive(And(ContainSubstring("IdentityResidualsFull"),
				ContainSubstring("status.identityResidualsDropped counts them"))), "the event on the platform")
			Expect(platformOf("del-full").Status.IdentityResidualsDropped).To(Equal(int64(1)))
			platformPass := func() *lasuitev1alpha1.SuitePlatform {
				GinkgoHelper()
				_, err := (&SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
					Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders}).
					Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "del-full"}})
				Expect(err).NotTo(HaveOccurred())
				return platformOf("del-full")
			}
			c := expectCondition(platformPass().Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers,
				metav1.ConditionTrue, lasuitev1alpha1.ReasonLeftovers)
			Expect(c.Message).To(ContainSubstring("1 entries were dropped"))
			// The cluster admin handles the entries and removes them: the count stays, and so does the condition.
			sp = platformOf("del-full")
			sp.Status.IdentityResiduals = nil
			Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
			c = expectCondition(platformPass().Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers,
				metav1.ConditionTrue, lasuitev1alpha1.ReasonLeftovers)
			Expect(c.Message).To(ContainSubstring("1 entries were dropped"))
			Expect(c.Message).NotTo(ContainSubstring("entries in status.identityResiduals"))
			sp = platformOf("del-full")
			sp.Status.IdentityResidualsDropped = 0
			Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
			Expect(meta.FindStatusCondition(platformPass().Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers)).To(BeNil())
		})

		It("G: another Suite of the namespace that uses the realm keeps it, only the clients of the deleted Suite go, and an event says so",
			func() {
				key, fake, r := setup("del-g", testNamespace, func(s *lasuitev1alpha1.Suite) {
					s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				})
				realm := "default-del-g"
				reconcileSuite(r, key)
				near := newSuite("del-g-near")
				near.Spec.PlatformRef.Name = "del-g"
				near.Spec.Identity.ProConnect = nil
				near.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{IssuerURL: issuerOf("del-g", realm)}
				near.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "near-docs"}}
				Expect(k8sClient.Create(ctx, near)).To(Succeed())
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, near) })
				recorder := events.NewFakeRecorder(20)
				r.Recorder = recorder
				Expect(deleteSuite(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue())
				Expect(fake.HasRealm(realm)).To(BeTrue())
				Expect(ownedBy(fake, realm, "default/del-g")).To(BeEmpty())
				Expect(recorder.Events).To(Receive(And(ContainSubstring("RealmKept"), ContainSubstring("1 other Suites"))))
				Expect(platformOf("del-g").Status.IdentityResiduals).To(BeEmpty(),
					"no entry: nothing is left for the admin, and a team must not flush the list (C1 of the R11 re-check)")
			})

		It("N26 of the R11 re-check: a Suite of the namespace that is being deleted keeps nothing: the realm goes, with no RealmKept",
			func() {
				key, fake, r := setup("del-n26", testNamespace, func(s *lasuitev1alpha1.Suite) {
					s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				})
				realm := "default-del-n26"
				reconcileSuite(r, key)
				near := newSuite("del-n26-near")
				near.Spec.PlatformRef.Name = "del-n26"
				near.Spec.Identity.ProConnect = nil
				near.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{IssuerURL: issuerOf("del-n26", realm)}
				near.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "near-docs"}}
				near.Finalizers = []string{"lasuite.startx.fr/spec-hold"}
				Expect(k8sClient.Create(ctx, near)).To(Succeed())
				DeferCleanup(func() {
					x := &lasuitev1alpha1.Suite{}
					if k8sClient.Get(ctx, client.ObjectKeyFromObject(near), x) == nil {
						x.Finalizers = nil
						_ = k8sClient.Update(ctx, x)
					}
				})
				Expect(k8sClient.Delete(ctx, near)).To(Succeed()) // held by its finalizer: being deleted, as in a namespace that goes
				recorder := events.NewFakeRecorder(20)
				r.Recorder = recorder
				Expect(deleteSuite(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue())
				Expect(fake.HasRealm(realm)).To(BeFalse(), "a Suite that is being deleted keeps nothing")
				for len(recorder.Events) > 0 {
					Expect(<-recorder.Events).NotTo(ContainSubstring("RealmKept"))
				}
				Expect(platformOf("del-n26").Status.IdentityResiduals).To(BeEmpty())
			})

		It("N27 of the R11 re-check: a Suite of the namespace with its own clients for that realm name on another platform keeps nothing",
			func() {
				key, fake, r := setup("del-n27", testNamespace, func(s *lasuitev1alpha1.Suite) {
					s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				})
				realm := "default-del-n27"
				reconcileSuite(r, key)
				other := newSuite("del-n27-other")
				other.Spec.PlatformRef.Name = "del-n27-elsewhere"
				other.Spec.Identity.ProConnect = nil
				other.Spec.Identity.Realm = realm
				other.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "other-docs"}}
				Expect(k8sClient.Create(ctx, other)).To(Succeed())
				DeferCleanup(func() { _ = k8sClient.Delete(ctx, other) })
				Expect(deleteSuite(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue())
				Expect(fake.HasRealm(realm)).To(BeFalse(), "a realm of that name on another platform is another realm")
			})

		// leftWithSpecRealm makes a Suite with its own provider that names, in spec.identity.realm, a realm of the platform: the left
		// path saves the guess of fallbackRecord (FromSpec) in its record, not revoked when fail keeps Keycloak from answering.
		leftWithSpecRealm := func(name, realm string, r *SuiteReconciler, key client.ObjectKey) {
			GinkgoHelper()
			s := withFinalizer(key)
			s.Spec.Identity.Realm = realm
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			toTeam(key, "https://idp.example.org/realms/team", teamClients(name))
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(s.Status.ManagedIdentity).NotTo(BeNil())
			Expect(s.Status.ManagedIdentity.Realms).To(HaveLen(1))
			Expect(s.Status.ManagedIdentity.Realms[0].Name).To(Equal(realm))
			Expect(s.Status.ManagedIdentity.Realms[0].FromSpec).To(BeTrue())
			Expect(s.Status.ManagedIdentity.Realms[0].Revoked).To(BeFalse())
		}

		It("C2 of the R11 re-check, with ruling B and R3-3 of decision I: a realm that only the spec names, saved by the left path, is "+
			"a guess at deletion: no entry; reported when a client of the Suite is left, held while Keycloak gives no verdict", func() {
			// Shown without its attributes, with a client of the Suite left: reported with the Warning, released, no entry.
			key, fake, r := setup("del-c2-0", testNamespace)
			realm := "team-chosen-0"
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, "other-ns/other"))).To(Succeed())
			_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs",
				Attributes: map[string]string{keycloak.ManagedAttribute: key.Namespace + "/" + key.Name}})
			Expect(err).NotTo(HaveOccurred())
			fake.Stripped = map[string]bool{realm: true}
			leftWithSpecRealm("del-c2-0", realm, r, key)
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue(), "released with the report")
			Expect(platformOf("del-c2-0").Status.IdentityResiduals).To(BeEmpty(), "a guess writes no entry")
			var notes []string
			for len(recorder.Events) > 0 {
				notes = append(notes, <-recorder.Events)
			}
			Expect(notes).To(ContainElement(ContainSubstring("IdentityLeftUntouched")))
			Expect(clientOf(fake, realm, "docs")).NotTo(BeNil(), "never revoked")

			// A read that gets no answer: the guess holds the deletion until the bound, with no entry.
			key, fake, r = setup("del-c2-1", testNamespace)
			realm = "team-chosen-1"
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, "other-ns/other"))).To(Succeed())
			failOn(fake, "read realm "+realm, 503)
			leftWithSpecRealm("del-c2-1", realm, r, key)
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(gone(key)).To(BeFalse(), "held while Keycloak gives no verdict on the guess")
			Expect(platformOf("del-c2-1").Status.IdentityResiduals).To(BeEmpty(), "a guess writes no entry")
		})

		It("C2 of the R11 re-check: a realm that only the spec names, that Keycloak shows tagged with the Suite, leaves an entry when "+
			"its revocation is refused", func() {
			key, fake, r := setup("del-c2v", testNamespace)
			realm := "team-chosen-v"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
			id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			failOn(fake, "delete client "+id+" in realm "+realm, 403)
			leftWithSpecRealm("del-c2v", realm, r, key)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			residuals := platformOf("del-c2v").Status.IdentityResiduals
			Expect(residuals).To(HaveLen(1))
			Expect(residuals[0].Realm).To(Equal(realm))
			Expect(residuals[0].Reason).To(Equal(residualForbidden))
		})

		It("C2 of the R11 re-check (lsn-security's spec): a realm shown as the Suite's stays followed when a later pass cannot "+
			"read it", func() {
			key, fake, r := setup("del-s5", testNamespace)
			realm := "team-chosen-s5"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
			id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			failOn(fake, "delete client "+id+" in realm "+realm, 403)
			leftWithSpecRealm("del-s5", realm, r, key)
			failOn(fake, "list the clients of realm "+realm, 500)
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse())
			failOn(fake, "read realm "+realm, 503)
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse())
		})

		It("S2 of lsn-main's review of 11fc4df1: the deletion reads the record live, not from a cache that missed verified", func() {
			key, fake, r := setup("del-s2", testNamespace)
			realm := "team-chosen-s2"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
			id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			failOn(fake, "delete client "+id+" in realm "+realm, 403)
			leftWithSpecRealm("del-s2", realm, r, key)
			failOn(fake, "list the clients of realm "+realm, 500)
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse())
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(s.Status.ManagedIdentity.Realms[0].Verified).To(BeTrue(), "the first pass recorded it")
			// The cache of the next pass has not seen that write: its Suite has no verified flag. The API server has it.
			r.APIReader = k8sClient
			r.Client = failingClient(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, k client.ObjectKey,
				obj client.Object, opts ...client.GetOption) error {
				if err := c.Get(ctx, k, obj, opts...); err != nil {
					return err
				}
				if x, ok := obj.(*lasuitev1alpha1.Suite); ok && k == key && x.Status.ManagedIdentity != nil {
					for i := range x.Status.ManagedIdentity.Realms {
						x.Status.ManagedIdentity.Realms[i].Verified = false
					}
				}
				return nil
			}})
			failOn(fake, "read realm "+realm, 503)
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse(), "still followed: the live record says verified")
		})

		It("C2 of the R11 re-check: a realm shown as the Suite's at deletion is written in the record before the retry", func() {
			key, fake, r := setup("del-c2p", testNamespace)
			realm := "team-chosen-p"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
			_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			failOn(fake, "read realm "+realm, 503) // the left path never sees the owner
			leftWithSpecRealm("del-c2p", realm, r, key)
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(s.Status.ManagedIdentity.Realms[0].Verified).To(BeFalse())
			failOn(fake, "list the clients of realm "+realm, 500) // the deletion sees it, then fails
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse())
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(s.Status.ManagedIdentity.Realms[0].Verified).To(BeTrue(), "written before the error that holds the Suite")
			failOn(fake, "read realm "+realm, 503)
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse(), "the next pass that cannot read it still holds the Suite")
			fake.Fail = nil
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(ownedBy(fake, realm, identity.Owner(s))).To(BeEmpty())
		})

		It("C2 of the R11 re-check of 7df66767: a realm shown as the Suite's is recorded even when the write of the platform entries "+
			"conflicts, so a later pass that cannot read it still holds the Suite", func() {
			key, fake, r := setup("del-c2w", testNamespace)
			realm := "team-chosen-w"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
			id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			failOn(fake, "read realm "+realm, 503) // the left path never sees the owner
			leftWithSpecRealm("del-c2w", realm, r, key)

			By("a refused revocation whose entry cannot be written: the platform status conflicts once")
			failOn(fake, "delete client "+id+" in realm "+realm, 403)
			conflicts := 0
			r.Client = failingClient(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string,
				obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok && conflicts == 0 {
					conflicts++
					return apierrors.NewConflict(lasuitev1alpha1.GroupVersion.WithResource("suiteplatforms").GroupResource(),
						obj.GetName(), errors.New("changed by the spec"))
				}
				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			}})
			_ = deleteSuite(r, key)
			Expect(conflicts).To(Equal(1))
			Expect(gone(key)).To(BeFalse())
			Expect(platformOf("del-c2w").Status.IdentityResiduals).To(BeEmpty())
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(s.Status.ManagedIdentity.Realms[0].Verified).To(BeTrue(), "recorded before the write of the entries")

			By("a pass that cannot read the realm still holds the Suite")
			failOn(fake, "read realm "+realm, 503)
			_ = deleteSuite(r, key)
			Expect(gone(key)).To(BeFalse())

			By("the entry once Keycloak answers again, and refuses")
			failOn(fake, "delete client "+id+" in realm "+realm, 403)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			residuals := platformOf("del-c2w").Status.IdentityResiduals
			Expect(residuals).To(HaveLen(1))
			Expect(residuals[0].Realm).To(Equal(realm))
			Expect(residuals[0].Reason).To(Equal(residualForbidden))
		})

		It("C2 of the R11 re-check of 7df66767: a record that cannot be written holds the Suite, with no entry", func() {
			key, fake, r := setup("del-c2f", testNamespace)
			realm := "team-chosen-f"
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
			Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
			id, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			failOn(fake, "read realm "+realm, 503)
			leftWithSpecRealm("del-c2f", realm, r, key)
			failOn(fake, "delete client "+id+" in realm "+realm, 403)
			r.Client = failingClient(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string,
				obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if _, ok := obj.(*lasuitev1alpha1.Suite); ok {
					return apierrors.NewServiceUnavailable("the API server is busy")
				}
				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			}})
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(gone(key)).To(BeFalse(), "the status is the only place that keeps the flag")
			Expect(platformOf("del-c2f").Status.IdentityResiduals).To(BeEmpty())
			r.Client = k8sClient
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(platformOf("del-c2f").Status.IdentityResiduals).To(HaveLen(1))
		})

		// Adapted (M1 of round 4 of decision I, design (a)): an entry FromSpec is a look at deletion whatever its Kept clients, so
		// RealmsNotManaged and RecordMismatch give it the Warning IdentityNotChecked and no entry.
		It("C2 of the R11 re-check, adapted by M1 of round 4: a realm of the spec that keeps a client is a look: RealmsNotManaged and "+
			"RecordMismatch give no entry", func() {
			for _, change := range []string{"none", "uid"} {
				name := "del-c2k-" + change
				realm := "team-chosen-k-" + change
				key, fake, r := setup(name, testNamespace)
				s := withFinalizer(key)
				// Marked with the UID of the Suite: a guess with no UID is reported, never written (ruling B of round 2).
				Expect(fake.CreateRealm(ctx, identity.StampedRealm(realm, s))).To(Succeed())
				_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Enabled: true,
					Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
				Expect(err).NotTo(HaveOccurred())
				Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
				s.Spec.Identity.Realm = realm
				Expect(k8sClient.Update(ctx, s)).To(Succeed())
				issuer := issuerOf(name, realm)
				toTeam(key, issuer, &lasuitev1alpha1.SuiteClients{
					Docs: teamSecret(name+"-team-docs", map[string]string{"clientId": "docs",
						"clientSecret": clientOf(fake, realm, "docs").Secret, "issuer": issuer}),
					Drive: teamSecret(name+"-team-drive", map[string]string{"clientId": "team-drive", "clientSecret": "t",
						"issuer": issuer}),
					Messages: teamSecret(name+"-team-messages", map[string]string{"clientId": "team-messages", "clientSecret": "t",
						"issuer": issuer}),
				})
				_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
				Expect(s.Status.ManagedIdentity.Realms).To(HaveLen(1))
				Expect(s.Status.ManagedIdentity.Realms[0].Kept).To(Equal([]string{"docs"}), name)
				// The kept client alone no longer makes the realm followed.
				s.Status.ManagedIdentity.Realms[0].Verified = false
				if change == "none" {
					sp := platformOf(name)
					sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
						URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
					Expect(k8sClient.Update(ctx, sp)).To(Succeed())
					s.Status.ManagedIdentity.Endpoint = identity.KeycloakKey(sp)
				} else {
					s.Status.ManagedIdentity.PlatformUID = "another-platform"
				}
				Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
				recorder := events.NewFakeRecorder(20)
				r.Recorder = recorder
				Expect(deleteSuite(r, key)).To(Succeed(), name)
				Expect(gone(key)).To(BeTrue(), name)
				Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty(), name)
				var notes []string
				for len(recorder.Events) > 0 {
					notes = append(notes, <-recorder.Events)
				}
				Expect(notes).To(ContainElement(ContainSubstring("IdentityNotChecked")), name)
			}
		})

		// Adapted (M1 of round 4 of decision I, design (a)): a verified entry FromSpec is a look too. The identity sync client of
		// Messages is shown gone (its own hold is the spec of round 5), so that the look alone is measured.
		It("T4 of the R11 re-check, adapted by M1 of round 4: a realm that only the spec names is a look in every path "+
			"(RealmsNotManaged, RecordMismatch, a Keycloak that cannot be asked, the bound), verified or not: no entry, never held",
			func() {
				for _, change := range []string{"none", "uid", "no-admin", "bounded"} {
					for _, verified := range []bool{false, true} {
						name := fmt.Sprintf("del-t4-%s-%t", change, verified)
						ns := testNamespace
						if change == "bounded" {
							n := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name + "-ns"}}
							Expect(k8sClient.Create(ctx, n)).To(Succeed())
							ns = n.Name
						}
						key, _, r := setup(name, ns)
						s := withFinalizer(key)
						sp := platformOf(name)
						realm := "team-chosen-" + name
						s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
							IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true,
								Verified: verified}}}
						switch change {
						case "none":
							sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
								URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
							Expect(k8sClient.Update(ctx, sp)).To(Succeed())
							s.Status.ManagedIdentity.Endpoint = identity.KeycloakKey(sp)
						case "uid":
							s.Status.ManagedIdentity.PlatformUID = "another-platform"
						default:
							// realmAdmin cannot make a client: the operator's client Secret of the platform is gone.
							_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace,
								Name: identity.OperatorClientSecretName(name)}})
							r.admins = adminCache{}
						}
						Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
						bound := identityCleanupBound
						if change == "bounded" {
							Expect(k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
							identityCleanupBound = 0
						}
						recorder := events.NewFakeRecorder(20)
						r.Recorder = recorder
						err := deleteSuite(r, key)
						identityCleanupBound = bound
						var notes []string
						for len(recorder.Events) > 0 {
							notes = append(notes, <-recorder.Events)
						}
						residuals := platformOf(name).Status.IdentityResiduals
						Expect(err).NotTo(HaveOccurred(), "%s: a look never holds the Suite", name)
						Expect(gone(key)).To(BeTrue(), name)
						Expect(residuals).To(BeEmpty(), "%s: a look writes no entry", name)
						Expect(notes).To(ContainElement(ContainSubstring("IdentityNotChecked")), name)
					}
				}
			})

		It("S6 of the R11 re-check: a look that Keycloak does not answer neither holds the Suite nor keeps the next realm from being "+
			"asked", func() {
			key, fake, r := setup("del-s6", testNamespace)
			s := withFinalizer(key)
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm("guess-s6", "other-ns/other"))).To(Succeed())
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm("recorded-s6", identity.Owner(s)))).To(Succeed())
			_, err := fake.CreateClient(ctx, "recorded-s6", keycloak.OIDCClient{ClientID: "docs", Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			sp := platformOf("del-s6")
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: "guess-s6", FromSpec: true}, {Name: "recorded-s6"}}}
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			failOn(fake, "read realm guess-s6", 500)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(ownedBy(fake, "recorded-s6", identity.Owner(s))).To(BeEmpty(), "the recorded realm after the look is asked")
			Expect(platformOf("del-s6").Status.IdentityResiduals).To(BeEmpty())
		})

		It("G of the R11: a Suite of the namespace that only names the realm (RealmConflict) keeps nothing", func() {
			key, fake, r := setup("del-gname", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-gname"
			reconcileSuite(r, key)
			named := newSuite("del-gname-other")
			named.Spec.PlatformRef.Name = "del-gname"
			named.Spec.Identity.Realm = realm
			Expect(k8sClient.Create(ctx, named)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, named) })
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(fake.HasRealm(realm)).To(BeFalse())
		})

		It("X9 of the R11: a Suite of another namespace that names the realm does not keep it, and the event counts it", func() {
			far := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "del-far-ns"}}
			Expect(k8sClient.Create(ctx, far)).To(Succeed())
			key, fake, r := setup("del-far", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-far"
			reconcileSuite(r, key)
			other := newSuite("del-far-other")
			other.Namespace = far.Name
			other.Spec.PlatformRef.Name = "del-far"
			other.Spec.Identity.Realm = realm
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, other) })
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(fake.HasRealm(realm)).To(BeFalse(), "no griefing: another namespace keeps nothing")
			Expect(recorder.Events).To(Receive(And(ContainSubstring("RealmSharedAcrossNamespaces"), ContainSubstring("1 Suites"),
				Not(ContainSubstring("del-far-other")))))
		})

		It("MX9 of the R11: a realm deleted in the console and made again by another Suite is not deleted", func() {
			key, fake, r := setup("del-mx9", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-mx9"
			reconcileSuite(r, key)
			fake.SetRealmSettings(realm, func(x *keycloak.Realm) { x.Attributes[keycloak.ManagedAttribute] = "other-ns/someone" })
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue())
		})

		It("MX1 of the R11: a realm without its attributes at a Delete is a CannotVerify residual, never a delete", func() {
			key, fake, r := setup("del-mx1", testNamespace, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "default-del-mx1"
			reconcileSuite(r, key)
			fake.Stripped = map[string]bool{realm: true}
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(fake.HasRealm(realm)).To(BeTrue())
			Expect(platformOf("del-mx1").Status.IdentityResiduals[0].Reason).To(Equal(residualCannotVerify))
		})

		It("MX11 of the R11: a 403 on the list of the clients at Retain is a Forbidden residual", func() {
			key, fake, r := setup("del-mx11", testNamespace)
			realm := "default-del-mx11"
			reconcileSuite(r, key)
			failOn(fake, "list the clients of realm "+realm, http.StatusForbidden)
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(platformOf("del-mx11").Status.IdentityResiduals[0].Reason).To(Equal(residualForbidden))
		})

		It("the 404 rule of lsn-main's review of 11fc4df1: a login error or an unconfirmed 404 never releases a Suite, at Retain "+
			"and at Delete", func() {
			for variant := range notGone("") {
				for _, policy := range []lasuitev1alpha1.DeletionPolicy{lasuitev1alpha1.DeletionPolicyRetain,
					lasuitev1alpha1.DeletionPolicyDelete} {
					for _, step := range []string{"read", "delete"} {
						if step == "delete" && policy == lasuitev1alpha1.DeletionPolicyRetain {
							continue // Retain never deletes a realm
						}
						name := "del-404-" + step + "-" + strings.ToLower(string(policy)) + "-" + variant
						key, fake, r := setup(name, testNamespace, func(s *lasuitev1alpha1.Suite) { s.Spec.DeletionPolicy = policy })
						realm := "default-" + name
						reconcileSuite(r, key)
						op := step + " realm " + realm
						errs := notGone(op)
						fake.Fail = func(got string) error {
							if got == op {
								return errs[variant]
							}
							return nil
						}
						_ = deleteSuite(r, key)
						Expect(gone(key)).To(BeFalse(), "%s: held", name)
						Expect(fake.HasRealm(realm)).To(BeTrue(), name)
						Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty(), "%s: no entry while held", name)
						fake.Fail = nil
						Expect(deleteSuite(r, key)).To(Succeed(), name)
						Expect(gone(key)).To(BeTrue(), "%s: released once Keycloak answers", name)
					}
				}
			}
		})

		It("the 404 rule: a 404 whose probe Keycloak refuses (no realm left to see) is a Forbidden residual, and the Suite is "+
			"released (lsn-security on 11fc4df1)", func() {
			for _, policy := range []lasuitev1alpha1.DeletionPolicy{lasuitev1alpha1.DeletionPolicyRetain,
				lasuitev1alpha1.DeletionPolicyDelete} {
				name := "del-404p-" + strings.ToLower(string(policy))
				key, fake, r := setup(name, testNamespace, func(s *lasuitev1alpha1.Suite) { s.Spec.DeletionPolicy = policy })
				realm := "default-" + name
				reconcileSuite(r, key)
				fake.Fail = func(got string) error {
					if got == "read realm "+realm {
						return &keycloak.Error{Op: got, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
					}
					return nil
				}
				recorder := events.NewFakeRecorder(20)
				r.Recorder = recorder
				Expect(deleteSuite(r, key)).To(Succeed(), name)
				Expect(gone(key)).To(BeTrue(), name)
				Expect(platformOf(name).Status.IdentityResiduals).To(HaveLen(1), name)
				Expect(platformOf(name).Status.IdentityResiduals[0].Reason).To(Equal(residualForbidden), name)
				// S-e: the text says what that answer means, and never asks for a right on a realm that may not exist.
				Expect(recorder.Events).To(Receive(And(ContainSubstring("IdentityRealmNotConfirmed"),
					ContainSubstring("probably gone"), Not(ContainSubstring("right")))), name)
			}
		})

		It("MX7 of the R11: a platform whose client is not bootstrapped holds the deletion", func() {
			key, _, r := setup("del-mx7", testNamespace)
			reconcileSuite(r, key)
			sp := platformOf("del-mx7")
			Expect(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace,
				Name: identity.OperatorClientSecretName("del-mx7")}})).To(Succeed())
			r.admins = adminCache{}
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(gone(key)).To(BeFalse())
			Expect(recorder.Events).To(Receive(ContainSubstring("IdentityCleanupWaiting")))
		})

		It("X11 MX3 of the R11: a residual that cannot be written holds the Suite", func() {
			key, fake, r := setup("del-x11", testNamespace)
			realm := "default-del-x11"
			reconcileSuite(r, key)
			failOn(fake, "delete client "+clientOf(fake, realm, "docs").ID+" in realm "+realm, http.StatusForbidden)
			r.Client = failingClient(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string,
				obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
					return apierrors.NewServiceUnavailable("the API server is busy")
				}
				return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
			}})
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(gone(key)).To(BeFalse(), "what is left is never forgotten")
		})

		It("the residual RealmsNotManaged: a Suite deleted after its platform stopped managing the realms", func() {
			key, fake, r := setup("del-none", testNamespace)
			reconcileSuite(r, key)
			sp := platformOf("del-none")
			sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
				URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
			Expect(k8sClient.Update(ctx, sp)).To(Succeed())
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Status.ManagedIdentity.Endpoint = identity.KeycloakKey(sp)
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			fake.Calls = nil
			Expect(deleteSuite(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.Calls).To(BeEmpty())
			Expect(platformOf("del-none").Status.IdentityResiduals[0].Reason).To(Equal(residualNotManaged))
		})

		It("M4 of the R11: deleting the RoleBinding is no way out of the cleanup; a namespace that is not enrolled leaves a residual", func() {
			for _, how := range []string{"right-lost", "not-enrolled"} {
				ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "del-m4-" + how}}
				name := "del-m4-" + how
				if how == "right-lost" {
					ns.Labels = map[string]string{access.LabelTenantOf: name}
				}
				Expect(k8sClient.Create(ctx, ns)).To(Succeed())
				key, fake, r := setup(name, ns.Name, func(s *lasuitev1alpha1.Suite) {
					s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
				})
				realm := name + "-realm"
				recordOnly(key, fake, name, realm)
				r.Access = &access.Checker{Reader: k8sClient, OperatorNamespace: "ops", ServiceAccount: "sa", TTL: time.Minute,
					Review: func(context.Context, string) (bool, error) { return false, nil }}
				Expect(deleteSuite(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue(), how)
				if how == "right-lost" {
					Expect(fake.HasRealm(realm)).To(BeFalse(), "the Keycloak part needs no right in the namespace")
				} else {
					Expect(fake.HasRealm(realm)).To(BeTrue())
					Expect(platformOf(name).Status.IdentityResiduals[0].Reason).To(Equal(residualNotEnrolled))
				}
			}
		})

		It("M9 of the R11: the wait of decision E counts from the later of the deletions of the Suite and of its namespace", func() {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "del-m9-ns"}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			key, fake, r := setup("del-m9", ns.Name, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := "del-m9-realm"
			recordOnly(key, fake, "del-m9", realm)
			failOn(fake, "read realm "+realm, http.StatusServiceUnavailable)
			bound := identityCleanupBound
			identityCleanupBound = 2 * time.Second
			DeferCleanup(func() { identityCleanupBound = bound })
			Expect(deleteSuite(r, key)).NotTo(Succeed()) // the Suite goes first
			time.Sleep(3 * time.Second)
			Expect(k8sClient.Delete(ctx, ns)).To(Succeed()) // then its namespace: the wait starts again
			Expect(deleteSuite(r, key)).NotTo(Succeed())
			Expect(gone(key)).To(BeFalse(), "the Suite was deleted long before, but its namespace only now")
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
	// Decision I on the Suite side, through the whole reconcile (envtest): lsn-security's P1 and P2 of its design review, and its
	// condition 3 on the refinement.
	Describe("decision I", func() {
		del := func(r *SuiteReconciler, key client.ObjectKey) error {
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
		// keptRealm is the realm that an earlier Suite of this name kept (Retain): tagged with the name, marked with the UID of that
		// Suite, with an attribute that the operator does not know and the client docs of that Suite. syncIDs keeps the ID of its
		// identity sync client of Messages, by realm.
		syncIDs := map[string]string{}
		keptRealm := func(fake *keycloak.Fake, realm, owner string) {
			GinkgoHelper()
			want := identity.DesiredRealm(realm, owner)
			want.Attributes[identity.StampAttribute] = uidOther
			want.Attributes["frontendUrl"] = "https://sso.example.org"
			Expect(fake.CreateRealm(ctx, want)).To(Succeed())
			for _, id := range []string{"docs", identity.IdentitySyncClientID} {
				// The identity sync client of Messages of that Suite too: the one client that the refused Suite revokes there
				// (ruling A of the reviews of decision I, round 2).
				_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: id,
					Attributes: map[string]string{keycloak.ManagedAttribute: owner}})
				Expect(err).NotTo(HaveOccurred())
			}
			syncIDs[realm] = fake.ClientByClientID(realm, identity.IdentitySyncClientID).ID
			fake.Calls = nil
		}
		// untouched: the kept realm and its client docs are as the earlier Suite left them, and the only write in Keycloak was the
		// delete of the identity sync client of Messages (ruling A).
		untouched := func(fake *keycloak.Fake, realm, owner string) {
			GinkgoHelper()
			got, err := fake.GetRealm(ctx, realm)
			Expect(err).NotTo(HaveOccurred())
			Expect(got.Attributes).To(Equal(map[string]string{keycloak.ManagedAttribute: owner, identity.StampAttribute: uidOther,
				"frontendUrl": "https://sso.example.org"}))
			Expect(got.Enabled).To(BeTrue())
			Expect(clientOf(fake, realm, "docs")).NotTo(BeNil())
			Expect(clientOf(fake, realm, identity.IdentitySyncClientID)).To(BeNil(), "the identity sync client of the former Suite")
			for _, op := range fake.Calls {
				if op == "delete client "+syncIDs[realm]+" in realm "+realm {
					continue
				}
				Expect(op).NotTo(Or(HavePrefix("update realm"), HavePrefix("delete "), HavePrefix("create client"),
					HavePrefix("update client")), "a write in Keycloak")
			}
		}

		for _, policy := range []lasuitev1alpha1.DeletionPolicy{lasuitev1alpha1.DeletionPolicyRetain,
			lasuitev1alpha1.DeletionPolicyDelete} {
			It("P1: a Suite made again under the name, refused on the realm kept by the former one, then deleted with "+
				string(policy)+": no client revoked, no realm deleted, no entry", func() {
				name := "mark-p1-" + strings.ToLower(string(policy))
				key, fake, r := setup(name, testNamespace, func(s *lasuitev1alpha1.Suite) { s.Spec.DeletionPolicy = policy })
				realm, owner := "default-"+name, "default/"+name
				keptRealm(fake, realm, owner)
				s := reconcileSuite(r, key)
				c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
					lasuitev1alpha1.ReasonRealmReleased)
				Expect(c.Message).To(ContainSubstring(identity.ReleasedEntry(owner, realm, uidOther)))
				Expect(del(r, key)).To(Succeed())
				Expect(gone(key)).To(BeTrue())
				untouched(fake, realm, owner)
				Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty(), "no entry of the platform")
			})
		}

		It("A: a Suite made again under the name, refused, revokes the identity sync client of the kept realm at once, and only it; "+
			"given the realm by the entry, it marks it with its UID", func() {
			name := "mark-m1-take"
			key, fake, r := setup(name, testNamespace)
			realm, owner := "default-"+name, "default/"+name
			keptRealm(fake, realm, owner)
			s := reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
				lasuitev1alpha1.ReasonRealmReleased)
			Expect(fake.ClientByClientID(realm, identity.IdentitySyncClientID)).To(BeNil(), "revoked while refused (ruling A)")
			Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil(), "the client docs of the former Suite stays while refused")
			sp := platformOf(name)
			if sp.Annotations == nil {
				sp.Annotations = map[string]string{}
			}
			sp.Annotations[identity.AnnotationAdoptReleasedRealms] = identity.ReleasedEntry(owner, realm, uidOther)
			Expect(k8sClient.Update(ctx, sp)).To(Succeed())
			reconcileSuite(r, key)
			s = reconcileSuite(r, key)
			got, err := fake.GetRealm(ctx, realm)
			Expect(err).NotTo(HaveOccurred())
			Expect(got.Attributes[identity.StampAttribute]).To(Equal(string(s.UID)), "taken and marked with the UID of the Suite")
			Expect(got.Attributes["frontendUrl"]).To(Equal("https://sso.example.org"), "an attribute that it does not know stays")
		})

		It("P1: a Suite made again under the name, refused, then moved to connection-only: nothing of the kept realm is revoked, "+
			"and no entry", func() {
			name := "mark-p1-conn"
			key, fake, r := setup(name, testNamespace)
			realm, owner := "default-"+name, "default/"+name
			keptRealm(fake, realm, owner)
			s := reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
				lasuitev1alpha1.ReasonRealmReleased)
			toTeam(key, "https://idp.example.com/realms/team", teamClients(name))
			reconcileSuite(r, key)
			reconcileSuite(r, key)
			untouched(fake, realm, owner)
			Expect(platformOf(name).Status.IdentityResiduals).To(BeEmpty())
		})

		It("P2: a drift repair on a realm marked with the Suite keeps the mark byte for byte; a realm marked by another Suite of "+
			"the name is never repaired", func() {
			name := "mark-p2"
			key, fake, r := setup(name, testNamespace)
			realm := "default-" + name
			s := reconcileSuite(r, key)
			Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil())
			got, err := fake.GetRealm(ctx, realm)
			Expect(err).NotTo(HaveOccurred())
			Expect(got.Attributes[identity.StampAttribute]).To(Equal(string(s.UID)), "made marked with the UID of the Suite")
			fake.SetRealmSettings(realm, func(x *keycloak.Realm) {
				x.Enabled = false
				x.Attributes["frontendUrl"] = "https://sso.example.org"
			})
			reconcileSuite(r, key)
			got, err = fake.GetRealm(ctx, realm)
			Expect(err).NotTo(HaveOccurred())
			Expect(got.Enabled).To(BeTrue(), "the drift is repaired")
			Expect(got.Attributes).To(Equal(map[string]string{keycloak.ManagedAttribute: "default/" + name,
				identity.StampAttribute: string(s.UID), "frontendUrl": "https://sso.example.org"}))

			By("marked by another Suite of the name, with a drift: refused, and nothing is written")
			fake.SetRealmSettings(realm, func(x *keycloak.Realm) {
				x.Enabled = false
				x.Attributes[identity.StampAttribute] = uidOther
			})
			fake.Calls = nil
			s = reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
				lasuitev1alpha1.ReasonRealmReleased)
			got, err = fake.GetRealm(ctx, realm)
			Expect(err).NotTo(HaveOccurred())
			Expect(got.Enabled).To(BeFalse(), "the drift of a realm that is not the Suite's is not repaired")
			Expect(got.Attributes[identity.StampAttribute]).To(Equal(uidOther))
			for _, op := range fake.Calls {
				Expect(op).NotTo(HavePrefix("update realm"))
			}
		})

		It("condition 3: a deletion while the marking has not begun waits; once its namespace goes away, past the bound, the "+
			"Suite is released with an entry MarkingNotBegun; the realm is never deleted", func() {
			name := "mark-c3"
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "mark-c3-ns"}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			key, fake, r := setup(name, ns.Name, func(s *lasuitev1alpha1.Suite) {
				s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
			})
			realm := ns.Name + "-" + name
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			// The record of a managed pass, and the finalizer (this namespace has no infrastructure for a full pass); the realm as a
			// Suite before v0.12 left it: tagged, with no UID.
			controllerutil.AddFinalizer(s, lasuitev1alpha1.Finalizer)
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			sp := platformOf(name)
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}}}
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(s)))).To(Succeed())
			// No start anywhere: neither in the status nor in the annotations that mirror it (the pass of the platform in setup
			// wrote them), which would give the start back.
			delete(sp.Annotations, identity.AnnotationStampingSince)
			delete(sp.Annotations, identity.AnnotationStampsComplete)
			Expect(k8sClient.Update(ctx, sp)).To(Succeed())
			sp.Status.IdentityStamping = nil
			Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
			Expect(identity.Stamping(platformOf(name)).Since).To(BeNil())
			Expect(del(r, key)).NotTo(Succeed(), "the Suite waits")
			Expect(gone(key)).To(BeFalse())

			Expect(k8sClient.Delete(ctx, ns)).To(Succeed()) // envtest has no namespace controller: it stays Terminating
			Expect(del(r, key)).NotTo(Succeed(), "within the bound, the Suite waits")
			Expect(gone(key)).To(BeFalse())
			bound := identityCleanupBound
			identityCleanupBound = 0
			DeferCleanup(func() { identityCleanupBound = bound })
			Expect(del(r, key)).To(Succeed())
			Expect(gone(key)).To(BeTrue())
			Expect(fake.HasRealm(realm)).To(BeTrue(), "never deleted on a guess")
			for _, op := range fake.Calls {
				Expect(op).NotTo(Or(HavePrefix("update realm"), HavePrefix("delete ")), "nothing written in Keycloak")
			}
			Expect(platformOf(name).Status.IdentityResiduals).To(ContainElement(SatisfyAll(HaveField("Realm", realm),
				HaveField("Reason", residualMarkingNotBegun))))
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

// TestSameClientSecretComparesEveryByte holds C4 of lsn-security on the values: a secret that differs in its last byte, or that is
// one byte shorter or longer, is not the same; the same secret is.
func TestSameClientSecretComparesEveryByte(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	f.AddRealm("r", nil, nil)
	id, err := f.CreateClient(ctx, "r", keycloak.OIDCClient{ClientID: "docs", Secret: "s3cret-value"})
	if err != nil {
		t.Fatal(err)
	}
	for given, want := range map[string]bool{"s3cret-value": true, "s3cret-valu": false, "s3cret-valuex": false,
		"s3cret-valuf": false, "t3cret-value": false, "": false} {
		got, err := sameClientSecret(ctx, f, "r", id, []byte(given))
		if err != nil || got != want {
			t.Errorf("%q: %v (%v), want %v", given, got, err, want)
		}
	}
}

// TestFallbackRecordRefusesLongNames holds M10 of the R11: a realm name that the record could not hold gets no fallback record, and
// so no status write that the API server would refuse.
func TestFallbackRecordRefusesLongNames(t *testing.T) {
	s, sp := kindsSuite()
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true}
	s.Spec.Identity.Realm = strings.Repeat("a", maxRealmNameLength)
	if fallbackRecord(s, sp) == nil {
		t.Fatal("a name of the maximum length is recorded")
	}
	s.Spec.Identity.Realm += "a"
	if fallbackRecord(s, sp) != nil {
		t.Fatal("a longer name is not recorded")
	}
}

// notGone are the Keycloak errors that look like a 404 or a 403 and say nothing of the object (lsn-main's review of 11fc4df1): a
// login that a proxy or a WAF answers, and a 404 that the Admin API did not confirm.
func notGone(op string) map[string]error {
	return map[string]error{
		"login-404":       &keycloak.Error{Op: "log in to the master realm", Status: http.StatusNotFound, Login: true},
		"login-403":       &keycloak.Error{Op: "log in to the master realm", Status: http.StatusForbidden, Login: true},
		"unconfirmed-404": &keycloak.Error{Op: op, Status: http.StatusNotFound, Message: "404 Not Found", Unconfirmed: true},
	}
}

// lyingDeleteAdmin answers every client delete with success, and deletes nothing.
type lyingDeleteAdmin struct {
	keycloak.Admin
}

func (lyingDeleteAdmin) DeleteClient(context.Context, string, string) error { return nil }

// lyingRealmDeleteAdmin answers every realm delete with success and deletes nothing, as something in front of Keycloak may.
type lyingRealmDeleteAdmin struct {
	keycloak.Admin
}

func (lyingRealmDeleteAdmin) DeleteRealm(context.Context, string) error { return nil }

// failListAfterDelete fails the first list of the clients that follows a client delete.
type failListAfterDelete struct {
	keycloak.Admin
	err             *keycloak.Error
	deleted, failed bool
}

func (a *failListAfterDelete) DeleteClient(ctx context.Context, realm, id string) error {
	a.deleted = true
	return a.Admin.DeleteClient(ctx, realm, id)
}

func (a *failListAfterDelete) ListClients(ctx context.Context, realm string) ([]keycloak.OIDCClient, error) {
	if a.deleted && !a.failed {
		a.failed = true
		return nil, a.err
	}
	return a.Admin.ListClients(ctx, realm)
}

// emptySyncFind answers the list of the clientId of the identity sync client with nothing, as a proxy or a lost right does.
type emptySyncFind struct {
	keycloak.Admin
}

func (a emptySyncFind) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.IdentitySyncClientID {
		return nil, &keycloak.Error{Op: "find client " + clientID + " in realm " + realm, Status: http.StatusNotFound}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// lyingCreateAdmin answers every realm create with success and makes nothing.
type lyingCreateAdmin struct {
	keycloak.Admin
}

func (lyingCreateAdmin) CreateRealm(context.Context, keycloak.Realm) error { return nil }

// refusingLyingAdmin refuses (403) the delete of the client refused and answers every other client delete with success, deleting
// nothing.
type refusingLyingAdmin struct {
	keycloak.Admin
	refused string
}

func (a refusingLyingAdmin) DeleteClient(_ context.Context, realm, id string) error {
	if id == a.refused {
		return &keycloak.Error{Op: "delete client " + id + " in realm " + realm, Status: http.StatusForbidden}
	}
	return nil
}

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
// manages it again, and a record of another Keycloak is replaced with a Warning, only once the realms that it still names are in
// status.identityResiduals of the platform (M3 of lsn-security's R11).
func TestRecordRealm(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	sp.UID = "p1"
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	rec := events.NewFakeRecorder(5)
	r := &SuiteReconciler{Client: cl, Recorder: rec}
	if err := r.recordRealm(ctx, s, sp, "a", true); err != nil {
		t.Fatal(err)
	}
	want := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatal(diff)
	}
	s.Status.ManagedIdentity.Realms[0] = lasuitev1alpha1.RecordedRealm{Name: "a", Revoked: true, Kept: []string{"docs"}}
	_ = r.recordRealm(ctx, s, sp, "b", true)
	_ = r.recordRealm(ctx, s, sp, "a", true)
	want.Realms = []lasuitev1alpha1.RecordedRealm{{Name: "a"}, {Name: "b"}}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatalf("managed again: %s", diff)
	}
	if len(rec.Events) != 0 {
		t.Fatalf("no event: %v", <-rec.Events)
	}

	// Another platform of the same name: the realms that the record still names go to the residuals first.
	other := sp.DeepCopy()
	other.UID = "p2"
	failing := &SuiteReconciler{Client: interceptor.NewClient(cl, interceptor.Funcs{
		SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
			return errors.New("refused")
		}}), Recorder: rec}
	if err := failing.recordRealm(ctx, s, other, "c", true); err == nil {
		t.Fatal("a record is not replaced while its residuals cannot be written")
	}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatalf("kept while the write fails: %s", diff)
	}
	if err := r.recordRealm(ctx, s, other, "c", true); err != nil {
		t.Fatal(err)
	}
	want = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p2", Endpoint: identity.KeycloakKey(other),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "c"}}}
	if diff := cmpRecord(s.Status.ManagedIdentity, want); diff != "" {
		t.Fatalf("another platform: %s", diff)
	}
	stored := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), stored); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(stored.Status.IdentityResiduals))
	for _, e := range stored.Status.IdentityResiduals {
		got = append(got, e.Realm+"/"+e.Reason)
	}
	if !slices.Equal(got, []string{"a/" + residualRecordMismatch, "b/" + residualRecordMismatch}) {
		t.Fatalf("residuals %v", got)
	}
	select {
	case e := <-rec.Events:
		if !strings.Contains(e, "IdentityRecordReplaced") || !strings.Contains(e, "a, b") {
			t.Fatalf("event %q", e)
		}
	default:
		t.Fatal("no Warning for the realms that the record forgets")
	}
	// S3 of the R11 re-check: the same Keycloak under a SuitePlatform made again (only its UID changed): the realm that the Suite
	// records now is in use, and no residual; another one that the record names is.
	again := other.DeepCopy()
	again.UID = "p3"
	s.Status.ManagedIdentity.Realms = append(s.Status.ManagedIdentity.Realms, lasuitev1alpha1.RecordedRealm{Name: "d"})
	if err := r.recordRealm(ctx, s, again, "c", true); err != nil {
		t.Fatal(err)
	}
	expectResiduals(t, cl, sp, rec, "realms d were recorded", "d", "a", "b")
	// T6 of the R11 re-check: another Keycloak: the realm recorded now is a RecordMismatch entry too, since the old Keycloak still
	// holds its clients.
	// S5 of lsn-main's review of 11fc4df1: that realm is in use on the Keycloak of the new key, and its entry has a reason of its own,
	// whose Warning never says to remove its clients by hand; a realm that is not in use stays RecordMismatch.
	moved := again.DeepCopy()
	moved.UID = "p4"
	moved.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{URL: "https://sso.example.org"}}
	s.Status.ManagedIdentity.Realms = append(s.Status.ManagedIdentity.Realms, lasuitev1alpha1.RecordedRealm{Name: "e"})
	if err := r.recordRealm(ctx, s, moved, "c", true); err != nil {
		t.Fatal(err)
	}
	expectResiduals(t, cl, sp, rec, "realms e were recorded", "c/"+residualEndpointChanged, "e", "d", "a", "b")
	select {
	case e := <-rec.Events:
		if !strings.Contains(e, "IdentityEndpointChanged") || !strings.Contains(e, "realm c, SuitePlatform p: ") ||
			!strings.Contains(e, "differs from the Suite record") ||
			!strings.Contains(e, "nothing through a former URL") || !strings.Contains(e, "new secret") || strings.Contains(e, "realms c") {
			t.Fatalf("event %q", e)
		}
	default:
		t.Fatal("no Warning for the realm in use")
	}
	// The key of a managed Keycloak does not change when HTTPS is recorded: its Admin URL does.
	https := other.DeepCopy()
	https.Status.IdentityTransport = identity.TransportHTTPS
	if identity.KeycloakKey(https) != identity.KeycloakKey(other) || identity.AdminURL(https) == identity.AdminURL(other) {
		t.Fatal("the key of a managed Keycloak must not follow its transport")
	}
	// M11 of the R11: the key of an external Keycloak never holds user information.
	ext := other.DeepCopy()
	ext.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
		URL: "https://user:pa55@sso.example.org/auth/"}}
	if key := identity.KeycloakKey(ext); key != "https://sso.example.org/auth" {
		t.Fatalf("key %q", key)
	}
}

// expectResiduals checks the RecordMismatch entries of the platform, newest first, and the Warning that names the realms forgotten.
func expectResiduals(t *testing.T, cl client.Client, sp *lasuitev1alpha1.SuitePlatform, rec *events.FakeRecorder, event string,
	realms ...string) {
	t.Helper()
	stored := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(sp), stored); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(stored.Status.IdentityResiduals))
	for _, e := range stored.Status.IdentityResiduals {
		got = append(got, e.Realm+"/"+e.Reason)
	}
	want := make([]string, 0, len(realms))
	for _, realm := range realms {
		if !strings.Contains(realm, "/") {
			realm += "/" + residualRecordMismatch
		}
		want = append(want, realm)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("residuals %v, want %v", got, want)
	}
	select {
	case e := <-rec.Events:
		if !strings.Contains(e, "IdentityRecordReplaced") || !strings.Contains(e, event) {
			t.Fatalf("event %q", e)
		}
	default:
		t.Fatal("no Warning for the realms that the record forgets")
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

// TestLooksGiveNoEntry holds S7 of lsn-security's R11 re-check: a realm that only the spec names and that Keycloak never showed as
// the Suite's gives no entry, neither when the namespace is no longer enrolled nor when the record is replaced.
func TestLooksGiveNoEntry(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	residualsOf := func(r *SuiteReconciler, sp *lasuitev1alpha1.SuitePlatform) []string {
		stored := &lasuitev1alpha1.SuitePlatform{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(sp), stored); err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(stored.Status.IdentityResiduals))
		for _, e := range stored.Status.IdentityResiduals {
			out = append(out, e.Realm)
		}
		slices.Sort(out)
		return out
	}
	record := func(uid types.UID, sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.IdentityRecord {
		return &lasuitev1alpha1.IdentityRecord{PlatformUID: uid, Endpoint: identity.KeycloakKey(sp),
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: "guess", FromSpec: true}, {Name: "shown", FromSpec: true, Verified: true},
				{Name: "kept", FromSpec: true, Revoked: true, Kept: []string{"docs"}}, {Name: "recorded"}}}
	}
	for _, how := range []string{"not-enrolled", "replaced"} {
		s, sp := kindsSuite()
		sp.UID = "p1"
		if how == "not-enrolled" {
			// The deletion reads the record live (lsn-main's review of 72625407): it is stored.
			s.Status.ManagedIdentity = record("p1", sp)
		}
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, s).WithStatusSubresource(sp, s).Build()
		if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
			t.Fatal(err)
		}
		r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
		if how == "not-enrolled" {
			if err := r.residualsWhenNotEnrolled(ctx, s); err != nil {
				t.Fatal(err)
			}
		} else {
			s.Status.ManagedIdentity = record("p0", sp)
			if err := r.recordRealm(ctx, s, sp, "new", true); err != nil {
				t.Fatal(err)
			}
		}
		// Adapted (M1 of round 4 of decision I, design (a)): an entry FromSpec, verified or kept, gets no entry either.
		if got := residualsOf(r, sp); !slices.Equal(got, []string{"recorded"}) {
			t.Fatalf("%s: residuals %v", how, got)
		}
	}
}

// TestSameIssuer holds M5b: the issuer of a team Secret is the issuer of the realm exactly; spaces around do not count.
func TestSameIssuer(t *testing.T) {
	want := "https://sso.example.org/realms/r"
	for given, same := range map[string]bool{
		want: true, want + "/": true, want + "\n": true, " " + want: true,
		"https://idp.example.org/realms/r": false, want + "x": false, "": false, " ": false,
	} {
		if got := sameIssuer(given, want); got != same {
			t.Errorf("sameIssuer(%q) = %v, want %v", given, got, same)
		}
	}
}

// TestEveryStepOnlyBringsTheNextPassSooner holds S1 of lsn-main's review of 11fc4df1: in reconcile, every write of
// result.RequeueAfter is sooner(result.RequeueAfter, ...). A plain assignment (the infrastructure step returned its own delay
// over the one of the left path) turned the re-check of a kept client, every 3 minutes, into 10 minutes. envtest cannot show it: its
// infrastructure never reaches the steady delay, so the source tells it.
func TestEveryStepOnlyBringsTheNextPassSooner(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "suite_controller.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	isRequeue := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "RequeueAfter" {
			return false
		}
		id, ok := sel.X.(*ast.Ident)
		return ok && id.Name == "result"
	}
	writes := 0
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "reconcile" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, lhs := range as.Lhs {
				if !isRequeue(lhs) {
					continue
				}
				writes++
				var call *ast.CallExpr
				if len(as.Rhs) == len(as.Lhs) {
					call, _ = as.Rhs[i].(*ast.CallExpr)
				}
				fun, _ := func() (*ast.Ident, bool) {
					if call == nil {
						return nil, false
					}
					id, ok := call.Fun.(*ast.Ident)
					return id, ok
				}()
				if fun == nil || fun.Name != "sooner" || len(call.Args) != 2 || !isRequeue(call.Args[0]) {
					t.Errorf("%s: result.RequeueAfter is written without sooner(result.RequeueAfter, ...)", fset.Position(as.Pos()))
				}
			}
			return true
		})
	}
	if writes < 5 {
		t.Errorf("%d writes of result.RequeueAfter found in reconcile, want at least 5: the test reads the wrong function", writes)
	}
}

// TestCappedNamesIsBoundedInBytes: lsn-main's review of 11fc4df1: realm names of 255 bytes would make a note of an event longer than
// 1024 bytes; cappedNames shows the names that fit in maxNamesBytes (the first one always) and counts the others.
func TestCappedNamesIsBoundedInBytes(t *testing.T) {
	long := func(c string) string { return strings.Repeat(c, 255) }
	names := []string{long("a"), long("b"), long("c"), long("d"), long("e"), long("f")}
	got := cappedNames(names)
	if len(got) > maxNamesBytes+len(" and 99 more") {
		t.Errorf("%d bytes", len(got))
	}
	if !strings.HasPrefix(got, long("a")+", "+long("b")) || !strings.HasSuffix(got, " and 4 more") {
		t.Errorf("got %q", got)
	}
	if got := cappedNames([]string{strings.Repeat("x", 600)}); got != strings.Repeat("x", 600) {
		t.Errorf("the first name is always shown: %q", got)
	}
	if got := cappedNames([]string{"a", "b", "c", "d", "e", "f", "g"}); got != "a, b, c, d, e and 2 more" {
		t.Errorf("short names: %q", got)
	}
}

// TestAnEmptyAnswerOfKeycloakIsNoHang: lsn-main's review of 11fc4df1: a 2xx that gives nothing (an empty client secret) is an answer;
// counted as a hang it stopped the pass.
func TestAnEmptyAnswerOfKeycloakIsNoHang(t *testing.T) {
	if !keycloakAnswered(fmt.Errorf("read the secret of client x in realm y: %w", keycloak.ErrNothing)) {
		t.Error("ErrNothing is an answer")
	}
	if keycloakAnswered(errors.New("dial tcp: i/o timeout")) || keycloakAnswered(&keycloak.Error{Status: http.StatusGatewayTimeout}) {
		t.Error("a timeout is no answer")
	}
	// S-c of lsn-security's review of 72625407: a 404 whose probe got no answer is no answer either.
	if keycloakAnswered(&keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeUnanswered: true}) {
		t.Error("a 404 whose probe got no answer is no answer")
	}
	if !keycloakAnswered(&keycloak.Error{Status: http.StatusNotFound}) {
		t.Error("a plain 404 is an answer")
	}
}

// TestEventNotesFitEventsAPI: events.k8s.io refuses a note over 1024 bytes and the recorder does not cut it (lsn-security's review
// of 11fc4df1): r.warn cuts every note, on a rune boundary, whatever names a team chose.
func TestEventNotesFitEventsAPI(t *testing.T) {
	rec := events.NewFakeRecorder(4)
	r := &SuiteReconciler{Recorder: rec}
	s := &lasuitev1alpha1.Suite{}
	realm := strings.Repeat("r", 255)
	platformName := strings.Repeat("p", 253)
	r.warn(s, "IdentityEndpointChanged", "realm %s: the Keycloak of SuitePlatform %s %s", realm, platformName, strings.Repeat("é", 600))
	e := <-rec.Events
	note := strings.TrimPrefix(e, "Warning IdentityEndpointChanged ")
	if len(note) > eventNoteMax || !utf8.ValidString(note) {
		t.Errorf("a note of %d bytes, valid UTF-8 %v", len(note), utf8.ValidString(note))
	}
	if got := capNote("short"); got != "short" {
		t.Errorf("a short note is kept: %q", got)
	}
}

// TestResidualsOfAChangedKeycloak holds S-g and S-h of lsn-security's review of 72625407: a realm that is not there on the
// Keycloak of the new key (the create path) is RecordMismatch, never EndpointChanged; and an entry of another reason for the same
// Suite and realm (a refusal on the new Keycloak) does not replace the one of the former Keycloak.
func TestResidualsOfAChangedKeycloak(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	sp.UID = "p1"
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: "https://former.example.org",
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "c"}}}
	if err := r.recordRealm(ctx, s, sp, "c", false); err != nil {
		t.Fatal(err)
	}
	stored := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Status.IdentityResiduals) != 1 || stored.Status.IdentityResiduals[0].Reason != residualRecordMismatch {
		t.Fatalf("the create path: %+v, want one RecordMismatch", stored.Status.IdentityResiduals)
	}
	// The deletion on the new Keycloak is refused for the same realm: a second entry, the former one stays.
	if err := r.recordResiduals(ctx, s, stored, []residual{{"c", residualForbidden}}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), stored); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(stored.Status.IdentityResiduals))
	for _, e := range stored.Status.IdentityResiduals {
		got = append(got, e.Realm+"/"+e.Reason)
	}
	if !slices.Equal(got, []string{"c/" + residualForbidden, "c/" + residualRecordMismatch}) {
		t.Fatalf("residuals %v", got)
	}
	// The platform counts an entry EndpointChanged apart, and never asks to revoke it by hand (lsn-main's review of 72625407).
	if err := r.recordResiduals(ctx, s, stored, []residual{{"d", residualEndpointChanged}}); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), stored); err != nil {
		t.Fatal(err)
	}
	if err := (&SuitePlatformReconciler{Client: cl}).setIdentityLeftovers(ctx, stored); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(stored.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftovers)
	if c == nil || !strings.Contains(c.Message, "2 entries in status.identityResiduals; on the Keycloak that the platform names now, "+
		"revoke them by hand") || !strings.Contains(c.Message, "nothing through a former URL") ||
		!strings.Contains(c.Message, "1 entries EndpointChanged: a live Suite on a changed URL") {
		t.Fatalf("condition %+v", c)
	}
}

// TestRecordWritesAreStrictAndLocked holds MUST-3 and S-j of the reviews of 72625407 on the two writes of the record: both ask the
// API server for strict field validation, and the write before a realm is made refuses a pass that read an older Suite.
func TestRecordWritesAreStrictAndLocked(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, _ := kindsSuite()
	var validations []string
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s).WithStatusSubresource(s).
		WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string,
			obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			o := &client.SubResourcePatchOptions{}
			o.ApplyOptions(opts)
			validations = append(validations, o.FieldValidation)
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}}).Build()
	read := func() *lasuitev1alpha1.Suite {
		t.Helper()
		got := &lasuitev1alpha1.Suite{}
		if err := cl.Get(ctx, client.ObjectKeyFromObject(s), got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	r := &SuiteReconciler{Client: cl}
	pass := read()
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	if err := r.persistRecordLive(ctx, pass, rec); err != nil {
		t.Fatal(err)
	}
	rec.Realms[0].Verified = true
	if err := r.persistRecord(ctx, pass, rec, "a", false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(validations, []string{"Strict", "Strict"}) {
		t.Fatalf("field validations %q, want Strict on both writes", validations)
	}
	if got := read().Status.ManagedIdentity; got == nil || len(got.Realms) != 1 || !got.Realms[0].Verified {
		t.Fatalf("record %+v", got)
	}
	// A pass that read the Suite before another write of it puts nothing over that write.
	stale := read()
	newer := read()
	newer.Status.ManagedIdentity.Realms = append(newer.Status.ManagedIdentity.Realms, lasuitev1alpha1.RecordedRealm{Name: "b"})
	if err := cl.Status().Update(ctx, newer); err != nil {
		t.Fatal(err)
	}
	if err := r.persistRecordLive(ctx, stale, rec); !apierrors.IsConflict(err) {
		t.Fatalf("a stale pass: %v, want a conflict", err)
	}
	if got := read().Status.ManagedIdentity.Realms; len(got) != 2 {
		t.Fatalf("the newer record is taken back: %+v", got)
	}
}

// TestNotEnrolledResidualsReadTheRecordLive: a deleted Suite whose namespace is no longer enrolled reads its record live; a cache
// that missed it would release the Suite with no entry (lsn-main's review of 72625407).
func TestNotEnrolledResidualsReadTheRecordLive(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	sp.UID = "p1"
	stored := s.DeepCopy()
	stored.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, stored).WithStatusSubresource(sp, stored).Build()
	r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
	if err := r.residualsWhenNotEnrolled(ctx, s); err != nil { // s: the cached copy, with no record
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.IdentityResiduals) != 1 || got.Status.IdentityResiduals[0].Realm != "a" ||
		got.Status.IdentityResiduals[0].Reason != residualNotEnrolled {
		t.Fatalf("residuals %+v, want realm a NotEnrolled", got.Status.IdentityResiduals)
	}
}

// TestTheDroppedCountStaysAtItsMaximum: the count of dropped entries stays at the Maximum of its CRD rather than fail the patch
// that holds the Suite (a nit of lsn-security's review of d8d13f21).
func TestTheDroppedCountStaysAtItsMaximum(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	for i := range maxIdentityResiduals {
		sp.Status.IdentityResiduals = append(sp.Status.IdentityResiduals, lasuitev1alpha1.IdentityResidual{Suite: "ns/old",
			Realm: fmt.Sprintf("r%d", i), Reason: residualForbidden})
	}
	sp.Status.IdentityResidualsDropped = maxResidualsDropped - 1
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
	if err := r.recordResiduals(ctx, s, sp, []residual{{"a", residualForbidden}, {"b", residualForbidden}, {"c", residualForbidden}}); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), got); err != nil {
		t.Fatal(err)
	}
	if got.Status.IdentityResidualsDropped != maxResidualsDropped {
		t.Fatalf("dropped %d, want %d", got.Status.IdentityResidualsDropped, maxResidualsDropped)
	}
}

// TestPersistRecordKeepsAnEditOfTheAdmin: the record written at deletion is the one read, with Verified set: an edit of the
// cluster admin between the read of the pass and the write stays (a nit of lsn-security's review of d8d13f21).
func TestPersistRecordKeepsAnEditOfTheAdmin(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, _ := kindsSuite()
	stored := s.DeepCopy()
	stored.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1",
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a", FromSpec: true}, {Name: "b", Revoked: true}}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stored).WithStatusSubresource(stored).Build()
	r := &SuiteReconciler{Client: cl}
	// The pass read the record before the admin marked b revoked.
	pass := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1",
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a", FromSpec: true, Verified: true}, {Name: "b"}}}
	if err := r.persistRecord(ctx, s.DeepCopy(), pass, "a", false); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.Suite{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), got); err != nil {
		t.Fatal(err)
	}
	want := []lasuitev1alpha1.RecordedRealm{{Name: "a", FromSpec: true, Verified: true}, {Name: "b", Revoked: true}}
	if !slices.EqualFunc(got.Status.ManagedIdentity.Realms, want, func(x, y lasuitev1alpha1.RecordedRealm) bool {
		return x.Name == y.Name && x.FromSpec == y.FromSpec && x.Verified == y.Verified && x.Revoked == y.Revoked
	}) {
		t.Fatalf("record %+v, want %+v", got.Status.ManagedIdentity.Realms, want)
	}
}

// TestCreateAppRecordsStrictly: the record of a created app is a status write of the Suite like the others, with strict field
// validation (a nit of lsn-security's review of d8d13f21).
func TestCreateAppRecordsStrictly(t *testing.T) {
	ctx := context.Background()
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "suite", Namespace: "acme", UID: "u-suite"}}
	base := fake.NewClientBuilder().WithScheme(rolloutScheme(t)).WithObjects(s).WithStatusSubresource(s).Build()
	if err := base.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	var validations []string
	cl := interceptor.NewClient(base, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			o := &client.SubResourceUpdateOptions{}
			o.ApplyOptions(opts)
			validations = append(validations, o.FieldValidation)
			return c.SubResource(sub).Update(ctx, obj, opts...)
		}})
	r := &SuiteReconciler{Client: cl, APIReader: cl, Scheme: base.Scheme()}
	var grist suiteApp
	for _, a := range suiteApps {
		if a.name == "grist" {
			grist = a
		}
	}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "acme", UID: "u-grist"}}
	if err := r.createApp(ctx, s, grist, g); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(validations, []string{"Strict"}) {
		t.Fatalf("field validations %q, want one Strict", validations)
	}
	// R11 of reviewer B: a strict refusal of old CRDs is ErrCRDsTooOld, and the error carries no text of the object.
	refused := interceptor.NewClient(base, interceptor.Funcs{
		SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return apierrors.NewBadRequest(`{"metadata":{"annotations":{"example.org/marker":"a-value-of-the-object"}}} ` +
				`strict decoding error: unknown field "status.createdApps"`)
		}})
	r = &SuiteReconciler{Client: refused, APIReader: refused, Scheme: base.Scheme()}
	g2 := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist-2", Namespace: "acme", UID: "u-grist-2"}}
	err := r.createApp(ctx, s, grist, g2)
	if !errors.Is(err, ErrCRDsTooOld) || strings.Contains(err.Error(), "a-value-of-the-object") {
		t.Fatalf("a strict refusal: %v", err)
	}
}

// silentListAdmin answers every list of clients with a gateway timeout: Keycloak does not answer.
type silentListAdmin struct {
	keycloak.Admin
}

func (silentListAdmin) ListClients(_ context.Context, realm string) ([]keycloak.OIDCClient, error) {
	return nil, &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusGatewayTimeout}
}

// TestAnUnansweredRelistStopsThePass: the new list that the Secrets of deleted clients wait for gets no answer: the pass stops
// there (keycloakSilent), as for a delete with no answer (a nit of lsn-security's review of d8d13f21).
func TestAnUnansweredRelistStopsThePass(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	f := keycloak.NewFake()
	realm := "ns-acme"
	f.AddRealm(realm, nil, nil)
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "old-a",
		Attributes: map[string]string{keycloak.ManagedAttribute: "ns/acme"}}); err != nil {
		t.Fatal(err)
	}
	list, err := f.ListClients(ctx, realm)
	if err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
	alive, err := r.deleteUnwantedClients(ctx, silentListAdmin{Admin: f}, s, realm, list, map[string]bool{})
	var silent *keycloakSilent
	if !errors.As(err, &silent) {
		t.Fatalf("%v, want keycloakSilent", err)
	}
	if !slices.Equal(alive, []string{"old-a"}) {
		t.Fatalf("alive %v: its Secret stays until a list shows it gone", alive)
	}
}

// failingListAdmin answers every list of clients with a 500.
type failingListAdmin struct {
	keycloak.Admin
}

func (failingListAdmin) ListClients(_ context.Context, realm string) ([]keycloak.OIDCClient, error) {
	return nil, &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusInternalServerError}
}

// TestSecretsStayWhenTheRelistFails holds T4 of lsn-security's R11 verdict on d8d13f21 (SB2): the list that the Secrets of the
// deleted clients wait for fails: every Secret stays, and every client is returned as alive.
func TestSecretsStayWhenTheRelistFails(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	f := keycloak.NewFake()
	realm := "ns-acme"
	f.AddRealm(realm, nil, nil)
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "old-a",
		Attributes: map[string]string{keycloak.ManagedAttribute: "ns/acme"}}); err != nil {
		t.Fatal(err)
	}
	list, err := f.ListClients(ctx, realm)
	if err != nil {
		t.Fatal(err)
	}
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: clientSecretName(s, "old-a")}}
	if err := controllerutil.SetControllerReference(s, sec, scheme); err != nil {
		t.Fatal(err)
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sec).Build()
	r := &SuiteReconciler{Client: cl, Scheme: scheme}
	alive, err := r.deleteUnwantedClients(ctx, failingListAdmin{Admin: f}, s, realm, list, map[string]bool{})
	if err != nil {
		t.Fatalf("an answered list: %v, want no error", err)
	}
	if !slices.Equal(alive, []string{"old-a"}) {
		t.Fatalf("alive %v", alive)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sec), &corev1.Secret{}); err != nil {
		t.Fatalf("the Secret is gone: %v", err)
	}
}

// TestPersistStatusIsStrict holds T7 of lsn-security's R11 verdict on d8d13f21 (ST5): the end-of-pass status write of a Suite asks
// for strict field validation.
func TestPersistStatusIsStrict(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	var validations []string
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s).WithStatusSubresource(s).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, sub string,
			obj client.Object, opts ...client.SubResourceUpdateOption) error {
			o := &client.SubResourceUpdateOptions{}
			o.ApplyOptions(opts)
			validations = append(validations, o.FieldValidation)
			return c.SubResource(sub).Update(ctx, obj, opts...)
		}}).Build()
	pass := &lasuitev1alpha1.Suite{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), pass); err != nil {
		t.Fatal(err)
	}
	pass.Status.Realm = "a-realm"
	if err := (&SuiteReconciler{Client: cl}).persistStatus(ctx, pass); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(validations, []string{"Strict"}) {
		t.Fatalf("field validations %q, want one Strict", validations)
	}
}

// TestCRDsTooOldNamesTheFieldsOnly holds T8 of lsn-security's R11 verdict on d8d13f21 (CT1) with F3: a strict decoding error, as a
// bad request (an update) or as invalid (a merge patch), is ErrCRDsTooOld with the names of the unknown fields and nothing of the
// object; any other bad request is left as it is.
func TestCRDsTooOldNamesTheFieldsOnly(t *testing.T) {
	// The 422 of a merge patch quotes the patched object (%q): a tenant text in it, even one that holds the phrase of a strict
	// decoding error, has its quotes escaped.
	tenant := `{"metadata":{"annotations":{"example.org/marker":"a-value-of-the-object strict decoding error: unknown field \"evil\""}}}`
	object := fmt.Sprintf("%q", tenant)
	strict := `strict decoding error: unknown field "status.managedIdentity", unknown field "status.identityResiduals"`
	for name, err := range map[string]error{
		"bad request": apierrors.NewBadRequest(object + " " + strict),
		"invalid": &apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: http.StatusUnprocessableEntity,
			Reason: metav1.StatusReasonInvalid, Message: "Suite.lasuite.startx.fr \"acme\" is invalid: status: Invalid value: " +
				object + ": " + strict}},
	} {
		got := crdsTooOld(err, "x")
		if !errors.Is(got, ErrCRDsTooOld) || strings.Contains(got.Error(), "a-value-of-the-object") ||
			!strings.Contains(got.Error(), "status.identityResiduals, status.managedIdentity") {
			t.Errorf("%s: %v", name, got)
		}
	}
	other := apierrors.NewBadRequest("the request is not valid")
	if got := crdsTooOld(other, "x"); got != other {
		t.Errorf("another bad request: %v", got)
	}
	onlyTenant := &apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: http.StatusUnprocessableEntity,
		Reason: metav1.StatusReasonInvalid, Message: "Suite.lasuite.startx.fr \"acme\" is invalid: metadata: Invalid value: " + object}}
	if got := crdsTooOld(onlyTenant, "x"); got != onlyTenant {
		t.Errorf("a tenant text with the phrase is relabelled: %v", got)
	}
	if got := crdsTooOld(onlyTenant, "x"); strings.Contains(got.Error(), "evil") && errors.Is(got, ErrCRDsTooOld) {
		t.Errorf("a field of a tenant text is named: %v", got)
	}
}

// TestSecretsOfRevokedClientsGoOnlyWhenUnlisted is the positive control of F6 (lsn-security's review of f684f820): the Secret of a
// revoked client that the new list no longer shows goes, the one of a client that it still shows stays.
func TestSecretsOfRevokedClientsGoOnlyWhenUnlisted(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	objs := make([]client.Object, 0, 2)
	for _, id := range []string{"gone", "still"} {
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: clientSecretName(s, id)}}
		if err := controllerutil.SetControllerReference(s, sec, scheme); err != nil {
			t.Fatal(err)
		}
		objs = append(objs, sec)
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	r := &SuiteReconciler{Client: cl, Scheme: scheme}
	r.secretsOfRevoked(ctx, s, []string{"gone", "still"}, map[string]bool{"still": true})
	if err := cl.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: clientSecretName(s, "gone")}, &corev1.Secret{}); err == nil {
		t.Error("the Secret of a client that the list no longer shows stays")
	}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: clientSecretName(s, "still")}, &corev1.Secret{}); err != nil {
		t.Errorf("the Secret of a client that the list still shows: %v", err)
	}
}

// TestPersistRecordNeverWritesBackAnEmptiedRecord holds S4 of the reviews of f684f820: a stored record that was emptied or
// removed since the pass read it is never written back; only a record derived from the spec is written when none is stored.
func TestPersistRecordNeverWritesBackAnEmptiedRecord(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	for name, c := range map[string]struct {
		stored  *lasuitev1alpha1.IdentityRecord
		derived bool
		written bool
	}{
		"emptied":           {&lasuitev1alpha1.IdentityRecord{PlatformUID: "p1"}, false, false},
		"removed":           {nil, false, false},
		"derived, none yet": {nil, true, true},
		// R7 of reviewer B: revokeIdentitySync makes a record with no realm; the realm derived from the spec is written with
		// Verified, or C2 weakens back into a look.
		"derived, a record without realms": {&lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", IdentitySyncRevoked: true}, true, true},
		"derived, the flag of a record without realms": {&lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", IdentitySyncRevoked: true},
			true, true},
	} {
		s, _ := kindsSuite()
		stored := s.DeepCopy()
		stored.Status.ManagedIdentity = c.stored
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stored).WithStatusSubresource(stored).Build()
		r := &SuiteReconciler{Client: cl}
		rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1",
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a", FromSpec: true, Verified: true}}}
		err := r.persistRecord(ctx, s.DeepCopy(), rec, "a", c.derived)
		got := &lasuitev1alpha1.Suite{}
		if gerr := cl.Get(ctx, client.ObjectKeyFromObject(s), got); gerr != nil {
			t.Fatal(gerr)
		}
		has := got.Status.ManagedIdentity != nil && len(got.Status.ManagedIdentity.Realms) == 1
		if name == "derived, the flag of a record without realms" && has && !got.Status.ManagedIdentity.IdentitySyncRevoked {
			t.Errorf("%s: the derived write drops the flag that the record held", name)
		}
		if has != c.written || (err == nil) != c.written {
			t.Errorf("%s: written %v, err %v", name, has, err)
		}
	}
	// A Suite made again under the same name is not written.
	s, _ := kindsSuite()
	again := s.DeepCopy()
	again.UID = "another-uid"
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(again).WithStatusSubresource(again).Build()
	if err := (&SuiteReconciler{Client: cl}).persistRecord(ctx, s.DeepCopy(), &lasuitev1alpha1.IdentityRecord{
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}, "a", true); err == nil {
		t.Error("a Suite made again: no error")
	}
}

// TestTheDroppedMaximumIsTheOneOfTheCRD ties maxResidualsDropped to the Maximum of status.identityResidualsDropped.
func TestTheDroppedMaximumIsTheOneOfTheCRD(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suiteplatforms.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	crd := string(b)
	i := strings.Index(crd, "identityResidualsDropped:")
	if i < 0 {
		t.Fatal("no identityResidualsDropped in the CRD")
	}
	block := crd[i:min(len(crd), i+1200)]
	if !strings.Contains(block, fmt.Sprintf("maximum: %d", maxResidualsDropped)) {
		t.Errorf("the CRD does not say maximum: %d near identityResidualsDropped", maxResidualsDropped)
	}
}

// TestConditionMessagesAreBounded: a condition message that holds a text of Keycloak is cut on a rune boundary (M2 of lsn-security's
// review of f684f820).
func TestConditionMessagesAreBounded(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	setSuiteIdentity(s, metav1.ConditionFalse, "Test", "a"+strings.Repeat("é", 10000))
	m := s.Status.Conditions[0].Message
	if len(m) > maxConditionMessage || !utf8.ValidString(m) {
		t.Errorf("a message of %d bytes, valid UTF-8 %v", len(m), utf8.ValidString(m))
	}
}

// TestCRDsTooOldNamesAtMostEightFields holds F3c of lsn-security's mutant addendum on f684f820: an error that names many unknown
// fields keeps at most maxUnknownFields of them, within the bound of a condition.
func TestCRDsTooOldNamesAtMostEightFields(t *testing.T) {
	var b strings.Builder
	b.WriteString("strict decoding error: ")
	for i := range 20 {
		fmt.Fprintf(&b, `unknown field "status.f%02d", `, i)
	}
	got := crdsTooOld(apierrors.NewBadRequest(b.String()), "x")
	if !errors.Is(got, ErrCRDsTooOld) || strings.Count(got.Error(), "status.f") != maxUnknownFields || len(got.Error()) > 1024 {
		t.Errorf("%d fields named in %d bytes: %v", strings.Count(got.Error(), "status.f"), len(got.Error()), got)
	}
}

// TestSecretsOfGoneTellsAPassThatStops holds F6c of lsn-security's mutant addendum on f684f820: on the failure or waiting path, a
// new list with no answer stops the pass, and an answered failure does not; neither deletes a Secret.
func TestSecretsOfGoneTellsAPassThatStops(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	f := keycloak.NewFake()
	f.AddRealm("ns-acme", nil, nil)
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: clientSecretName(s, "old-a")}}
	if err := controllerutil.SetControllerReference(s, sec, scheme); err != nil {
		t.Fatal(err)
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sec).Build()
	r := &SuiteReconciler{Client: cl, Scheme: scheme}
	if !r.secretsOfGone(ctx, silentListAdmin{Admin: f}, s, "ns-acme", []string{"old-a"}, true) {
		t.Error("a list with no answer does not stop the pass")
	}
	if r.secretsOfGone(ctx, failingListAdmin{Admin: f}, s, "ns-acme", []string{"old-a"}, true) {
		t.Error("an answered failure stops the pass")
	}
	if r.secretsOfGone(ctx, silentListAdmin{Admin: f}, s, "ns-acme", []string{"old-a"}, false) {
		t.Error("with no Secret to delete, nothing is asked and nothing stops")
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sec), &corev1.Secret{}); err != nil {
		t.Errorf("a Secret went: %v", err)
	}
}

// TestPersistRecordKeepsARemovalOfTheAdmin holds N3 of lsn-security's mutant addendum on f684f820: a realm that the cluster admin
// took out of the record during the pass is not written back, on the first write and on a write that conflicts with the admin's.
func TestPersistRecordKeepsARemovalOfTheAdmin(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	pass := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1",
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a", FromSpec: true, Verified: true}, {Name: "b"}}}
	removed := &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Realms: []lasuitev1alpha1.RecordedRealm{{Name: "b"}}}
	names := func(t *testing.T, cl client.Client, s *lasuitev1alpha1.Suite) []string {
		t.Helper()
		got := &lasuitev1alpha1.Suite{}
		if err := cl.Get(ctx, client.ObjectKeyFromObject(s), got); err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(got.Status.ManagedIdentity.Realms))
		for _, x := range got.Status.ManagedIdentity.Realms {
			out = append(out, x.Name)
		}
		return out
	}
	// Removed before the write.
	s, _ := kindsSuite()
	stored := s.DeepCopy()
	stored.Status.ManagedIdentity = removed.DeepCopy()
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(stored).WithStatusSubresource(stored).Build()
	inPass := s.DeepCopy()
	if err := (&SuiteReconciler{Client: cl}).persistRecord(ctx, inPass, pass, "a", false); err != nil {
		t.Fatal(err)
	}
	if got := names(t, cl, s); !slices.Equal(got, []string{"b"}) {
		t.Errorf("removed before the write: %v, want [b]", got)
	}
	if got := inPass.Status.ManagedIdentity; got == nil || len(got.Realms) != 1 || got.Realms[0].Name != "b" {
		t.Errorf("the record of the pass after the early return: %+v, want the stored one", got)
	}
	// Removed by the write that the patch of the pass conflicts with.
	s, _ = kindsSuite()
	stored = s.DeepCopy()
	stored.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1",
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a", FromSpec: true}, {Name: "b"}}}
	var base client.Client
	conflicted := false
	cl = fake.NewClientBuilder().WithScheme(scheme).WithObjects(stored).WithStatusSubresource(stored).
		WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string,
			obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if !conflicted {
				conflicted = true
				admin := &lasuitev1alpha1.Suite{}
				if err := c.Get(ctx, client.ObjectKeyFromObject(obj), admin); err != nil {
					return err
				}
				admin.Status.ManagedIdentity = removed.DeepCopy()
				if err := c.Status().Update(ctx, admin); err != nil {
					return err
				}
				return apierrors.NewConflict(lasuitev1alpha1.GroupVersion.WithResource("suites").GroupResource(),
					obj.GetName(), errors.New("the admin wrote it"))
			}
			return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
		}}).Build()
	base = cl
	if err := (&SuiteReconciler{Client: base}).persistRecord(ctx, s.DeepCopy(), pass, "a", false); err != nil {
		t.Fatal(err)
	}
	if got := names(t, cl, s); !conflicted || !slices.Equal(got, []string{"b"}) {
		t.Errorf("removed by the conflicting write: %v (conflicted %v), want [b]", got, conflicted)
	}
}

// listOnceThenSilent answers the first list of the clients, and no later one: Keycloak stops answering.
type listOnceThenSilent struct {
	keycloak.Admin
	lists int
}

func (a *listOnceThenSilent) ListClients(ctx context.Context, realm string) ([]keycloak.OIDCClient, error) {
	if a.lists++; a.lists > 1 {
		return nil, &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusGatewayTimeout}
	}
	return a.Admin.ListClients(ctx, realm)
}

// TestAPassThatStopsOnTheRelistIsAFailure holds S6 of lsn-security's review of f684f820: in a realm that the Suite left, a client
// that waits and one that goes, then a new list with no answer: the pass stops there, and it is a failure, so that the realms not
// reached are named.
func TestAPassThatStopsOnTheRelistIsAFailure(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	f := keycloak.NewFake()
	realm := "ns-acme"
	// Marked with the UID of the Suite (decision I): the realm is the Suite's whatever the state of the marking.
	if err := f.CreateRealm(ctx, identity.StampedRealm(realm, s)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"docs", "drive"} {
		if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: id,
			Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
			t.Fatal(err)
		}
	}
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme}
	res := r.revokeIn(ctx, &listOnceThenSilent{Admin: f}, s, sp, nil, realm, map[string]string{"docs": "waits for Docs"}, "",
		true)
	if !res.hung || !res.failed {
		t.Fatalf("%+v, want hung and failed", res)
	}
}

// TestCRDsTooOldLeavesAnUnnamedFieldAlone: a strict decoding error whose field is not one that the bounded pattern names (a name
// over 128 characters) is left as it is, never relabelled without its fields.
func TestCRDsTooOldWithNoBoundedFieldNamesNone(t *testing.T) {
	err := apierrors.NewBadRequest(`strict decoding error: unknown field "status.` + strings.Repeat("x", 200) + `"`)
	if got := crdsTooOld(err, "x"); !errors.Is(got, ErrCRDsTooOld) || strings.Contains(got.Error(), "xxxx") {
		t.Errorf("a strict refusal with a field that is not named: %v, want the CRDs too old with no text of the API", got)
	}
}

// TestTheIdentityTextsKeepTheAnswersOut holds S10 and S5 of lsn-main's review of 2cfb85af: a Keycloak that does not answer gives
// a fixed text in IdentityReady (no URL, no address); a realm that the record names is never one to remove; the hint to set
// spec.identity.realm comes only when it is not set.
func TestTheIdentityTextsKeepTheAnswersOut(t *testing.T) {
	s, sp := kindsSuite()
	sp.UID = "p1"
	r := &SuiteReconciler{}
	_, _ = r.realmProblem(context.Background(), s, "cannot read realm a", keycloak.TransportError("read realm a", &url.Error{Op: "Get",
		URL: "https://kc.example.org/admin/realms/a", Err: errors.New("dial tcp 192.0.2.10:443: connect: connection refused")}))
	m := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady).Message
	if strings.Contains(m, "example.org") || strings.Contains(m, "192.0.2.10") || !strings.Contains(m, "did not answer") {
		t.Errorf("a Keycloak that does not answer: %q", m)
	}
	// S1 of lsn-security's R11 on 13e82922: an error of the API server never reaches the team as it is (a webhook and its address,
	// the service account of the operator, the text of a conflict); it is no word about Keycloak, and it ends the pass.
	for name, kube := range map[string]error{
		"a forbidden": apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "x",
			errors.New("User \"system:serviceaccount:operator-ns:operator-sa\" cannot patch")),
		"a webhook": apierrors.NewInternalError(errors.New(`failed calling webhook "w.example.org": Post ` +
			`"https://w.operator-ns.svc:443/validate": dial tcp 192.0.2.10:443: connect: connection refused`)),
		"a conflict": apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, "x", errors.New("the object has been modified")),
	} {
		_, err := r.realmProblem(context.Background(), s, "cannot apply the Secret", kube)
		m := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady).Message
		if err == nil || strings.Contains(m, "Keycloak did not answer") || strings.Contains(m, "operator-sa") ||
			strings.Contains(m, "192.0.2.10") || strings.Contains(m, "example.org") || strings.Contains(m, "modified") ||
			!strings.Contains(m, "Kubernetes API refused or failed") {
			t.Errorf("%s: %q, %v", name, m, err)
		}
	}
	// S7: never "remove" what the operator cannot read, never more rights for a state that a team may cause.
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	untagged := &keycloak.Realm{Name: "a", Attributes: map[string]string{"x": "y"}}
	for name, m := range map[string]string{
		"a refusal":        unownedRealmMessage(s, sp, "a", nil, &keycloak.Error{Status: http.StatusForbidden}),
		"no attributes":    unownedRealmMessage(s, sp, "a", &keycloak.Realm{Name: "a"}, nil),
		"recorded, no tag": unownedRealmMessage(s, sp, "a", untagged, nil),
	} {
		if strings.Contains(m, "remove") || strings.Contains(m, "rights") {
			t.Errorf("%s: %q", name, m)
		}
	}
	if m := unownedRealmMessage(s, sp, "a", untagged, nil); !strings.Contains(m, "puts back its attribute") {
		t.Errorf("a recorded realm without its tag: %q", m)
	}
	if m := unownedRealmMessage(s, sp, "b", untagged, nil); !strings.Contains(m, "set spec.identity.realm") {
		t.Errorf("an unset realm: %q", m)
	}
	s.Spec.Identity.Realm = "b"
	if m := unownedRealmMessage(s, sp, "b", untagged, nil); !strings.Contains(m, "make it again with another realm") {
		t.Errorf("a set realm: %q", m)
	}
}

// probeUnusableAdmin answers every realm read with a 404 whose list was a JSON list over the bounds of the operator.
type probeUnusableAdmin struct {
	keycloak.Admin
}

func (probeUnusableAdmin) GetRealm(_ context.Context, name string) (*keycloak.Realm, error) {
	return nil, &keycloak.Error{Op: "read realm " + name, Status: http.StatusNotFound, Unconfirmed: true, ProbeUnusable: true,
		ProbeOverBounds: true}
}

// TestTheAdminAPIWorksWhenTheProbeAnswered holds S1 of the reviews of 2cfb85af: a list of the realms over the bounds of the operator
// never makes the platform, and every Suite, not ready.
func TestTheAdminAPIWorksWhenTheProbeAnswered(t *testing.T) {
	if why, refused := adminAPIReady(context.Background(), probeUnusableAdmin{Admin: keycloak.NewFake()}); why != "" || refused {
		t.Errorf("a 404 whose list answered: %q, %v", why, refused)
	}
	if !keycloakAnswered(&keycloak.Error{Unusable: true}) || keycloakAnswered(errors.New("keycloak answered 302")) {
		t.Error("an unusable answer is an answer, a refused redirect is none")
	}
}

// TestThePlatformConditionIsBounded holds S9 of lsn-main's review of 2cfb85af.
func TestThePlatformConditionIsBounded(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	setIdentity(sp, metav1.ConditionFalse, "Test", "a"+strings.Repeat("é", 100000))
	if m := sp.Status.Conditions[0].Message; len(m) > maxConditionMessage || !utf8.ValidString(m) {
		t.Errorf("a message of %d bytes", len(m))
	}
	if v := capText("a" + strings.Repeat("é", 1000)); len(v) > 256 || !utf8.ValidString(v) {
		t.Errorf("a value of %d bytes", len(v))
	}
}

// TestALiveReadOfAnotherSuiteEndsTheCleanup: a Suite made again under the name of the deleted one (another UID) is not its record:
// nothing is recorded for the deleted one (the reviews of 2cfb85af).
func TestALiveReadOfAnotherSuiteEndsTheCleanup(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	sp.UID = "p1"
	again := s.DeepCopy()
	again.UID = "another-uid"
	again.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: "p1", Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "a"}}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, again).WithStatusSubresource(sp, again).Build()
	r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
	if err := r.residualsWhenNotEnrolled(ctx, s); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), got); err != nil {
		t.Fatal(err)
	}
	if len(got.Status.IdentityResiduals) != 0 {
		t.Errorf("the record of another Suite gave entries: %+v", got.Status.IdentityResiduals)
	}
}

// TestAnUnansweredRelistOfTheSyncClientStopsThePass: after the delete of the identity sync client, a new list with no answer stops
// the pass (syncHung), as a delete with no answer does (lsn-security's review of 2cfb85af).
func TestAnUnansweredRelistOfTheSyncClientStopsThePass(t *testing.T) {
	ctx := context.Background()
	s, _ := kindsSuite()
	f := keycloak.NewFake()
	realm := "ns-acme"
	f.AddRealm(realm, nil, nil)
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID,
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{}
	if got := r.revokeSyncIn(ctx, &listOnceThenSilent{Admin: f}, realm, identity.Owner(s)); got != syncHung {
		t.Errorf("verdict %v, want syncHung", got)
	}
}

// gateAdmin answers the read of a realm with realm and err.
type gateAdmin struct {
	keycloak.Admin
	realm *keycloak.Realm
	err   error
}

func (g gateAdmin) GetRealm(context.Context, string) (*keycloak.Realm, error) { return g.realm, g.err }

// TestTheGatesMeasureKeycloak holds the gate design of lsn-main and lsn-security on a979a23f: before a step that cannot be undone,
// only Keycloak's own JSON 404 of a realm that is not there, or a confirmed 404, opens the gate; readiness takes any answer of the
// token but 401.
func TestTheGatesMeasureKeycloak(t *testing.T) {
	ctx := context.Background()
	unconfirmed := func(set func(*keycloak.Error)) *keycloak.Error {
		e := &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true}
		set(e)
		return e
	}
	closed := map[string]error{
		"a WAF HTML 200 (unusable)":       &keycloak.Error{Op: "read realm x", Unusable: true},
		"an HTML 404, list refused":       unconfirmed(func(e *keycloak.Error) { e.ProbeForbidden = true }),
		"a JSON 404 of another message":   unconfirmed(func(e *keycloak.Error) { e.ProbeForbidden = true }),
		"a 404 listed (a proxy)":          unconfirmed(func(e *keycloak.Error) { e.ProbeListed = true }),
		"a 404 whose list did not answer": unconfirmed(func(e *keycloak.Error) { e.ProbeUnanswered = true }),
		"a 403":                           &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden},
		"401":                             &keycloak.Error{Op: "read realm x", Status: http.StatusUnauthorized},
		"a login error":                   &keycloak.Error{Op: "log in", Status: http.StatusForbidden, Login: true},
		"no answer": keycloak.TransportError("read realm x", &url.Error{Op: "Get", URL: "https://kc.example.org",
			Err: errors.New("refused")}),
		"a redirect": errors.New("keycloak answered 302, which is not an answer that the operator takes"),
	}
	for name, err := range closed {
		if why := adminAPIProven(ctx, gateAdmin{err: err}); why == "" {
			t.Errorf("%s: the gate is open", name)
		}
	}
	if why := adminAPIProven(ctx, gateAdmin{realm: &keycloak.Realm{Name: checkRealm}}); why == "" {
		t.Error("a realm of the name of the check that someone made opens the gate")
	}
	open := map[string]error{
		"Keycloak's JSON 404": unconfirmed(func(e *keycloak.Error) { e.AdminNotFound, e.ProbeForbidden, e.ProbeForbiddenJSON = true, true, true }),
		"a confirmed 404":     &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound},
	}
	for name, err := range open {
		if why := adminAPIProven(ctx, gateAdmin{err: err}); why != "" {
			t.Errorf("%s: the gate is closed: %q", name, why)
		}
	}
	// Readiness: the answers of Keycloak that say that it took the token, and nothing else (S4 of lsn-main's review of 374d9fdb).
	for name, err := range map[string]error{
		"Keycloak's JSON 404": unconfirmed(func(e *keycloak.Error) {
			e.AdminNotFound, e.ProbeForbidden, e.ProbeForbiddenJSON = true, true, true
		}),
		"a confirmed 404":                 &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound},
		"a 404 whose list is over bounds": unconfirmed(func(e *keycloak.Error) { e.ProbeUnusable, e.ProbeOverBounds = true, true }),
		"a 404 whose list names it":       unconfirmed(func(e *keycloak.Error) { e.ProbeListed = true }),
		"a 403":                           &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden, JSONBody: true},
	} {
		if why, refused := adminAPIReady(ctx, gateAdmin{err: err}); why != "" || refused {
			t.Errorf("readiness, %s: %q %v", name, why, refused)
		}
	}
	for name, err := range map[string]error{
		"a 500":                         &keycloak.Error{Op: "read realm x", Status: http.StatusInternalServerError},
		"a WAF HTML 200":                &keycloak.Error{Op: "read realm x", Unusable: true},
		"a page 404, list refused":      unconfirmed(func(e *keycloak.Error) { e.ProbeForbidden = true }),
		"a page 404, list unanswered":   unconfirmed(func(e *keycloak.Error) { e.ProbeUnanswered = true }),
		"a 404 whose list got 401":      unconfirmed(func(e *keycloak.Error) { e.ProbeStatus = http.StatusUnauthorized }),
		"a 404 whose list login failed": unconfirmed(func(e *keycloak.Error) { e.ProbeLogin = true }),
		"a redirect":                    &keycloak.Error{Op: "read realm x", Status: http.StatusFound},
		"a 403 whose body was not JSON": &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden},
	} {
		if why, _ := adminAPIReady(ctx, gateAdmin{err: err}); why == "" {
			t.Errorf("readiness, %s: ready", name)
		}
	}
	if _, refused := adminAPIReady(ctx, gateAdmin{err: &keycloak.Error{Status: http.StatusUnauthorized, JSONBody: true,
		KeycloakError: "HTTP 401 Unauthorized"}}); !refused {
		t.Error("readiness: Keycloak's 401 is not a refusal")
	}
	// F4 of lsn-main's list on 2fbec518: a 401 page is no refusal, so the client is not made again on it.
	if why, refused := adminAPIReady(ctx, gateAdmin{err: &keycloak.Error{Status: http.StatusUnauthorized}}); refused || why == "" {
		t.Errorf("readiness: a 401 page: %q, refused %v", why, refused)
	}
}

// TestTheCheckRealmIsNoSuiteRealm holds M2 of lsn-main's review of a979a23f: the pattern of spec.identity.realm in the CRD refuses
// the name of the realm of the check, so no Suite can make it.
func TestTheCheckRealmIsNoSuiteRealm(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suites.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The pattern of spec.identity.realm itself, in every version of the CRD, not any pattern of the file (S9 of lsn-main's review
	// of 374d9fdb).
	var crd apiextensionsv1.CustomResourceDefinition
	if err := sigsyaml.Unmarshal(b, &crd); err != nil {
		t.Fatal(err)
	}
	if len(crd.Spec.Versions) == 0 {
		t.Fatal("the CRD has no version")
	}
	for _, v := range crd.Spec.Versions {
		pattern := v.Schema.OpenAPIV3Schema.Properties["spec"].Properties["identity"].Properties["realm"].Pattern
		if pattern == "" {
			t.Fatalf("%s: spec.identity.realm has no pattern", v.Name)
		}
		if regexp.MustCompile(pattern).MatchString(checkRealm) {
			t.Errorf("%s: the pattern %s of spec.identity.realm takes %q", v.Name, pattern, checkRealm)
		}
	}
}

// TestAStaleCopyOfAReplacedSuiteStopsTheDeletion holds S4 of lsn-main's review of a979a23f: the deletion of a Suite whose name was
// made again (another UID) touches nothing of the new one.
func TestAStaleCopyOfAReplacedSuiteStopsTheDeletion(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	sp.Spec.Namespace = "platform-ns"
	s.Finalizers = []string{lasuitev1alpha1.Finalizer}
	now := metav1.Now()
	s.DeletionTimestamp = &now
	again := s.DeepCopy()
	again.UID, again.DeletionTimestamp = "another-uid", nil
	// The OpenSearch user of the new Suite, matched by its name and labels only (T4 of lsn-main's review of 374d9fdb).
	user := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "platform-ns",
		Name: infra.OpenSearchUserSecretName(s.Namespace, s.Name), Labels: infra.Labels(s.Name)}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(again, sp, user).WithStatusSubresource(again).Build()
	if _, err := (&SuiteReconciler{Client: cl, Scheme: scheme}).reconcileDelete(ctx, s); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.Suite{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), got); err != nil {
		t.Fatal(err)
	}
	if !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
		t.Error("the finalizer of the new Suite went")
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(user), &corev1.Secret{}); err != nil {
		t.Errorf("the OpenSearch user of the new Suite: %v", err)
	}
	// The control: the same objects, with no new Suite, go (the stale copy is the live one).
	s.UID = "u1"
	live := s.DeepCopy()
	live.ResourceVersion = ""
	cl = fake.NewClientBuilder().WithScheme(scheme).WithObjects(live, sp, user.DeepCopy()).WithStatusSubresource(live).Build()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	if err := (&SuiteReconciler{Client: cl, Scheme: scheme}).deleteOpenSearchAccess(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(user), &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Errorf("the control: the OpenSearch user of the Suite itself stays: %v", err)
	}
}

// emptyLegacyFind answers the clientId lookup of the client of v0.5 with nothing, as a lost right or a proxy does.
type emptyLegacyFind struct {
	keycloak.Admin
}

func (a emptyLegacyFind) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		return nil, &keycloak.Error{Op: "find client " + clientID, Status: http.StatusNotFound}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// noControlFind answers the clientId lookup of master-realm with nothing too: the admin may not view the clients of master.
type noControlFind struct {
	emptyLegacyFind
}

func (a noControlFind) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == keycloak.MasterRealmClient {
		return nil, &keycloak.Error{Op: "find client " + clientID, Status: http.StatusNotFound}
	}
	return a.emptyLegacyFind.FindClient(ctx, realm, clientID)
}

// rolesNotTaken grants no client role, and says it did.
type rolesNotTaken struct {
	keycloak.Admin
}

func (rolesNotTaken) GrantClientRoles(context.Context, string, string, keycloak.ClientRoles) error {
	return nil
}

// TestTheLegacyClientGoesOnlyOnceItsRolesAreHeld holds MC of lsn-main's review of 374d9fdb, with the fixture of lsn-security's
// replay: the client of v0.5 holds the realm role create-realm and the client role acme-realm/manage-realm. copyRoles and
// removeLegacyClient see it the same way (the list of its clientId, with master-realm as the control); it is deleted only once the
// own client holds its roles, and gone only once a new lookup no longer shows it.
func TestTheLegacyClientGoesOnlyOnceItsRolesAreHeld(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	_, sp := kindsSuite()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), Scheme: scheme}
	const own = "lsn-operator-dev"
	for name, tc := range map[string]struct {
		wrap        func(keycloak.Admin) keycloak.Admin
		fails, kept bool
		realms      int
		noMove      bool // the roles were not given at the move: the step gives them itself
	}{
		"roles not given at the move":       {wrap: func(a keycloak.Admin) keycloak.Admin { return a }, noMove: true},
		"a whole view":                      {wrap: func(a keycloak.Admin) keycloak.Admin { return a }},
		"its clientId answers nothing":      {wrap: func(a keycloak.Admin) keycloak.Admin { return emptyLegacyFind{Admin: a} }, kept: true},
		"neither it nor master-realm":       {wrap: func(a keycloak.Admin) keycloak.Admin { return noControlFind{emptyLegacyFind{Admin: a}} }, fails: true, kept: true},
		"a delete that does not take":       {wrap: func(a keycloak.Admin) keycloak.Admin { return lyingDeleteAdmin{Admin: a} }, fails: true, kept: true},
		"client roles that are not granted": {wrap: func(a keycloak.Admin) keycloak.Admin { return rolesNotTaken{Admin: a} }, fails: true, kept: true},
		"too many roles to copy": {wrap: func(a keycloak.Admin) keycloak.Admin {
			return legacyStep{Admin: a, how: "too many roles", deleted: new(bool)}
		}, fails: true, kept: true},
		"60 realms of v0.5": {wrap: func(a keycloak.Admin) keycloak.Admin { return a }, realms: 60},
	} {
		f := keycloak.NewFake()
		legacyID, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
		if err != nil {
			t.Fatal(err)
		}
		ownID, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}})
		if err != nil {
			t.Fatal(err)
		}
		legacyUser, _ := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, legacyID)
		ownUser, _ := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, ownID)
		if err := f.AddRealmRoles(ctx, keycloak.MasterRealm, legacyUser, "create-realm"); err != nil {
			t.Fatal(err)
		}
		if err := f.AddClientRoles(ctx, keycloak.MasterRealm, legacyUser, "acme-realm", "manage-realm"); err != nil {
			t.Fatal(err)
		}
		for i := range tc.realms {
			// 18 roles per realm, not a live read: Keycloak 26.0.0 gives the creator of a realm 17 (impersonation only as a composite
			// of the admin of master), so the bounds sized on these stay on the safe side (lsn-main's nit on 9b97d782).
			_ = f.AddClientRoles(ctx, keycloak.MasterRealm, legacyUser, fmt.Sprintf("realm%02d-realm", i), "manage-realm", "view-realm",
				"manage-users", "query-users", "view-users", "manage-clients", "view-clients", "query-clients", "create-client",
				"impersonation", "manage-authorization", "manage-events", "manage-identity-providers", "query-groups", "query-realms",
				"view-authorization", "view-events", "view-identity-providers")
		}
		admin := tc.wrap(f)
		// The move gives the roles first, on the same view as the delete.
		if !tc.noMove {
			if old, err := masterClient(ctx, admin, identity.LegacyOperatorClientID); err == nil {
				if err := copyRoles(ctx, admin, old, own); err != nil && !tc.fails {
					t.Errorf("%s: copyRoles: %v", name, err)
				}
			}
		}
		_, _, _, err = r.removeLegacyClient(ctx, sp, admin, own)
		still := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
		if (err != nil) != tc.fails || still != tc.kept {
			t.Errorf("%s: %v, kept %v; want an error %v, kept %v", name, err, still, tc.fails, tc.kept)
		}
		if !still && len(f.ClientRoles(keycloak.MasterRealm, ownUser)) != 1+18*tc.realms {
			t.Errorf("%s: the client of v0.5 went with %d client roles given", name, len(f.ClientRoles(keycloak.MasterRealm, ownUser)))
		}
		if still && tc.kept && name == "too many roles to copy" && len(f.ClientRoles(keycloak.MasterRealm, ownUser)) != 0 {
			t.Errorf("%s: a partial copy", name)
		}
		if !still && (!slices.Contains(f.RealmRoles(keycloak.MasterRealm, ownUser), "create-realm") ||
			!slices.Contains(f.ClientRoles(keycloak.MasterRealm, ownUser), "acme-realm/manage-realm")) {
			t.Errorf("%s: the client of v0.5 went before its roles were given: %v %v", name,
				f.RealmRoles(keycloak.MasterRealm, ownUser), f.ClientRoles(keycloak.MasterRealm, ownUser))
		}
	}
}

// TestKeycloakTextKeepsTheTransportOut holds S5 of lsn-main's review of a979a23f: a transport error in a platform text is a fixed
// text; any other error keeps its own.
func TestKeycloakTextKeepsTheTransportOut(t *testing.T) {
	ctx := context.Background()
	m := keycloakText(ctx, keycloak.TransportError("read realm x", &url.Error{Op: "Get", URL: "https://kc.example.org/admin",
		Err: errors.New("dial tcp 192.0.2.10:443")}))
	if strings.Contains(m, "example.org") || strings.Contains(m, "192.0.2.10") || !strings.Contains(m, "did not answer") {
		t.Errorf("a transport error: %q", m)
	}
	if m := keycloakText(ctx, &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden}); !strings.Contains(m, "403") {
		t.Errorf("an answer of Keycloak: %q", m)
	}
	// An error of the Kubernetes API is no word about Keycloak (S3 of lsn-main's review of 374d9fdb).
	for _, kube := range []error{context.DeadlineExceeded, &url.Error{Op: "Put", URL: "https://api.example.org/api/v1/secrets",
		Err: errors.New("timeout")}, apierrors.NewTimeoutError("the write took too long", 1)} {
		if m := keycloakText(ctx, kube); strings.Contains(m, "Keycloak did not answer") {
			t.Errorf("an error of the Kubernetes API reads as Keycloak's: %q", m)
		}
	}
}

// TestA409MakesALookOfAnotherOwnersRealmOnly: after a 409, only a realm shown whole with another owner becomes a look. A realm of
// this Suite (a pass that made it at the same time), a stripped view and an unread realm keep their entry, so that S8 still holds
// for them.
func TestA409MakesALookOfAnotherOwnersRealmOnly(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "mine"}, {Name: "theirs"}, {Name: "hidden"}, {Name: "bare"}, {Name: "gone"},
			{Name: "followed", Verified: true}, {Name: "marked-other"}, {Name: "marked-mine"}}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, s).WithStatusSubresource(sp, s).Build()
	kc := keycloak.NewFake()
	for realm, owner := range map[string]string{"mine": identity.Owner(s), "theirs": "other-ns/other", "hidden": "other-ns/other",
		"bare": "other-ns/other", "followed": "other-ns/other"} {
		if err := kc.CreateRealm(ctx, identity.DesiredRealm(realm, owner)); err != nil {
			t.Fatal(err)
		}
	}
	kc.Stripped = map[string]bool{"hidden": true}
	kc.SetRealmSettings("bare", func(x *keycloak.Realm) { x.Attributes = map[string]string{} }) // S5: an empty map hides the owner
	// Decision I (C1): tagged with this Suite and marked by another Suite of its name is another owner too; marked with its own
	// UID is the Suite's.
	marked := identity.DesiredRealm("marked-other", identity.Owner(s))
	marked.Attributes[identity.StampAttribute] = "99999999-9999-9999-9999-999999999999"
	for _, realm := range []keycloak.Realm{marked, identity.StampedRealm("marked-mine", s)} {
		if err := kc.CreateRealm(ctx, realm); err != nil {
			t.Fatal(err)
		}
	}
	r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
	for _, realm := range []string{"mine", "theirs", "hidden", "bare", "gone", "followed", "marked-other", "marked-mine"} {
		if err := cl.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
			t.Fatal(err)
		}
		r.lookOnlyUnlessOurs(ctx, kc, s, sp, realm)
	}
	stored := &lasuitev1alpha1.Suite{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), stored); err != nil {
		t.Fatal(err)
	}
	looks := map[string]bool{}
	for _, e := range stored.Status.ManagedIdentity.Realms {
		looks[e.Name] = e.FromSpec
	}
	if want := map[string]bool{"mine": false, "theirs": true, "hidden": false, "bare": false, "gone": false,
		"followed": false, "marked-other": true, "marked-mine": false}; !maps.Equal(looks, want) {
		t.Fatalf("looks %v, want %v", looks, want)
	}
}

// createdForAnother answers the create of a realm with success, and makes it tagged with another owner: a race with another Suite,
// or something in front of Keycloak.
type createdForAnother struct {
	*keycloak.Fake
}

func (a createdForAnother) CreateRealm(ctx context.Context, want keycloak.Realm) error {
	return a.Fake.CreateRealm(ctx, identity.DesiredRealm(want.Name, "other-ns/other"))
}

// TestARealmReadAgainWithAnotherOwnerIsALook holds T6 of lsn-main's review of 374d9fdb: a realm whose create answered, and that
// read again shows another owner, becomes a look in the record (no entry at deletion), with RealmConflict; a realm shown with an
// empty map of attributes is a stripped view, never one of another owner (S5).
func TestARealmReadAgainWithAnotherOwnerIsALook(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, sp := kindsSuite()
	sp.UID = "p1"
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, s).WithStatusSubresource(sp, s).Build()
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: cl, Recorder: events.NewFakeRecorder(5)}
	made, _, err := r.createRealm(ctx, createdForAnother{keycloak.NewFake()}, s, sp, identity.DesiredRealm("acme", identity.Owner(s)), false)
	if made || err != nil {
		t.Fatalf("made %v, %v", made, err)
	}
	stored := &lasuitev1alpha1.Suite{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(s), stored); err != nil {
		t.Fatal(err)
	}
	if rec := stored.Status.ManagedIdentity; rec == nil || !slices.ContainsFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == "acme" && x.FromSpec }) {
		t.Errorf("record %+v, want acme as a look", rec)
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); c == nil ||
		c.Reason != lasuitev1alpha1.ReasonRealmConflict {
		t.Errorf("condition %+v, want RealmConflict", c)
	}
	// An empty map of attributes: no owner is shown, so nothing is decided on it.
	f := keycloak.NewFake()
	f.AddRealm("bare", nil, nil)
	f.SetRealmSettings("bare", func(x *keycloak.Realm) { x.Attributes = map[string]string{} })
	if m := unownedRealmMessage(s, sp, "bare", mustRealm(t, f, "bare"), nil); !strings.Contains(m, "without its attributes") {
		t.Errorf("an empty map of attributes: %q", m)
	}
}

func mustRealm(t *testing.T, f *keycloak.Fake, name string) *keycloak.Realm {
	t.Helper()
	got, err := f.GetRealm(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestTheJSON404TakesAnAllowListOfProbes holds F-A of lsn-main's early note on ef05e0d1 and its binding ruling on ProbeOverBounds:
// Keycloak's own JSON 404 opens the gate only with a list that confirmed it or was refused; with a list that got 401, a refused
// login, a 404, no answer, a page or an object, the gate is closed and the platform not ready; with a list over its bounds, the gate
// is closed, says why and the way out, and the platform is ready. A page 404 with a list over its bounds is ready, and closed.
func TestTheJSON404TakesAnAllowListOfProbes(t *testing.T) {
	ctx := context.Background()
	probe := func(adminNotFound bool, set func(*keycloak.Error)) *keycloak.Error {
		e := &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, AdminNotFound: adminNotFound}
		set(e)
		return e
	}
	over := func(e *keycloak.Error) { e.ProbeUnusable, e.ProbeOverBounds = true, true }
	for name, tc := range map[string]struct {
		err         error
		open, ready bool
		note        string
	}{
		"JSON 404, list 401":                 {err: probe(true, func(e *keycloak.Error) { e.ProbeStatus = http.StatusUnauthorized })},
		"JSON 404, list login":               {err: probe(true, func(e *keycloak.Error) { e.ProbeLogin = true })},
		"JSON 404, list 404":                 {err: probe(true, func(e *keycloak.Error) { e.ProbeStatus = http.StatusNotFound })},
		"JSON 404, list unanswered":          {err: probe(true, func(e *keycloak.Error) { e.ProbeUnanswered = true })},
		"JSON 404, list a page":              {err: probe(true, func(e *keycloak.Error) { e.ProbeUnusable = true })},
		"page 404, list a page":              {err: probe(false, func(e *keycloak.Error) { e.ProbeUnusable = true })},
		"JSON 404, list over bounds":         {err: probe(true, over), ready: true, note: "over the operator's bounds"},
		"page 404, list over bounds":         {err: probe(false, over), ready: true},
		"JSON 404, list refused":             {err: probe(true, func(e *keycloak.Error) { e.ProbeForbidden, e.ProbeForbiddenJSON = true, true }), open: true, ready: true},
		"JSON 404, list empty or a 403 page": {err: probe(true, func(e *keycloak.Error) { e.ProbeForbidden = true })},
		"a confirmed 404":                    {err: &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound}, open: true, ready: true},
	} {
		why := adminAPIProven(ctx, gateAdmin{err: tc.err})
		if (why == "") != tc.open || tc.note != "" && !strings.Contains(why, tc.note) {
			t.Errorf("%s: gate %q, want open %v", name, why, tc.open)
		}
		if ready, _ := adminAPIReady(ctx, gateAdmin{err: tc.err}); (ready == "") != tc.ready {
			t.Errorf("%s: readiness %q, want ready %v", name, ready, tc.ready)
		}
	}
}

// TestA403PageIsNotReady holds S-b of lsn-main's verdict on ef05e0d1 with the real client: a 403 of the realm of the check is ready
// only when its body is JSON, as Keycloak's own; a page of something in front of it is not.
func TestA403PageIsNotReady(t *testing.T) {
	for name, tc := range map[string]struct {
		ct, body string
		ready    bool
	}{
		"Keycloak's 403":  {"application/json", `{"error":"HTTP 403 Forbidden"}`, true},
		"a page":          {"text/html", "<html><body>Forbidden</body></html>", false},
		"an empty object": {"application/json", "{}", false},
		"another message": {"application/json", `{"message":"Forbidden"}`, false},
		"a null error":    {"application/json", `{"error":null}`, false},
		"an error number": {"application/json", `{"error":5}`, false},
		"Spring":          {"application/json", `{"timestamp":"t","status":403,"error":"Forbidden","path":"/admin/realms"}`, false},
		"no body":         {"text/plain", "", false},
		// lsn-main's verdict on f8cb1241: a description that is no text, and a body over the 4 KiB of an error.
		"a description not a text": {"application/json", `{"error":"HTTP 403 Forbidden","error_description":5}`, false},
		"over 4 KiB":               {"application/json", `{"error":"` + strings.Repeat("x", 5<<10) + `"}`, false},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"t","expires_in":300,"token_type":"Bearer"}`)
				return
			}
			w.Header().Set("Content-Type", tc.ct)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, tc.body)
		}))
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		admin, err := keycloak.New(keycloak.Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second},
			keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "s"})
		if err != nil {
			t.Fatal(err)
		}
		if why, _ := adminAPIReady(context.Background(), admin); (why == "") != tc.ready {
			t.Errorf("%s: readiness %q, want ready %v", name, why, tc.ready)
		}
		if why := adminAPIProven(context.Background(), admin); why == "" {
			t.Errorf("%s: a 403 opens the gate", name)
		}
		srv.Close()
	}
}

// shiftingLegacy shows the client of v0.5 at the first lookup, then gone or as another client, as a rename or replicas that disagree
// do; it counts the deletes.
type shiftingLegacy struct {
	keycloak.Admin
	how              string
	lookups, deletes *int
}

func (a shiftingLegacy) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID != identity.LegacyOperatorClientID {
		return a.Admin.FindClient(ctx, realm, clientID)
	}
	*a.lookups++
	c, err := a.Admin.FindClient(ctx, realm, clientID)
	switch {
	case err != nil || *a.lookups == 1:
		return c, err
	case a.how == "gone":
		return nil, &keycloak.Error{Op: "find client " + clientID, Status: http.StatusNotFound, Message: "no such client"}
	}
	c.ID = "another-id"
	return c, nil
}

func (a shiftingLegacy) DeleteClient(ctx context.Context, realm, id string) error {
	*a.deletes++
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestTheLegacyClientIsDeletedOnlyAsItWasRead holds MD of lsn-main's verdict on ef05e0d1: a client of v0.5 that is gone, or is another
// one, when the copy or the check reads it again, is an error, and nothing is deleted.
func TestTheLegacyClientIsDeletedOnlyAsItWasRead(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	_, sp := kindsSuite()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), Scheme: scheme}
	for _, how := range []string{"gone", "renamed"} {
		f := keycloak.NewFake()
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
			t.Fatal(err)
		}
		grantRoles(f, identity.LegacyOperatorClientID, "acme-realm")
		lookups, deletes := 0, 0
		_, _, _, err := r.removeLegacyClient(ctx, sp, shiftingLegacy{Admin: f, how: how, lookups: &lookups, deletes: &deletes}, "lsn-operator-dev")
		want := map[string]string{"gone": "is gone since it was read", "renamed": "is another one than the one read before"}[how]
		if err == nil || !strings.Contains(err.Error(), want) || deletes != 0 ||
			f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: %v, %d deletes", how, err, deletes)
		}
	}
}

// listsInTurn answers the lists of the clients in turn, then as the Fake does.
type listsInTurn struct {
	keycloak.Admin
	lists [][]keycloak.OIDCClient
	n     *int
}

func (a listsInTurn) ListClients(ctx context.Context, realm string) ([]keycloak.OIDCClient, error) {
	*a.n++
	if *a.n <= len(a.lists) {
		return a.lists[*a.n-1], nil
	}
	return a.Admin.ListClients(ctx, realm)
}

// TestAnEmptyListIsNeverAllGone holds Q3, Q4, Q5 and Q7 of lsn-security's addendum on ef05e0d1: an empty list of all the clients,
// with no error, keeps every Secret, is never the end of the identity sync client before or after its delete.
func TestAnEmptyListIsNeverAllGone(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	s, _ := kindsSuite()
	f := keycloak.NewFake()
	f.AddRealm("acme", nil, nil)
	sync := keycloak.OIDCClient{ID: "sync-1", ClientID: identity.IdentitySyncClientID,
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(s).Build(), Scheme: scheme}
	// Q5: the first list is empty: no verdict of gone.
	n := 0
	if got := r.revokeSyncIn(ctx, listsInTurn{Admin: f, lists: [][]keycloak.OIDCClient{{}}, n: &n}, "acme", identity.Owner(s)); got == syncGone {
		t.Error("an empty first list is the end of the sync client")
	}
	// Q7: the list after the delete is empty: the delete is not proven.
	n = 0
	if got := r.revokeSyncIn(ctx, listsInTurn{Admin: f, lists: [][]keycloak.OIDCClient{{sync}, {}}, n: &n}, "acme",
		identity.Owner(s)); got != syncFailed {
		t.Errorf("an empty list after the delete: %v, want syncFailed", got)
	}
	// Q3: the Secrets of deleted clients stay on an empty list.
	n = 0
	if alive, err := r.deleteSecretsOfGone(ctx, listsInTurn{Admin: f, lists: [][]keycloak.OIDCClient{{}}, n: &n}, s, "acme",
		[]string{"docs"}); err != nil || !slices.Equal(alive, []string{"docs"}) {
		t.Errorf("an empty list after the deletes: %v, %v", alive, err)
	}
	// Q4: the Secret of a revoked client stays on an empty list.
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: clientSecretName(s, "docs")}}
	if err := controllerutil.SetControllerReference(s, secret, scheme); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(ctx, secret); err != nil {
		t.Fatal(err)
	}
	r.secretsOfRevoked(ctx, s, []string{"docs"}, map[string]bool{})
	if err := r.Get(ctx, client.ObjectKeyFromObject(secret), &corev1.Secret{}); err != nil {
		t.Errorf("the Secret of a revoked client went on an empty list: %v", err)
	}
}
