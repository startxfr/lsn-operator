/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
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
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("Suite realm", func() {
	ctx := context.Background()

	// setup creates a platform with a managed Keycloak, ready or not, the operator's client
	// Secret, and a Suite with apps that sign users in.
	setup := func(name string, ready bool, edit ...func(*lasuitev1alpha1.Suite)) (client.ObjectKey, *keycloak.Fake, *SuiteReconciler) {
		GinkgoHelper()
		s3 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "acme-s3"},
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
		status, reason, msg := metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, "the Keycloak database is not ready"
		if ready {
			status, reason, msg = metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled, "Keycloak is ready"
		}
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
			Status: status, Reason: reason, Message: msg})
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
		s.Spec.PlatformRef.Name = name
		for _, e := range edit {
			e(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		key := client.ObjectKeyFromObject(s)
		fake := keycloak.NewFake()
		r := suiteReconciler(allProviders)
		r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			Expect(cfg.URL).To(Equal(identity.AdminURL(sp)))
			Expect(creds).To(Equal(keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "op-secret"}))
			return fake, nil
		}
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

	reconcileSuite := func(r *SuiteReconciler, key client.ObjectKey) (*lasuitev1alpha1.Suite, time.Duration) {
		GinkgoHelper()
		result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s, result.RequeueAfter
	}

	It("reports a client Secret planted under the name of its own, and uses never its client secret (S3 of the review of e1634845)", func() {
		planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-plant-docs-oidc"},
			StringData: map[string]string{"clientId": "docs", "clientSecret": "planted"}}
		Expect(k8sClient.Create(ctx, planted)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, planted) })
		key, _, r := setup("rlm-plant", true)
		s, _ := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonSecretNotControlled)
		Expect(c.Message).To(ContainSubstring("rlm-plant-docs-oidc"))
		Expect(c.Message).NotTo(ContainSubstring("planted\""))
		got := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(planted), got)).To(Succeed())
		Expect(metav1.GetControllerOf(got)).To(BeNil())
		Expect(string(got.Data["clientSecret"])).To(Equal("planted"), "the Suite wrote nothing into it")
	})

	It("refuses a hostname that is no DNS name before any client or Secret is made, on a platform with no allowedDomains (v0.11.3)",
		func() {
			key, fake, r := setup("rlm-host", true)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Apps.Docs.Hostname = "docs.example.org/x#"
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			s, _ = reconcileSuite(r, key)
			c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonDomainNotAllowed)
			Expect(c.Message).To(ContainSubstring(`"docs.example.org/x#"`))
			Expect(fake.Calls).To(BeEmpty(), "no call to Keycloak")
			Expect(controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer)).To(BeFalse())
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "rlm-host-docs-oidc"}, &corev1.Secret{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no client Secret: %v", err)

			// Upper case is refused too: a Route has none.
			s.Spec.Apps.Docs.Hostname = "Docs.example.org"
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			s, _ = reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonDomainNotAllowed)
			Expect(fake.Calls).To(BeEmpty(), "no call to Keycloak")

			s.Spec.Apps.Docs.Hostname = "docs.example.org"
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			reconcileSuite(r, key)
			Expect(fake.ClientByClientID("default-rlm-host", "docs").RedirectURIs).To(
				Equal([]string{"https://docs.example.org/api/v1.0/callback/"}))
		})

	It("still deletes the apps that it disables while a hostname is refused (v0.11.3)", func() {
		key, _, r := setup("rlm-hostoff", true)
		s, _ := reconcileSuite(r, key)
		// envtest has no garbage collector: the app resources of this Suite go with the spec.
		DeferCleanup(func() {
			for _, obj := range []client.Object{&lasuitev1alpha1.Docs{}, &lasuitev1alpha1.Drive{}, &lasuitev1alpha1.Messages{},
				&lasuitev1alpha1.FileScanner{}} {
				for _, name := range []string{"docs", "drive", "messages", "filescanner"} {
					if k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, obj) == nil &&
						metav1.IsControlledBy(obj, s) {
						_ = k8sClient.Delete(ctx, obj)
					}
				}
			}
		})
		// The Drive of the Suite, as the step of the apps makes it (that step is not reached in these specs).
		drive := &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Name: "drive", Namespace: testNamespace},
			Spec: lasuitev1alpha1.DriveSpec{AppSpec: lasuitev1alpha1.AppSpec{Version: testVersion,
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "drive.acme.example.com"}}}}
		Expect(controllerutil.SetControllerReference(s, drive, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, drive)).To(Succeed())
		// One update: Drive disabled (after a flaw, say), and a hostname that is refused.
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Apps.Drive.Enabled = false
		s.Spec.Apps.Docs.Hostname = "Docs.example.org"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonDomainNotAllowed)
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive"}, &lasuitev1alpha1.Drive{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the disabled Drive goes: %v", err)
	})

	It("waits for the identity of its platform, and is not Available meanwhile", func() {
		key, fake, r := setup("rlm-wait", false)
		s, _ := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonPlatformIdentityNotReady)
		Expect(c.Message).To(Equal("the Keycloak of SuitePlatform rlm-wait is not ready: the Keycloak database is not ready"))
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeFalse())
		Expect(fake.Calls).To(BeEmpty())
	})

	It("creates its realm with the declared settings, user profile and flow, and keeps them", func() {
		key, fake, r := setup("rlm-new", true)
		s, requeue := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(c.Message).To(Equal("realm default-rlm-new and its clients are reconciled"))
		Expect(requeue).To(BeNumerically(">", 0))
		Expect(requeue).To(BeNumerically("<=", identityRecheck))

		realm, err := fake.GetRealm(ctx, "default-rlm-new")
		Expect(err).NotTo(HaveOccurred())
		Expect(identity.RealmDrift(*realm, identity.DesiredRealm("default-rlm-new", "default/rlm-new"))).To(BeEmpty())
		profile, _ := fake.UserProfile(ctx, "default-rlm-new")
		Expect(jsonContains(profile, []byte(identity.UserProfile))).To(BeTrue())
		steps, err := fake.Executions(ctx, "default-rlm-new", identity.FirstBrokerLogin)
		Expect(err).NotTo(HaveOccurred())
		Expect(steps).To(HaveLen(len(identity.Flatten(identity.FirstBrokerLogin, identity.FirstBrokerLoginSteps()))))
		var configured []string
		for _, e := range steps {
			Expect(e.Requirement).NotTo(Equal("DISABLED"), "step %+v", e)
			if e.ConfigID != "" {
				cfg, err := fake.AuthenticatorConfig(ctx, "default-rlm-new", e.ConfigID)
				Expect(err).NotTo(HaveOccurred())
				configured = append(configured, cfg.Alias+"="+strings.Join(slices.Collect(mapValues(cfg.Config)), ","))
			}
		}
		Expect(configured).To(ConsistOf("lsn review profile=missing", "lsn create unique user=false"))

		By("setting back an owned setting changed in the console, with one read of the realm")
		fake.SetRealmSettings("default-rlm-new", func(r *keycloak.Realm) {
			r.RegistrationAllowed = true
			r.Attributes["frontendUrl"] = "https://elsewhere.example.com"
		})
		fake.Calls = nil
		s, _ = reconcileSuite(r, key)
		Expect(fake.Calls).To(Equal([]string{"read realm default-rlm-new", "update realm default-rlm-new",
			"list the clients of realm default-rlm-new"}),
			"the profile, the flows and the client secrets are not read again while the Suite is unchanged")
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		realm, _ = fake.GetRealm(ctx, "default-rlm-new")
		Expect(realm.RegistrationAllowed).To(BeFalse())
		Expect(realm.Attributes).To(HaveKeyWithValue("frontendUrl", "https://elsewhere.example.com"),
			"attributes that the operator does not own stay")

		By("creating it again after it was deleted in the console")
		fake.RemoveRealm("default-rlm-new")
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		steps, err = fake.Executions(ctx, "default-rlm-new", identity.FirstBrokerLogin)
		Expect(err).NotTo(HaveOccurred())
		Expect(steps).NotTo(BeEmpty())

		By("setting the authenticator configurations again when the Suite changes")
		fake.EmptyConfigs("default-rlm-new")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Domain = "acme2.example.com"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		reconcileSuite(r, key)
		steps, _ = fake.Executions(ctx, "default-rlm-new", identity.FirstBrokerLogin)
		for _, e := range steps {
			if e.ConfigID != "" {
				cfg, _ := fake.AuthenticatorConfig(ctx, "default-rlm-new", e.ConfigID)
				Expect(cfg.Config).NotTo(BeEmpty(), "configuration %s read back", cfg.Alias)
			}
		}
	})

	// L6, the Suite half of the identity precondition of --enable-grist: Grist has a client of its own (callback /oauth2/callback, no back-channel logout) and its oidc connection Secret, for a Suite that
	// enables it on a platform that manages the realms, and only while this operator runs Grist.
	It("L6: creates the client of Grist and its oidc Secret while the flag is on, and none while it is off", func() {
		withGrist := func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		}
		key, fake, r := setup("rlm-grist", true, withGrist)
		reconcileSuite(r, key)
		realm := "default-rlm-grist"
		c := fake.ClientByClientID(realm, "grist")
		Expect(c).NotTo(BeNil())
		Expect(c.Managed()).To(BeTrue())
		Expect(c.StandardFlowEnabled).To(BeTrue())
		Expect(c.RedirectURIs).To(ConsistOf("https://grist.acme.example.com/oauth2/callback"))
		Expect(c.Attributes).To(HaveKeyWithValue("backchannel.logout.url", ""))
		Expect(c.Attributes).To(HaveKeyWithValue("pkce.code.challenge.method", "S256"))
		Expect(c.ProtocolMappers).To(BeEmpty())
		sec := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "rlm-grist-grist-oidc"}, sec)).To(Succeed())
		Expect(string(sec.Data["clientId"])).To(Equal("grist"))
		Expect(string(sec.Data["clientSecret"])).To(Equal(c.Secret))
		Expect(string(sec.Data["issuer"])).To(Equal("https://auth.apps.example.com/realms/" + realm))
		Expect(string(sec.Data["internalIssuer"])).NotTo(BeEmpty())
		Expect(sec.OwnerReferences).To(HaveLen(1))
		Expect(metav1.IsControlledBy(sec, &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: key.Name, UID: sec.OwnerReferences[0].UID}})).To(BeTrue())

		By("with the flag off the Suite makes no client for an app that does not run")
		key2, fake2, off := setup("rlm-grist-off", true, withGrist)
		off.EnableGrist = false
		reconcileSuite(off, key2)
		Expect(fake2.ClientByClientID("default-rlm-grist-off", "grist")).To(BeNil())
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "rlm-grist-off-grist-oidc"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue())
		Expect(fake2.ClientByClientID("default-rlm-grist-off", "docs")).NotTo(BeNil(), "the other apps keep theirs")
	})

	It("L6: the client and the Secret of Grist go when the flag goes off, and come back with a new secret when it goes on", func() {
		withGrist := func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		}
		key, fake, r := setup("rlm-grist-flip", true, withGrist)
		reconcileSuite(r, key)
		realm := "default-rlm-grist-flip"
		first := fake.ClientByClientID(realm, "grist")
		Expect(first).NotTo(BeNil())
		firstSecret := first.Secret
		secretKey := client.ObjectKey{Namespace: testNamespace, Name: "rlm-grist-flip-grist-oidc"}
		Expect(k8sClient.Get(ctx, secretKey, &corev1.Secret{})).To(Succeed())

		By("the flag goes off: the client goes from Keycloak and its Secret from the namespace; the clients of the other apps stay")
		r.EnableGrist = false
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "grist")).To(BeNil())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, secretKey, &corev1.Secret{}))).To(BeTrue())
		Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil())

		By("the flag goes on again: a new client, with a new secret, and the Secret is written again")
		r.EnableGrist = true
		reconcileSuite(r, key)
		again := fake.ClientByClientID(realm, "grist")
		Expect(again).NotTo(BeNil())
		Expect(again.Secret).NotTo(Equal(firstSecret))
		sec := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, secretKey, sec)).To(Succeed())
		Expect(string(sec.Data["clientSecret"])).To(Equal(again.Secret))
	})

	// L6 with the prune of v0.11.3 (lsn-security's R11 on f97402e): the end state, whatever the order of the deletes. The Secret of a Grist client that
	// went from Keycloak before the flag went off is pruned, because Grist is no longer wanted; a Secret that the Suite does not control, even with the
	// label of the Suite and the name of the Secret of Grist, never is.
	It("L6: prunes the Secret of a Grist client that was deleted in Keycloak before the flag went off", func() {
		withGrist := func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		}
		key, fake, r := setup("rlm-grist-orphan", true, withGrist)
		reconcileSuite(r, key)
		realm := "default-rlm-grist-orphan"
		secretKey := client.ObjectKey{Namespace: testNamespace, Name: "rlm-grist-orphan-grist-oidc"}
		Expect(k8sClient.Get(ctx, secretKey, &corev1.Secret{})).To(Succeed())
		c := fake.ClientByClientID(realm, "grist")
		Expect(c).NotTo(BeNil())
		Expect(fake.DeleteClient(ctx, realm, c.ID)).To(Succeed(), "deleted in the console")
		r.EnableGrist = false
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "grist")).To(BeNil())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, secretKey, &corev1.Secret{}))).To(BeTrue(), "no client lists it any more: the prune takes it")
		Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil())
	})

	It("L6: never prunes, never writes a Secret of a team named like the one of Grist, flag on or off", func() {
		withGrist := func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		}
		key, _, r := setup("rlm-grist-team", true, withGrist)
		team := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-grist-team-grist-oidc"},
			StringData: map[string]string{"clientId": "grist", "clientSecret": "team"}}
		Expect(k8sClient.Create(ctx, team)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, team) })
		for _, flag := range []bool{false, true, false} {
			r.EnableGrist = flag
			reconcileSuite(r, key)
			got := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(team), got)).To(Succeed(), "flag %v", flag)
			Expect(got.UID).To(Equal(team.UID), "flag %v", flag)
			Expect(string(got.Data["clientSecret"])).To(Equal("team"), "flag %v: the Suite writes nothing into it", flag)
			Expect(metav1.GetControllerOf(got)).To(BeNil(), "flag %v", flag)
		}
	})

	// A Secret with the label of the Suite and no controller is the shape of one that a Suite of this name released with Retain: neither the prune nor
	// the delete of a client takes it, and the Suite takes it back, replacing its content, when it writes a Secret of that name (lsn-security's R11 on
	// fb02f7b, items 3 and 4; F23 in v0.12 makes the take-back need the release marker). The client of Grist exists in Keycloak, owned by the Suite, so
	// the pass of the flag off reaches deleteOwnSecret.
	It("L6: a Secret with the label of the Suite and no controller is left by the flag off and taken back by the flag on", func() {
		withGrist := func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		}
		key, fake, r := setup("rlm-grist-label", true, withGrist)
		r.EnableGrist = false
		suite, _ := reconcileSuite(r, key)
		realm := "default-rlm-grist-label"
		_, err := fake.CreateClient(ctx, realm, identity.GristClient(appHostname(suite, "grist"), identity.Owner(suite)))
		Expect(err).NotTo(HaveOccurred())
		held := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-grist-label-grist-oidc",
			Labels: map[string]string{infra.LabelSuite: "rlm-grist-label"}}, StringData: map[string]string{"clientSecret": "held", "extra": "kept-by-the-team"}}
		Expect(k8sClient.Create(ctx, held)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, held) })

		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "grist")).To(BeNil(), "the client of the flag off goes: the pass reached the delete of its Secret")
		got := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(held), got)).To(Succeed(), "neither deleteOwnSecret nor the prune takes a Secret that the Suite does not control")
		Expect(got.UID).To(Equal(held.UID))
		Expect(string(got.Data["clientSecret"])).To(Equal("held"))

		r.EnableGrist = true
		reconcileSuite(r, key)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(held), got)).To(Succeed())
		Expect(got.UID).To(Equal(held.UID), "the same object")
		Expect(string(got.Data["clientSecret"])).NotTo(Equal("held"), "its content is replaced by the Suite's")
		Expect(got.Data).NotTo(HaveKey("extra"), "the whole content is replaced: a key that the Suite does not write does not survive")
		Expect(metav1.IsControlledBy(got, suite)).To(BeTrue(), "and the Suite controls it now")
	})

	It("L6: a Secret named like the one of Grist, with the label of the Suite and ANOTHER controller, is refused and left as it is", func() {
		withGrist := func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}
		}
		key, fake, r := setup("rlm-grist-other", true, withGrist)
		holder := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-grist-other-holder"}}
		Expect(k8sClient.Create(ctx, holder)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, holder) })
		other := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-grist-other-grist-oidc",
			Labels: map[string]string{infra.LabelSuite: "rlm-grist-other"}}, StringData: map[string]string{"clientSecret": "other"}}
		Expect(controllerutil.SetControllerReference(holder, other, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, other) })
		for _, flag := range []bool{true, false} {
			r.EnableGrist = flag
			s, _ := reconcileSuite(r, key)
			if flag {
				expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue, lasuitev1alpha1.ReasonSecretNotControlled)
				Expect(fake.ClientByClientID("default-rlm-grist-other", "grist")).NotTo(BeNil(), "the pass reached the write of the Secret: the client exists")
			} else {
				Expect(fake.ClientByClientID("default-rlm-grist-other", "grist")).To(BeNil(), "the flag off removes the client, and still leaves the Secret of another controller")
			}
			got := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(other), got)).To(Succeed(), "flag %v", flag)
			Expect(got.UID).To(Equal(other.UID), "flag %v", flag)
			Expect(string(got.Data["clientSecret"])).To(Equal("other"), "flag %v", flag)
			Expect(metav1.IsControlledBy(got, holder)).To(BeTrue(), "flag %v: the controller is unchanged", flag)
		}
	})

	It("creates the clients of the apps and their Secrets, and creates a deleted client again", func() {
		key, fake, r := setup("rlm-cli", true)
		reconcileSuite(r, key)
		realm := "default-rlm-cli"
		oidc := func(app string) *corev1.Secret {
			GinkgoHelper()
			sec := &corev1.Secret{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "rlm-cli-" + app + "-oidc"}, sec)).To(Succeed())
			return sec
		}
		for _, app := range []string{"docs", "drive", "messages"} {
			c := fake.ClientByClientID(realm, app)
			Expect(c).NotTo(BeNil(), app)
			Expect(c.Managed()).To(BeTrue())
			Expect(c.StandardFlowEnabled).To(BeTrue())
			Expect(c.RedirectURIs).To(ContainElement(HaveSuffix("/api/v1.0/callback/")))
			Expect(c.ProtocolMappers).To(ContainElement(HaveField("Name", "siret")))
			Expect(c.FrontchannelLogout).To(BeFalse())
			Expect(c.Attributes).To(HaveKeyWithValue("backchannel.logout.url",
				"https://"+app+".acme.example.com/api/v1.0/backchannel-logout/"))
			Expect(c.Attributes).To(HaveKeyWithValue("backchannel.logout.session.required", "true"))
			sec := oidc(app)
			Expect(string(sec.Data["clientId"])).To(Equal(app))
			Expect(string(sec.Data["clientSecret"])).To(Equal(c.Secret))
			Expect(string(sec.Data["issuer"])).To(Equal("https://auth.apps.example.com/realms/" + realm))
			Expect(string(sec.Data["internalIssuer"])).To(Equal(
				"http://rlm-cli-keycloak-service.lasuite-rlm-cli.svc:8080/realms/" + realm))
			Expect(sec.OwnerReferences).To(HaveLen(1))
		}
		Expect(fake.ClientByClientID(realm, "messages").RedirectURIs).To(ContainElement(HaveSuffix("/api/v1.0/logout-callback/")))
		Expect(fake.ClientByClientID(realm, "filescanner")).To(BeNil(), "only the apps that sign users in")

		// F28 (user decision H): no identity sync client, which could manage the users of the realm and which nothing used.
		Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil())
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "rlm-cli-messages-identity-sync"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no identity sync Secret: %v", err)
		// M1: the realm is recorded, on the Keycloak of the platform.
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "rlm-cli"}, sp)).To(Succeed())
		Expect(s.Status.ManagedIdentity).To(Equal(&lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID,
			Endpoint: "managed:lasuite-rlm-cli/rlm-cli-keycloak", Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}},
			IdentitySyncRevoked: true}))

		By("creating a client deleted in the console again, with a new secret in its Secret")
		old := string(oidc("docs").Data["clientSecret"])
		fake.RemoveClient(realm, "docs")
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil())
		Expect(string(oidc("docs").Data["clientSecret"])).NotTo(Equal(old))
		Expect(string(oidc("docs").Data["clientSecret"])).To(Equal(fake.ClientByClientID(realm, "docs").Secret))

		By("setting the logout of a client back at the next pass, without a change of the Suite")
		changed := *fake.ClientByClientID(realm, "drive")
		changed.FrontchannelLogout = true
		changed.Attributes = map[string]string{keycloak.ManagedAttribute: "default/rlm-cli"}
		Expect(fake.UpdateClient(ctx, realm, changed)).To(Succeed())
		generation := func() int64 {
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			return s.Generation
		}
		before := generation()
		reconcileSuite(r, key)
		Expect(generation()).To(Equal(before), "no change of the Suite")
		fixed := fake.ClientByClientID(realm, "drive")
		Expect(fixed.FrontchannelLogout).To(BeFalse())
		Expect(fixed.Attributes).To(HaveKeyWithValue("backchannel.logout.url",
			"https://drive.acme.example.com/api/v1.0/backchannel-logout/"))

		By("never adopting a client that it did not create")
		fake.RemoveClient(realm, "drive")
		_, err = fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "drive"})
		Expect(err).NotTo(HaveOccurred())
		s, _ = reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)
		Expect(c.Message).To(ContainSubstring("client drive"))
	})

	It("manages the extra clients, and deletes the clients that the Suite no longer has", func() {
		key, fake, r := setup("rlm-xc", true)
		realm := "default-rlm-xc"
		s, _ := reconcileSuite(r, key)
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "by-hand"})
		Expect(err).NotTo(HaveOccurred())
		s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{{ClientID: "wiki", DisplayName: "Wiki",
			RootURL: "https://wiki.example.com/app/", RedirectURIs: []string{"https://wiki.example.com/app/oidc/*"},
			BackchannelLogoutURL: "https://wiki.example.com/app/oidc/logout"}}
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		wiki := fake.ClientByClientID(realm, "wiki")
		Expect(wiki).NotTo(BeNil())
		Expect(wiki.Owner()).To(Equal("default/rlm-xc"))
		Expect(wiki.Name).To(Equal("Wiki"))
		Expect(wiki.RootURL).To(Equal("https://wiki.example.com/app"))
		Expect(wiki.WebOrigins).To(Equal([]string{"https://wiki.example.com"}))
		Expect(wiki.Attributes).To(HaveKeyWithValue("post.logout.redirect.uris", "https://wiki.example.com/app/*"))
		Expect(wiki.Attributes).To(HaveKeyWithValue("backchannel.logout.url", "https://wiki.example.com/app/oidc/logout"))
		secret := func(name string) *corev1.Secret {
			sec := &corev1.Secret{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, sec); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return sec
		}
		Expect(string(secret("rlm-xc-wiki-oidc").Data["clientSecret"])).To(Equal(wiki.Secret))
		Expect(string(secret("rlm-xc-wiki-oidc").Data["clientId"])).To(Equal("wiki"))

		By("creating it again with a new secret when it is deleted in Keycloak")
		old := wiki.Secret
		fake.RemoveClient(realm, "wiki")
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "wiki").Secret).NotTo(Equal(old))
		Expect(string(secret("rlm-xc-wiki-oidc").Data["clientSecret"])).To(Equal(fake.ClientByClientID(realm, "wiki").Secret))

		By("deleting the client and the Secret of a removed entry and of a disabled app, never a client made by hand")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.ExtraClients = nil
		s.Spec.Apps.Drive.Enabled = false
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "wiki")).To(BeNil())
		Expect(secret("rlm-xc-wiki-oidc")).To(BeNil())
		Expect(fake.ClientByClientID(realm, "drive")).To(BeNil())
		Expect(secret("rlm-xc-drive-oidc")).To(BeNil())
		Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil())
		Expect(fake.ClientByClientID(realm, "by-hand")).NotTo(BeNil())
	})

	It("deletes a client before its Secret, and prunes the oidc Secrets that no wanted client names, never another (v0.11.3)",
		func() {
			key, fake, r := setup("rlm-prune", true)
			realm := "default-rlm-prune"
			secret := func(name string) *corev1.Secret {
				GinkgoHelper()
				sec := &corev1.Secret{}
				if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, sec); err != nil {
					Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
					return nil
				}
				return sec
			}
			// The client goes first, so that its secret stops working in Keycloak: its Secret is still there when Keycloak is asked
			// to delete it (lsn-security's R11 on f97402e).
			var deleted []string
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return deleteSpyAdmin{Admin: fake, deleted: func(id string) {
					for _, c := range []string{"drive", "wiki"} {
						if cl := fake.ClientByClientID(realm, c); cl != nil && cl.ID == id {
							Expect(secret("rlm-prune-"+c+"-oidc")).NotTo(BeNil(), "the client %s goes before its Secret", c)
							deleted = append(deleted, c)
						}
					}
				}}, nil
			}
			s, _ := reconcileSuite(r, key)
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{{ClientID: "wiki", DisplayName: "Wiki",
				RootURL: "https://wiki.example.com/", RedirectURIs: []string{"https://wiki.example.com/oidc/*"}}}
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			reconcileSuite(r, key)
			Expect(secret("rlm-prune-wiki-oidc")).NotTo(BeNil())
			Expect(secret("rlm-prune-docs-oidc")).NotTo(BeNil())
			// The Secrets of Messages, which stays enabled: its connections, none of them pruned.
			all := &corev1.SecretList{}
			Expect(k8sClient.List(ctx, all, client.InNamespace(testNamespace),
				client.MatchingLabels{infra.LabelSuite: "rlm-prune"})).To(Succeed())
			var messagesSecrets []string
			for _, sec := range all.Items {
				if strings.HasPrefix(sec.Name, "rlm-prune-messages-") {
					messagesSecrets = append(messagesSecrets, sec.Name)
				}
			}
			Expect(len(messagesSecrets)).To(BeNumerically(">=", 2), "%v", messagesSecrets)

			// Secrets with the name and the label of a client Secret of the Suite that it does not control: one that a team
			// wrote, and one that another object controls.
			team := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-prune-team-oidc",
				Labels: map[string]string{infra.LabelSuite: "rlm-prune"}}, StringData: map[string]string{"clientSecret": "team"}}
			Expect(k8sClient.Create(ctx, team)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, team) })
			holder := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-prune-holder"}}
			Expect(k8sClient.Create(ctx, holder)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, holder) })
			other := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-prune-other-oidc",
				Labels: map[string]string{infra.LabelSuite: "rlm-prune"}}, StringData: map[string]string{"clientSecret": "other"}}
			Expect(controllerutil.SetControllerReference(holder, other, k8sClient.Scheme())).To(Succeed())
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, other) })
			// A Secret that the Suite controls, with its label and its prefix, that is not a client Secret.
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			own := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "rlm-prune-wiki-config",
				Labels: map[string]string{infra.LabelSuite: "rlm-prune"}}, StringData: map[string]string{"k": "v"}}
			Expect(controllerutil.SetControllerReference(s, own, k8sClient.Scheme())).To(Succeed())
			Expect(k8sClient.Create(ctx, own)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, own) })

			By("pruning the Secret of a client that Keycloak lost before its app was disabled")
			fake.RemoveClient(realm, "docs")
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Apps.Docs.Enabled = false
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			s, _ = reconcileSuite(r, key)
			expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonReconciled)
			Expect(secret("rlm-prune-docs-oidc")).To(BeNil())
			for _, name := range []string{"rlm-prune-drive-oidc", "rlm-prune-messages-oidc", "rlm-prune-wiki-oidc",
				"rlm-prune-team-oidc", "rlm-prune-other-oidc", "rlm-prune-wiki-config"} {
				Expect(secret(name)).NotTo(BeNil(), name)
			}
			for _, name := range messagesSecrets {
				Expect(secret(name)).NotTo(BeNil(), "the other Secrets of an app that stays: %s", name)
			}

			By("deleting the client, then the Secret, of a disabled app and of a removed extra client")
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Apps.Drive.Enabled = false
			s.Spec.Identity.ExtraClients = nil
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			reconcileSuite(r, key)
			Expect(deleted).To(ConsistOf("drive", "wiki"))
			Expect(fake.ClientByClientID(realm, "drive")).To(BeNil())
			Expect(secret("rlm-prune-drive-oidc")).To(BeNil())
			Expect(secret("rlm-prune-wiki-oidc")).To(BeNil())
			Expect(secret("rlm-prune-messages-oidc")).NotTo(BeNil())
			Expect(string(secret("rlm-prune-team-oidc").Data["clientSecret"])).To(Equal("team"))
			Expect(string(secret("rlm-prune-other-oidc").Data["clientSecret"])).To(Equal("other"))
			Expect(secret("rlm-prune-wiki-config")).NotTo(BeNil(), "only client Secrets are pruned")
			for _, name := range messagesSecrets {
				// The apps Secret of Messages goes with Drive (writeAppsSecrets), not with the prune.
				if name != "rlm-prune-messages-apps" {
					Expect(secret(name)).NotTo(BeNil(), "the other Secrets of an app that stays: %s", name)
				}
			}
		})

	It("deletes the client of a disabled app even when its Secret cannot be deleted, and prunes the Secret later (v0.11.3)", func() {
		key, fake, r := setup("rlm-revoke", true)
		realm := "default-rlm-revoke"
		s, _ := reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "drive")).NotTo(BeNil())
		name := "rlm-revoke-drive-oidc"
		refusing, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		r.Client = interceptor.NewClient(refusing, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*corev1.Secret); ok && obj.GetName() == name {
					return apierrors.NewForbidden(corev1.Resource("secrets"), name, errors.New("refused by the spec"))
				}
				return c.Delete(ctx, obj, opts...)
			}})
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Apps.Drive.Enabled = false
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "drive")).To(BeNil(), "the client is revoked whatever happens to its Secret")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, &corev1.Secret{})).To(Succeed())

		By("pruning the Secret once it can be deleted: Keycloak no longer lists its client")
		r.Client = k8sClient
		reconcileSuite(r, key)
		err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
	})

	It("keeps the Secret of a disabled app while Keycloak refuses to delete its client, and deletes both once it does (M8)", func() {
		key, fake, r := setup("rlm-refused", true)
		realm := "default-rlm-refused"
		s, _ := reconcileSuite(r, key)
		drive := fake.ClientByClientID(realm, "drive")
		Expect(drive).NotTo(BeNil())
		name := client.ObjectKey{Namespace: testNamespace, Name: "rlm-refused-drive-oidc"}
		Expect(k8sClient.Get(ctx, name, &corev1.Secret{})).To(Succeed())
		fake.Fail = func(op string) error {
			if op == "delete client "+drive.ID+" in realm "+realm {
				return &keycloak.Error{Op: op, Status: 403, Message: "refused by the spec"}
			}
			return nil
		}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Apps.Drive.Enabled = false
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "drive")).NotTo(BeNil())
		Expect(k8sClient.Get(ctx, name, &corev1.Secret{})).To(Succeed(), "the Secret of a client that still works is kept")

		By("deleting the client, then its Secret, once Keycloak accepts")
		fake.Fail = nil
		reconcileSuite(r, key)
		Expect(fake.ClientByClientID(realm, "drive")).To(BeNil())
		err := k8sClient.Get(ctx, name, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
	})

	It("keeps the Secrets of every unwanted client when Keycloak does not answer the first delete, the ones not asked included (M8)",
		func() {
			key, fake, r := setup("rlm-hung", true)
			realm := "default-rlm-hung"
			s, _ := reconcileSuite(r, key)
			names := []client.ObjectKey{{Namespace: testNamespace, Name: "rlm-hung-docs-oidc"},
				{Namespace: testNamespace, Name: "rlm-hung-drive-oidc"}}
			for _, n := range names {
				Expect(k8sClient.Get(ctx, n, &corev1.Secret{})).To(Succeed())
			}
			var asked []string
			fake.Fail = func(op string) error {
				if strings.HasPrefix(op, "delete client ") {
					asked = append(asked, op)
					return &keycloak.Error{Op: op, Status: 503, Message: "no answer"}
				}
				return nil
			}
			fake.RemoveClient(realm, "messages") // a wanted client to make again: the pass must not get there
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Apps.Docs.Enabled = false
			s.Spec.Apps.Drive.Enabled = false
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(asked).To(HaveLen(1), "a Keycloak that does not answer stops the loop")
			hung := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, hung)).To(Succeed())
			ready := meta.FindStatusCondition(hung.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			Expect(ready).NotTo(BeNil())
			Expect(ready.Message).NotTo(ContainSubstring("no answer"), "S9 of the R11 re-check: no text of the error in IdentityReady")
			Expect(ready.Message).To(ContainSubstring("Keycloak did not answer"))
			Expect(fake.ClientByClientID(realm, "messages")).To(BeNil(),
				"S2 of the R11 re-check: and the pass, as before M2: one timeout per pass, not one per client")
			for _, n := range names {
				Expect(k8sClient.Get(ctx, n, &corev1.Secret{})).To(Succeed(), "%s: its client is not revoked", n.Name)
			}

			By("deleting both clients, then their Secrets, once Keycloak answers")
			fake.Fail = nil
			reconcileSuite(r, key)
			for _, c := range []string{"docs", "drive"} {
				Expect(fake.ClientByClientID(realm, c)).To(BeNil(), c)
			}
			Expect(fake.ClientByClientID(realm, "messages")).NotTo(BeNil())
			for _, n := range names {
				err := k8sClient.Get(ctx, n, &corev1.Secret{})
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%s: %v", n.Name, err)
			}
		})

	// fromV011 makes what an operator before v0.12 left for a Suite that it managed: the finalizer, the realm tagged with the Suite,
	// the identity sync client of Messages in it, and its Secret, controlled by the Suite. It returns the key of that Secret.
	fromV011 := func(key client.ObjectKey, fake *keycloak.Fake, realm string) client.ObjectKey {
		GinkgoHelper()
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		controllerutil.AddFinalizer(s, lasuitev1alpha1.Finalizer)
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		Expect(fake.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(s)))).To(Succeed())
		_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "serviceaccount-messages", ServiceAccountsEnabled: true,
			Enabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
		Expect(err).NotTo(HaveOccurred())
		sync := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: s.Name + "-messages-identity-sync",
			Labels: map[string]string{infra.LabelSuite: s.Name}}, StringData: map[string]string{"clientId": "serviceaccount-messages",
			"clientSecret": fake.ClientByClientID(realm, "serviceaccount-messages").Secret}}
		Expect(controllerutil.SetControllerReference(s, sync, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, sync)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, sync) })
		return client.ObjectKeyFromObject(sync)
	}

	It("H: revokes the identity sync client that an earlier operator made, Messages still enabled, then deletes its Secret", func() {
		key, fake, r := setup("rlm-msgsa", true)
		realm := "default-rlm-msgsa"
		sync := fromV011(key, fake, realm)
		var order []string
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return deleteSpyAdmin{Admin: fake, deleted: func(string) {
				if k8sClient.Get(ctx, sync, &corev1.Secret{}) == nil {
					order = append(order, "client while its Secret is there")
				}
			}}, nil
		}
		s, _ := reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil(), "the identity sync client is revoked")
		Expect(fake.ClientByClientID(realm, "messages")).NotTo(BeNil(), "Messages keeps its client")
		Expect(order).To(Equal([]string{"client while its Secret is there"}), "the client goes first (M8)")
		err := k8sClient.Get(ctx, sync, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the identity sync Secret goes with its client: %v", err)
		Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())

		By("then no Admin call for it")
		fake.Calls = nil
		reconcileSuite(r, key)
		Expect(fake.Calls).NotTo(ContainElement(HavePrefix("find client serviceaccount-messages")))
	})

	It("M1 of the R11: revokes the identity sync client while the Suite is refused for spec.identity.clients", func() {
		key, fake, r := setup("rlm-msgref", true)
		realm := "default-rlm-msgref"
		sync := fromV011(key, fake, realm)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.ProConnect = nil
		s.Spec.Identity.Realm = realm
		s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "team-docs"}}
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonClientsNotAllowed)
		Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil())
		Expect(fake.ClientByClientID(realm, "docs")).To(BeNil(), "the refusal made nothing")
		err := k8sClient.Get(ctx, sync, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
	})

	It("T2 of the R11 re-check: a refused look for the identity sync client is never gone: the client, its Secret and the flag stay",
		func() {
			key, fake, r := setup("rlm-t2", true)
			realm := "default-rlm-t2"
			sync := fromV011(key, fake, realm)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Identity.ProConnect = nil
			s.Spec.Identity.Realm = realm
			s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "team-docs"}}
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			for _, status := range []int{403, 500} {
				fake.Fail = func(op string) error {
					if op == "list the clients of realm "+realm { // the sync client is judged on the list of all the clients (S2)
						return &keycloak.Error{Op: op, Status: status, Message: "refused by the spec"}
					}
					return nil
				}
				s, _ = reconcileSuite(r, key)
				Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).NotTo(BeNil(), "%d", status)
				Expect(k8sClient.Get(ctx, sync, &corev1.Secret{})).To(Succeed(), "%d: the Secret of a client that may live stays", status)
				Expect(s.Status.ManagedIdentity == nil || !s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue(),
					"%d: the flag is sticky, so a look that failed never sets it", status)
			}

			By("revoking it once Keycloak answers")
			fake.Fail = nil
			s, _ = reconcileSuite(r, key)
			Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil())
			err := k8sClient.Get(ctx, sync, &corev1.Secret{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
			Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())
		})

	It("revokeIdentitySync stops at a delete that Keycloak does not answer: one timeout per pass (note of the R11 re-check)",
		func() {
			key, fake, r := setup("rlm-synchung", true)
			realm := "default-rlm-synchung"
			fromV011(key, fake, realm)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(fake.CreateRealm(ctx, identity.DesiredRealm("second-synchung", identity.Owner(s)))).To(Succeed())
			_, err := fake.CreateClient(ctx, "second-synchung", keycloak.OIDCClient{ClientID: "serviceaccount-messages",
				ServiceAccountsEnabled: true, Enabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			sp := &lasuitev1alpha1.SuitePlatform{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp)).To(Succeed())
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: "second-synchung"}}}
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Identity.ProConnect = nil
			s.Spec.Identity.Realm = realm
			s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "team-docs"}}
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			var deletes []string
			fake.Fail = func(op string) error {
				if strings.HasPrefix(op, "delete client ") {
					deletes = append(deletes, op)
					return &keycloak.Error{Op: op, Status: 503, Message: "no answer"}
				}
				return nil
			}
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(deletes).To(HaveLen(1))
		})

	It("N4 of the R11 re-check: an identity sync client made again after its revocation goes with the managed pass, then its Secret",
		func() {
			key, fake, r := setup("rlm-n4", true)
			realm := "default-rlm-n4"
			sync := fromV011(key, fake, realm)
			reconcileSuite(r, key)
			s, _ := reconcileSuite(r, key)
			Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil())
			Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())

			By("making the client and its Secret again, as a restore of Keycloak and of the namespace would")
			_, err := fake.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "serviceaccount-messages", ServiceAccountsEnabled: true,
				Enabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}})
			Expect(err).NotTo(HaveOccurred())
			again := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: sync.Name,
				Labels: map[string]string{infra.LabelSuite: s.Name}}, StringData: map[string]string{"clientSecret": "again"}}
			Expect(controllerutil.SetControllerReference(s, again, k8sClient.Scheme())).To(Succeed())
			Expect(k8sClient.Create(ctx, again)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, again) })
			s, _ = reconcileSuite(r, key)
			Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil(), "the managed pass deletes it")
			Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeFalse(), "and opens the flag again")
			s, _ = reconcileSuite(r, key)
			err = k8sClient.Get(ctx, sync, &corev1.Secret{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
			Expect(s.Status.ManagedIdentity.IdentitySyncRevoked).To(BeTrue())
		})

	It("M8 M2 of the R11: keeps the Secret of a client that Keycloak refuses to delete, reconciles the others, and deletes it once the client is gone",
		func() {
			key, fake, r := setup("rlm-m8", true)
			realm := "default-rlm-m8"
			sync := fromV011(key, fake, realm)
			id := fake.ClientByClientID(realm, "serviceaccount-messages").ID
			fake.Fail = func(op string) error {
				if op == "delete client "+id+" in realm "+realm {
					return &keycloak.Error{Op: op, Status: 403, Message: "refused for " + id}
				}
				return nil
			}
			recorder := events.NewFakeRecorder(20)
			r.Recorder = recorder
			s, _ := reconcileSuite(r, key)
			Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).NotTo(BeNil())
			Expect(k8sClient.Get(ctx, sync, &corev1.Secret{})).To(Succeed(), "the Secret of a client that still works is kept")
			c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
				lasuitev1alpha1.ReasonReconciled)
			Expect(c.Message).NotTo(ContainSubstring(id), "no error text in IdentityReady")
			Expect(fake.ClientByClientID(realm, "docs")).NotTo(BeNil(), "the wanted clients are reconciled all the same")
			var notes []string
			for len(recorder.Events) > 0 {
				notes = append(notes, <-recorder.Events)
			}
			Expect(notes).To(ContainElement(ContainSubstring("IdentitySyncRevokeFailed")))
			for _, n := range notes {
				Expect(n).NotTo(ContainSubstring(id), "events name clients and realms only")
			}

			fake.Fail = nil
			reconcileSuite(r, key)
			Expect(fake.ClientByClientID(realm, "serviceaccount-messages")).To(BeNil())
			err := k8sClient.Get(ctx, sync, &corev1.Secret{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
		})

	It("orders the steps of its flow by priority, and repairs a swap after a restart of Keycloak", func() {
		key, fake, r := setup("rlm-order", true)
		realm := "default-rlm-order"
		reconcileSuite(r, key)
		flow := identity.FirstBrokerLogin
		declared := identity.Flatten(flow, identity.FirstBrokerLoginSteps())
		inOrder := func() {
			GinkgoHelper()
			steps, err := fake.Executions(ctx, realm, flow)
			Expect(err).NotTo(HaveOccurred())
			Expect(steps).To(HaveLen(len(declared)))
			for i, d := range declared {
				Expect(steps[i].Provider).To(Equal(d.Provider), "step %d", i+1)
				Expect(steps[i].SubFlow).To(Equal(d.SubFlow), "step %d", i+1)
				Expect(steps[i].Priority).To(BeNumerically(">", 0), "step %d has its own priority", i+1)
			}
		}
		inOrder()

		By("listing the steps of a flow of v0.5, all of priority 0, in another order, as after a restart")
		steps, err := fake.Executions(ctx, realm, flow)
		Expect(err).NotTo(HaveOccurred())
		for _, e := range steps {
			e.Priority = 0
			Expect(fake.SetPriority(ctx, realm, flow, e)).To(Succeed())
		}
		fake.ReverseTies = true
		swapped, _ := fake.Executions(ctx, realm, flow)
		Expect(swapped[0].Provider).NotTo(Equal(declared[0].Provider), "the fake lists another order")

		By("repairing the order at the next deep pass, without a drift")
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		inOrder()
	})

	It("keeps its clients in sync while it reports a drift of its flow, and stays available", func() {
		key, fake, r := setup("rlm-drift", true)
		realm := "default-rlm-drift"
		reconcileSuite(r, key)
		Expect(fake.AddExecution(ctx, realm, "lsn handle existing account", "auth-otp-form")).To(Succeed())
		fake.RemoveClient(realm, "drive")
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s, _ = reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonRealmDrift)
		Expect(c.Message).To(ContainSubstring("the clients of realm default-rlm-drift are reconciled, but flow"))
		Expect(c.Message).To(ContainSubstring("sub-flow lsn handle existing account"))
		Expect(fake.ClientByClientID(realm, "drive")).NotTo(BeNil(), "a deleted client is created again despite the drift")
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded)).To(
			Or(BeNil(), HaveField("Status", metav1.ConditionFalse)))
	})

	It("never adopts a realm that it did not create", func() {
		key, fake, r := setup("rlm-foreign", true)
		fake.AddRealm("default-rlm-foreign", nil, nil)
		s, _ := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)
		Expect(c.Message).To(ContainSubstring("was not created by the operator"))
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeFalse())
		realm, _ := fake.GetRealm(ctx, "default-rlm-foreign")
		Expect(realm.Managed()).To(BeFalse(), "left alone")
	})

	It("leaves the realm of another Suite alone, and only its owner deletes it", func() {
		key, fake, r := setup("rlm-own", true)
		named := func(key client.ObjectKey, realm string, policy lasuitev1alpha1.DeletionPolicy) {
			GinkgoHelper()
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Spec.Identity.Realm, s.Spec.DeletionPolicy = realm, policy
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
		}
		named(key, "shared", lasuitev1alpha1.DeletionPolicyRetain)
		s, _ := reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		realm, err := fake.GetRealm(ctx, "shared")
		Expect(err).NotTo(HaveOccurred())
		Expect(realm.Owner()).To(Equal("default/rlm-own"))
		Expect(fake.ClientByClientID("shared", "docs").Owner()).To(Equal("default/rlm-own"))

		second := newSuite("rlm-own-2")
		second.Spec.PlatformRef.Name = "rlm-own"
		Expect(k8sClient.Create(ctx, second)).To(Succeed())
		key2 := client.ObjectKeyFromObject(second)
		named(key2, "shared", lasuitev1alpha1.DeletionPolicyDelete)
		s2, _ := reconcileSuite(r, key2)
		c := expectCondition(s2.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)
		Expect(c.Message).To(ContainSubstring("realm shared belongs to the Suite default/rlm-own"))
		after, _ := fake.GetRealm(ctx, "shared")
		Expect(after.Owner()).To(Equal("default/rlm-own"), "left as it was")

		By("deleting the second Suite, whose deletionPolicy Delete does not reach the realm of the first")
		Expect(k8sClient.Delete(ctx, s2)).To(Succeed())
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key2})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key2, s2))).To(BeTrue(), "the finalizer is removed")
		Expect(fake.HasRealm("shared")).To(BeTrue())
	})

	// adoptLegacy writes the annotation of a platform that names realms of the operator v0.5 for Suites (user decision F).
	adoptLegacy := func(platform, value string) {
		GinkgoHelper()
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: platform}, sp)).To(Succeed())
		if sp.Annotations == nil {
			sp.Annotations = map[string]string{}
		}
		sp.Annotations[identity.AnnotationAdoptLegacyRealms] = value
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
	}

	It("F: takes a realm of the operator v0.5 only when the cluster admin names it for the Suite, with its clients", func() {
		key, fake, r := setup("rlm-v05", true)
		legacy := map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}
		Expect(fake.CreateRealm(ctx, keycloak.Realm{Name: "default-rlm-v05", Enabled: true, Attributes: legacy})).To(Succeed())
		_, err := fake.CreateClient(ctx, "default-rlm-v05", keycloak.OIDCClient{ClientID: "docs", Attributes: legacy})
		Expect(err).NotTo(HaveOccurred())
		s, _ := reconcileSuite(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)
		Expect(c.Message).To(ContainSubstring(identity.AnnotationAdoptLegacyRealms))
		Expect(c.Message).To(ContainSubstring("default/rlm-v05=default-rlm-v05"))
		realm, _ := fake.GetRealm(ctx, "default-rlm-v05")
		Expect(realm.Owner()).To(Equal(keycloak.LegacyOwner), "not taken by name alone")
		Expect(s.Status.ManagedIdentity.Realms).To(BeEmpty(), "not recorded")

		By("a name for another Suite, or another realm, takes nothing")
		adoptLegacy("rlm-v05", "default/other=default-rlm-v05, default/rlm-v05=elsewhere")
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonRealmConflict)

		By("the entry of the cluster admin for this Suite takes it")
		adoptLegacy("rlm-v05", "default/other=x default/rlm-v05=default-rlm-v05")
		s, _ = reconcileSuite(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		realm, _ = fake.GetRealm(ctx, "default-rlm-v05")
		Expect(realm.Owner()).To(Equal("default/rlm-v05"))
		Expect(fake.ClientByClientID("default-rlm-v05", "docs").Owner()).To(Equal("default/rlm-v05"))
		Expect(s.Status.ManagedIdentity.Realms).To(Equal([]lasuitev1alpha1.RecordedRealm{{Name: "default-rlm-v05"}}))
	})

	It("does not take a realm of the operator v0.5 that two Suites use", func() {
		key, fake, r := setup("rlm-v05a", true)
		legacy := map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}
		Expect(fake.CreateRealm(ctx, keycloak.Realm{Name: "both", Enabled: true, Attributes: legacy})).To(Succeed())
		other := newSuite("rlm-v05b")
		other.Spec.PlatformRef.Name = "rlm-v05a"
		other.Spec.Identity.Realm = "both"
		Expect(k8sClient.Create(ctx, other)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, other) })
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Identity.Realm = "both"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		adoptLegacy("rlm-v05a", "default/rlm-v05a=both,default/rlm-v05b=both")
		for _, k := range []client.ObjectKey{key, client.ObjectKeyFromObject(other)} {
			got, _ := reconcileSuite(r, k)
			c := expectCondition(got.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
				lasuitev1alpha1.ReasonRealmConflict)
			Expect(c.Message).To(ContainSubstring("none takes it"))
		}
		realm, _ := fake.GetRealm(ctx, "both")
		Expect(realm.Owner()).To(Equal(keycloak.LegacyOwner))
	})

	It("B: keeps the realm and its users with deletionPolicy Retain but revokes the clients, and deletes it with Delete", func() {
		for _, policy := range []lasuitev1alpha1.DeletionPolicy{lasuitev1alpha1.DeletionPolicyRetain, lasuitev1alpha1.DeletionPolicyDelete} {
			name := "rlm-" + strings.ToLower(string(policy))
			key, fake, r := setup(name, true)
			s, _ := reconcileSuite(r, key)
			realm := "default-" + name
			fake.AddUser(realm, "alice")
			s.Spec.DeletionPolicy = policy
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			Expect(fake.HasRealm(realm)).To(BeTrue())
			Expect(k8sClient.Delete(ctx, s)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, s))).To(BeTrue(), "the finalizer is removed")
			Expect(fake.HasRealm(realm)).To(Equal(policy == lasuitev1alpha1.DeletionPolicyRetain), "policy %s", policy)
			if policy == lasuitev1alpha1.DeletionPolicyRetain {
				Expect(fake.UserDisabled(realm, "alice")).To(BeFalse(), "the users stay")
				for _, app := range []string{"docs", "drive", "messages"} {
					Expect(fake.ClientByClientID(realm, app)).To(BeNil(), "the client %s is revoked", app)
					err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name + "-" + app + "-oidc"},
						&corev1.Secret{})
					Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the Secret of %s goes: %v", app, err)
				}
			}
		}
	})
})

func mapValues(m map[string]string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for _, v := range m {
			if !yield(v) {
				return
			}
		}
	}
}

func TestJSONSubset(t *testing.T) {
	cases := []struct {
		got, want string
		ok        bool
	}{
		{`{"a":1,"b":2}`, `{"a":1}`, true},
		{`{"a":1}`, `{"a":2}`, false},
		{`{"attributes":[{"name":"x","v":1,"extra":true},{"name":"y"}],"groups":[]}`,
			`{"attributes":[{"name":"y"},{"name":"x","v":1}]}`, true},
		{`{"attributes":[{"name":"x","v":1}]}`, `{"attributes":[{"name":"x","v":2}]}`, false},
		{`{"attributes":[{"name":"x"}]}`, `{"attributes":[{"name":"z"}]}`, false},
		{`{"l":[1,2]}`, `{"l":[1,2]}`, true},
		{`{"l":[1,2,3]}`, `{"l":[1,2]}`, false},
		{`not json`, `{}`, false},
	}
	for _, c := range cases {
		if got := jsonContains([]byte(c.got), []byte(c.want)); got != c.ok {
			t.Errorf("%s ⊇ %s: %v, want %v", c.got, c.want, got, c.ok)
		}
	}
}

// deleteSpyAdmin is a Keycloak admin that calls deleted with the id of a client before it deletes the client, for the specs
// that check what is still there at that moment.
type deleteSpyAdmin struct {
	keycloak.Admin
	deleted func(id string)
}

func (a deleteSpyAdmin) DeleteClient(ctx context.Context, realm, id string) error {
	a.deleted(id)
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestKeptClientSecretsNameWhatTheSuiteWrites checks M1 of the independent review of the prune (v0.11.3): the Secrets that
// the prune keeps are the names that writeClientSecret writes, from the app of each wanted client, also for an extra client.
func TestKeptClientSecretsNameWhatTheSuiteWrites(t *testing.T) {
	s, sp := kindsSuite()
	s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{{ClientID: "wiki", DisplayName: "Wiki",
		RootURL: "https://wiki.example.com/"}}
	// A client whose id is not the name of its app, as a later app may have: its Secret has the name of the app.
	wanted, _ := desiredClients(s, false)
	desired := append(wanted, desiredClient{app: "grist", client: keycloak.OIDCClient{ClientID: "grist-app"}})
	keep := keptClientSecrets(s, desired)
	for _, d := range desired {
		name := identity.OIDCSecret(s, sp, d.app, "realm", d.client.ClientID, "x", nil).Name
		if !keep[name] {
			t.Errorf("the Secret %s of the client %s is not kept: %v", name, d.client.ClientID, keep)
		}
	}
	for _, name := range []string{"acme-docs-oidc", "acme-drive-oidc", "acme-messages-oidc", "acme-wiki-oidc", "acme-grist-oidc"} {
		if !keep[name] {
			t.Errorf("%s is not kept: %v", name, keep)
		}
	}
	if keep["acme-filescanner-oidc"] {
		t.Errorf("the file scanner signs no user in: %v", keep)
	}
	if keep["acme-messages-identity-sync"] {
		t.Errorf("the identity sync Secret is not kept any more (F28): %v", keep)
	}
}
