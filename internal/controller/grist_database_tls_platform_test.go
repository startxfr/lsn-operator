/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/apps/grist"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// The TLS of the connection of a Grist that a Suite made to an external PostgreSQL of the platform, through the real API server (WP-0014 T5 and T13; lsn-main 2026-12-22): the mode is the sslMode of the
// PostgreSQL component of the SuitePlatform and never the sslmode of the Secret, and the CRD decides first which rows exist at all. The 11x6 fake-client test of grist_database_tls_test.go covers the axis of the
// Secret's sslmode; this one shows which rows the API server refuses at admission (the CEL rules of the component), and for the rows that reach the controller, the condition and that nothing is rendered in silence.
var _ = Describe("Grist database TLS on an external PostgreSQL of the platform", func() {
	ctx := context.Background()
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }

	secret := func(name string, owner *metav1.OwnerReference, data map[string]string) {
		GinkgoHelper()
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}, StringData: data}
		if owner != nil {
			s.OwnerReferences = []metav1.OwnerReference{*owner}
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
	}
	platformWith := func(name string, pg lasuitev1alpha1.Component) *lasuitev1alpha1.SuitePlatform {
		sp := newSuitePlatform(name)
		components := []lasuitev1alpha1.Component{pg}
		for _, c := range sp.Spec.Components {
			if c.Kind != lasuitev1alpha1.ComponentPostgreSQL {
				components = append(components, c)
			}
		}
		sp.Spec.Components = components
		// A Suite that enables Grist signs users in since L6: its identity is the operator's only on a platform that manages the realms. These rows are about the database, with the oidc Secret that the
		// helper of this file writes: the Keycloak of the platform is an external one whose realms nobody manages.
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://auth.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		return sp
	}
	external := func(mode lasuitev1alpha1.PostgreSQLSSLMode, caRef bool) lasuitev1alpha1.Component {
		e := &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5432", CredentialsSecretRef: *ref("pg-credentials"), SSLMode: mode}
		if caRef {
			e.CASecretRef = ref("pg-ca")
		}
		return lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false, External: e}
	}

	// A row that the API server refuses: the platform is never created, and the message is the one of the CRD.
	for _, tc := range []struct {
		name string
		pg   lasuitev1alpha1.Component
		said string
	}{
		{"verify-full without caSecretRef", external("verify-full", false), "an external postgresql needs external.caSecretRef"},
		{"verify-ca without caSecretRef", external("verify-ca", false), "an external postgresql needs external.caSecretRef"},
		{"no sslMode (the default, verify-full) without caSecretRef", external("", false), "an external postgresql needs external.caSecretRef"},
		{"prefer, which the CRD does not list", external("prefer", true), "Unsupported value"},
		{"allow, which the CRD does not list", external("allow", true), "Unsupported value"},
	} {
		It("refuses at admission an external PostgreSQL component with "+tc.name, func() {
			err := k8sClient.Create(ctx, platformWith("gdb-refused", tc.pg))
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "the refusal is an admission one: %v", err)
			Expect(err.Error()).To(ContainSubstring(tc.said))
			Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: "gdb-refused"}, &lasuitev1alpha1.SuitePlatform{}))).To(BeTrue(),
				"nothing was stored for a refused row")
		})
	}

	// A row that the API server admits and that reaches the controller. The sslmode of the Secret of the Suite is never the one that the effective component decides: if the Secret decided, every row below
	// would give another result. The host of the Secret is the server of the effective component, except in the rows that say that the Suite has not written it again.
	cluster := infra.ClusterHost(testNamespace, "gdb-suite")
	managed := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg"}
	for _, tc := range []struct {
		name     string
		pg       lasuitev1alpha1.Component   // the PostgreSQL component of the platform
		suite    []lasuitev1alpha1.Component // the components of the Suite, which win over the platform's
		ca       string
		host     string // the host that the Secret of the Suite holds: "" is the host of the external server
		rendered bool
		mode     string // PGSSLMODE of the rendered Deployment
		state    string // the condition that says it
		reason   string
		said     string
		tls      string // the GristDatabaseTLS condition: "" when none, otherwise the status
	}{
		{"verify-full with a CA copied by the Suite", external("verify-full", true), nil, testDatabaseCA, "", true, "verify-full",
			lasuitev1alpha1.ConditionGristDatabaseTLS, lasuitev1alpha1.ReasonDatabaseVerified, "checks the certificate", "True"},
		{"no sslMode with a CA copied by the Suite (the default is verify-full)", external("", true), nil, testDatabaseCA, "", true, "verify-full",
			lasuitev1alpha1.ConditionGristDatabaseTLS, lasuitev1alpha1.ReasonDatabaseVerified, "checks the certificate", "True"},
		{"verify-full while the Suite has not copied the CA yet", external("verify-full", true), nil, "", "", false, "",
			lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ReasonReconciling, "caSecretRef", ""},
		{"disable, an explicit cleartext of the platform", external("disable", false), nil, "", "", true, "disable",
			lasuitev1alpha1.ConditionGristDatabaseTLS, lasuitev1alpha1.ReasonDatabaseCleartext, "cleartext", "False"},
		{"require", external("require", false), nil, "", "", false, "", lasuitev1alpha1.ConditionDegraded, lasuitev1alpha1.ReasonInvalidSpec, "sslMode require", ""},
		{"verify-ca with a CA", external("verify-ca", true), nil, testDatabaseCA, "", false, "", lasuitev1alpha1.ConditionDegraded, lasuitev1alpha1.ReasonInvalidSpec,
			"set verify-full", ""},
		// The switch from a cluster of CloudNativePG to an external server: the Suite did not write the Secret again (the login to the server fails, or its pass stopped), and the Secret still holds the host of the cluster.
		{"disable, while the Secret still holds the host of the cluster of the Suite (a switch from CloudNativePG)", external("disable", false), nil, testDatabaseCA, cluster, false, "",
			lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ReasonReconciling, "does not point to the external PostgreSQL server", ""},
		{"verify-full, while the Secret still holds the host of the cluster of the Suite", external("verify-full", true), nil, testDatabaseCA, cluster, false, "",
			lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ReasonReconciling, "does not point to the external PostgreSQL server", ""},
		// The Suite's own component wins over the platform's: a managed one over an external disable is verify-full against the cluster, and waits while the Secret is still the external server's.
		{"the Suite overrides an external disable of the platform with its own managed PostgreSQL", external("disable", false), []lasuitev1alpha1.Component{managed}, testDatabaseCA, cluster, true,
			"verify-full", lasuitev1alpha1.ConditionGristDatabaseTLS, lasuitev1alpha1.ReasonDatabaseVerified, "checks the certificate", "True"},
		{"the same override, while the Secret still holds the host of the external server", external("disable", false), []lasuitev1alpha1.Component{managed}, testDatabaseCA, "", false, "",
			lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ReasonReconciling, "does not point to the PostgreSQL cluster", ""},
	} {
		It("applies the sslMode of the platform to a Grist of a Suite: "+tc.name, func() {
			repo := serveApp(release.AppGrist, "grist-0.1.0.tgz")
			// D2: Grist refuses an external PostgreSQL that the platform gives to every Suite, so the external server of a row that has no override of the Suite is the Suite's own component (the same
			// effective component, and the same mapping, as when the platform wrote it).
			platformPG, suiteComponents := tc.pg, tc.suite
			if tc.suite == nil {
				platformPG, suiteComponents = managed, []lasuitev1alpha1.Component{tc.pg}
			}
			sp := platformWith("gdb-platform", platformPG)
			sp.Spec.Releases = lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true}
			Expect(k8sClient.Create(ctx, sp)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sp))).To(Succeed()) })

			suite := newSuite("gdb-suite")
			suite.Spec.Components = append(suite.Spec.Components, suiteComponents...)
			suite.Spec.PlatformRef = lasuitev1alpha1.PlatformReference{Name: sp.Name}
			suite.Spec.Version = appTestRelease
			suite.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
				GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net"}}}
			Expect(k8sClient.Create(ctx, suite)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, suite))).To(Succeed()) })

			// The connection Secrets of the Suite, under the names that it gives them, controlled by it: the database one has an sslmode that differs from the platform's in every row.
			owner := metav1.NewControllerRef(suite, lasuitev1alpha1.GroupVersion.WithKind("Suite"))
			sn := func(connection string) string { return infra.SecretName(suite.Name, release.AppGrist, connection) }
			// The sslmode of the Secret is never the one of the platform (a row that says disable gets verify-full, every other gets disable): a controller that read the Secret fails every row.
			host := tc.host
			if host == "" {
				host = "pg.example.com"
			}
			secretMode := "disable"
			if tc.pg.External.SSLMode == "disable" && tc.suite == nil {
				secretMode = "verify-full"
			}
			data := map[string]string{"host": host, "port": "5432", "dbname": "grist", "username": "grist", "password": "x", "sslmode": secretMode}
			if tc.ca != "" {
				data["ca.crt"] = tc.ca
			}
			secret(sn(infra.ConnectionDatabase), owner, data)
			secret(sn(infra.ConnectionCache), owner, map[string]string{"url": "redis://default:x@valkey-grist:6379/0"})
			secret(sn(infra.ConnectionObjectStorage), owner, map[string]string{"endpoint": "https://s3.eu-west-3.amazonaws.com", "region": "eu-west-3",
				"bucket": "gdb", "AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "b"})
			// The Keycloak of the platform is an external one whose realms nobody manages, so the oidc Secret is the team's own: no owner. One that the Suite controlled would be a leftover of a realm that the
			// Suite no longer manages, and Grist would wait on it (gristApp.noLeftoverOIDC), before the database is read.
			secret(sn(identity.ConnectionOIDC), nil, map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "gdb", "clientSecret": "x"})

			// The Grist that the Suite makes, with its controller reference, recorded in the status of the Suite with the release that it runs.
			resolved, err := release.Fetch(ctx, release.Source{Repository: repo, PlainHTTP: true}, appTestRelease)
			Expect(err).NotTo(HaveOccurred())
			app, _ := suiteAppFor(release.AppGrist, release.AppGrist)
			g := suiteAppObject(suite, sp, app, &suite.Spec.Apps.Grist.SuiteApp, false, appTestRelease).(*lasuitev1alpha1.Grist)
			Expect(controllerutil.SetControllerReference(suite, g, k8sClient.Scheme())).To(Succeed())
			Expect(k8sClient.Create(ctx, g)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, g))).To(Succeed()) })
			// envtest runs no garbage collector: what a row makes for the Grist "grist" is deleted by hand, or the next row finds the Secret of the generated keys of the last one.
			DeferCleanup(func() {
				mine := client.MatchingLabels{lasuitev1alpha1.LabelApp: apply.AppLabelValue(gristKind, testNamespace, g.Name)}
				for _, o := range []client.Object{&appsv1.Deployment{}, &appsv1.StatefulSet{}, &batchv1.Job{}, &corev1.Service{}, &corev1.ConfigMap{},
					&corev1.Secret{}, &corev1.ServiceAccount{}, &networkingv1.NetworkPolicy{}} {
					Expect(client.IgnoreNotFound(k8sClient.DeleteAllOf(ctx, o, client.InNamespace(testNamespace), mine))).To(Succeed())
				}
				for _, n := range []string{grist.GeneratedSecretName(g.Name), g.Name + "-values"} {
					Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: n, Namespace: testNamespace}}))).To(Succeed())
				}
			})
			suite.Status.Version = appTestRelease
			suite.Status.ReleaseDigests = map[string]string{appTestRelease: resolved.Digest}
			suite.Status.CreatedApps = map[string]types.UID{release.AppGrist: g.UID}
			suite.Status.ObservedGeneration = suite.Generation
			Expect(k8sClient.Status().Update(ctx, suite)).To(Succeed())

			dc, err := discovery.NewDiscoveryClientForConfig(cfg)
			Expect(err).NotTo(HaveOccurred())
			r := &GristReconciler{Enabled: true, Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: dc,
				Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), AllowedReleaseRepositories: []string{repo},
				Fetch: release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
			for range 2 {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(g)})
				Expect(err).NotTo(HaveOccurred())
			}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())

			cond := meta.FindStatusCondition(g.Status.Conditions, tc.state)
			Expect(cond).NotTo(BeNil(), "no %s condition: %v", tc.state, g.Status.Conditions)
			Expect(cond.Reason).To(Equal(tc.reason))
			Expect(cond.Message).To(ContainSubstring(tc.said))
			Expect(cond.Message).NotTo(ContainSubstring(databaseCAMarker), "the CA is never echoed")
			Expect(cond.Message).NotTo(ContainSubstring("CloudNativePG"), "the server is the platform's, not a cluster of the operator")
			if tc.tls != "" {
				Expect(string(cond.Status)).To(Equal(tc.tls))
			}

			home := &appsv1.Deployment{}
			err = k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: g.Name + "-home"}, home)
			if tc.rendered {
				Expect(err).NotTo(HaveOccurred(), "the row decides: the workload is rendered")
				var rendered, server string
				for _, e := range home.Spec.Template.Spec.Containers[0].Env {
					switch e.Name {
					case "PGSSLMODE":
						rendered = e.Value
					case "TYPEORM_HOST":
						Expect(e.ValueFrom).To(BeNil(), "the host of the database is a literal of the pod, never read from the Secret at start")
						server = e.Value
					case "TYPEORM_PORT":
						Expect(e.ValueFrom).To(BeNil())
						Expect(e.Value).To(Equal("5432"))
					}
				}
				Expect(rendered).To(Equal(tc.mode), "the PGSSLMODE of the pods is the one that the effective component decides")
				Expect(server).To(Equal(host), "the host of the pods is the one of the Secret that the mode was decided for")
			} else {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the row does not decide: nothing is rendered, never a silent cleartext: %v", err)
				Expect(meta.IsStatusConditionTrue(g.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeFalse())
			}
		})
	}
})
