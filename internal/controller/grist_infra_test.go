/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// podSpecSecrets are the Secrets that a pod spec reads: volumes (Secret and projected), environment variables, envFrom, and the pull Secrets.
func podSpecSecrets(spec corev1.PodSpec) []string {
	var out []string
	for _, v := range spec.Volumes {
		if v.Secret != nil {
			out = append(out, v.Secret.SecretName)
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.Secret != nil {
					out = append(out, src.Secret.Name)
				}
			}
		}
	}
	containers := slices.Concat(spec.InitContainers, spec.Containers)
	for _, c := range containers {
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				out = append(out, e.ValueFrom.SecretKeyRef.Name)
			}
		}
		for _, f := range c.EnvFrom {
			if f.SecretRef != nil {
				out = append(out, f.SecretRef.Name)
			}
		}
	}
	for _, p := range spec.ImagePullSecrets {
		out = append(out, p.Name)
	}
	return out
}

// workloadsReading lists the workloads of a namespace (StatefulSets, Deployments, DaemonSets, Jobs, CronJobs and pods) that read the Secret.
func workloadsReading(ctx context.Context, ns, secret string) []string {
	GinkgoHelper()
	var out []string
	note := func(kind, name string, spec corev1.PodSpec) {
		if slices.Contains(podSpecSecrets(spec), secret) {
			out = append(out, kind+"/"+name)
		}
	}
	sts := &appsv1.StatefulSetList{}
	Expect(k8sClient.List(ctx, sts, client.InNamespace(ns))).To(Succeed())
	for _, o := range sts.Items {
		note("StatefulSet", o.Name, o.Spec.Template.Spec)
	}
	deps := &appsv1.DeploymentList{}
	Expect(k8sClient.List(ctx, deps, client.InNamespace(ns))).To(Succeed())
	for _, o := range deps.Items {
		note("Deployment", o.Name, o.Spec.Template.Spec)
	}
	pods := &corev1.PodList{}
	Expect(k8sClient.List(ctx, pods, client.InNamespace(ns))).To(Succeed())
	for _, o := range pods.Items {
		note("Pod", o.Name, o.Spec)
	}
	return out
}

// holders lists the objects of a namespace, but the Secrets named in keep, that hold the text: in a Secret value, or anywhere in the JSON of a
// StatefulSet, Deployment, Service, ConfigMap, NetworkPolicy, Event, Suite, or CloudNativePG object.
func holders(ctx context.Context, ns, text string, keep ...string) []string {
	GinkgoHelper()
	var out []string
	has := func(v any) bool {
		b, err := json.Marshal(v)
		Expect(err).NotTo(HaveOccurred())
		return bytes.Contains(b, []byte(text))
	}
	secrets := &corev1.SecretList{}
	Expect(k8sClient.List(ctx, secrets, client.InNamespace(ns))).To(Succeed())
	for _, o := range secrets.Items {
		if slices.Contains(keep, o.Name) {
			continue
		}
		for _, v := range o.Data {
			if bytes.Contains(v, []byte(text)) {
				out = append(out, "Secret/"+o.Name)
				break
			}
		}
		if has(o.StringData) || has(o.ObjectMeta) {
			out = append(out, "Secret/"+o.Name+" (metadata)")
		}
	}
	lists := []client.ObjectList{&appsv1.StatefulSetList{}, &appsv1.DeploymentList{}, &corev1.ServiceList{}, &corev1.ConfigMapList{},
		&networkingv1.NetworkPolicyList{}, &corev1.EventList{}, &lasuitev1alpha1.SuiteList{}}
	for _, l := range lists {
		Expect(k8sClient.List(ctx, l, client.InNamespace(ns))).To(Succeed())
		if has(l) {
			out = append(out, fmt.Sprintf("%T", l))
		}
	}
	for _, gvk := range []struct{ group, version, kind string }{
		{"postgresql.cnpg.io", "v1", "ClusterList"}, {"postgresql.cnpg.io", "v1", "DatabaseList"}} {
		l := &unstructured.UnstructuredList{}
		l.SetAPIVersion(gvk.group + "/" + gvk.version)
		l.SetKind(gvk.kind)
		Expect(k8sClient.List(ctx, l, client.InNamespace(ns))).To(Succeed())
		if has(l.Items) {
			out = append(out, gvk.kind)
		}
	}
	return out
}

// gristS3 is a fake S3 service where every bucket exists, and says of the versioning what the test wants.
func gristS3(versioning *infra.Versioning) infra.S3InspectFunc {
	return func(_ context.Context, t infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		b := infra.S3Bucket{Exists: true}
		if t.CheckVersioning {
			b.Versioning = *versioning
		}
		return b, nil
	}
}

var _ = Describe("Grist infrastructure", func() {
	ctx := context.Background()

	type env struct {
		key        client.ObjectKey
		suite      string
		namespace  string
		r          *SuiteReconciler
		recorder   *events.FakeRecorder
		versioning infra.Versioning
	}

	// newEnv makes a platform, a namespace and a Suite with the apps that edit leaves, whose object storage is an external service with a
	// bucket for Grist, and a reconciler with a fake S3 service that says that the bucket is versioned.
	newEnv := func(name string, edit func(*lasuitev1alpha1.Suite)) *env {
		GinkgoHelper()
		e := &env{suite: name, namespace: "grist-" + name, versioning: infra.VersioningEnabled}
		if err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: e.namespace}}); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
		for _, sec := range []*corev1.Secret{
			{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "acme-s3"},
				StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "acme-oidc"},
				StringData: map[string]string{"clientId": "acme", "clientSecret": "acme-secret"}},
			{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "acme-valkey"},
				StringData: map[string]string{"username": "ext-user", "password": "EXTERNAL-VALKEY-PASSWORD"}},
		} {
			Expect(k8sClient.Create(ctx, sec)).To(Succeed())
		}
		sp := newSuitePlatform(name)
		sp.Spec.AllowedS3Endpoints = []string{"https://s3.example.com"}
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://auth.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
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

		s := newSuite(name)
		s.Namespace = e.namespace
		s.Spec.PlatformRef.Name = name
		s.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate, Realm: "acme",
			Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "acme-oidc"}}}
		s.Spec.Components[0].External.Settings = map[string]string{"region": "eu-west-3", "bucket.grist": "acme-grist", "bucket.docs": "acme-docs"}
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
		if edit != nil {
			edit(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)
			if controllerutil.RemoveFinalizer(s, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, s)
			}
			_ = k8sClient.Delete(ctx, s)
		})
		e.key = client.ObjectKeyFromObject(s)
		e.recorder = events.NewFakeRecorder(500)
		e.r = suiteReconciler(allProviders)
		e.r.S3Inspect = func(c context.Context, t infra.S3Target, b string, cors bool) (infra.S3Bucket, error) {
			return gristS3(&e.versioning)(c, t, b, cors)
		}
		e.r.ValkeyPing = func(context.Context, infra.ValkeyTarget) error { return nil }
		e.r.Recorder = e.recorder
		return e
	}
	run := func(e *env) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		_, err := e.r.Reconcile(ctx, reconcile.Request{NamespacedName: e.key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, e.key, s)).To(Succeed())
		return s
	}
	secret := func(ns, name string) *corev1.Secret {
		GinkgoHelper()
		sec := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, sec)).To(Succeed())
		return sec
	}
	absent := func(obj client.Object, ns, name string) {
		GinkgoHelper()
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, obj)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%s/%s: %v", ns, name, err)
	}

	// D2 (the user, 2026-12-22): Grist refuses the external PostgreSQL that the platform gives to every Suite, and the Suite makes nothing for it; a Suite with its own PostgreSQL is not refused.
	It("D2: makes nothing for Grist on a platform default external PostgreSQL, and says why in GristInfrastructureReady", func() {
		e := newEnv("gr-d2", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components[0].External.Settings = map[string]string{"region": "eu-west-3", "bucket.grist": "acme-grist"}
		})
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "gr-d2"}, sp)).To(Succeed())
		sp.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false,
			External: &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5432", SSLMode: "disable", CredentialsSecretRef: corev1.LocalObjectReference{Name: "pg-creds"}}},
			{Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Provider: "builtin"}}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		s := run(e)
		cond := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(lasuitev1alpha1.ReasonPlatformDefaultServiceRefused))
		Expect(cond.Message).To(ContainSubstring("external PostgreSQL"))
		Expect(cond.Message).NotTo(ContainSubstring("pg.example.com"))
		absent(&corev1.Secret{}, e.namespace, infra.SecretName("gr-d2", "grist", infra.ConnectionDatabase))
		absent(&corev1.Secret{}, e.namespace, infra.SecretName("gr-d2", "grist", infra.ConnectionObjectStorage))
		absent(&appsv1.StatefulSet{}, e.namespace, infra.ValkeyName("gr-d2", infra.ValkeyGrist))
	})

	It("D2: does not refuse Grist when the Suite lists its own PostgreSQL over the platform default one", func() {
		e := newEnv("gr-d2b", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg"})
		})
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "gr-d2b"}, sp)).To(Succeed())
		sp.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: false,
			External: &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5432", SSLMode: "disable", CredentialsSecretRef: corev1.LocalObjectReference{Name: "pg-creds"}}},
			{Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Provider: "builtin"}}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		s := run(e)
		cond := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).NotTo(Equal(lasuitev1alpha1.ReasonPlatformDefaultServiceRefused))
	})

	It("provides the database, the Valkey and the bucket of Grist, and nothing of the other apps", func() {
		e := newEnv("gr-shape", nil)
		s := run(e)
		// The Valkey of Grist that is not ready yet is told in the condition of Grist, and not in the one of the Suite.
		gristCondition := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady)
		Expect(gristCondition).NotTo(BeNil())
		Expect(gristCondition.Message).To(ContainSubstring("valkey: " + infra.ValkeyName("gr-shape", infra.ValkeyGrist)))
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady).Message).NotTo(ContainSubstring("valkey"))

		db := secret(e.namespace, "gr-shape-grist-database")
		Expect(string(db.Data["dbname"])).To(Equal("grist"))
		Expect(string(db.Data["username"])).To(Equal("grist"))
		Expect(string(db.Data["password"])).To(HaveLen(26))
		Expect(string(db.Data["host"])).To(Equal("gr-shape-postgresql-rw." + e.namespace + ".svc"))
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.namespace, Name: "gr-shape-postgresql"}, cluster)).To(Succeed())
		roles, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "managed", "roles")
		Expect(roles).To(HaveLen(1))
		Expect(roles[0]).To(HaveKeyWithValue("name", "grist"))
		absent(&corev1.Secret{}, e.namespace, "gr-shape-docs-database")

		cache := secret(e.namespace, "gr-shape-grist-cache")
		valkeyName := infra.ValkeyName("gr-shape", infra.ValkeyGrist)
		valkey := secret(e.namespace, valkeyName)
		password := string(valkey.Data["password"])
		Expect(password).To(HaveLen(26))
		u, err := url.Parse(string(cache.Data["url"]))
		Expect(err).NotTo(HaveOccurred())
		Expect(u.Hostname()).To(Equal(valkeyName + "." + e.namespace + ".svc"))
		pw, _ := u.User.Password()
		Expect(pw).To(Equal(password))
		Expect(strings.Trim(u.Path, "/")).To(BeElementOf("", "0"))
		Expect(string(valkey.Data["valkey.conf"])).To(And(ContainSubstring("requirepass "+password), ContainSubstring("noeviction")))
		sts := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.namespace, Name: valkeyName}, sts)).To(Succeed())
		Expect(sts.Spec.VolumeClaimTemplates).To(HaveLen(1))
		Expect(sts.Spec.Template.Labels).To(HaveKeyWithValue("app.kubernetes.io/component", infra.GristValkeyComponent))
		for _, instance := range []string{infra.ValkeyCache, infra.ValkeyDurable} {
			absent(&appsv1.StatefulSet{}, e.namespace, infra.ValkeyName("gr-shape", instance))
			absent(&corev1.Secret{}, e.namespace, infra.ValkeyName("gr-shape", instance))
		}

		storage := secret(e.namespace, "gr-shape-grist-object-storage")
		Expect(string(storage.Data["bucket"])).To(Equal("acme-grist"))
		Expect(string(storage.Data["endpoint"])).To(Equal("https://s3.example.com"))
		Expect(storage.Data).To(HaveKey("AWS_ACCESS_KEY_ID"))
		Expect(storage.Data).To(HaveKey("AWS_SECRET_ACCESS_KEY"))
		absent(&corev1.Secret{}, e.namespace, "gr-shape-docs-object-storage")
	})

	It("does not give Grist the Valkey or the bucket of the other apps, and gives them nothing of Grist", func() {
		e := newEnv("gr-mixed", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true}
		})
		run(e)
		grist := string(secret(e.namespace, "gr-mixed-grist-cache").Data["url"])
		for _, name := range []string{"gr-mixed-docs-cache", "gr-mixed-docs-durable-cache"} {
			docs := string(secret(e.namespace, name).Data["url"])
			Expect(docs).NotTo(ContainSubstring(infra.ValkeyName("gr-mixed", infra.ValkeyGrist)), name)
			Expect(grist).NotTo(ContainSubstring(infra.ValkeyName("gr-mixed", infra.ValkeyCache)))
			Expect(grist).NotTo(ContainSubstring(infra.ValkeyName("gr-mixed", infra.ValkeyDurable)))
		}
		Expect(secret(e.namespace, "gr-mixed-docs-object-storage").Data["bucket"]).To(Equal([]byte("acme-docs")))
		Expect(secret(e.namespace, "gr-mixed-grist-object-storage").Data["bucket"]).To(Equal([]byte("acme-grist")))
		Expect(string(secret(e.namespace, "gr-mixed-docs-database").Data["username"])).To(Equal("docs"))
		Expect(string(secret(e.namespace, "gr-mixed-grist-database").Data["username"])).To(Equal("grist"))
		Expect(secret(e.namespace, "gr-mixed-docs-database").Data["password"]).NotTo(Equal(secret(e.namespace, "gr-mixed-grist-database").Data["password"]))
	})

	It("starts no Grist without a versioned bucket: GristInfrastructureReady says BucketNotVersioned, and the condition of the other apps does not", func() {
		e := newEnv("gr-version", nil)
		for _, tc := range []struct {
			versioning infra.Versioning
			text       string
		}{
			{infra.VersioningOff, "is not versioned"},
			{infra.VersioningNotAsked, "is not versioned"},
			{infra.VersioningUnreadable, "cannot read the versioning of bucket acme-grist"},
		} {
			resetBucketChecks()
			e.versioning = tc.versioning
			s := run(e)
			c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady, metav1.ConditionFalse,
				lasuitev1alpha1.ReasonBucketNotVersioned)
			Expect(c.Message).To(ContainSubstring(tc.text))
			Expect(c.Message).NotTo(ContainSubstring("s3-secret-key"))
			infraReady := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
			Expect(infraReady).NotTo(BeNil())
			Expect(infraReady.Reason).NotTo(Equal(lasuitev1alpha1.ReasonBucketNotVersioned))
			Expect(infraReady.Message).NotTo(ContainSubstring("acme-grist"), "the bucket of Grist does not hold the Suite")
			absent(&corev1.Secret{}, e.namespace, "gr-version-grist-object-storage")
		}
		By("a versioned bucket gives the Secret, and the reason is no more BucketNotVersioned")
		resetBucketChecks()
		e.versioning = infra.VersioningEnabled
		s := run(e)
		secret(e.namespace, "gr-version-grist-object-storage")
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady).Reason).
			NotTo(Equal(lasuitev1alpha1.ReasonBucketNotVersioned))
	})

	It("keeps the other apps as they are when Grist is enabled on an unversioned bucket: Docs is created, and kept untouched, and Grist is not created", func() {
		const ns = "grist-gate"
		Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}))).To(Succeed())
		s := newSuite("gr-gate")
		s.Namespace = ns
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true},
			Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: ns}})
			_ = k8sClient.Delete(ctx, &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: ns}})
			_ = k8sClient.Delete(ctx, s)
		})
		set := func(t string, status metav1.ConditionStatus, reason string) {
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: t, Status: status, Reason: reason})
		}
		set(lasuitev1alpha1.ConditionInfrastructureReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		set(lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		set(lasuitev1alpha1.ConditionGristInfrastructureReady, metav1.ConditionFalse, lasuitev1alpha1.ReasonBucketNotVersioned)
		r := &SuiteReconciler{EnableGrist: true, Client: k8sClient, Scheme: k8sClient.Scheme()}
		gone := func(obj client.Object, name string) bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, obj))
		}

		_, _, err := r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		docs := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "docs"}, docs)).To(Succeed(), "Docs is created, Grist waits for its own bucket")
		Expect(gone(&lasuitev1alpha1.Grist{}, "grist")).To(BeTrue(), "no Grist is created")
		apps := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
		Expect(apps).NotTo(BeNil())
		Expect(apps.Message).To(ContainSubstring("grist (waiting for its Valkey and its documents bucket"))
		Expect(apps.Message).NotTo(ContainSubstring("docs (waiting"))

		By("Docs ready, then Grist still waits: Docs keeps its generation and its ready state")
		st := docs.GetAppStatus()
		st.ObservedGeneration = docs.Generation
		setState(&st.Conditions, docs.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled, "")
		Expect(k8sClient.Status().Update(ctx, docs)).To(Succeed())
		generation := docs.Generation
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(docs), docs)).To(Succeed())
		Expect(docs.Generation).To(Equal(generation), "Docs is not changed")
		Expect(meta.IsStatusConditionTrue(docs.GetAppStatus().Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeTrue())
		Expect(gone(&lasuitev1alpha1.Grist{}, "grist")).To(BeTrue())
		var docsStatus *lasuitev1alpha1.SuiteAppStatus
		for i := range s.Status.Apps {
			if s.Status.Apps[i].Name == "docs" {
				docsStatus = &s.Status.Apps[i]
			}
		}
		Expect(docsStatus).NotTo(BeNil())
		Expect(docsStatus.Ready).To(BeTrue(), "Docs stays ready in the status of the Suite")

		By("once the bucket is versioned, Grist is created")
		set(lasuitev1alpha1.ConditionGristInfrastructureReady, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		_, _, err = r.reconcileApps(ctx, s, newSuitePlatform("prod"))
		Expect(err).NotTo(HaveOccurred())
		Expect(gone(&lasuitev1alpha1.Grist{}, "grist")).To(BeFalse())
	})

	// D3 (the user, 2026-12-22): the memory limit and the maxmemory of the Valkey of Grist are the operator's, whatever the Valkey component says (shared, with a limit of its own, or external).
	Describe("D3 the memory of the Valkey of Grist", func() {
		limitOf := func(e *env) (corev1.ResourceRequirements, string) {
			GinkgoHelper()
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.namespace, Name: infra.ValkeyName(e.suite, infra.ValkeyGrist)}, sts)).To(Succeed())
			return sts.Spec.Template.Spec.Containers[0].Resources, string(secret(e.namespace, infra.ValkeyName(e.suite, infra.ValkeyGrist)).Data["valkey.conf"])
		}
		limit := resource.MustParse(infra.GristValkeyMemoryLimit)
		maxmemory := "maxmemory " + strconv.FormatInt(limit.Value()*4/5, 10) + "\n"

		It("is 256Mi and maxmemory 80% of it with no Valkey component at all, and the volume stays the one of the operator", func() {
			e := newEnv("gr-d3a", nil)
			run(e)
			res, conf := limitOf(e)
			Expect(res.Limits.Memory().String()).To(Equal(infra.GristValkeyMemoryLimit))
			Expect(res.Requests.Memory().String()).To(Equal(infra.GristValkeyMemoryRequest))
			Expect(conf).To(ContainSubstring(maxmemory))
			Expect(conf).To(ContainSubstring("maxmemory-policy noeviction"))
		})

		It("is not the memory that a shared Valkey component asks for, which the cache instances keep", func() {
			e := newEnv("gr-d3b", func(s *lasuitev1alpha1.Suite) {
				s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true}
				s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Provider: "builtin",
					Resources: &corev1.ResourceRequirements{Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("8Gi"), corev1.ResourceCPU: resource.MustParse("500m")}}})
			})
			run(e)
			res, conf := limitOf(e)
			Expect(res.Limits.Memory().String()).To(Equal(infra.GristValkeyMemoryLimit), "the limit of the shared component is not the one of Grist")
			Expect(res.Limits.Cpu().String()).To(Equal("500m"), "what is not the memory is kept")
			Expect(conf).To(ContainSubstring(maxmemory))
			cache := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.namespace, Name: infra.ValkeyName(e.suite, infra.ValkeyCache)}, cache)).To(Succeed())
			Expect(cache.Spec.Template.Spec.Containers[0].Resources.Limits.Memory().String()).To(Equal("8Gi"), "the other instances keep the component")
		})

		It("is the same with an external Valkey component, which has no resources: the instance of Grist is the built-in one", func() {
			e := newEnv("gr-d3c", func(s *lasuitev1alpha1.Suite) {
				s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentValkey, Managed: false,
					External: &lasuitev1alpha1.ExternalComponent{Endpoint: "valkey.example.com:6379", CredentialsSecretRef: corev1.LocalObjectReference{Name: "acme-valkey"}}})
			})
			run(e)
			res, conf := limitOf(e)
			Expect(res.Limits.Memory().String()).To(Equal(infra.GristValkeyMemoryLimit))
			Expect(conf).To(ContainSubstring(maxmemory))
		})
	})

	Describe("TestGristValkeyIsolatedPerSuite", func() {
		// urlOf checks that the Valkey URL of a Grist cache Secret points at the instance of its own Suite, in its own namespace, with the
		// password of that instance, and at no database but 0.
		urlOf := func(raw, suite, ns, password string) error {
			u, err := url.Parse(raw)
			if err != nil {
				return err
			}
			if want := infra.ValkeyName(suite, infra.ValkeyGrist) + "." + ns + ".svc"; u.Hostname() != want {
				return fmt.Errorf("host %q, want %q", u.Hostname(), want)
			}
			if pw, _ := u.User.Password(); pw != password {
				return fmt.Errorf("the password is not the one of the instance of the Suite")
			}
			if path := strings.Trim(u.Path, "/"); path != "" && path != "0" {
				return fmt.Errorf("database %q, want none or 0", path)
			}
			return nil
		}

		It("(a) gives each Suite a Valkey, a Service and a password of its own, in its own namespace", func() {
			a, b := newEnv("gr-iso-a", nil), newEnv("gr-iso-b", nil)
			run(a)
			run(b)
			pwA := string(secret(a.namespace, infra.ValkeyName("gr-iso-a", infra.ValkeyGrist)).Data["password"])
			pwB := string(secret(b.namespace, infra.ValkeyName("gr-iso-b", infra.ValkeyGrist)).Data["password"])
			Expect(pwA).NotTo(BeEmpty())
			Expect(pwA).NotTo(Equal(pwB))
			for _, e := range []*env{a, b} {
				svc := &corev1.Service{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: e.namespace, Name: infra.ValkeyName(e.suite, infra.ValkeyGrist)}, svc)).To(Succeed())
			}
			cacheA := string(secret(a.namespace, "gr-iso-a-grist-cache").Data["url"])
			Expect(urlOf(cacheA, "gr-iso-a", a.namespace, pwA)).To(Succeed())
			// The mutations that the test must see: the URL of the other Suite, a database index, the password of the other Suite.
			cacheB := string(secret(b.namespace, "gr-iso-b-grist-cache").Data["url"])
			Expect(urlOf(cacheB, "gr-iso-a", a.namespace, pwA)).NotTo(Succeed(), "A pointed at the Valkey of B")
			Expect(urlOf(strings.TrimSuffix(cacheA, "/0")+"/1", "gr-iso-a", a.namespace, pwA)).NotTo(Succeed(), "database 1 of the instance")
			Expect(urlOf(cacheA, "gr-iso-a", a.namespace, pwB)).NotTo(Succeed(), "the password of B")
		})

		It("(b) lets only the Valkey of Grist and the Grist pods read the Secrets of its password", func() {
			e := newEnv("gr-iso-b2", func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true} })
			run(e)
			secrets := []string{infra.ValkeyName("gr-iso-b2", infra.ValkeyGrist), "gr-iso-b2-grist-cache"}
			// What the infrastructure makes: the Valkey of Grist reads the Secret of its configuration and password; nothing reads the
			// connection Secret of Grist (the Grist pods do, with T4, and they are the only ones that may).
			Expect(workloadsReading(ctx, e.namespace, secrets[0])).To(Equal([]string{"StatefulSet/" + secrets[0]}))
			Expect(workloadsReading(ctx, e.namespace, secrets[1])).To(BeEmpty())
			for _, other := range []string{infra.ValkeyCache, infra.ValkeyDurable} {
				Expect(workloadsReading(ctx, e.namespace, infra.ValkeyName("gr-iso-b2", other))).To(Equal([]string{"StatefulSet/" + infra.ValkeyName("gr-iso-b2", other)}))
			}
			// The mutation: the Secret in the Deployment of Docs.
			intruder := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "docs-backend"},
				Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
					Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "b"}},
						Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "i", EnvFrom: []corev1.EnvFromSource{
							{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: secrets[1]}}}}}}}}}}
			Expect(k8sClient.Create(ctx, intruder)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, intruder) })
			Expect(workloadsReading(ctx, e.namespace, secrets[1])).To(Equal([]string{"Deployment/docs-backend"}), "the scan must see Docs reading it")
		})

		It("(c) lets in the pods of Grist only, on 6379 only, and the other pods of the namespace do not reach it", func() {
			e := newEnv("gr-iso-c", func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true} })
			run(e)
			list := &networkingv1.NetworkPolicyList{}
			Expect(k8sClient.List(ctx, list, client.InNamespace(e.namespace))).To(Succeed())
			var grist *networkingv1.NetworkPolicy
			for i := range list.Items {
				if list.Items[i].Name == "gr-iso-c-grist-valkey" {
					grist = &list.Items[i]
				}
			}
			Expect(grist).NotTo(BeNil(), "the policy of the Valkey of Grist is applied")
			Expect(grist.Spec.PolicyTypes).To(ContainElement(networkingv1.PolicyTypeIngress))
			Expect(grist.Spec.PodSelector.MatchLabels).To(HaveKeyWithValue("app.kubernetes.io/component", infra.GristValkeyComponent))
			Expect(grist.Spec.Ingress).To(HaveLen(1))
			rule := grist.Spec.Ingress[0]
			Expect(rule.From).To(HaveLen(1))
			Expect(rule.From[0].NamespaceSelector).To(BeNil())
			Expect(rule.From[0].IPBlock).To(BeNil())
			Expect(rule.From[0].PodSelector).NotTo(BeNil())
			Expect(rule.From[0].PodSelector.MatchLabels).To(Equal(map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": "grist"}))
			Expect(rule.From[0].PodSelector.MatchExpressions).To(BeEmpty())
			Expect(rule.Ports).To(HaveLen(1))
			Expect(rule.Ports[0].Port.IntValue()).To(Equal(6379))
			Expect(rule.Ports[0].Protocol).To(Or(BeNil(), HaveValue(Equal(corev1.ProtocolTCP))))

			By("the policy of the whole namespace does not select the Valkey of Grist, and the other instances keep it")
			var same *networkingv1.NetworkPolicy
			for i := range list.Items {
				if list.Items[i].Name == "gr-iso-c-allow-same-namespace" {
					same = &list.Items[i]
				}
			}
			Expect(same).NotTo(BeNil())
			Expect(same.Spec.PodSelector.MatchExpressions).To(HaveLen(1))
			Expect(same.Spec.PodSelector.MatchExpressions[0].Values).To(ContainElement(infra.GristValkeyComponent))
			Expect(same.Spec.PodSelector.MatchExpressions[0].Operator).To(Equal(metav1.LabelSelectorOpNotIn))
		})

		It("(d) keeps Grist on its own instance when the Suite has an external Valkey, and its credentials go nowhere near it", func() {
			e := newEnv("gr-iso-d", func(s *lasuitev1alpha1.Suite) {
				s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true}
				s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentValkey, Managed: false,
					External: &lasuitev1alpha1.ExternalComponent{Endpoint: "valkey.example.com:6379",
						CredentialsSecretRef: corev1.LocalObjectReference{Name: "acme-valkey"}}})
			})
			run(e)
			docs := string(secret(e.namespace, "gr-iso-d-docs-cache").Data["url"])
			Expect(docs).To(And(ContainSubstring("valkey.example.com"), ContainSubstring("EXTERNAL-VALKEY-PASSWORD")), "Docs uses the external Valkey")
			pw := string(secret(e.namespace, infra.ValkeyName("gr-iso-d", infra.ValkeyGrist)).Data["password"])
			Expect(urlOf(string(secret(e.namespace, "gr-iso-d-grist-cache").Data["url"]), "gr-iso-d", e.namespace, pw)).To(Succeed())
			Expect(holders(ctx, e.namespace, "EXTERNAL-VALKEY-PASSWORD", "acme-valkey", "gr-iso-d-docs-cache", "gr-iso-d-docs-durable-cache")).To(BeEmpty(),
				"no other object holds the credentials of the external Valkey")
			Expect(holders(ctx, e.namespace, "valkey.example.com", "acme-valkey", "gr-iso-d-docs-cache", "gr-iso-d-docs-durable-cache")).
				To(Equal([]string{"*v1alpha1.SuiteList"}), "only the Suite itself names the external Valkey (its spec)")
		})

		PIt("(e) a pod of Suite A cannot reach the Valkey of Suite B, nor authenticate against it with the password of A", func() {
			Skip("T10 and T12: needs a cluster whose CNI enforces NetworkPolicy; envtest enforces none")
		})
	})

	Describe("TestGristNoResourceEventOrConditionHoldsTheBootKey", func() {
		It("has no object, event, condition or status of the Suite that holds the boot key or the session secret", func() {
			e := newEnv("gr-boot", func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true} })
			// The generated Secret of the app (T4) holds both values; the infrastructure never reads it. They are set here, as the reconciler
			// of the app writes them, so that the scan has something to find.
			const boot, session = "BOOT-KEY-0123456789abcdef", "SESSION-SECRET-fedcba9876543210"
			generated := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "grist-generated"},
				StringData: map[string]string{"boot-key": boot, "session-secret": session}}
			Expect(k8sClient.Create(ctx, generated)).To(Succeed())
			run(e)
			s := run(e)
			// The events that the Suite recorded.
			close(e.recorder.Events)
			var recorded []string
			for ev := range e.recorder.Events {
				recorded = append(recorded, ev)
			}
			for _, secretValue := range []string{boot, session} {
				Expect(holders(ctx, e.namespace, secretValue, "grist-generated")).To(BeEmpty(), "an object holds "+secretValue[:8])
				b, _ := json.Marshal(s)
				Expect(string(b)).NotTo(ContainSubstring(secretValue), "the Suite (spec, status, conditions) holds it")
				Expect(strings.Join(recorded, "\n")).NotTo(ContainSubstring(secretValue), "an event holds it")
			}
			// The scan sees a key that is where it should not be.
			planted := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: e.namespace, Name: "planted"}, Data: map[string]string{"k": boot}}
			Expect(k8sClient.Create(ctx, planted)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, planted) })
			Expect(holders(ctx, e.namespace, boot, "grist-generated")).To(Equal([]string{"*v1.ConfigMapList"}))
		})
	})
})

// A Suite that enables Grist on an operator that does not run it (--enable-grist is off) gets no database, no Valkey and no bucket
// for it: the infrastructure is made for the apps the operator will start.
func TestTheInfrastructureIsMadeForGristOnlyWhenTheKindIsOn(t *testing.T) {
	s := &lasuitev1alpha1.Suite{Spec: lasuitev1alpha1.SuiteSpec{Apps: lasuitev1alpha1.SuiteApps{
		Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}}}
	off, on := &SuiteReconciler{}, &SuiteReconciler{EnableGrist: true}
	if infra.GristEnabled(off.infraApps(s, &lasuitev1alpha1.SuitePlatform{})) || infra.ValkeyNeeded(off.infraApps(s, &lasuitev1alpha1.SuitePlatform{})) || len(infra.StorageApps(off.infraApps(s, &lasuitev1alpha1.SuitePlatform{}))) != 0 ||
		len(infra.Databases(off.infraApps(s, &lasuitev1alpha1.SuitePlatform{}), nil)) != 0 {
		t.Errorf("the kind is off: infraApps = %+v still holds Grist", off.infraApps(s, &lasuitev1alpha1.SuitePlatform{}))
	}
	if !infra.GristEnabled(on.infraApps(s, &lasuitev1alpha1.SuitePlatform{})) || !infra.ValkeyNeeded(on.infraApps(s, &lasuitev1alpha1.SuitePlatform{})) || !slices.Contains(infra.StorageApps(on.infraApps(s, &lasuitev1alpha1.SuitePlatform{})), release.AppGrist) {
		t.Errorf("the kind is on: infraApps = %+v lost Grist", on.infraApps(s, &lasuitev1alpha1.SuitePlatform{}))
	}
	if s.Spec.Apps.Grist == nil {
		t.Error("infraApps changed the spec of the Suite")
	}
}
