/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"helm.sh/helm/v4/pkg/registry"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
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
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/docs"
	"github.com/startxfr/lsn-operator/internal/apps/rescan"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/ocitest"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/version"
)

const (
	docsTestRelease = "2027.1.0-alpha.9"
	docsTestChart   = "6.1.1-startx.14"
	// docsTestReleaseNoRescan is the test release without the capability malware-rescan.
	docsTestReleaseNoRescan = "2027.1.0-alpha.9-norescan"
	// docsAlpha12Chart is the chart of Docs that 2027.1.0-alpha.12 pins (testdata/alpha12).
	docsAlpha12Chart = "6.1.1-startx.13"
	// docsTestReleaseNoList is the test release without the list of allowed values, on that chart.
	docsTestReleaseNoList = "2027.1.0-alpha.9-nolist"
)

// The Docs controller pulls the test release and the Docs chart from a registry served by
// the test, renders them and applies them. envtest runs no workload controller, so the
// test marks Jobs complete and Deployments available itself.
var _ = Describe("Docs controller", func() {
	ctx := context.Background()
	var (
		reconciler *DocsReconciler
		repo       string
		// alpha12Digest is the digest of the alpha.12 chart in the registry of the test, which is not the digest that alpha.12
		// pins on Quay: the specs that need the built-in lists to serve it say so (builtinListServes).
		alpha12Digest string
	)

	BeforeEach(func() {
		// envtest runs no garbage collector: the Secret of generated keys of the Docs of a Suite of an earlier spec is gone with it.
		gen := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: docs.GeneratedSecretName("docs")}}
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gen))).To(Succeed())
		reg := ocitest.NewRegistry(GinkgoT())
		archive, err := os.ReadFile(filepath.Join("..", "apps", "docs", "testdata", "docs-"+docsTestChart+".tgz"))
		Expect(err).NotTo(HaveOccurred())
		chartDesc := reg.Push(GinkgoT(), docsTestChart, "", registry.ConfigMediaType,
			[]byte(`{"apiVersion":"v2","name":"docs","version":"`+docsTestChart+`"}`),
			registry.ChartLayerMediaType, archive)

		// The test release, pointed at the chart of this registry.
		data, err := os.ReadFile(filepath.Join("..", "apps", "docs", "testdata", "release.yaml"))
		Expect(err).NotTo(HaveOccurred())
		rel, err := release.Parse(data)
		Expect(err).NotTo(HaveOccurred())
		manifest := strings.Replace(string(data), rel.Apps[release.AppDocs].Chart.Repository,
			"oci://"+reg.Host()+"/charts/docs", 1)
		manifest = strings.Replace(manifest, rel.Apps[release.AppDocs].Chart.Digest, chartDesc.Digest.String(), 1)
		// The same release without the list of allowed values, as before alpha.13, on the chart that alpha.12 pins: the lists
		// that the operator holds serve those releases only (C-F2 of lsn-security, 5458afff).
		alpha12, err := os.ReadFile(filepath.Join("testdata", "alpha12", "docs-"+docsAlpha12Chart+".tgz"))
		Expect(err).NotTo(HaveOccurred())
		alpha12Desc := reg.Push(GinkgoT(), docsAlpha12Chart, "", registry.ConfigMediaType,
			[]byte(`{"apiVersion":"v2","name":"docs","version":"`+docsAlpha12Chart+`"}`), registry.ChartLayerMediaType, alpha12)
		unlisted := strings.ReplaceAll(manifest, docsTestRelease, docsTestReleaseNoList)
		unlisted = strings.Replace(unlisted, "version: "+docsTestChart, "version: "+docsAlpha12Chart, 1)
		unlisted = strings.Replace(unlisted, chartDesc.Digest.String(), alpha12Desc.Digest.String(), 1)
		alpha12Digest = alpha12Desc.Digest.String()
		reg.Push(GinkgoT(), docsTestReleaseNoList, release.ArtifactType, "", nil, release.LayerMediaType, []byte(unlisted))
		manifest = withAllowedValues(manifest, release.AppDocs)
		// The same release without the re-scan capability, as before alpha.10.
		without := strings.ReplaceAll(manifest, docsTestRelease, docsTestReleaseNoRescan)
		reg.Push(GinkgoT(), docsTestReleaseNoRescan, release.ArtifactType, "", nil, release.LayerMediaType, []byte(without))
		manifest = strings.Replace(manifest, "\n  docs:\n", "\n  docs:\n    capabilities: ["+rescan.Capability+"]\n", 1)
		Expect(manifest).To(ContainSubstring(rescan.Capability))
		reg.Push(GinkgoT(), docsTestRelease, release.ArtifactType, "", nil, release.LayerMediaType, []byte(manifest))
		repo = "oci://" + reg.Host() + "/releases/suite"

		dc, err := discovery.NewDiscoveryClientForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		reconciler = &DocsReconciler{
			Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: dc,
			Detector:                   platform.Static(lasuitev1alpha1.PlatformKubernetes),
			AllowedReleaseRepositories: []string{repo},
			Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()},
		}
	})

	secret := func(name string, data map[string]string) {
		GinkgoHelper()
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}, StringData: data}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
	}

	newDocs := func(name string) *lasuitev1alpha1.Docs {
		ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
		d := &lasuitev1alpha1.Docs{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
			Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{
				AppSettings: lasuitev1alpha1.AppSettings{
					Hostname: name + ".example.com",
					Values:   &apiextensionsv1.JSON{Raw: []byte(`{"ingress":{"host":"wrong.example.com"},"backend":{"replicas":1}}`)},
				},
				Version: docsTestRelease,
				Release: &lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true},
				Connections: lasuitev1alpha1.AppConnections{
					Database: ref(name + "-db"), Cache: ref(name + "-cache"),
					ObjectStorage: ref(name + "-s3"), OIDC: ref(name + "-oidc"),
				},
			}},
		}
		return d
	}

	reconcileDocs := func(d *lasuitev1alpha1.Docs) *lasuitev1alpha1.Docs {
		GinkgoHelper()
		_, err := reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(d)})
		Expect(err).NotTo(HaveOccurred())
		got := &lasuitev1alpha1.Docs{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), got)).To(Succeed())
		return got
	}

	appObjects := func(list client.ObjectList, d *lasuitev1alpha1.Docs) {
		GinkgoHelper()
		Expect(k8sClient.List(ctx, list, client.InNamespace(testNamespace), client.MatchingLabels{
			lasuitev1alpha1.LabelApp: apply.AppLabelValue(docsKind, d.Namespace, d.Name)})).To(Succeed())
	}

	It("applies the chart of the suite release in its phases", func() {
		d := newDocs("ctl-docs")
		secret("ctl-docs-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-docs-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-docs-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-docs-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })

		By("starting with the pre phase")
		got := reconcileDocs(d)
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)).To(BeTrue())
		supported := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionSupported)
		Expect(supported).NotTo(BeNil())
		// The release lists the values that an app with no Suite may set: ingress.host is not one of them.
		Expect(supported.Reason).To(Equal(lasuitev1alpha1.ReasonValueNotAllowed))
		Expect(supported.Message).To(ContainSubstring("ingress.host"))
		progressing := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProgressing)
		Expect(progressing.Status).To(Equal(metav1.ConditionTrue))
		Expect(progressing.Message).To(ContainSubstring("pre phase: waiting for Job ctl-docs-jwt-keys"))
		Expect(got.Status.URL).To(Equal("https://ctl-docs.example.com"))
		Expect(got.Status.ChartVersion).To(Equal(docsTestChart))

		generated := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: docs.GeneratedSecretName("ctl-docs")}, generated)).To(Succeed())
		Expect(generated.Data).To(HaveKey(docs.KeyDjangoSecretKey))
		Expect(generated.OwnerReferences).To(HaveLen(1))
		roles := &rbacv1.RoleList{}
		appObjects(roles, d)
		Expect(roles.Items).To(HaveLen(1))
		Expect(roles.Items[0].OwnerReferences[0].UID).To(Equal(got.UID))

		By("waiting for the pre Jobs, then for the Deployments")
		for range 3 {
			jobs := &batchv1.JobList{}
			appObjects(jobs, d)
			for i := range jobs.Items {
				completeJob(ctx, &jobs.Items[i])
			}
			got = reconcileDocs(d)
		}
		progressing = meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProgressing)
		Expect(progressing.Message).To(HavePrefix("main phase: waiting for Deployment"))

		deployments := &appsv1.DeploymentList{}
		appObjects(deployments, d)
		Expect(deployments.Items).To(HaveLen(6))
		for i := range deployments.Items {
			makeAvailable(ctx, &deployments.Items[i])
		}

		By("becoming Available with an inventory")
		got = reconcileDocs(d)
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeTrue(),
			"%v", got.Status.Conditions)
		Expect(got.Status.Inventory).To(ContainElement(lasuitev1alpha1.InventoryEntry{
			Group: "apps", Kind: "Deployment", Namespace: testNamespace, Name: "ctl-docs-backend"}))
	})

	It("renders the re-scan CronJob only with the file scanner and the capability (ADR-0020)", func() {
		d := newDocs("ctl-rescan")
		secret("ctl-rescan-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-rescan-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-rescan-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-rescan-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		scanner := map[string]string{c.KeyFileScannerURL: "http://filescanner." + testNamespace + ".svc",
			c.KeyFileScannerIssuer: "docs", c.KeyFileScannerPrivateKey: "seed",
			c.KeyFileScannerWebhookURL: c.BackendURL("ctl-rescan", testNamespace)}
		secret("ctl-rescan-apps", scanner)
		d.Spec.Connections.Apps = &corev1.LocalObjectReference{Name: "ctl-rescan-apps"}
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })

		untilAvailable := func() *lasuitev1alpha1.Docs {
			GinkgoHelper()
			for range 8 {
				got := reconcileDocs(d)
				if meta.IsStatusConditionTrue(got.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
					return got
				}
				jobs := &batchv1.JobList{}
				appObjects(jobs, d)
				for i := range jobs.Items {
					completeJob(ctx, &jobs.Items[i])
				}
				deployments := &appsv1.DeploymentList{}
				appObjects(deployments, d)
				for i := range deployments.Items {
					makeAvailable(ctx, &deployments.Items[i])
				}
			}
			Fail("Docs not Available")
			return nil
		}
		key := client.ObjectKey{Namespace: testNamespace, Name: rescan.Name("ctl-rescan")}
		gone := func() {
			GinkgoHelper()
			untilAvailable()
			err := k8sClient.Get(ctx, key, &batchv1.CronJob{})
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
		}

		By("rendering it from the backend Deployment")
		got := untilAvailable()
		cj := &batchv1.CronJob{}
		Expect(k8sClient.Get(ctx, key, cj)).To(Succeed())
		Expect(cj.OwnerReferences).To(HaveLen(1))
		Expect(cj.OwnerReferences[0].UID).To(Equal(got.UID))
		Expect(cj.Spec.Schedule).To(Equal(rescan.Schedule))
		Expect(cj.Spec.ConcurrencyPolicy).To(Equal(batchv1.ForbidConcurrent))
		Expect(cj.Spec.SuccessfulJobsHistoryLimit).To(HaveValue(BeEquivalentTo(1)))
		Expect(cj.Spec.FailedJobsHistoryLimit).To(HaveValue(BeEquivalentTo(3)))
		Expect(cj.Spec.StartingDeadlineSeconds).NotTo(BeNil())
		job := cj.Spec.JobTemplate.Spec
		Expect(job.BackoffLimit).To(HaveValue(BeEquivalentTo(0)))
		Expect(job.ActiveDeadlineSeconds).NotTo(BeNil())
		Expect(job.TTLSecondsAfterFinished).NotTo(BeNil())
		pod := job.Template.Spec
		Expect(pod.RestartPolicy).To(Equal(corev1.RestartPolicyNever))
		Expect(pod.InitContainers).To(BeEmpty())
		Expect(pod.Containers).To(HaveLen(1))
		Expect(pod.Containers[0].Command).To(Equal(rescan.Commands[release.AppDocs]))
		Expect(pod.Containers[0].Ports).To(BeEmpty())
		Expect(pod.Containers[0].ReadinessProbe).To(BeNil())
		Expect(job.Template.Labels).To(HaveKeyWithValue("app.kubernetes.io/component", rescan.Component))
		Expect(job.Template.Labels).NotTo(HaveKey(lasuitev1alpha1.LabelApp))
		backend := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-rescan-backend"}, backend)).To(Succeed())
		Expect(pod.Containers[0].Image).To(Equal(backend.Spec.Template.Spec.Containers[0].Image))
		Expect(pod.ServiceAccountName).To(Equal(backend.Spec.Template.Spec.ServiceAccountName))
		Expect(pod.Containers[0].Env).To(Equal(backend.Spec.Template.Spec.Containers[0].Env))

		By("removing it when the scanner is turned off")
		apps := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-rescan-apps"}, apps)).To(Succeed())
		apps.Data[c.KeyFileScannerURL] = nil
		Expect(k8sClient.Update(ctx, apps)).To(Succeed())
		gone()

		By("rendering it again with the scanner, then removing it with a release without the capability")
		apps.Data[c.KeyFileScannerURL] = []byte(scanner[c.KeyFileScannerURL])
		Expect(k8sClient.Update(ctx, apps)).To(Succeed())
		untilAvailable()
		Expect(k8sClient.Get(ctx, key, cj)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d)).To(Succeed())
		d.Spec.Version = docsTestReleaseNoRescan
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		gone()
	})

	It("passes the TLS of the database to the pods, with its CA in a ConfigMap", func() {
		d := newDocs("ctl-tls")
		secret("ctl-tls-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs",
			"password": "x", "sslmode": "verify-full", "ca.crt": "DB CA"})
		secret("ctl-tls-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-tls-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-tls-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		reconcileDocs(d)

		cm := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-tls-database-ca"}, cm)).To(Succeed())
		Expect(cm.Data).To(Equal(map[string]string{"database.crt": "DB CA", "collaboration.crt": "DB CA"}))
		Expect(cm.OwnerReferences).To(HaveLen(1))

		// The migrate Job comes after the jwt-keys Job of the pre phase.
		migrate := &batchv1.Job{}
		migrateKey := client.ObjectKey{Namespace: testNamespace, Name: "ctl-tls-backend-migrate"}
		for range 3 {
			if k8sClient.Get(ctx, migrateKey, migrate) == nil {
				break
			}
			jobs := &batchv1.JobList{}
			appObjects(jobs, d)
			for i := range jobs.Items {
				completeJob(ctx, &jobs.Items[i])
			}
			reconcileDocs(d)
		}
		Expect(k8sClient.Get(ctx, migrateKey, migrate)).To(Succeed())
		env := map[string]string{}
		for _, e := range migrate.Spec.Template.Spec.Containers[0].Env {
			env[e.Name] = e.Value
		}
		Expect(env).To(HaveKeyWithValue("PGSSLMODE", "verify-full"))
		Expect(env).To(HaveKeyWithValue("PGSSLROOTCERT", "/etc/lasuite/postgresql/ca.crt"))
		var caVolume *corev1.Volume
		for i, v := range migrate.Spec.Template.Spec.Volumes {
			if v.Name == "database-ca" {
				caVolume = &migrate.Spec.Template.Spec.Volumes[i]
			}
		}
		Expect(caVolume).NotTo(BeNil())
		Expect(caVolume.ConfigMap).NotTo(BeNil())
		Expect(caVolume.ConfigMap.Name).To(Equal("ctl-tls-database-ca"))

		By("removing the ConfigMap when the database has no CA any more")
		db := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-tls-db"}, db)).To(Succeed())
		delete(db.Data, "ca.crt")
		db.Data["sslmode"] = []byte("require")
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		reconcileDocs(d)
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-tls-database-ca"}, cm)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
	})

	// The jobs of the pre phase, completed as envtest runs no Job controller, until the migrate Job of an app exists.
	migrateJob := func(d *lasuitev1alpha1.Docs) *batchv1.Job {
		GinkgoHelper()
		migrate := &batchv1.Job{}
		migrateKey := client.ObjectKey{Namespace: testNamespace, Name: d.Name + "-backend-migrate"}
		for range 3 {
			if k8sClient.Get(ctx, migrateKey, migrate) == nil {
				break
			}
			jobs := &batchv1.JobList{}
			appObjects(jobs, d)
			for i := range jobs.Items {
				completeJob(ctx, &jobs.Items[i])
			}
			reconcileDocs(d)
		}
		Expect(k8sClient.Get(ctx, migrateKey, migrate)).To(Succeed(), d.Name)
		return migrate
	}
	jobEnv := func(j *batchv1.Job) map[string]string {
		env := map[string]string{}
		for _, e := range j.Spec.Template.Spec.Containers[0].Env {
			env[e.Name] = e.Value
		}
		return env
	}
	oidcWithCA := func(name string, labels map[string]string) {
		GinkgoHelper()
		oidc := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, Labels: labels},
			StringData: map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x", "ca.crt": "CA"}}
		Expect(k8sClient.Create(ctx, oidc)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, oidc))).To(Succeed()) })
	}
	operatorLabels := map[string]string{"app.kubernetes.io/managed-by": "lsn-operator", "lasuite.startx.fr/suite": "acme"}

	It("does not trust the ca.crt of an oidc Secret that the operator did not write, and refuses a Secret of the operator to an app without a Suite", func() {
		// A Secret that a person wrote for an external Keycloak may carry a ca.crt that the apps ignored before ADR-0030: it is no trust store.
		d := newDocs("ctl-ca-user")
		secret("ctl-ca-user-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-ca-user-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-ca-user-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		oidcWithCA("ctl-ca-user-oidc", nil)
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		reconcileDocs(d)
		env := jobEnv(migrateJob(d))
		Expect(env).NotTo(HaveKey("SSL_CERT_FILE"), "a Secret that the operator did not write is not a trust store")
		Expect(env).NotTo(HaveKey("REQUESTS_CA_BUNDLE"))

		// A Secret that the operator wrote, named by an app that no Suite manages, is refused (user decision P4, D4).
		alone := newDocs("ctl-ca-alone")
		secret("ctl-ca-alone-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-ca-alone-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-ca-alone-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		oidcWithCA("ctl-ca-alone-oidc", operatorLabels)
		Expect(k8sClient.Create(ctx, alone)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, alone))).To(Succeed()) })
		got := reconcileDocs(alone)
		supported := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionSupported)
		Expect(supported).NotTo(BeNil())
		Expect(supported.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(supported.Message).To(ContainSubstring("spec.connections.oidc name a Secret that the operator made"))
		jobs := &batchv1.JobList{}
		appObjects(jobs, alone)
		Expect(jobs.Items).To(BeEmpty(), "nothing is applied")
	})

	It("trusts the ca.crt of the oidc Secret that the operator wrote for a Docs of a Suite", func() {
		// A Docs that its Suite created and recorded (status.createdApps), with the fields that the Suite computes.
		sp := newSuitePlatform("ctlca")
		sp.Spec.Releases = lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true}
		// A platform that reaches Keycloak over HTTPS, with the ConfigMaps that OpenShift fills in its namespace: the ca.crt that the
		// app trusts is the bundle that it gives (M1 of lsn-security's R11 on 7a0343e..cc8f0fc).
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sp.Spec.Namespace}})).To(Succeed())
		pem := selfSignedPEM()
		for cm, key := range map[string]string{identity.TrustedCAConfigMapName: identity.TrustedCAKey,
			identity.ServiceCAConfigMap: identity.ServiceCAKey} {
			Expect(k8sClient.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: cm},
				Data: map[string]string{key: pem}})).To(Succeed())
		}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sp))).To(Succeed()) })
		sp.Status.IdentityTransport = identity.TransportHTTPS
		Expect(k8sClient.Status().Update(ctx, sp)).To(Succeed())
		bundle, wait, err := suiteReconciler(allProviders).oidcTrust(ctx, sp)
		Expect(err).NotTo(HaveOccurred())
		Expect(wait).To(BeEmpty())
		s := newSuite("ctlca")
		s.Spec.PlatformRef.Name = sp.Name
		s.Spec.Version = docsTestRelease
		// The Suite sets the replicas of the backend in its values.
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true, AppSettings: lasuitev1alpha1.AppSettings{
			Values: &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}}}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		resolved, err := release.Fetch(ctx, release.Source{Repository: repo, PlainHTTP: true}, docsTestRelease)
		Expect(err).NotTo(HaveOccurred())
		app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
		d := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, docsTestRelease).(*lasuitev1alpha1.Docs)
		Expect(controllerutil.SetControllerReference(s, d, k8sClient.Scheme())).To(Succeed())
		db := map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"}
		secret("ctlca-docs-database", db)
		secret("ctlca-docs-collaboration-database", db)
		secret("ctlca-docs-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctlca-docs-durable-cache", map[string]string{"url": "redis://valkey:6379/1"})
		secret("ctlca-docs-object-storage", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		// The labels of the operator are no proof (0.11.1, M2 of lsn-security): a Secret of the name and the labels of the operator
		// that the Suite does not control is no trust store.
		oidc0 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ctlca-docs-oidc", Namespace: testNamespace,
			Labels: map[string]string{"app.kubernetes.io/managed-by": "lsn-operator", "lasuite.startx.fr/suite": "ctlca"}},
			StringData: suiteOIDC(s, sp, "docs", map[string]string{"ca.crt": "CA"})}
		Expect(k8sClient.Create(ctx, oidc0)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, oidc0))).To(Succeed()) })
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		s.Status.Version = docsTestRelease
		s.Status.ReleaseDigests = map[string]string{docsTestRelease: resolved.Digest}
		s.Status.CreatedApps = map[string]types.UID{"docs": d.UID}
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())

		// Over HTTPS, a Secret of the labels of the operator that the Suite does not control is not used, and the app waits rather
		// than run without its CA (L1 of lsn-security's R11 on 958a33f..4991d04): nothing is applied.
		got := reconcileDocs(d)
		progressing := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProgressing)
		Expect(progressing).NotTo(BeNil())
		Expect(progressing.Status).To(Equal(metav1.ConditionTrue))
		Expect(progressing.Message).To(ContainSubstring("is not the one that the operator writes for this app"))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: d.Name + "-backend-migrate"},
			&batchv1.Job{}))).To(BeTrue(), "nothing is applied while the app waits")

		// The Secret that the Suite controls, as applyOwned writes it, with the bundle of the platform, is.
		oidc := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctlca-docs-oidc"}, oidc)).To(Succeed())
		Expect(controllerutil.SetControllerReference(s, oidc, k8sClient.Scheme())).To(Succeed())
		oidc.Data["ca.crt"] = bundle
		Expect(k8sClient.Update(ctx, oidc)).To(Succeed())
		backendEnv := func() map[string]string {
			GinkgoHelper()
			for range 3 {
				jobs := &batchv1.JobList{}
				appObjects(jobs, d)
				for i := range jobs.Items {
					completeJob(ctx, &jobs.Items[i])
				}
				reconcileDocs(d)
			}
			backend := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: d.Name + "-backend"}, backend)).To(Succeed())
			env := map[string]string{}
			for _, e := range backend.Spec.Template.Spec.Containers[0].Env {
				env[e.Name] = e.Value
			}
			return env
		}
		env := backendEnv()
		Expect(env).To(HaveKey("SSL_CERT_FILE"))
		Expect(env).To(HaveKey("REQUESTS_CA_BUNDLE"))

		// spec.values stays free, but it cannot erase a map of the values of the Suite with null: here the replicas of the Suite.
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d)).To(Succeed())
		d.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":null}`)}
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		got = reconcileDocs(d)
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("spec.values.backend"))
	})

	It("gives a Docs of a Suite on a release without a list the list of the operator, the values of the Suite included", func() {
		// The user decision of 2026-12-20 (asked directly by lsn-main): a value that the list of alpha.13 does not allow is
		// refused, in the values of the Suite as in spec.values; here the issuer of the scanner, which the chart puts raw in JSON.
		sp := newSuitePlatform("ctlnl")
		sp.Spec.Releases = lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sp))).To(Succeed()) })
		s := newSuite("ctlnl")
		s.Spec.PlatformRef.Name = sp.Name
		s.Spec.Version = docsTestReleaseNoList
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true, AppSettings: lasuitev1alpha1.AppSettings{
			Values: &apiextensionsv1.JSON{Raw: []byte(`{"malwareDetection":{"fileScanner":{"jwtIssuer":"x"}}}`)}}}}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		resolved, err := release.Fetch(ctx, release.Source{Repository: repo, PlainHTTP: true}, docsTestReleaseNoList)
		Expect(err).NotTo(HaveOccurred())
		app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
		d := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, docsTestReleaseNoList).(*lasuitev1alpha1.Docs)
		Expect(controllerutil.SetControllerReference(s, d, k8sClient.Scheme())).To(Succeed())
		db := map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"}
		secret("ctlnl-docs-database", db)
		secret("ctlnl-docs-collaboration-database", db)
		secret("ctlnl-docs-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctlnl-docs-durable-cache", map[string]string{"url": "redis://valkey:6379/1"})
		secret("ctlnl-docs-object-storage", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctlnl-docs-oidc", suiteOIDC(s, sp, "docs", nil))
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		s.Status.Version = docsTestReleaseNoList
		s.Status.ReleaseDigests = map[string]string{docsTestReleaseNoList: resolved.Digest}
		s.Status.CreatedApps = map[string]types.UID{"docs": d.UID}
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())

		By("refusing the chart of the test registry, which no release without a list pins (C-2 of lsn-security, 7629c43f)")
		got := reconcileDocs(d)
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("serve the charts of 2027.1.0-alpha.1 to alpha.12 only"))

		By("serving it as the chart of alpha.12 that it is: the issuer of the scanner is refused")
		served := builtinListServes
		builtinListServes = func(app, digest string) bool { return app == release.AppDocs && digest == alpha12Digest }
		DeferCleanup(func() { builtinListServes = served })
		got = reconcileDocs(d)
		degraded = meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("spec.apps.docs.values of the Suite: malwareDetection.fileScanner.jwtIssuer"))
		Expect(got.Status.Inventory).To(BeEmpty(), "nothing is applied")

		By("applying the values of the lab Suites, which the list allows")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
		s.Spec.Apps.Docs.Values = &apiextensionsv1.JSON{Raw: []byte(
			`{"backend":{"replicas":1},"frontend":{"replicas":1},"yProvider":{"replicas":1},"yhub":{"replicas":1}}`)}
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d)).To(Succeed())
		takeSuiteSpec(d, suiteAppObject(s, sp, app, s.Spec.Apps.Docs, false, docsTestReleaseNoList))
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		s.Status.ObservedGeneration = s.Generation
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		got = reconcileDocs(d)
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)).To(BeFalse(),
			"%v", got.Status.Conditions)
		Expect(got.Status.Inventory).NotTo(BeEmpty())
		Expect(got.Status.ChartVersion).To(Equal(docsAlpha12Chart), "the chart that alpha.12 pins")
	})

	It("rolls the pods that read the connection Secrets when one of them changes", func() {
		d := newDocs("ctl-roll")
		secret("ctl-roll-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-roll-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-roll-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-roll-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "first"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		annotations := func() map[string]string {
			GinkgoHelper()
			out := map[string]string{}
			for _, name := range []string{"ctl-roll-backend", "ctl-roll-yhub"} {
				dep := &appsv1.Deployment{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, dep)).To(Succeed(), name)
				out[name] = dep.Spec.Template.Annotations[docs.AnnotationConnectionsHash]
				Expect(out[name]).NotTo(BeEmpty(), name)
			}
			return out
		}
		// The Deployments come after the Jobs of the pre phase.
		completePhases := func() {
			for range 3 {
				jobs := &batchv1.JobList{}
				appObjects(jobs, d)
				for i := range jobs.Items {
					completeJob(ctx, &jobs.Items[i])
				}
				reconcileDocs(d)
			}
		}
		completePhases()
		before := annotations()
		reconcileDocs(d)
		Expect(annotations()).To(Equal(before), "the hash does not change while the Secrets do not")

		oidc := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-roll-oidc"}, oidc)).To(Succeed())
		oidc.Data["clientSecret"] = []byte("second")
		Expect(k8sClient.Update(ctx, oidc)).To(Succeed())
		// The backend Jobs carry the annotation too: the migration runs again before the
		// Deployments roll.
		completePhases()
		after := annotations()
		for name, hash := range after {
			Expect(hash).NotTo(Equal(before[name]), "%s: a new client secret rolls the pods", name)
		}
	})

	It("adds the key of the connections hash to the generated Secret of an older operator", func() {
		d := newDocs("ctl-gen")
		secret("ctl-gen-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-gen-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-gen-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-gen-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		old := map[string]string{docs.KeyDjangoSecretKey: "django", docs.KeyServerToServer: "s2s", docs.KeyYProviderAPIKey: "yp"}
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		// An older operator made it, controlled by the Docs.
		gen := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ctl-gen-generated", Namespace: testNamespace}, StringData: old}
		Expect(controllerutil.SetControllerReference(d, gen, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, gen)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gen))).To(Succeed()) })
		reconcileDocs(d)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-gen-generated"}, gen)).To(Succeed())
		Expect(gen.Data[docs.KeyConnectionsHashKey]).To(HaveLen(64))
		for k, v := range old {
			Expect(string(gen.Data[k])).To(Equal(v), "%s is never rotated", k)
		}
		key := string(gen.Data[docs.KeyConnectionsHashKey])
		reconcileDocs(d)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-gen-generated"}, gen)).To(Succeed())
		Expect(string(gen.Data[docs.KeyConnectionsHashKey])).To(Equal(key), "generated once")
	})

	It("refuses a Docs that no Suite manages on a release without a list of allowed values", func() {
		d := newDocs("ctl-docs-nolist")
		d.Spec.Version = docsTestReleaseNoList
		secret("ctl-docs-nolist-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-docs-nolist-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-docs-nolist-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-docs-nolist-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		got := reconcileDocs(d)
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring(docsTestReleaseNoList + " has no list of allowed values for docs"))
		Expect(got.Status.Inventory).To(BeEmpty())
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-docs-nolist-generated"}, &corev1.Secret{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "nothing is made for a refused app: %v", err)
	})

	It("is Degraded while a connection Secret is missing", func() {
		d := newDocs("ctl-docs-nodb")
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		got := reconcileDocs(d)
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded.Status).To(Equal(metav1.ConditionTrue))
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonConnectionMissing))
		Expect(degraded.Message).To(ContainSubstring("Secret ctl-docs-nodb-s3"))
	})

	It("is Degraded while its suite release cannot be fetched", func() {
		d := newDocs("ctl-docs-norelease")
		d.Spec.Version = "2027.9.0"
		// Its connection Secrets: an app that no Suite manages stops on a missing one before its release is read.
		secret("ctl-docs-norelease-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-docs-norelease-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-docs-norelease-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-docs-norelease-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		got := reconcileDocs(d)
		resolved := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
		Expect(resolved.Status).To(Equal(metav1.ConditionFalse))
		Expect(resolved.Reason).To(Equal(lasuitev1alpha1.ReasonReleaseUnavailable))
	})

	It("refuses a hostname that is no DNS name, and applies nothing (v0.11.3)", func() {
		d := newDocs("ctl-docs-badhost")
		d.Spec.Hostname = "ctl-docs-badhost.example.com/x?"
		secret("ctl-docs-badhost-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-docs-badhost-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-docs-badhost-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-docs-badhost-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		got := reconcileDocs(d)
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded.Status).To(Equal(metav1.ConditionTrue))
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonDomainNotAllowed))
		Expect(degraded.Message).To(ContainSubstring(`"ctl-docs-badhost.example.com/x?"`))
		Expect(got.Status.URL).To(BeEmpty())
		deployments := &appsv1.DeploymentList{}
		appObjects(deployments, d)
		Expect(deployments.Items).To(BeEmpty(), "nothing applied")
	})

	It("is Degraded with OperatorTooOld when its suite release needs a later operator", func() {
		// The test release needs operator 0.7.0.
		defer func(v string) { version.Version = v }(version.Version)
		version.Version = "0.6.0"
		d := newDocs("ctl-docs-tooold")
		// Its connection Secrets: an app that no Suite manages stops on a missing one before its release is read.
		secret("ctl-docs-tooold-db", map[string]string{"host": "pg", "port": "5432", "dbname": "docs", "username": "docs", "password": "x"})
		secret("ctl-docs-tooold-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret("ctl-docs-tooold-s3", map[string]string{"endpoint": "http://minio.minio.svc.cluster.local:9000", "bucket": "docs"})
		secret("ctl-docs-tooold-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": "docs", "clientSecret": "x"})
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })
		got := reconcileDocs(d)
		resolved := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
		Expect(resolved.Status).To(Equal(metav1.ConditionFalse))
		Expect(resolved.Reason).To(Equal(lasuitev1alpha1.ReasonOperatorTooOld))
		Expect(resolved.Message).To(ContainSubstring("needs operator 0.7.0 or later, this one is 0.6.0"))
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonOperatorTooOld))

		By("reading the release again with the right operator")
		version.Version = "0.7.0"
		got = reconcileDocs(d)
		resolved = meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
		Expect(resolved.Status).To(Equal(metav1.ConditionTrue))
	})
})

// completeJob marks a Job complete, as the Job controller would.
func completeJob(ctx context.Context, j *batchv1.Job) {
	GinkgoHelper()
	for _, cond := range j.Status.Conditions {
		if cond.Type == batchv1.JobComplete {
			return
		}
	}
	now := metav1.Now()
	j.Status.StartTime, j.Status.CompletionTime, j.Status.Succeeded = &now, &now, 1
	j.Status.Conditions = append(j.Status.Conditions,
		batchv1.JobCondition{Type: batchv1.JobSuccessCriteriaMet, Status: corev1.ConditionTrue, LastTransitionTime: now},
		batchv1.JobCondition{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: now})
	Expect(k8sClient.Status().Update(ctx, j)).To(Succeed())
}

// makeAvailable marks a Deployment available, as the Deployment controller would.
func makeAvailable(ctx context.Context, d *appsv1.Deployment) {
	GinkgoHelper()
	d.Status = appsv1.DeploymentStatus{ObservedGeneration: d.Generation, Replicas: 1, UpdatedReplicas: 1,
		ReadyReplicas: 1, AvailableReplicas: 1}
	if d.Spec.Replicas != nil {
		n := *d.Spec.Replicas
		d.Status.Replicas, d.Status.UpdatedReplicas, d.Status.ReadyReplicas, d.Status.AvailableReplicas = n, n, n, n
	}
	Expect(k8sClient.Status().Update(ctx, d)).To(Succeed())
}
