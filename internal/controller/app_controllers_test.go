/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"helm.sh/helm/v4/pkg/registry"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/drive"
	"github.com/startxfr/lsn-operator/internal/apps/filescanner"
	"github.com/startxfr/lsn-operator/internal/apps/messages"
	"github.com/startxfr/lsn-operator/internal/apps/rescan"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/ocitest"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// appTestRelease is the version of the testdata releases of Drive and Messages, the
// entries that the next suite release will carry.
const appTestRelease = "2027.1.0-alpha.9"

// serveApp pushes the chart of an app and its testdata release, pointed at that chart,
// to a registry served by the test, and returns the release repository.
func serveApp(app, chartFile string) string {
	GinkgoHelper()
	return serveAppWith(app, chartFile, nil)
}

// serveAppWith is serveApp with a change of the release manifest, such as a capability.
func serveAppWith(app, chartFile string, edit func(manifest string) string) string {
	GinkgoHelper()
	reg := ocitest.NewRegistry(GinkgoT())
	testdata := filepath.Join("..", "apps", app, "testdata")
	archive, err := os.ReadFile(filepath.Join(testdata, chartFile))
	Expect(err).NotTo(HaveOccurred())
	data, err := os.ReadFile(filepath.Join(testdata, "release.yaml"))
	Expect(err).NotTo(HaveOccurred())
	rel, err := release.Parse(data)
	Expect(err).NotTo(HaveOccurred())
	entry := rel.Apps[app]
	// The chart keeps its own name, file-scanner for the app filescanner.
	name := path.Base(entry.Chart.Repository)
	chartDesc := reg.Push(GinkgoT(), entry.Chart.Version, "", registry.ConfigMediaType,
		[]byte(`{"apiVersion":"v2","name":"`+name+`","version":"`+entry.Chart.Version+`"}`),
		registry.ChartLayerMediaType, archive)
	manifest := strings.Replace(string(data), entry.Chart.Repository, "oci://"+reg.Host()+"/charts/"+name, 1)
	manifest = strings.Replace(manifest, entry.Chart.Digest, chartDesc.Digest.String(), 1)
	// An app that no Suite manages runs only from a release that lists its allowed values (user decision of 2026-12-20 on P4).
	// Messages cannot have a list: its specs run it in a Suite. The test release of Grist carries its own list (review S1), which
	// is the one that its specs test.
	if app != release.AppMessages && app != release.AppGrist {
		manifest = withAllowedValues(manifest, app)
	}
	if edit != nil {
		manifest = edit(manifest)
	}
	reg.Push(GinkgoT(), appTestRelease, release.ArtifactType, "", nil, release.LayerMediaType, []byte(manifest))
	return "oci://" + reg.Host() + "/releases/suite"
}

// testAllowedValues is the list of allowed values that the test releases give Docs, Drive and the file scanner: the replicas
// that the specs set.
var testAllowedValues = []string{"backend.replicas", "frontend.replicas"}

// withAllowedValues gives the entry of app in a release manifest the list testAllowedValues.
func withAllowedValues(manifest, app string) string {
	GinkgoHelper()
	entry := "\n  " + app + ":\n"
	Expect(manifest).To(ContainSubstring(entry))
	return strings.Replace(manifest, entry, entry+"    allowedValues: ["+strings.Join(testAllowedValues, ", ")+"]\n", 1)
}

// The Drive and Messages controllers run on the generic app reconciler: they render the
// chart of their release in its phases until the app is Available. envtest runs no
// workload controller, so the test marks Jobs complete and Deployments available itself.
var _ = Describe("Drive and Messages controllers", func() {
	ctx := context.Background()
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }

	// envtest runs no garbage collector and no Suite controller: what the specs of other files leave in the namespace is
	// finished here, as the cluster would. A Suite that was deleted loses its finalizer (a standalone app may not take the name of
	// an app that a Suite enables), and the Secrets of generated keys of the app names that these specs use, whose app is gone,
	// are deleted (an app takes only the one that it controls).
	BeforeEach(func() {
		suites := &lasuitev1alpha1.SuiteList{}
		Expect(k8sClient.List(ctx, suites, client.InNamespace(testNamespace))).To(Succeed())
		for i := range suites.Items {
			s := &suites.Items[i]
			if !s.DeletionTimestamp.IsZero() && controllerutil.RemoveFinalizer(s, lasuitev1alpha1.Finalizer) {
				Expect(client.IgnoreNotFound(k8sClient.Update(ctx, s))).To(Succeed())
			}
		}
		for _, name := range []string{drive.GeneratedSecretName("drive"), messages.GeneratedSecretName("messages"),
			filescanner.GeneratedSecretName("filescanner")} {
			gen := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name}}
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, gen))).To(Succeed())
		}
	})

	secret := func(name string, data map[string]string) {
		GinkgoHelper()
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}, StringData: data}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
	}
	connections := func(name string, search bool) lasuitev1alpha1.AppConnections {
		GinkgoHelper()
		secret(name+"-db", map[string]string{"host": "pg", "port": "5432", "dbname": "app", "username": "app",
			"password": "x", "sslmode": "verify-full", "ca.crt": "DB CA"})
		secret(name+"-cache", map[string]string{"url": "redis://valkey:6379/0"})
		secret(name+"-durable", map[string]string{"url": "redis://valkey-durable:6379/0"})
		secret(name+"-s3", map[string]string{"endpoint": "https://s3.eu-west-3.amazonaws.com", "region": "eu-west-3",
			"bucket": name, "AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "b"})
		secret(name+"-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": name, "clientSecret": "x"})
		conn := lasuitev1alpha1.AppConnections{Database: ref(name + "-db"), Cache: ref(name + "-cache"),
			DurableCache: ref(name + "-durable"), ObjectStorage: ref(name + "-s3"), OIDC: ref(name + "-oidc")}
		if search {
			secret(name+"-search", map[string]string{"url": "https://u:p@os:9200", "ca.crt": "OS CA", "indexPrefix": "acme_acme_"})
			conn.Search = ref(name + "-search")
		}
		return conn
	}
	appSpec := func(name, repo string, conn lasuitev1alpha1.AppConnections) lasuitev1alpha1.AppSpec {
		return lasuitev1alpha1.AppSpec{
			AppSettings: lasuitev1alpha1.AppSettings{Hostname: name + ".example.com"},
			Version:     appTestRelease,
			Release:     &lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true},
			Connections: conn,
		}
	}
	discoveryClient := func() discovery.DiscoveryInterface {
		GinkgoHelper()
		dc, err := discovery.NewDiscoveryClientForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		return dc
	}
	// untilAvailable reconciles, completing the Jobs and making the Deployments available
	// between passes, until the app is Available, and returns its status.
	untilAvailable := func(r reconcile.Reconciler, a appObject, kind string) *lasuitev1alpha1.AppStatus {
		GinkgoHelper()
		label := client.MatchingLabels{lasuitev1alpha1.LabelApp: apply.AppLabelValue(kind, a.GetNamespace(), a.GetName())}
		for range 8 {
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(a)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(a), a)).To(Succeed())
			if meta.IsStatusConditionTrue(a.GetAppStatus().Conditions, lasuitev1alpha1.ConditionAvailable) {
				return a.GetAppStatus()
			}
			jobs := &batchv1.JobList{}
			Expect(k8sClient.List(ctx, jobs, client.InNamespace(testNamespace), label)).To(Succeed())
			for i := range jobs.Items {
				completeJob(ctx, &jobs.Items[i])
			}
			deployments := &appsv1.DeploymentList{}
			Expect(k8sClient.List(ctx, deployments, client.InNamespace(testNamespace), label)).To(Succeed())
			for i := range deployments.Items {
				makeAvailable(ctx, &deployments.Items[i])
			}
		}
		Fail(fmt.Sprintf("not Available: %v", a.GetAppStatus().Conditions))
		return nil
	}
	env := func(name string) map[string]string {
		GinkgoHelper()
		dep := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, dep)).To(Succeed())
		out := map[string]string{}
		for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
			out[e.Name] = e.Value
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				out[e.Name] = e.ValueFrom.SecretKeyRef.Name
			}
		}
		Expect(dep.Spec.Template.Annotations).To(HaveKey(c.AnnotationConnectionsHash))
		return out
	}

	// suiteMessages is a Messages that a Suite created and recorded, as the Suite reconciler leaves it: a Messages that no Suite
	// manages is refused, its release having no list of allowed values. configure tunes the Suite before the Messages is built
	// from it; the connection Secrets have the names that the Suite gives them.
	suiteMessages := func(name, repo string, search bool, configure func(*lasuitev1alpha1.Suite)) (*lasuitev1alpha1.Messages,
		*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform) {
		GinkgoHelper()
		sp := newSuitePlatform(name)
		sp.Spec.Releases = lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sp))).To(Succeed()) })
		s := newSuite(name)
		s.Spec.PlatformRef.Name = sp.Name
		s.Spec.Version = appTestRelease
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Messages: &lasuitev1alpha1.SuiteMessagesApp{
			SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
		if configure != nil {
			configure(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
		sn := func(connection string) string { return infra.SecretName(s.Name, release.AppMessages, connection) }
		secret(sn(infra.ConnectionDatabase), map[string]string{"host": "pg", "port": "5432", "dbname": "app", "username": "app",
			"password": "x", "sslmode": "verify-full", "ca.crt": "DB CA"})
		secret(sn(infra.ConnectionCache), map[string]string{"url": "redis://valkey:6379/0"})
		secret(sn(infra.ConnectionDurableCache), map[string]string{"url": "redis://valkey-durable:6379/0"})
		secret(sn(infra.ConnectionObjectStorage), map[string]string{"endpoint": "https://s3.eu-west-3.amazonaws.com",
			"region": "eu-west-3", "bucket": name, "AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "b"})
		secret(sn(identity.ConnectionOIDC), suiteOIDC(s, sp, name, nil))
		if search {
			secret(sn(infra.ConnectionSearch), map[string]string{"url": "https://u:p@os:9200", "ca.crt": "OS CA",
				"indexPrefix": "acme_acme_"})
			meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionSearchReady,
				Status: metav1.ConditionTrue, Reason: "Ready", Message: "search is ready", ObservedGeneration: s.Generation})
		}
		resolved, err := release.Fetch(ctx, release.Source{Repository: repo, PlainHTTP: true}, appTestRelease)
		Expect(err).NotTo(HaveOccurred())
		app, _ := suiteAppFor(release.AppMessages, release.AppMessages)
		m := suiteAppObject(s, sp, app, &s.Spec.Apps.Messages.SuiteApp, false, appTestRelease).(*lasuitev1alpha1.Messages)
		Expect(controllerutil.SetControllerReference(s, m, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, m))).To(Succeed()) })
		s.Status.Version = appTestRelease
		s.Status.ReleaseDigests = map[string]string{appTestRelease: resolved.Digest}
		s.Status.CreatedApps = map[string]types.UID{release.AppMessages: m.UID}
		s.Status.ObservedGeneration = s.Generation
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		return m, s, sp
	}
	// changeSuite changes the Suite of a Messages and writes the owned fields of the Messages again, as the Suite reconciler does.
	changeSuite := func(m *lasuitev1alpha1.Messages, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
		change func(*lasuitev1alpha1.Suite)) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
		change(s)
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		app, _ := suiteAppFor(release.AppMessages, release.AppMessages)
		want := suiteAppObject(s, sp, app, &s.Spec.Apps.Messages.SuiteApp, false, appTestRelease)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		takeSuiteSpec(m, want)
		Expect(k8sClient.Update(ctx, m)).To(Succeed())
		s.Status.ObservedGeneration = s.Generation
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
	}

	It("deploys Drive until it is Available", func() {
		// The release declares the re-scan of Drive (ADR-0020).
		repo := serveAppWith(release.AppDrive, "drive-1.2.0-startx.8.tgz", func(m string) string {
			return strings.Replace(m, "\n  drive:\n", "\n  drive:\n    capabilities: ["+rescan.Capability+"]\n", 1)
		})
		r := &DriveReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
			Detector:                   platform.Static(lasuitev1alpha1.PlatformKubernetes),
			AllowedReleaseRepositories: []string{repo},
			Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
		// The name a Suite gives Drive (ADR-0017). The chart names its CronJobs
		// <name>-backend-<job>, and the longest of them reaches the 52 characters a CronJob
		// name may have with this name: a longer one fails at the apply.
		d := &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Name: "drive", Namespace: testNamespace},
			Spec: lasuitev1alpha1.DriveSpec{AppSpec: appSpec("drive", repo, connections("ctl-drive", false))}}
		// The values of the Suite and of the app resource (ADR-0017): the app ones win.
		d.Spec.SuiteValues = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":2},"frontend":{"replicas":2}}`)}
		d.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, d))).To(Succeed()) })

		st := untilAvailable(r, d, driveKind)
		Expect(st.URL).To(Equal("https://drive.example.com"))
		Expect(st.ChartVersion).To(Equal("1.2.0-startx.8"))
		Expect(st.Inventory).To(ContainElement(lasuitev1alpha1.InventoryEntry{
			Group: "apps", Kind: "Deployment", Namespace: testNamespace, Name: "drive-backend"}))

		generated := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: drive.GeneratedSecretName("drive")}, generated)).To(Succeed())
		Expect(generated.Data).To(HaveKey(drive.KeyDjangoSecretKey))
		By("writing the effective values in the values Secret")
		Expect(st.ValuesSecret).To(Equal("drive-values"))
		values := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive-values"}, values)).To(Succeed())
		Expect(values.OwnerReferences).To(HaveLen(1))
		effective := map[string]any{}
		Expect(yaml.Unmarshal(values.Data["values.yaml"], &effective)).To(Succeed())
		Expect(effective["backend"]).To(HaveKeyWithValue("replicas", BeNumerically("==", 1)))
		Expect(effective["frontend"]).To(HaveKeyWithValue("replicas", BeNumerically("==", 2)))
		Expect(effective["fullnameOverride"]).To(Equal("drive"))
		dep := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive-backend"}, dep)).To(Succeed())
		Expect(*dep.Spec.Replicas).To(BeNumerically("==", 1))

		e := env("drive-backend")
		Expect(e).To(HaveKeyWithValue("DJANGO_CELERY_BROKER_URL", "ctl-drive-durable"))
		Expect(e).To(HaveKeyWithValue("PGSSLROOTCERT", "/etc/lasuite/postgresql/ca.crt"))
		Expect(e).To(HaveKeyWithValue("SESSION_ENGINE", drive.SessionEngine))
		Expect(e).NotTo(HaveKey("MALWARE_DETECTION_BACKEND"))
		rescanKey := client.ObjectKey{Namespace: testNamespace, Name: rescan.Name("drive")}
		err := k8sClient.Get(ctx, rescanKey, &batchv1.CronJob{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "a re-scan CronJob without the file scanner: %v", err)

		By("keeping the Dummy backend while the apps Secret has no scanner URL")
		secret("ctl-drive-apps", map[string]string{"other": "x"})
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d)).To(Succeed())
		d.Spec.Connections.Apps = ref("ctl-drive-apps")
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		untilAvailable(r, d, driveKind)
		Expect(env("drive-backend")).NotTo(HaveKey("MALWARE_DETECTION_BACKEND"))

		By("refusing a scanner URL without the other keys of the scanner")
		apps := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-drive-apps"}, apps)).To(Succeed())
		apps.StringData = map[string]string{c.KeyFileScannerURL: "http://filescanner." + testNamespace + ".svc"}
		Expect(k8sClient.Update(ctx, apps)).To(Succeed())
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(d)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d)).To(Succeed())
		degraded := meta.FindStatusCondition(d.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonConnectionMissing))
		Expect(degraded.Message).To(ContainSubstring(c.KeyFileScannerIssuer))

		By("switching to the file scanner once the apps Secret has all its keys")
		apps.StringData = map[string]string{c.KeyFileScannerIssuer: "drive", c.KeyFileScannerPrivateKey: "seed",
			c.KeyFileScannerWebhookURL: c.BackendURL("drive", testNamespace)}
		Expect(k8sClient.Update(ctx, apps)).To(Succeed())
		untilAvailable(r, d, driveKind)
		e = env("drive-backend")
		Expect(e).To(HaveKeyWithValue("MALWARE_DETECTION_BACKEND",
			"lasuite.malware_detection.backends.filescanner.FileScannerBackend"))
		Expect(e).To(HaveKeyWithValue("MALWARE_DETECTION_FILESCANNER_PRIVATE_KEY", "ctl-drive-apps"))
		Expect(e).To(HaveKeyWithValue("DJANGO_ALLOWED_HOSTS", "drive.example.com,"+
			strings.Join(c.BackendHosts("drive", testNamespace), ",")))

		By("running the re-scan of the suspicious items from a CronJob made from the backend")
		cj := &batchv1.CronJob{}
		Expect(k8sClient.Get(ctx, rescanKey, cj)).To(Succeed())
		Expect(cj.Spec.ConcurrencyPolicy).To(Equal(batchv1.ForbidConcurrent))
		container := cj.Spec.JobTemplate.Spec.Template.Spec.Containers[0]
		Expect(container.Command).To(Equal([]string{"python", "manage.py", "rescan_suspicious_items"}))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "drive-backend"}, dep)).To(Succeed())
		Expect(container.Image).To(Equal(dep.Spec.Template.Spec.Containers[0].Image))
		for _, v := range cj.Spec.JobTemplate.Spec.Template.Spec.Volumes {
			Expect(v.PersistentVolumeClaim).To(BeNil(), v.Name)
		}
	})

	It("deploys Messages until it is Available, with search and without inbound mail", func() {
		repo := serveApp(release.AppMessages, "messages-0.1.0-startx.12.tgz")
		r := &MessagesReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
			Detector:                   platform.Static(lasuitev1alpha1.PlatformKubernetes),
			AllowedReleaseRepositories: []string{repo},
			Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}

		By("refusing a Messages that no Suite manages: its release has no list of allowed values")
		alone := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "ctl-messages", Namespace: testNamespace},
			Spec: lasuitev1alpha1.MessagesSpec{AppSpec: appSpec("ctl-messages", repo, connections("ctl-messages", true))}}
		Expect(k8sClient.Create(ctx, alone)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, alone))).To(Succeed()) })
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(alone)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(alone), alone)).To(Succeed())
		degraded := meta.FindStatusCondition(alone.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("has no list of allowed values for messages"))
		Expect(alone.Status.Inventory).To(BeEmpty())

		By("deploying the Messages of a Suite")
		m, suite, sp := suiteMessages("ctl-messages", repo, true, nil)
		st := untilAvailable(r, m, messagesKind)
		Expect(st.URL).To(Equal("https://messages.acme.example.com"))
		Expect(st.Inventory).To(ContainElement(lasuitev1alpha1.InventoryEntry{
			Group: "apps", Kind: "Deployment", Namespace: testNamespace, Name: "messages-backend"}))
		for _, entry := range st.Inventory {
			Expect(entry.Name).NotTo(ContainSubstring("pymta"))
		}

		generated := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: messages.GeneratedSecretName("messages")}, generated)).To(Succeed())
		Expect(generated.Data).To(HaveKey(messages.KeySaltKey))
		e := env("messages-backend")
		Expect(e).To(HaveKeyWithValue("OPENSEARCH_INDEX_PREFIX", "acme_acme_"))
		Expect(e).To(HaveKeyWithValue("DB_HOST", "pg"))
		Expect(e).To(HaveKeyWithValue("PGSSLMODE", "verify-full"))

		By("refusing, after the upgrade to v0.11, a technical domain left in the values of the Suite, and touching nothing that runs")
		label := client.MatchingLabels{lasuitev1alpha1.LabelApp: apply.AppLabelValue(messagesKind, testNamespace, "messages")}
		running := func() map[string]string {
			GinkgoHelper()
			out := map[string]string{}
			deployments := &appsv1.DeploymentList{}
			Expect(k8sClient.List(ctx, deployments, client.InNamespace(testNamespace), label)).To(Succeed())
			for _, d := range deployments.Items {
				out[d.Name] = fmt.Sprintf("%d/%d/%s", *d.Spec.Replicas, d.Generation, d.ResourceVersion)
			}
			return out
		}
		before := running()
		Expect(before).NotTo(BeEmpty())
		changeSuite(m, suite, sp, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Messages.Values = &apiextensionsv1.JSON{Raw: []byte(`{"config":{"technicalDomain":"mail.acme.example.com"}}`)}
		})
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		degraded = meta.FindStatusCondition(m.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("config.technicalDomain"))
		Expect(running()).To(Equal(before), "no Deployment is deleted, scaled or changed while the values are refused")

		By("taking the technical domain from the field of the Suite once it is moved there")
		changeSuite(m, suite, sp, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Messages.Values = nil
			s.Spec.Apps.Messages.TechnicalDomain = "mail.acme.example.com"
		})
		untilAvailable(r, m, messagesKind)
		Expect(env("messages-backend")).To(HaveKeyWithValue("MESSAGES_TECHNICAL_DOMAIN", "mail.acme.example.com"))
	})

	// M11 and M12 of the rc.2 R11 review of lsn-security (F3): the list of Messages reads an empty map against the values of the
	// chart with those of the release entry over them, as the reconciler passes them (replacedValues). The chart has a map at
	// backend.envVars and a null at backend.securityContext, where this release entry puts a map: an empty map at either sets
	// nothing. Without the values of the release (the chart only), or with none, one of them is refused.
	It("lets through an empty map of the values of a Suite over a map of the chart or of the release entry of Messages", func() {
		repo := serveAppWith(release.AppMessages, "messages-0.1.0-startx.12.tgz", func(manifest string) string {
			entry := "    values:\n      backend:\n        image:\n"
			Expect(strings.Count(manifest, entry)).To(Equal(1))
			return strings.Replace(manifest, entry,
				"    values:\n      backend:\n        securityContext: {runAsNonRoot: true}\n        image:\n", 1)
		})
		r := &MessagesReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
			Detector:                   platform.Static(lasuitev1alpha1.PlatformKubernetes),
			AllowedReleaseRepositories: []string{repo},
			Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
		refused := func(m *lasuitev1alpha1.Messages) *metav1.Condition {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			if c := meta.FindStatusCondition(m.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil &&
				c.Status == metav1.ConditionTrue && c.Reason == lasuitev1alpha1.ReasonPolicyRefused {
				return c
			}
			return nil
		}

		m, s, sp := suiteMessages("ctl-messages-f3", repo, true, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Messages.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"envVars":{},"securityContext":{}}}`)}
		})
		Expect(refused(m)).To(BeNil(), "an empty map over a map of the chart or of the release entry sets nothing")
		// The pass went past the lists: the chart was pulled (ReleaseResolved) and objects were applied (the inventory).
		Expect(meta.IsStatusConditionTrue(m.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)).To(BeTrue())
		Expect(m.Status.Inventory).NotTo(BeEmpty())

		By("refusing an empty map where neither the chart nor the release entry holds a map")
		changeSuite(m, s, sp, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Messages.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"envFrom":{}}}`)}
		})
		c := refused(m)
		Expect(c).NotTo(BeNil())
		Expect(c.Message).To(ContainSubstring("backend.envFrom"))

		// S3 of the R11 review of lsn-security on 8df2fdf: an empty map above a listed path (backend.resources.limits.cpu)
		// where the chart holds no map (its backend.resources is empty) is refused too; before 75309e8 the list of Messages let
		// it through.
		By("refusing an empty map above a listed path where the chart holds no map")
		changeSuite(m, s, sp, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Messages.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"resources":{"limits":{}}}}`)}
		})
		c = refused(m)
		Expect(c).NotTo(BeNil())
		Expect(c.Message).To(ContainSubstring("backend.resources.limits"))
	})

	It("receives mail through a LoadBalancer and sends it through the relay (WP-0011)", func() {
		repo := serveApp(release.AppMessages, "messages-0.1.0-startx.12.tgz")
		r := &MessagesReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
			Detector:                   platform.Static(lasuitev1alpha1.PlatformKubernetes),
			AllowedReleaseRepositories: []string{repo},
			Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
		secret("ctl-inbound-relay", map[string]string{"username": "relay-user", "password": "relay-password"})
		annotations := map[string]string{"example.com/lb-type": "nlb", "example.com/lb-ip": "eip-1"}
		// The Messages of a Suite: its inbound mail, its relay and the certificate of pymta come from the Suite.
		m, s, sp := suiteMessages("ctl-inbound", repo, false, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Messages.Values = &apiextensionsv1.JSON{Raw: []byte(
				`{"pymta":{"tls":{"enabled":true,"existingSecret":"ctl-inbound-pymta-tls"}}}`)}
			s.Spec.Apps.Messages.MessagesSettings = lasuitev1alpha1.MessagesSettings{
				Inbound: &lasuitev1alpha1.SMTPInbound{LoadBalancer: &lasuitev1alpha1.LoadBalancerSettings{
					Class: "example.com/lb", Annotations: annotations}},
				Relay: &lasuitev1alpha1.SMTPRelay{Host: "relay.example.com",
					SecretRef: &corev1.LocalObjectReference{Name: "ctl-inbound-relay"}},
			}
		})
		reconcileOnce := func() *lasuitev1alpha1.Messages {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(m)})
			Expect(err).NotTo(HaveOccurred())
			got := &lasuitev1alpha1.Messages{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), got)).To(Succeed())
			return got
		}
		label := client.MatchingLabels{lasuitev1alpha1.LabelApp: apply.AppLabelValue(messagesKind, testNamespace, "messages")}
		pymtaHash := func() string {
			GinkgoHelper()
			dep := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "messages-pymta"}, dep)).To(Succeed())
			return dep.Spec.Template.Annotations[messages.AnnotationPymtaTLS]
		}

		By("waiting for the Secret of the pymta certificate")
		got := reconcileOnce()
		degraded := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonConnectionMissing))
		Expect(degraded.Message).To(ContainSubstring("ctl-inbound-pymta-tls"))

		By("waiting for the LoadBalancer address once everything else is ready")
		tlsSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ctl-inbound-pymta-tls", Namespace: testNamespace},
			Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": []byte("CERT1"), "tls.key": []byte("KEY")}}
		Expect(k8sClient.Create(ctx, tlsSecret)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, tlsSecret))).To(Succeed()) })
		var progressing *metav1.Condition
		for range 8 {
			got = reconcileOnce()
			progressing = meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionProgressing)
			if progressing != nil && strings.Contains(progressing.Message, "no LoadBalancer address yet") {
				break
			}
			jobs := &batchv1.JobList{}
			Expect(k8sClient.List(ctx, jobs, client.InNamespace(testNamespace), label)).To(Succeed())
			for i := range jobs.Items {
				completeJob(ctx, &jobs.Items[i])
			}
			deployments := &appsv1.DeploymentList{}
			Expect(k8sClient.List(ctx, deployments, client.InNamespace(testNamespace), label)).To(Succeed())
			for i := range deployments.Items {
				makeAvailable(ctx, &deployments.Items[i])
			}
		}
		Expect(progressing).NotTo(BeNil())
		Expect(progressing.Status).To(Equal(metav1.ConditionTrue))
		Expect(progressing.Message).To(ContainSubstring("no LoadBalancer address yet"))
		Expect(meta.IsStatusConditionTrue(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)).To(BeFalse())
		Expect(got.Status.Inbound).NotTo(BeNil())
		Expect(got.Status.Inbound.Address).To(BeEmpty())
		supported := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionSupported)
		Expect(supported.Reason).To(Equal(lasuitev1alpha1.ReasonNotApplied))
		Expect(supported.Message).To(ContainSubstring("spec.inbound.loadBalancer.class"))

		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "messages-pymta"}, svc)).To(Succeed())
		Expect(svc.Spec.Type).To(Equal(corev1.ServiceTypeLoadBalancer))
		Expect(svc.Spec.ExternalTrafficPolicy).To(Equal(corev1.ServiceExternalTrafficPolicyLocal))
		Expect(svc.Annotations).To(Equal(annotations))
		Expect(pymtaHash()).To(Equal(fmt.Sprintf("%x", sha256.Sum256([]byte("CERT1")))))
		e := env("messages-backend")
		Expect(e).To(HaveKeyWithValue("MTA_OUT_RELAY_HOST", "relay.example.com:587"))
		Expect(e).To(HaveKeyWithValue("MTA_OUT_RELAY_PASSWORD", "ctl-inbound-relay"))
		for _, cond := range got.Status.Conditions {
			Expect(cond.Message).NotTo(ContainSubstring("relay-password"))
		}

		By("becoming Available with the address of the LoadBalancer")
		svc.Status.LoadBalancer.Ingress = []corev1.LoadBalancerIngress{{Hostname: "lb.example.com"}}
		Expect(k8sClient.Status().Update(ctx, svc)).To(Succeed())
		untilAvailable(r, m, messagesKind)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), got)).To(Succeed())
		Expect(got.Status.Inbound).To(Equal(&lasuitev1alpha1.MessagesInboundStatus{Address: "lb.example.com"}))

		By("rolling pymta when its certificate is renewed")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(tlsSecret), tlsSecret)).To(Succeed())
		tlsSecret.Data["tls.crt"] = []byte("CERT2")
		Expect(k8sClient.Update(ctx, tlsSecret)).To(Succeed())
		reconcileOnce()
		Expect(pymtaHash()).To(Equal(fmt.Sprintf("%x", sha256.Sum256([]byte("CERT2")))))

		By("refusing a certificate Secret that holds another key: pymta mounts the whole Secret")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(tlsSecret), tlsSecret)).To(Succeed())
		tlsSecret.Data["password"] = []byte("other")
		Expect(k8sClient.Update(ctx, tlsSecret)).To(Succeed())
		got = reconcileOnce()
		degraded = meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("holds other keys"))
		Expect(degraded.Message).NotTo(ContainSubstring("other\""))
		delete(tlsSecret.Data, "password")
		Expect(k8sClient.Update(ctx, tlsSecret)).To(Succeed())

		By("removing the inbound Service and its status when inbound mail is turned off")
		changeSuite(m, s, sp, func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Messages.Inbound = nil })
		untilAvailable(r, m, messagesKind)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), got)).To(Succeed())
		Expect(got.Status.Inbound).To(BeNil())
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "messages-pymta"}, &corev1.Service{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
	})

	It("deploys the file scanner without a hostname until it is Available", func() {
		repo := serveApp(release.AppFileScanner, "file-scanner-0.6.0-startx.5.tgz")
		r := &FileScannerReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
			Detector:                   platform.Static(lasuitev1alpha1.PlatformKubernetes),
			AllowedReleaseRepositories: []string{repo},
			Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
		secret("ctl-fs-durable", map[string]string{"url": "redis://valkey-durable:6379/3"})
		secret("ctl-fs-apps", map[string]string{filescanner.KeySigningKey: "seed", filescanner.KeySigningKID: "k1",
			filescanner.KeyAllowedURLHosts: "s3.example.com"})
		spec := appSpec("filescanner", repo, lasuitev1alpha1.AppConnections{
			DurableCache: ref("ctl-fs-durable"), Apps: ref("ctl-fs-apps")})
		spec.Hostname = ""
		f := &lasuitev1alpha1.FileScanner{ObjectMeta: metav1.ObjectMeta{Name: "filescanner", Namespace: testNamespace},
			Spec: lasuitev1alpha1.FileScannerSpec{AppSpec: spec}}
		Expect(k8sClient.Create(ctx, f)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, f))).To(Succeed()) })

		By("refusing an apps Secret without the public keys of the apps")
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(f)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(f), f)).To(Succeed())
		degraded := meta.FindStatusCondition(f.Status.Conditions, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonConnectionMissing))
		Expect(degraded.Message).To(ContainSubstring(filescanner.KeyIssuerKeys))

		By("deploying it once the apps Secret is complete")
		apps := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-fs-apps"}, apps)).To(Succeed())
		apps.StringData = map[string]string{filescanner.KeyIssuerKeys: "drive:cHVi"}
		Expect(k8sClient.Update(ctx, apps)).To(Succeed())
		st := untilAvailable(r, f, fileScannerKind)
		Expect(st.URL).To(Equal(filescanner.ServiceURL("filescanner", testNamespace)))
		Expect(st.Inventory).To(ContainElement(lasuitev1alpha1.InventoryEntry{
			Group: "", Kind: "Service", Namespace: testNamespace, Name: "filescanner"}))
		for _, entry := range st.Inventory {
			Expect(entry.Name).NotTo(HaveSuffix("-redis"))
		}
		e := env("filescanner-worker")
		Expect(e).To(HaveKeyWithValue("WORKER_BROKER_URL", "ctl-fs-durable"))
		Expect(e).To(HaveKeyWithValue("JWT_SIGNING_KEY", "ctl-fs-apps"))
		cm := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner"}, cm)).To(Succeed())
		Expect(cm.Data).To(HaveKeyWithValue("JWT_ISSUER_KEYS", "drive:cHVi"))
		Expect(cm.Data).To(HaveKeyWithValue("ALLOWED_URL_HOSTS", "s3.example.com"))
		Expect(cm.Data).NotTo(HaveKey("SSRF_ALLOWED_HOSTS"))

		By("keeping a file when one scanner pod stops (ADR-0020)")
		worker := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner-worker"}, worker)).To(Succeed())
		Expect(worker.Spec.Replicas).To(HaveValue(BeEquivalentTo(2)))
		clamav := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "filescanner-clamav"}, clamav)).To(Succeed())
		Expect(clamav.Spec.Replicas).To(HaveValue(BeEquivalentTo(1)))
		Expect(clamav.Spec.Strategy.Type).NotTo(Equal(appsv1.RecreateDeploymentStrategyType))
		Expect(st.Inventory).To(ContainElements(
			lasuitev1alpha1.InventoryEntry{Group: "policy", Kind: "PodDisruptionBudget", Namespace: testNamespace, Name: "filescanner-app"},
			lasuitev1alpha1.InventoryEntry{Group: "policy", Kind: "PodDisruptionBudget", Namespace: testNamespace, Name: "filescanner-worker"}))
	})

	// On OpenShift, the PodDisruptionBudgets of the scanner follow the control plane
	// topology of Infrastructure/cluster (ADR-0020): off on a single node, where they would
	// stall every drain, on otherwise.
	DescribeTable("renders the PodDisruptionBudgets of the scanner from the OpenShift topology",
		func(name, topology string, want bool) {
			infra := &unstructured.Unstructured{}
			infra.SetGroupVersionKind(platform.InfrastructureGVK)
			infra.SetName("cluster")
			Expect(unstructured.SetNestedField(infra.Object, topology, "status", "controlPlaneTopology")).To(Succeed())
			Expect(k8sClient.Create(ctx, infra)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, infra))).To(Succeed()) })

			repo := serveApp(release.AppFileScanner, "file-scanner-0.6.0-startx.5.tgz")
			r := &FileScannerReconciler{Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
				Detector:                   platform.Static(lasuitev1alpha1.PlatformOpenShift),
				AllowedReleaseRepositories: []string{repo},
				Fetch:                      release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
			secret(name+"-durable", map[string]string{"url": "redis://valkey-durable:6379/3"})
			secret(name+"-apps", map[string]string{filescanner.KeySigningKey: "seed", filescanner.KeySigningKID: "k1",
				filescanner.KeyIssuerKeys: "drive:cHVi"})
			spec := appSpec(name, repo, lasuitev1alpha1.AppConnections{
				DurableCache: ref(name + "-durable"), Apps: ref(name + "-apps")})
			spec.Hostname = ""
			f := &lasuitev1alpha1.FileScanner{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
				Spec: lasuitev1alpha1.FileScannerSpec{AppSpec: spec}}
			Expect(k8sClient.Create(ctx, f)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, f))).To(Succeed()) })

			st := untilAvailable(r, f, fileScannerKind)
			pdbs := 0
			for _, e := range st.Inventory {
				if e.Kind == "PodDisruptionBudget" {
					pdbs++
				}
			}
			if want {
				Expect(pdbs).To(Equal(2))
			} else {
				Expect(pdbs).To(BeZero())
			}
		},
		Entry("single node: off", "fs-single", platform.TopologySingleReplica, false),
		Entry("highly available: on", "fs-ha", "HighlyAvailable", true),
	)
})
