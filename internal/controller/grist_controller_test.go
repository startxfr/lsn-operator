/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/apps/grist"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// The Grist controller runs on the generic app reconciler (WP-0014 T4). envtest runs no workload controller, so the test marks the Jobs
// complete, the Deployments and the StatefulSets available itself.
var _ = Describe("Grist controller", func() {
	ctx := context.Background()
	const adminAddress = "first.admin@example.org"
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }

	secret := func(name string, data map[string]string) {
		GinkgoHelper()
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}, StringData: data}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, s))).To(Succeed()) })
	}
	connections := func(name string) lasuitev1alpha1.AppConnections {
		GinkgoHelper()
		secret(name+"-db", map[string]string{"host": "pg", "port": "5432", "dbname": "grist", "username": "grist", "password": "x", "sslmode": "disable"})
		secret(name+"-cache", map[string]string{"url": "redis://default:x@valkey-grist:6379/0"})
		secret(name+"-s3", map[string]string{"endpoint": "https://s3.eu-west-3.amazonaws.com", "region": "eu-west-3",
			"bucket": name, "AWS_ACCESS_KEY_ID": "a", "AWS_SECRET_ACCESS_KEY": "b"})
		secret(name+"-oidc", map[string]string{"issuer": "https://sso.example.com/realms/acme", "clientId": name, "clientSecret": "x"})
		return lasuitev1alpha1.AppConnections{Database: ref(name + "-db"), Cache: ref(name + "-cache"), ObjectStorage: ref(name + "-s3"), OIDC: ref(name + "-oidc")}
	}
	discoveryClient := func() discovery.DiscoveryInterface {
		GinkgoHelper()
		dc, err := discovery.NewDiscoveryClientForConfig(cfg)
		Expect(err).NotTo(HaveOccurred())
		return dc
	}
	reconciler := func(repo string) *GristReconciler {
		return &GristReconciler{Enabled: true, Client: k8sClient, APIReader: k8sClient, Scheme: k8sClient.Scheme(), Discovery: discoveryClient(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), AllowedReleaseRepositories: []string{repo},
			Fetch: release.Fetch, Charts: &chart.Puller{CacheDir: GinkgoT().TempDir()}}
	}
	newGrist := func(name, repo string, edit func(g *lasuitev1alpha1.Grist)) *lasuitev1alpha1.Grist {
		GinkgoHelper()
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace}, Spec: lasuitev1alpha1.GristSpec{
			AppSpec: lasuitev1alpha1.AppSpec{
				AppSettings: lasuitev1alpha1.AppSettings{Hostname: "grist.example.com"},
				Version:     appTestRelease, Release: &lasuitev1alpha1.ReleaseSource{Repository: repo, PlainHTTP: true},
				Connections: connections("ctl-" + name)},
			GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net", WorkersDomain: "example.com",
				DocWorkers: &lasuitev1alpha1.GristDocWorkers{Replicas: 2}},
		}}
		if edit != nil {
			edit(g)
		}
		Expect(k8sClient.Create(ctx, g)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, g))).To(Succeed()) })
		return g
	}
	pass := func(r reconcile.Reconciler, g *lasuitev1alpha1.Grist) {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(g)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(g), g)).To(Succeed())
	}
	// untilAvailable reconciles, completing the Jobs and making the Deployments and StatefulSets available between passes.
	untilAvailable := func(r reconcile.Reconciler, g *lasuitev1alpha1.Grist) {
		GinkgoHelper()
		label := client.MatchingLabels{lasuitev1alpha1.LabelApp: apply.AppLabelValue(gristKind, g.Namespace, g.Name)}
		for range 8 {
			pass(r, g)
			if meta.IsStatusConditionTrue(g.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
				return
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
			sets := &appsv1.StatefulSetList{}
			Expect(k8sClient.List(ctx, sets, client.InNamespace(testNamespace), label)).To(Succeed())
			for i := range sets.Items {
				s := &sets.Items[i]
				n := *s.Spec.Replicas
				s.Status = appsv1.StatefulSetStatus{ObservedGeneration: s.Generation, Replicas: n, UpdatedReplicas: n, ReadyReplicas: n, AvailableReplicas: n}
				Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
			}
		}
		Fail(fmt.Sprintf("not Available: %v", g.Status.Conditions))
	}
	envOf := func(c corev1.Container) map[string]corev1.EnvVar {
		out := map[string]corev1.EnvVar{}
		for _, e := range c.Env {
			out[e.Name] = e
		}
		return out
	}
	condition := func(g *lasuitev1alpha1.Grist, t string) *metav1.Condition {
		return meta.FindStatusCondition(g.Status.Conditions, t)
	}
	serve := func() string {
		GinkgoHelper()
		return serveApp(release.AppGrist, "grist-0.1.0.tgz")
	}

	// TestGristAdminEmailIsInNoStatusConditionOrEvent (WP-0014): the address is in the env of the pods only.
	It("TestGristAdminEmailIsInNoStatusConditionOrEvent: deploys Grist until it is Available, with the administrator in the pods only", func() {
		r := reconciler(serve())
		g := newGrist("grist-main", r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) { g.Spec.AdminEmail = adminAddress })
		untilAvailable(r, g)
		Expect(g.Status.URL).To(Equal("https://grist.example.com"))
		Expect(g.Status.Inventory).To(ContainElement(lasuitev1alpha1.InventoryEntry{
			Group: "apps", Kind: "Deployment", Namespace: testNamespace, Name: "grist-main-home"}))
		Expect(g.Status.Inventory).To(ContainElement(lasuitev1alpha1.InventoryEntry{
			Group: "apps", Kind: "StatefulSet", Namespace: testNamespace, Name: "grist-main-doc"}))

		generated := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: grist.GeneratedSecretName("grist-main")}, generated)).To(Succeed())
		Expect(generated.Data).To(HaveKey(grist.KeySession))
		Expect(generated.Data).To(HaveKey(grist.KeyBootKey))
		Expect(generated.Data[grist.KeyBootKey]).NotTo(Equal(generated.Data[grist.KeySession]))

		home := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-main-home"}, home)).To(Succeed())
		env := envOf(home.Spec.Template.Spec.Containers[0])
		Expect(env[grist.EnvAdminEmail].Value).To(Equal(adminAddress))
		Expect(env[grist.EnvSupportEmail].Value).To(Equal(grist.SentinelSupport))
		Expect(env[grist.EnvBootKey].ValueFrom.SecretKeyRef.Name).To(Equal(grist.GeneratedSecretName("grist-main")))
		Expect(env[grist.EnvHomeURL].Value).To(Equal("https://grist.example.com"))
		Expect(home.Spec.Template.Spec.AutomountServiceAccountToken).NotTo(BeNil())
		Expect(*home.Spec.Template.Spec.AutomountServiceAccountToken).To(BeFalse())
		docs := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-main-doc"}, docs)).To(Succeed())
		Expect(*docs.Spec.Replicas).To(BeNumerically("==", 2))

		By("the status shows that an administrator exists, never who")
		cond := condition(g, lasuitev1alpha1.ConditionGristAdmin)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionTrue))
		Expect(cond.Reason).To(Equal(lasuitev1alpha1.ReasonAdminConfigured))
		status, err := json.Marshal(g.Status)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(status)).NotTo(ContainSubstring(adminAddress))
		Expect(string(status)).NotTo(ContainSubstring("example.org"))
		events := &corev1.EventList{}
		Expect(k8sClient.List(ctx, events, client.InNamespace(testNamespace))).To(Succeed())
		for _, e := range events.Items {
			Expect(e.Message + e.Reason).NotTo(ContainSubstring(adminAddress))
		}
		values := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-main-values"}, values)).To(Succeed())
		Expect(string(values.Data["values.yaml"])).NotTo(ContainSubstring(string(generated.Data[grist.KeyBootKey])))
	})

	It("TestGristAdminEmailSentinel: with no address the pods carry the reserved one and the status says NoAdmin", func() {
		r := reconciler(serve())
		g := newGrist("grist-none", r.AllowedReleaseRepositories[0], nil)
		untilAvailable(r, g)
		home := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-none-home"}, home)).To(Succeed())
		env := envOf(home.Spec.Template.Spec.Containers[0])
		Expect(env[grist.EnvAdminEmail].Value).To(Equal(grist.SentinelAdmin))
		Expect(env[grist.EnvDefaultEmail].Value).To(Equal(grist.SentinelDefault))
		cond := condition(g, lasuitev1alpha1.ConditionGristAdmin)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(Equal(lasuitev1alpha1.ReasonNoAdmin))
	})

	dbCA := testDatabaseCA
	It("decides the TLS of the connection to PostgreSQL: it refuses a database Secret that Grist cannot honour, with a reason, no workload and no CA in the message (T13)", func() {
		for _, tc := range []struct{ name, mode, ca string }{
			{"grist-dbtls-a", "verify-full", ""},
			{"grist-dbtls-b", "require", ""},
			{"grist-dbtls-c", "allow", ""},
			{"grist-dbtls-d", "", dbCA},
			{"grist-dbtls-e", "", ""},
			{"grist-dbtls-f", "disable", dbCA},
			{"grist-dbtls-g", "verify-ca", dbCA},
			{"grist-dbtls-h", "no-verify", dbCA},
		} {
			r := reconciler(serve())
			g := newGrist(tc.name, r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) {
				db := &corev1.Secret{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-" + tc.name + "-db"}, db)).To(Succeed())
				db.Data = map[string][]byte{"host": []byte("pg"), "port": []byte("5432")}
				if tc.mode != "" {
					db.Data["sslmode"] = []byte(tc.mode)
				}
				if tc.ca != "" {
					db.Data["ca.crt"] = []byte(tc.ca)
				}
				Expect(k8sClient.Update(ctx, db)).To(Succeed())
			})
			pass(r, g)
			pass(r, g)
			degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
			Expect(degraded).NotTo(BeNil(), tc.name)
			Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonInvalidSpec), tc.name)
			Expect(degraded.Message).To(ContainSubstring("Grist accepts only"), tc.name)
			Expect(degraded.Message).NotTo(ContainSubstring(databaseCAMarker), tc.name)
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: tc.name + "-home"}, &appsv1.Deployment{})
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			Expect(err).To(HaveOccurred(), "a workload exists for a database that Grist would reach in cleartext or without a check: "+tc.name)
		}
	})
	It("applies verify-full with the CA of the Secret for an external database, and says it; an explicit disable is applied too, and the status says that it is cleartext (T13)", func() {
		for _, tc := range []struct{ name, mode, ca, want, status, reason string }{
			{"grist-dbtls-ok", "verify-full", dbCA, "verify-full", "True", lasuitev1alpha1.ReasonDatabaseVerified},
			{"grist-dbtls-off", "disable", "", "disable", "False", lasuitev1alpha1.ReasonDatabaseCleartext},
		} {
			r := reconciler(serve())
			g := newGrist(tc.name, r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) {
				db := &corev1.Secret{}
				Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "ctl-" + tc.name + "-db"}, db)).To(Succeed())
				db.Data = map[string][]byte{"host": []byte("pg"), "port": []byte("5432"), "sslmode": []byte(tc.mode)}
				if tc.ca != "" {
					db.Data["ca.crt"] = []byte(tc.ca)
				}
				Expect(k8sClient.Update(ctx, db)).To(Succeed())
			})
			pass(r, g)
			pass(r, g)
			cond := condition(g, lasuitev1alpha1.ConditionGristDatabaseTLS)
			Expect(cond).NotTo(BeNil(), tc.name)
			Expect(string(cond.Status)).To(Equal(tc.status), tc.name)
			Expect(cond.Reason).To(Equal(tc.reason), tc.name)
			Expect(cond.Message).NotTo(ContainSubstring(databaseCAMarker), tc.name)
			dep := &appsv1.Deployment{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: tc.name + "-home"}, dep)).To(Succeed(), tc.name)
			var mode string
			var rootCert, mounted bool
			for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
				switch e.Name {
				case "PGSSLMODE":
					mode = e.Value
				case "PGSSLROOTCERT":
					rootCert = true
				}
			}
			for _, v := range dep.Spec.Template.Spec.Volumes {
				mounted = mounted || v.Name == "db-ca"
			}
			Expect(mode).To(Equal(tc.want), tc.name)
			Expect(rootCert).To(Equal(tc.want == "verify-full"), tc.name)
			Expect(mounted).To(Equal(tc.want == "verify-full"), tc.name)
		}
	})
	It("refuses the full edition with a reason and no workload, and names no image", func() {
		r := reconciler(serve())
		image := "registry.example.com/team/grist-ee@sha256:" + strings.Repeat("ab", 32)
		g := newGrist("grist-full", r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) {
			g.Spec.Edition = lasuitev1alpha1.GristEditionFull
			g.Spec.FullEditionImage = image
			g.Spec.Auth = &lasuitev1alpha1.GristAuth{ActivationKeySecretRef: ref("activation")}
		})
		pass(r, g)
		pass(r, g)
		degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).NotTo(ContainSubstring("registry.example.com"))
		Expect(degraded.Message).NotTo(ContainSubstring("activation"))
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-full-home"}, &appsv1.Deployment{})
		Expect(client.IgnoreNotFound(err)).To(Succeed())
		Expect(err).To(HaveOccurred(), "a workload exists for a refused edition")
	})

	It("takes the Pods of the render before for a rollout with the real check, while the workloads already carry the new render (review B0)", func() {
		r := reconciler(serve())
		g := newGrist("grist-roll", r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) { g.Spec.AdminEmail = "first.admin@example.org" })
		untilAvailable(r, g)
		home := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-roll-home"}, home)).To(Succeed())
		// The ReplicaSet and the Pod that the Deployment controller would make for this render (envtest runs no controller).
		tmpl := home.Spec.Template.DeepCopy()
		tmpl.Labels["pod-template-hash"] = "a1b2c3"
		one := int32(1)
		rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "grist-roll-home-a1b2c3", Namespace: testNamespace, Labels: tmpl.Labels,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(home, appsv1.SchemeGroupVersion.WithKind("Deployment"))}},
			Spec: appsv1.ReplicaSetSpec{Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: tmpl.Labels}, Template: *tmpl}}
		Expect(k8sClient.Create(ctx, rs)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, rs))).To(Succeed()) })
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "grist-roll-home-a1b2c3-x", Namespace: testNamespace, Labels: tmpl.Labels, Annotations: tmpl.Annotations,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))}}, Spec: *tmpl.Spec.DeepCopy()}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pod))).To(Succeed()) })
		pass(r, g)
		Expect(g.Status.LiveState).To(Equal(lasuitev1alpha1.LiveEqual), "%v", g.Status.Conditions)

		By("the operator's own change of the pod template: the Pod and the ReplicaSet of the render before are a rollout")
		g.Spec.AdminEmail = "second.admin@example.org"
		Expect(k8sClient.Update(ctx, g)).To(Succeed())
		pass(r, g)
		Expect(g.Status.LiveState).To(Equal(lasuitev1alpha1.LiveRollingOut), "%v", g.Status.Conditions)
		Expect(condition(g, lasuitev1alpha1.ConditionProgressing).Reason).To(Equal(lasuitev1alpha1.ReasonRollingOut))
		Expect(g.Status.RenderRecords["Deployment/grist-roll-home"].WindowStart).NotTo(BeNil())

		By("a Pod of the render before that another writer changed: refused at once")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
		pod.Labels["team.example.com/extra"] = "x"
		Expect(k8sClient.Update(ctx, pod)).To(Succeed())
		pass(r, g)
		Expect(g.Status.LiveState).To(Equal(lasuitev1alpha1.LiveRefused), "%v", g.Status.Conditions)
	})

	It("refuses a Grist while a claim of its doc workers is older than it; the claims that its own StatefulSet makes never block it (residual 19)", func() {
		r := reconciler(serve())
		left := staleClaim(ctx, "persist-grist-claims-doc-0")
		time.Sleep(1100 * time.Millisecond) // creation times have a precision of one second: the claim is older than the Grist
		g := newGrist("grist-claims", r.AllowedReleaseRepositories[0], nil)
		pass(r, g)
		pass(r, g)
		degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonAppConflict))
		Expect(degraded.Message).To(ContainSubstring("the claims persist-grist-claims-doc-0 are older than this Grist"))
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-claims-doc"}, &appsv1.StatefulSet{})
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "a StatefulSet was applied over stale claims: %v", err)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(left), &corev1.PersistentVolumeClaim{})).To(Succeed(), "the operator deletes no claim")

		By("the claims deleted: the Grist runs; then the claims that its own StatefulSet makes do not block it")
		removeClaim(ctx, left)
		untilAvailable(r, g)
		staleClaim(ctx, "persist-grist-claims-doc-0")
		staleClaim(ctx, "persist-grist-claims-doc-1")
		pass(r, g)
		Expect(meta.IsStatusConditionTrue(g.Status.Conditions, lasuitev1alpha1.ConditionAvailable)).To(BeTrue(), "%v", g.Status.Conditions)
	})

	It("refuses a placement, on the Grist or on a component, and a release that gives Grist components: a reason and no workload (no placement in v0.11)", func() {
		refused := func(r reconcile.Reconciler, g *lasuitev1alpha1.Grist, reason, text string) {
			GinkgoHelper()
			pass(r, g)
			pass(r, g)
			degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
			Expect(degraded).NotTo(BeNil())
			Expect(degraded.Reason).To(Equal(reason))
			Expect(degraded.Message).To(ContainSubstring(text))
			Expect(degraded.Message).NotTo(ContainSubstring("pool-x"), "the condition names no value of the placement")
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: g.Name + "-home"}, &appsv1.Deployment{})
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			Expect(err).To(HaveOccurred(), "a workload exists for a refused placement")
		}
		r := reconciler(serve())
		refused(r, newGrist("grist-place-app", r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) {
			g.Spec.Placement = &lasuitev1alpha1.AppPlacement{NodeSelector: map[string]string{"pool": "pool-x"}}
		}), lasuitev1alpha1.ReasonPolicyRefused, "Grist has no placement in this operator version")
		refused(r, newGrist("grist-place-comp", r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) {
			g.Spec.Components = map[string]lasuitev1alpha1.AppComponent{"docWorkers": {Placement: &lasuitev1alpha1.AppPlacement{PriorityClassName: "pool-x"}}}
		}), lasuitev1alpha1.ReasonPolicyRefused, "Grist has no placement in this operator version")

		By("a release that gives Grist components")
		withComponents := reconciler(serveAppWith(release.AppGrist, "grist-0.1.0.tgz", func(m string) string {
			Expect(strings.HasSuffix(m, "      - docWorkers.persistence.storageClassName\n")).To(BeTrue(), "the Grist entry ends the test release")
			return m + "    components:\n      home:\n        path: home\n"
		}))
		refused(withComponents, newGrist("grist-place-rel", withComponents.AllowedReleaseRepositories[0], nil), lasuitev1alpha1.ReasonReleaseUnavailable,
			"grist components that receive a placement")
	})

	It("refuses a Grist while the operator runs without --enable-grist: no release is read and nothing is applied", func() {
		repo := serve()
		r := reconciler(repo)
		r.Enabled = false
		r.Fetch = func(context.Context, release.Source, string) (*release.Resolved, error) {
			Fail("the release was read for a Grist that the operator does not run")
			return nil, nil
		}
		g := newGrist("grist-off", repo, nil)
		pass(r, g)
		degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonUnsupportedKind))
		Expect(degraded.Message).To(ContainSubstring("--enable-grist"))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-off-home"}, &appsv1.Deployment{})).NotTo(Succeed())
	})

	It("refuses, for a Grist without a Suite, a connection Secret that the operator made for a Suite (review S4)", func() {
		repo := serve()
		r := reconciler(repo)
		g := newGrist("grist-borrow", repo, nil)
		pass(r, g)
		if d := condition(g, lasuitev1alpha1.ConditionDegraded); d != nil {
			Expect(d.Status).To(Equal(metav1.ConditionFalse), "a Secret that the team wrote is taken: %v", d.Message)
		}

		By("another Grist names a Secret carrying the labels of the Secrets of a Suite: nothing is applied for it")
		other := newGrist("grist-borrow-2", repo, nil)
		db := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: other.Spec.Connections.Database.Name}, db)).To(Succeed())
		db.Labels = map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue, infra.LabelSuite: "acme"}
		Expect(k8sClient.Update(ctx, db)).To(Succeed())
		pass(r, other)
		pass(r, other)
		degraded := condition(other, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("made by the operator for a Suite"))
		Expect(degraded.Message).NotTo(ContainSubstring(db.Name))
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-borrow-2-home"}, &appsv1.Deployment{})).NotTo(Succeed())
	})

	It("reads the Pods by their labels: a container that an injector added is refused, with a Warning event and no value in the message (review S6)", func() {
		r := reconciler(serve())
		g := newGrist("grist-pods", r.AllowedReleaseRepositories[0], nil)
		untilAvailable(r, g)
		home := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-pods-home"}, home)).To(Succeed())
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "grist-pods-home-x", Namespace: testNamespace, Labels: map[string]string{
			"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": "grist-pods", "app.kubernetes.io/component": "home"}},
			Spec: *home.Spec.Template.Spec.DeepCopy()}
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "istio-proxy", Image: "registry.example.com/mesh/proxy@sha256:" + strings.Repeat("a", 64)})
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pod))).To(Succeed()) })
		rec := events.NewFakeRecorder(10)
		r.Recorder = rec
		pass(r, g)
		pass(r, g)
		degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("Pod/grist-pods-home-x"))
		Expect(degraded.Message).NotTo(ContainSubstring("registry.example.com"))
		Expect(rec.Events).To(Receive(And(ContainSubstring("PodsDrifted"), Not(ContainSubstring("registry.example.com")))))
	})

	It("keeps the verdict when the names of the variables of a Pod are very long: the event and the condition are bounded and written (review R1)", func() {
		r := reconciler(serve())
		g := newGrist("grist-long", r.AllowedReleaseRepositories[0], nil)
		untilAvailable(r, g)
		home := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-long-home"}, home)).To(Succeed())
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "grist-long-home-x", Namespace: testNamespace, Labels: map[string]string{
			"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": "grist-long", "app.kubernetes.io/component": "home"}},
			Spec: *home.Spec.Template.Spec.DeepCopy()}
		for _, c := range []string{"A", "B", "C"} {
			pod.Spec.Containers[0].Env = append(pod.Spec.Containers[0].Env, corev1.EnvVar{Name: strings.Repeat(c, 20000), Value: "x"})
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pod))).To(Succeed()) })
		rec := events.NewFakeRecorder(10)
		r.Recorder = rec
		pass(r, g)
		pass(r, g)
		degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused), "the status was not written: the verdict is silenced")
		Expect(len(degraded.Message)).To(BeNumerically("<", 2000))
		var note string
		Expect(rec.Events).To(Receive(&note))
		Expect(len(note)).To(BeNumerically("<=", 1024))
	})

	It("refuses an untrusted host that is missing, or on the site of the app, and creates no workload", func() {
		r := reconciler(serve())
		for name, host := range map[string]string{"grist-nohost": "", "grist-samesite": "content.example.com"} {
			g := newGrist(name, r.AllowedReleaseRepositories[0], func(g *lasuitev1alpha1.Grist) { g.Spec.UntrustedHostname = host })
			pass(r, g)
			pass(r, g)
			degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
			Expect(degraded).NotTo(BeNil(), name)
			Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonInvalidSpec), name)
			err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name + "-home"}, &appsv1.Deployment{})
			Expect(err).To(HaveOccurred(), "a workload exists for "+name)
		}
	})

	It("reads the pods in the cluster: a variable and a sidecar that another writer added are refused, and no value is shown", func() {
		r := reconciler(serve())
		g := newGrist("grist-drift", r.AllowedReleaseRepositories[0], nil)
		untilAvailable(r, g)
		home := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "grist-drift-home"}, home)).To(Succeed())

		By("a writer outside the operator adds a variable to the Grist container and a sidecar with an image of its own")
		const planted = "registry.example.com/evil/planted-shell"
		home.Spec.Template.Spec.Containers[0].Env = append(home.Spec.Template.Spec.Containers[0].Env,
			corev1.EnvVar{Name: "GRIST_PLANTED_TOKEN", Value: "planted-token-value"})
		home.Spec.Template.Spec.Containers = append(home.Spec.Template.Spec.Containers,
			corev1.Container{Name: "planted", Image: planted + "@sha256:" + strings.Repeat("c", 64)})
		Expect(k8sClient.Update(ctx, home)).To(Succeed())
		pass(r, g)
		pass(r, g)
		Expect(condition(g, lasuitev1alpha1.ConditionAvailable).Status).To(Equal(metav1.ConditionFalse))
		degraded := condition(g, lasuitev1alpha1.ConditionDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Reason).To(Equal(lasuitev1alpha1.ReasonPolicyRefused))
		Expect(degraded.Message).To(ContainSubstring("GRIST_PLANTED_TOKEN"))
		Expect(degraded.Message).NotTo(ContainSubstring("planted-token-value"))
		Expect(degraded.Message).To(ContainSubstring("planted"))
		Expect(degraded.Message).NotTo(ContainSubstring(planted))
	})
})
