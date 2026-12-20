/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("Suite infrastructure", func() {
	ctx := context.Background()

	// setup creates an Available platform and a Suite on it, changed by edit, with the S3
	// credentials of the fixture.
	setup := func(name string, edit func(*lasuitev1alpha1.Suite)) client.ObjectKey {
		GinkgoHelper()
		s3 := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "acme-s3"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"}}
		if err := k8sClient.Create(ctx, s3); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
		sp := newSuitePlatform(name)
		// The backup of the Suites of these specs goes to AWS, and their external object storage to this service, which the platform
		// lists: with a list, AWS is allowed only when it is listed.
		sp.Spec.AllowedS3Endpoints = []string{"https://s3.example.com", "https://s3.amazonaws.com"}
		// These tests are about the infrastructure: an external Keycloak in connection-only
		// mode keeps the realm of the Suite out of them.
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
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, sp)).To(Succeed())

		s := newSuite(name)
		s.Spec.PlatformRef.Name = name
		// With a connection-only Keycloak the Suite gives its realm and clients.
		s.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate, Realm: "acme",
			Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "acme-oidc"},
				Drive: &corev1.LocalObjectReference{Name: "acme-oidc"}, Messages: &corev1.LocalObjectReference{Name: "acme-oidc"}}}
		oidc := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "acme-oidc"},
			StringData: map[string]string{"clientId": "acme", "clientSecret": "acme-secret"}}
		if err := k8sClient.Create(ctx, oidc); err != nil {
			Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
		}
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
		return client.ObjectKeyFromObject(s)
	}

	run := func(r *SuiteReconciler, key client.ObjectKey) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s
	}

	secret := func(name string) *corev1.Secret {
		GinkgoHelper()
		sec := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, sec)).To(Succeed())
		return sec
	}

	cnpg := func(gvkKind string, name string) *unstructured.Unstructured {
		GinkgoHelper()
		u := &unstructured.Unstructured{}
		if gvkKind == "Cluster" {
			u.SetGroupVersionKind(infra.CNPGCluster)
		} else {
			u.SetGroupVersionKind(infra.CNPGDatabase)
		}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, u)).To(Succeed())
		return u
	}

	// setStatus writes the status that CloudNativePG would write.
	setStatus := func(u *unstructured.Unstructured, status map[string]any) {
		GinkgoHelper()
		u.Object["status"] = status
		Expect(k8sClient.Status().Update(ctx, u)).To(Succeed())
	}

	// valkeyReady writes the status of a ready StatefulSet on the Valkey instances of a Suite.
	valkeyReady := func(suite string) {
		GinkgoHelper()
		for _, instance := range []string{infra.ValkeyCache, infra.ValkeyDurable} {
			sts := &appsv1.StatefulSet{}
			key := client.ObjectKey{Namespace: testNamespace, Name: infra.ValkeyName(suite, instance)}
			Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
			sts.Status = appsv1.StatefulSetStatus{ObservedGeneration: sts.Generation, Replicas: 1, ReadyReplicas: 1,
				UpdatedReplicas: 1, CurrentRevision: "r1", UpdateRevision: "r1"}
			Expect(k8sClient.Status().Update(ctx, sts)).To(Succeed())
		}
	}

	It("creates a Secret of the Suite that is absent, and later applies drop a key that it no longer writes (F4 of lsn-security)", func() {
		key := setup("inf-new", nil)
		r := suiteReconciler(allProviders)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		write := func(data map[string][]byte) error {
			return r.applyOwned(ctx, s, &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
				ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-new-probe", Labels: map[string]string{"a": "b"}},
				Type:       corev1.SecretTypeOpaque, Data: data})
		}
		Expect(write(map[string][]byte{"url": []byte("u"), "ca.crt": []byte("ca")})).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-new-probe"}})
		})
		got := secret("inf-new-probe")
		Expect(metav1.IsControlledBy(got, s)).To(BeTrue())
		for _, f := range got.ManagedFields {
			Expect(f.Operation).To(Equal(metav1.ManagedFieldsOperationApply), "the fields of the create belong to the apply manager: %s", f.Manager)
		}
		Expect(write(map[string][]byte{"url": []byte("u2")})).To(Succeed())
		got = secret("inf-new-probe")
		Expect(got.Data).To(HaveKeyWithValue("url", []byte("u2")))
		Expect(got.Data).NotTo(HaveKey("ca.crt"), "a key that the Suite no longer writes goes")
	})

	It("hands over the fields of a create that missed it, and leaves a created Secret as the next applies find it (B-S1, C-F4)", func() {
		key := setup("inf-hand", nil)
		r := suiteReconciler(allProviders)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		probe := func(name string, data map[string][]byte) *corev1.Secret {
			return &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
				ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: name}, Type: corev1.SecretTypeOpaque, Data: data}
		}
		By("a Secret of the Suite made by an update of the operator, its handover missed (a crash after the create)")
		missed := probe("inf-hand-missed", map[string][]byte{"url": []byte("u"), "ca.crt": []byte("ca")})
		Expect(controllerutil.SetControllerReference(s, missed, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, missed, client.FieldOwner(apply.FieldOwner))).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, missed) })
		Expect(r.applyOwned(ctx, s, probe("inf-hand-missed", map[string][]byte{"url": []byte("u2")}))).To(Succeed())
		got := secret("inf-hand-missed")
		Expect(got.Data).NotTo(HaveKey("ca.crt"), "a key that the Suite no longer writes goes")
		for _, f := range got.ManagedFields {
			Expect(f.Operation).To(Equal(metav1.ManagedFieldsOperationApply), f.Manager)
		}

		By("a Secret that the Suite creates: the next applies of the same content change nothing")
		Expect(r.applyOwned(ctx, s, probe("inf-hand-new", map[string][]byte{"url": []byte("u")}))).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-hand-new"}})
		})
		version := secret("inf-hand-new").ResourceVersion
		for range 2 {
			Expect(r.applyOwned(ctx, s, probe("inf-hand-new", map[string][]byte{"url": []byte("u")}))).To(Succeed())
			Expect(secret("inf-hand-new").ResourceVersion).To(Equal(version), "the apps record this version (suite_trust.go)")
		}
	})

	It("ends the create of a Secret with an apply to that very object: one made again meanwhile is not taken (C-1 of lsn-security)", func() {
		key := setup("inf-swap", nil)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		// Between the create and the last apply, someone deletes the new Secret and makes one of their own under its name.
		watching, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-swap-probe"},
			StringData: map[string]string{"password": "team", "PLANTED": "x"}}
		swapping := interceptor.NewClient(watching, interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch,
			obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if obj.GetName() == "inf-swap-probe" && patch.Type() == types.JSONPatchType {
				Expect(c.Delete(ctx, obj)).To(Succeed())
				Expect(c.Create(ctx, planted)).To(Succeed())
				return nil
			}
			return c.Patch(ctx, obj, patch, opts...)
		}})
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, planted) })
		r := suiteReconciler(allProviders)
		r.Client, r.APIReader = swapping, swapping
		err = r.applyOwned(ctx, s, &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-swap-probe"}, Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"password": []byte("suite")}})
		Expect(err).To(HaveOccurred(), "the last apply carries the UID of the Secret that the Suite created")
		got := secret("inf-swap-probe")
		Expect(metav1.GetControllerOf(got)).To(BeNil())
		Expect(string(got.Data["password"])).To(Equal("team"))
		Expect(got.Data).To(HaveKey("PLANTED"))
	})

	It("creates, never applies, a Secret that it did not find: one made at that moment is not taken (F4 of lsn-security)", func() {
		key := setup("inf-race", nil)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-race-probe"},
			StringData: map[string]string{"password": "team", "PLANTED": "x"}}
		Expect(k8sClient.Create(ctx, planted)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, planted) })
		// The reads of the reconciler found nothing: the Secret was made between the read and the write.
		watching, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		blind := interceptor.NewClient(watching, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch,
			key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok && key.Name == "inf-race-probe" {
				return apierrors.NewNotFound(corev1.Resource("secrets"), key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		}})
		r := suiteReconciler(allProviders)
		r.Client, r.APIReader = blind, blind
		err = r.applyOwned(ctx, s, &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-race-probe"},
			Data:       map[string][]byte{"password": []byte("suite")}})
		Expect(apierrors.IsAlreadyExists(errors.Unwrap(err))).To(BeTrue(), "%v", err)
		got := secret("inf-race-probe")
		Expect(metav1.GetControllerOf(got)).To(BeNil())
		Expect(string(got.Data["password"])).To(Equal("team"))
		Expect(got.Data).To(HaveKey("PLANTED"))
	})

	It("applies a Secret of the Suite only to the object that it read: the API server refuses another UID (L3 of lsn-security)", func() {
		key := setup("inf-uid", nil)
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		// The Secret that the Suite controls, read, then made again by someone else under the same name.
		mine := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-uid-probe"},
			StringData: map[string]string{"password": "suite"}}
		Expect(controllerutil.SetControllerReference(s, mine, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, mine)).To(Succeed())
		stale := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(mine), stale)).To(Succeed())
		Expect(k8sClient.Delete(ctx, mine)).To(Succeed())
		again := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-uid-probe"},
			StringData: map[string]string{"password": "team", "PLANTED": "x"}}
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, again) })
		// The reads of the reconciler still see the Secret of the Suite: a cache that lags.
		watching, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
		Expect(err).NotTo(HaveOccurred())
		lagging := interceptor.NewClient(watching, interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch,
			key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if sec, ok := obj.(*corev1.Secret); ok && key.Name == "inf-uid-probe" {
				stale.DeepCopyInto(sec)
				return nil
			}
			return c.Get(ctx, key, obj, opts...)
		}})
		r := suiteReconciler(allProviders)
		r.Client, r.APIReader = lagging, lagging
		err = r.applyOwned(ctx, s, &corev1.Secret{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
			ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-uid-probe"},
			Data:       map[string][]byte{"password": []byte("suite")}})
		Expect(err).To(HaveOccurred(), "an apply with the UID of the object read does not reach another object of that name")
		got := secret("inf-uid-probe")
		Expect(metav1.GetControllerOf(got)).To(BeNil())
		Expect(string(got.Data["password"])).To(Equal("team"))
	})

	It("says that a Secret planted under the name of one of its connection Secrets stops it, and takes it over never (F1 of lsn-security)", func() {
		// Someone who may create Secrets planted the database Secret of Docs before the Suite wrote it.
		planted := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-sq-docs-database"},
			StringData: map[string]string{"password": "planted"}}
		Expect(k8sClient.Create(ctx, planted)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, planted) })
		key := setup("inf-sq", func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Drive = nil })
		// A Drive that the Suite made and no longer enables: it goes, though the step that met the planted Secret is the
		// infrastructure, before the apps (C-5 of lsn-security).
		owner := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, owner)).To(Succeed())
		disabled := &lasuitev1alpha1.Drive{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "drive"}}
		disabled.Spec.Hostname, disabled.Spec.Version = "drive.acme.example.com", owner.Spec.Version
		Expect(controllerutil.SetControllerReference(owner, disabled, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, disabled)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, disabled) })
		r := suiteReconciler(allProviders)
		s := run(r, key)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(disabled), &lasuitev1alpha1.Drive{}))).
			To(BeTrue(), "the disabled Drive is deleted")
		degraded := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionDegraded, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonSecretNotControlled)
		Expect(degraded.Message).To(ContainSubstring("inf-sq-docs-database"))
		Expect(degraded.Message).NotTo(ContainSubstring("planted"))
		Expect(s.Status.ObservedGeneration).To(BeNumerically("<", s.Generation), "the generation is not observed")
		got := secret("inf-sq-docs-database")
		Expect(metav1.GetControllerOf(got)).To(BeNil())
		Expect(string(got.Data["password"])).To(Equal("planted"), "the Suite wrote nothing into it")
	})

	It("creates a CloudNativePG cluster, a role and a database per app, and their Secrets", func() {
		key := setup("inf-pg", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Placement = &lasuitev1alpha1.Placement{
				NodeSelector:      map[string]string{"pool": "acme"},
				PriorityClassName: "lasuite-high",
			}
		})
		r := suiteReconciler(allProviders)
		s := run(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(ContainSubstring("postgresql: PostgreSQL cluster inf-pg-postgresql: starting"))
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProgressing,
			metav1.ConditionTrue, lasuitev1alpha1.ReasonComponentNotReady)

		docs := secret("inf-pg-docs-database")
		Expect(docs.Type).To(Equal(corev1.SecretTypeBasicAuth))
		Expect(docs.Labels).To(HaveKeyWithValue(infra.LabelCNPGReload, "true"))
		Expect(docs.Labels).To(HaveKeyWithValue(infra.LabelSuite, "inf-pg"))
		Expect(docs.OwnerReferences).To(HaveLen(1))
		Expect(string(docs.Data["host"])).To(Equal("inf-pg-postgresql-rw.default.svc"))
		Expect(string(docs.Data["port"])).To(Equal("5432"))
		Expect(string(docs.Data["dbname"])).To(Equal("docs"))
		Expect(string(docs.Data["username"])).To(Equal("docs"))
		password := string(docs.Data["password"])
		Expect(password).To(HaveLen(26))

		collab := secret("inf-pg-docs-collaboration-database")
		Expect(string(collab.Data["dbname"])).To(Equal("docs_yhub"))
		Expect(string(collab.Data["username"])).To(Equal("docs"))
		Expect(string(collab.Data["password"])).To(Equal(password))
		Expect(collab.Labels).NotTo(HaveKey(infra.LabelCNPGReload))
		Expect(string(secret("inf-pg-drive-database").Data["dbname"])).To(Equal("drive"))
		Expect(string(secret("inf-pg-messages-database").Data["dbname"])).To(Equal("messages"))

		cluster := cnpg("Cluster", "inf-pg-postgresql")
		Expect(cluster.GetOwnerReferences()).To(HaveLen(1))
		image, _, _ := unstructured.NestedString(cluster.Object, "spec", "imageName")
		Expect(image).To(Equal(infra.PostgreSQLImage))
		size, _, _ := unstructured.NestedString(cluster.Object, "spec", "storage", "size")
		Expect(size).To(Equal("10Gi"))
		// Placement: the Suite node selector replaces the platform's, the platform
		// tolerations stay, and the Suite adds its priority class.
		sel, _, _ := unstructured.NestedStringMap(cluster.Object, "spec", "affinity", "nodeSelector")
		Expect(sel).To(Equal(map[string]string{"pool": "acme"}))
		tol, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "affinity", "tolerations")
		Expect(tol).To(HaveLen(1))
		Expect(tol[0]).To(HaveKeyWithValue("value", "inf-pg"))
		prio, _, _ := unstructured.NestedString(cluster.Object, "spec", "priorityClassName")
		Expect(prio).To(Equal("lasuite-high"))
		valkey := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-pg-valkey-durable"}, valkey)).To(Succeed())
		Expect(valkey.Spec.Template.Spec.NodeSelector).To(Equal(map[string]string{"pool": "acme"}))
		Expect(valkey.Spec.Template.Spec.Tolerations).To(HaveLen(1))
		Expect(valkey.Spec.Template.Spec.PriorityClassName).To(Equal("lasuite-high"))
		roles, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "managed", "roles")
		roleNames := make([]string, 0, len(roles))
		for _, ro := range roles {
			m := ro.(map[string]any)
			roleNames = append(roleNames, m["name"].(string))
			Expect(m["passwordSecret"]).To(Equal(map[string]any{"name": fmt.Sprintf("inf-pg-%s-database", m["name"])}))
		}
		Expect(roleNames).To(Equal([]string{"docs", "drive", "messages"}))
		for db, owner := range map[string]string{"docs": "docs", "docs-yhub": "docs", "drive": "drive", "messages": "messages"} {
			u := cnpg("Database", "inf-pg-"+db)
			got, _, _ := unstructured.NestedString(u.Object, "spec", "owner")
			Expect(got).To(Equal(owner), db)
		}

		By("becoming ready when CloudNativePG reports the cluster, the roles and the databases")
		setStatus(cluster, map[string]any{
			"phase":              "Cluster in healthy state",
			"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "reason": "ClusterIsReady", "message": "ok", "lastTransitionTime": "2026-12-09T00:00:00Z"}},
			"managedRolesStatus": map[string]any{"byStatus": map[string]any{"reconciled": []any{"docs", "drive", "messages"}}},
		})
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(ContainSubstring("postgresql: database docs_yhub: not applied yet"))
		for _, db := range []string{"docs", "docs-yhub", "drive", "messages"} {
			setStatus(cnpg("Database", "inf-pg-"+db), map[string]any{"applied": true})
		}
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(ContainSubstring("postgresql: waiting for the CA of the cluster (Secret inf-pg-postgresql-ca)"))
		Expect(docs.Data).NotTo(HaveKey(infra.KeySSLMode))

		By("verifying the server against the CA of the cluster, without its key")
		ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-pg-postgresql-ca"},
			Data: map[string][]byte{"ca.crt": []byte("CA CERTIFICATE"), "ca.key": []byte("CA KEY")}}
		Expect(k8sClient.Create(ctx, ca)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, ca) })
		valkeyReady("inf-pg")
		s = run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		// The Suite then waits for the apps it created (ADR-0017).
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonAppsNotReady)
		markAppsAvailable(ctx)
		run(r, key)
		// Docs and Drive switch to the file scanner once it is Available, and roll
		// (ADR-0018).
		markAppsAvailable(ctx)
		s = run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable,
			metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		for _, name := range []string{"inf-pg-docs-database", "inf-pg-docs-collaboration-database", "inf-pg-drive-database"} {
			sec := secret(name)
			Expect(string(sec.Data["sslmode"])).To(Equal("verify-full"), name)
			Expect(string(sec.Data["ca.crt"])).To(Equal("CA CERTIFICATE"), name)
			for _, v := range sec.Data {
				Expect(string(v)).NotTo(Equal("CA KEY"), name)
			}
		}
		Expect(string(secret("inf-pg-docs-database").Data["password"])).To(Equal(password), "the password is generated once")
	})

	It("judges its PostgreSQL and its Valkey on what the API server holds after the apply, not on a cache one generation behind (S2, S3)", func() {
		key := setup("inf-lag", nil)
		r := suiteReconciler(allProviders)
		run(r, key)
		cluster := cnpg("Cluster", "inf-lag-postgresql")
		setStatus(cluster, map[string]any{
			"phase": "Cluster in healthy state",
			"conditions": []any{map[string]any{"type": "Ready", "status": "True", "reason": "ClusterIsReady", "message": "ok",
				"lastTransitionTime": "2026-12-09T00:00:00Z", "observedGeneration": cluster.GetGeneration()}},
			"managedRolesStatus": map[string]any{"byStatus": map[string]any{"reconciled": []any{"docs", "drive", "messages"}}},
		})
		for _, db := range []string{"docs", "docs-yhub", "drive", "messages"} {
			setStatus(cnpg("Database", "inf-lag-"+db), map[string]any{"applied": true})
		}
		ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-lag-postgresql-ca"},
			Data: map[string][]byte{"ca.crt": []byte("CA CERTIFICATE"), "ca.key": []byte("CA KEY")}}
		Expect(k8sClient.Create(ctx, ca)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, ca) })
		valkeyReady("inf-lag")
		s := run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)

		By("the cache holds them ready as they were, and the API server has a newer generation of each")
		stale := make([]client.Object, 0, 3)
		stale = append(stale, cnpg("Cluster", "inf-lag-postgresql"))
		edited := cnpg("Cluster", "inf-lag-postgresql")
		Expect(unstructured.SetNestedField(edited.Object, "edited", "spec", "description")).To(Succeed())
		Expect(k8sClient.Update(ctx, edited)).To(Succeed())
		for _, instance := range []string{infra.ValkeyCache, infra.ValkeyDurable} {
			sts := &appsv1.StatefulSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: infra.ValkeyName("inf-lag", instance)}, sts)).
				To(Succeed())
			stale = append(stale, sts.DeepCopy())
			if sts.Spec.Template.Annotations == nil {
				sts.Spec.Template.Annotations = map[string]string{}
			}
			sts.Spec.Template.Annotations["test.example.com/edited"] = "yes"
			Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		}
		r.Client = laggingCache{Client: k8sClient, stale: stale}
		r.APIReader = k8sClient
		s = run(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(ContainSubstring("postgresql: PostgreSQL cluster inf-lag-postgresql: CloudNativePG has not reported on its generation"))
		Expect(c.Message).To(ContainSubstring("valkey: inf-lag-valkey-"))
	})

	It("backs up its PostgreSQL through the Barman Cloud plugin, and stops when it is not there", func() {
		backup := &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://inf-bk-backups", EndpointURL: "https://s3.example.com",
			CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-bk-creds"}}
		key := setup("inf-bk", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true,
				Provider: "cnpg", Backup: backup}}
		})
		cluster := func() *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.CNPGCluster)
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-bk-postgresql"}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}
		store := func() *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.BarmanObjectStore)
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-bk-postgresql-backup"}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}

		By("reporting the plugin as missing instead of creating a cluster without backups")
		s := run(suiteReconciler(allProviders), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(ContainSubstring("backup: the Barman Cloud plugin of CloudNativePG is not installed"))
		Expect(cluster()).To(BeNil())

		By("waiting for the credentials Secret")
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		r := suiteReconciler(withPlugin)
		s = run(r, key)
		// The managed object storage of the fixture is not implemented, so the reason stays
		// ProviderMissing: the message is what this spec is about.
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(ContainSubstring("the backup credentials Secret inf-bk-creds of the namespace default has no key AWS_ACCESS_KEY_ID"))
		Expect(cluster()).To(BeNil())

		By("rendering the object store, with the bucket of the settings as it is, and the plugin on the cluster")
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-bk-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "backup-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		run(r, key)
		os := store()
		Expect(os).NotTo(BeNil())
		Expect(os.GetOwnerReferences()).To(HaveLen(1))
		dest, _, _ := unstructured.NestedString(os.Object, "spec", "configuration", "destinationPath")
		Expect(dest).To(Equal("s3://inf-bk-backups"), "a bucket of its own: no prefix")
		endpoint, _, _ := unstructured.NestedString(os.Object, "spec", "configuration", "endpointURL")
		Expect(endpoint).To(Equal("https://s3.example.com"))
		ref, _, _ := unstructured.NestedStringMap(os.Object, "spec", "configuration", "s3Credentials", "secretAccessKey")
		Expect(ref).To(Equal(map[string]string{"name": "inf-bk-creds", "key": "AWS_SECRET_ACCESS_KEY"}))
		retention, _, _ := unstructured.NestedString(os.Object, "spec", "retentionPolicy")
		Expect(retention).To(Equal("30d"))
		Expect(fmt.Sprint(os.Object)).NotTo(ContainSubstring("backup-secret"), "no secret value in the object store")
		plugins, _, _ := unstructured.NestedSlice(cluster().Object, "spec", "plugins")
		Expect(plugins).To(HaveLen(1))
		Expect(plugins[0]).To(HaveKeyWithValue("name", "barman-cloud.cloudnative-pg.io"))
		Expect(plugins[0]).To(HaveKeyWithValue("isWALArchiver", true))
		Expect(plugins[0].(map[string]any)["parameters"]).To(HaveKeyWithValue("barmanObjectName", "inf-bk-postgresql-backup"))

		By("removing the object store and the plugin when the backup settings go")
		current := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, current)).To(Succeed())
		current.Spec.Components[0].Backup = nil
		Expect(k8sClient.Update(ctx, current)).To(Succeed())
		run(r, key)
		Expect(store()).To(BeNil())
		_, found, _ := unstructured.NestedSlice(cluster().Object, "spec", "plugins")
		Expect(found).To(BeFalse())
	})

	It("backs up to a bucket of its own: a path or a key that does not open it is refused, an old prefix is kept, recorded and said", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		resetBucketChecks()
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-bkb-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "backup-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		withBackup := func(dest string) func(s *lasuitev1alpha1.Suite) {
			return func(s *lasuitev1alpha1.Suite) {
				s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true,
					Provider: "cnpg", Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: dest,
						CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-bkb-creds"}}}}
			}
		}
		cluster := func(name string) *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.CNPGCluster)
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name}, u); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return u
		}
		storeOf := func(name string) *unstructured.Unstructured {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.BarmanObjectStore)
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: name + "-postgresql-backup"}, u)).To(Succeed())
			return u
		}
		destination := func(u *unstructured.Unstructured) string {
			d, _, _ := unstructured.NestedString(u.Object, "spec", "configuration", "destinationPath")
			return d
		}

		By("refusing a destination with a path, and creating no cluster")
		key := setup("inf-bkb-path", withBackup("s3://shared-bkb/lab"))
		s := run(suiteReconciler(withPlugin), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(ContainSubstring(`destinationPath "s3://shared-bkb/lab" has a path`))
		Expect(cluster("inf-bkb-path-postgresql")).To(BeNil())

		By("accepting a bucket that the key opens, writing it in the status, and not asking the service on a quiet pass")
		asks := 0
		counting := suiteReconciler(withPlugin)
		counting.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asks++
			return infra.S3Bucket{Exists: true}, nil
		}
		first := setup("inf-bkb-one", withBackup("s3://shared-bkb/"))
		s = run(counting, first)
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupBucketShared)).To(BeNil())
		Expect(cluster("inf-bkb-one-postgresql")).NotTo(BeNil())
		Expect(s.Status.Backup).NotTo(BeNil())
		Expect(s.Status.Backup.DestinationPath).To(Equal("s3://shared-bkb"))
		Expect(s.Status.Backup.Prefixed).To(BeFalse())
		Expect(s.Status.Backup.SecretVersion).NotTo(BeEmpty())
		Expect(destination(storeOf("inf-bkb-one"))).To(Equal("s3://shared-bkb"), "nothing is added to the destination")
		Expect(asks).To(Equal(1))
		run(counting, first)
		run(counting, first)
		Expect(asks).To(Equal(1), "the bucket is asked for once: the destination, the endpoint and the key did not change")

		By("saying nothing about who else uses a bucket: the key is what keeps a team out of another's")
		second := setup("inf-bkb-two", withBackup("s3://shared-bkb"))
		s = run(counting, second)
		Expect(cluster("inf-bkb-two-postgresql")).NotTo(BeNil())
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady).Message).NotTo(ContainSubstring("used"))

		By("refusing, with the same words, a bucket that the key does not open")
		resetBucketChecks()
		closed := suiteReconciler(withPlugin)
		closed.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{}, errors.New("AccessDenied: the key is not for this bucket (eu-west-1)")
		}
		messages := map[string]string{}
		for name, dest := range map[string]string{"inf-bkb-nope": "s3://nobody-bkb", "inf-bkb-nope2": "s3://somebody-bkb"} {
			resetBucketChecks() // the same key asked about two buckets of one namespace is one target, and waits after a failure
			s = run(closed, setup(name, withBackup(dest)))
			// The reason is the one of the most serious problem of the Suite, which is a missing provider in this fixture: the
			// reason BackupBucketUnreachable is tested on its own (TestAnUnreachableBucketHasItsOwnReason).
			c = meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
			Expect(c).NotTo(BeNil())
			Expect(c.Message).To(ContainSubstring("the bucket cannot be reached with the key of credentialsSecretRef"))
			Expect(c.Message).NotTo(ContainSubstring("AccessDenied"), "the answer of S3 goes to the log only")
			Expect(c.Message).NotTo(ContainSubstring("eu-west-1"))
			Expect(cluster(name + "-postgresql")).To(BeNil())
			Expect(s.Status.Backup).To(BeNil())
			messages[name] = strings.NewReplacer("nobody-bkb", "B", "somebody-bkb", "B", "inf-bkb-nope2", "N", "inf-bkb-nope", "N").Replace(c.Message)
		}
		Expect(messages["inf-bkb-nope"]).To(Equal(messages["inf-bkb-nope2"]))

		By("keeping the prefix of a Suite that already backs up under one, recording it, and saying so")
		old := setup("inf-bkb-old", withBackup("s3://old-bkb/lab"))
		suite := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, old, suite)).To(Succeed())
		legacy := infra.BackupObjectStore(testNamespace, "inf-bkb-old-postgresql", infra.Labels("inf-bkb-old"),
			lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://old-bkb/lab", CredentialsSecretRef: corev1.LocalObjectReference{
				Name: "inf-bkb-creds"}}, testNamespace+"/inf-bkb-old")
		Expect(controllerutil.SetControllerReference(suite, legacy, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, legacy)).To(Succeed())
		asks = 0
		s = run(counting, old)
		Expect(cluster("inf-bkb-old-postgresql")).NotTo(BeNil(), "an existing Suite keeps running")
		warn := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupBucketShared)
		Expect(warn).NotTo(BeNil())
		Expect(warn.Status).To(Equal(metav1.ConditionTrue))
		Expect(warn.Reason).To(Equal(lasuitev1alpha1.ReasonBackupPrefix))
		Expect(s.Status.Backup).NotTo(BeNil())
		Expect(s.Status.Backup.Prefixed).To(BeTrue())
		Expect(s.Status.Backup.DestinationPath).To(Equal("s3://old-bkb/lab/" + testNamespace + "/inf-bkb-old"))
		Expect(destination(storeOf("inf-bkb-old"))).To(Equal("s3://old-bkb/lab/"+testNamespace+"/inf-bkb-old"), "the object store was not moved")
		Expect(asks).To(BeZero(), "a database that runs is not asked for its bucket")

		By("a bare bucket that v0.10 completed keeps its completed path")
		bare := setup("inf-bkb-bare", withBackup("s3://bare-bkb"))
		suite = &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, bare, suite)).To(Succeed())
		legacy = infra.BackupObjectStore(testNamespace, "inf-bkb-bare-postgresql", infra.Labels("inf-bkb-bare"),
			lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bare-bkb", CredentialsSecretRef: corev1.LocalObjectReference{
				Name: "inf-bkb-creds"}}, testNamespace+"/inf-bkb-bare")
		Expect(controllerutil.SetControllerReference(suite, legacy, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, legacy)).To(Succeed())
		run(counting, bare)
		Expect(destination(storeOf("inf-bkb-bare"))).To(Equal("s3://bare-bkb/"+testNamespace+"/inf-bkb-bare"), "S1: not moved to the bucket root")

		By("keeping the condition while the credentials are missing: the old store still archives under the prefix")
		Expect(k8sClient.Delete(ctx, creds)).To(Succeed())
		s = run(suiteReconciler(withPlugin), old)
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupBucketShared)).NotTo(BeNil())

		By("keeping it while the plugin is missing: the pass does not reach the PostgreSQL, and says nothing about the backups")
		s = run(suiteReconciler(allProviders), old)
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupBucketShared)).NotTo(BeNil())
	})

	It("takes back the fields of its Cluster that a team edits, and leaves the others where they are (a team can write Clusters)", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-ssa-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "backup-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key := setup("inf-ssa", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://ssa-bucket",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-ssa-creds"}}}}
		})
		r := suiteReconciler(withPlugin)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: true}, nil
		}
		run(r, key)
		clusterKey := client.ObjectKey{Namespace: testNamespace, Name: "inf-ssa-postgresql"}
		cluster := &unstructured.Unstructured{}
		cluster.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, clusterKey, cluster)).To(Succeed())
		plugins, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "plugins")
		Expect(plugins).To(HaveLen(1))
		store := plugins[0].(map[string]any)["parameters"].(map[string]any)["barmanObjectName"].(string)
		Expect(store).To(Equal("inf-ssa-postgresql-backup"))

		By("a team that edits the plugin of the Cluster, and adds a destination of its own, an external cluster and a recovery")
		before := cluster.DeepCopy()
		Expect(unstructured.SetNestedSlice(cluster.Object, []any{map[string]any{"name": infra.BarmanPlugin, "isWALArchiver": true,
			"parameters": map[string]any{"barmanObjectName": "a-store-of-the-team"}}}, "spec", "plugins")).To(Succeed())
		Expect(unstructured.SetNestedField(cluster.Object, map[string]any{"destinationPath": "s3://team-chosen"},
			"spec", "backup", "barmanObjectStore")).To(Succeed())
		Expect(unstructured.SetNestedSlice(cluster.Object, []any{map[string]any{"name": "elsewhere"}}, "spec", "externalClusters")).To(Succeed())
		Expect(unstructured.SetNestedField(cluster.Object, map[string]any{"source": "elsewhere"}, "spec", "bootstrap", "recovery")).To(Succeed())
		Expect(k8sClient.Patch(ctx, cluster, client.MergeFrom(before))).To(Succeed())

		run(r, key)
		Expect(k8sClient.Get(ctx, clusterKey, cluster)).To(Succeed())
		plugins, _, _ = unstructured.NestedSlice(cluster.Object, "spec", "plugins")
		Expect(plugins).To(HaveLen(1))
		Expect(plugins[0].(map[string]any)["parameters"].(map[string]any)["barmanObjectName"]).To(Equal("inf-ssa-postgresql-backup"),
			"the field that the operator owns is taken back")
		// Fields that the operator does not own stay: server-side apply does not remove what it never wrote. They name what the team
		// chose for a Cluster that it can write anyway, and none of them is read by the operator.
		dest, _, _ := unstructured.NestedString(cluster.Object, "spec", "backup", "barmanObjectStore", "destinationPath")
		Expect(dest).To(Equal("s3://team-chosen"))
		external, _, _ := unstructured.NestedSlice(cluster.Object, "spec", "externalClusters")
		Expect(external).To(HaveLen(1))
		recovery, _, _ := unstructured.NestedMap(cluster.Object, "spec", "bootstrap", "recovery")
		Expect(recovery).To(HaveKeyWithValue("source", "elsewhere"))
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(infra.BarmanObjectStore)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-ssa-postgresql-backup"}, obj)).To(Succeed())
		d, _, _ := unstructured.NestedString(obj.Object, "spec", "configuration", "destinationPath")
		Expect(d).To(Equal("s3://ssa-bucket"), "the object store of the operator is where its record says")
	})

	It("never stops a database that runs for its key or its settings, says it, and forgets the record when the database is external", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-bkr-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "backup-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		pg := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-bkr-pg"},
			StringData: map[string]string{"username": "app", "password": "s3cret-value"}}
		Expect(k8sClient.Create(ctx, pg)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, pg) })
		key := setup("inf-bkr", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://run-bkr",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-bkr-creds"}}}}
		})
		opens := true
		r := suiteReconciler(withPlugin)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: opens}, nil
		}
		r.PostgreSQLLogin = func(context.Context, infra.PostgreSQLTarget) error { return nil }
		condition := func(s *lasuitev1alpha1.Suite, t string) *metav1.Condition {
			return meta.FindStatusCondition(s.Status.Conditions, t)
		}
		destination := func() string {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.BarmanObjectStore)
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-bkr-postgresql-backup"}, u)).To(Succeed())
			d, _, _ := unstructured.NestedString(u.Object, "spec", "configuration", "destinationPath")
			return d
		}

		s := run(r, key)
		Expect(s.Status.Backup).NotTo(BeNil())
		opened := s.Status.Backup.SecretVersion
		Expect(opened).NotTo(BeEmpty())
		Expect(destination()).To(Equal("s3://run-bkr"))

		By("rotating the Secret to a key that does not open the bucket: nothing stops, the warning says it, the record stays")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		creds.Data["AWS_SECRET_ACCESS_KEY"] = []byte("rotated")
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		opens = false
		resetBucketChecks()
		s = run(r, key)
		ready := condition(s, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Message).NotTo(ContainSubstring("cannot be reached"), "an advisory check does not stop the database")
		Expect(ready.Reason).NotTo(Equal(lasuitev1alpha1.ReasonBackupBucketUnreachable))
		warn := condition(s, lasuitev1alpha1.ConditionBackupKeyUnverified)
		Expect(warn).NotTo(BeNil())
		Expect(warn.Status).To(Equal(metav1.ConditionTrue))
		Expect(warn.Reason).To(Equal(lasuitev1alpha1.ReasonBackupKeyUnverified))
		Expect(s.Status.Backup.SecretVersion).To(Equal(opened), "the version that was opened stays recorded, so that the key is asked again")
		Expect(destination()).To(Equal("s3://run-bkr"))

		By("a key that opens the bucket again clears the warning and records its version")
		opens = true
		resetBucketChecks()
		s = run(r, key)
		Expect(condition(s, lasuitev1alpha1.ConditionBackupKeyUnverified)).To(BeNil())
		Expect(s.Status.Backup.SecretVersion).NotTo(Equal(opened))

		By("an object store that was deleted is made again from the record, at its destination, even when the key does not open the bucket")
		store := &unstructured.Unstructured{}
		store.SetGroupVersionKind(infra.BarmanObjectStore)
		storeKey := client.ObjectKey{Namespace: testNamespace, Name: "inf-bkr-postgresql-backup"}
		Expect(k8sClient.Get(ctx, storeKey, store)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		creds.Data["AWS_SECRET_ACCESS_KEY"] = []byte("rotated-again")
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		opens = false
		resetBucketChecks()
		Expect(k8sClient.Delete(ctx, store)).To(Succeed())
		gone := &unstructured.Unstructured{}
		gone.SetGroupVersionKind(infra.BarmanObjectStore)
		Eventually(func() bool { return apierrors.IsNotFound(k8sClient.Get(ctx, storeKey, gone)) }).Should(BeTrue())
		s = run(r, key)
		Expect(condition(s, lasuitev1alpha1.ConditionBackupKeyUnverified)).NotTo(BeNil(), "the key was not proved")
		Expect(destination()).To(Equal("s3://run-bkr"), "the object store is back, at the destination of the record")
		opens = true
		resetBucketChecks()
		s = run(r, key)
		Expect(condition(s, lasuitev1alpha1.ConditionBackupKeyUnverified)).To(BeNil())

		By("settings moved to a bucket that does not open are refused, and an object store that was lost still comes back from the record")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0].Backup.DestinationPath = "s3://moved-bkt"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		opens = false
		resetBucketChecks()
		Expect(k8sClient.Get(ctx, storeKey, store)).To(Succeed())
		Expect(k8sClient.Delete(ctx, store)).To(Succeed())
		Eventually(func() bool { return apierrors.IsNotFound(k8sClient.Get(ctx, storeKey, gone)) }).Should(BeTrue())
		s = run(r, key)
		Expect(condition(s, lasuitev1alpha1.ConditionInfrastructureReady).Message).To(ContainSubstring("cannot be reached with the key"))
		Expect(destination()).To(Equal("s3://run-bkr"), "the refusal of the new settings does not leave the database without its object store")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0].Backup.DestinationPath = "s3://run-bkr"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		opens = true
		resetBucketChecks()
		run(r, key)

		By("a lost object store that cannot be made again is a Warning: the Suite goes on, and the warning of the key stays")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		credentials := s.Status.Backup.CredentialsSecretName
		Expect(credentials).NotTo(BeEmpty())
		s.Status.Backup.CredentialsSecretName = ""
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		creds.Data["AWS_SECRET_ACCESS_KEY"] = []byte("rotated-for-the-lost-store")
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		opens = false
		resetBucketChecks()
		Expect(k8sClient.Get(ctx, storeKey, store)).To(Succeed())
		Expect(k8sClient.Delete(ctx, store)).To(Succeed())
		Eventually(func() bool { return apierrors.IsNotFound(k8sClient.Get(ctx, storeKey, gone)) }).Should(BeTrue())
		s = run(r, key)
		lost := condition(s, lasuitev1alpha1.ConditionBackupStoreLost)
		Expect(lost).NotTo(BeNil())
		Expect(lost.Status).To(Equal(metav1.ConditionTrue))
		Expect(condition(s, lasuitev1alpha1.ConditionBackupKeyUnverified)).NotTo(BeNil())
		Expect(condition(s, lasuitev1alpha1.ConditionInfrastructureReady).Message).NotTo(ContainSubstring("cannot be made again"),
			"a lost store does not stop the Suite: its cluster and its databases are reconciled")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Status.Backup.CredentialsSecretName = credentials
		Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		opens = true
		resetBucketChecks()
		run(r, key)

		By("settings that cannot be read: the object store stays, and the warning says that the edit was not applied")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0].Backup.DestinationPath = "s3://Run_Bkr"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s = run(r, key)
		kept := condition(s, lasuitev1alpha1.ConditionBackupSettingsKept)
		Expect(kept).NotTo(BeNil())
		Expect(kept.Message).To(ContainSubstring("not applied"))
		Expect(destination()).To(Equal("s3://run-bkr"))
		Expect(s.Status.Backup.DestinationPath).To(Equal("s3://run-bkr"))
		Expect(condition(s, lasuitev1alpha1.ConditionInfrastructureReady).Message).NotTo(ContainSubstring("Run_Bkr"))

		By("the PostgreSQL becomes external: no record, no warning")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0] = lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, External: &lasuitev1alpha1.ExternalComponent{
			Endpoint: "pg.example.com:5433", CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-bkr-pg"},
			SSLMode: lasuitev1alpha1.PostgreSQLSSLMode("disable")}}
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s = run(r, key)
		Expect(s.Status.Backup).To(BeNil())
		Expect(condition(s, lasuitev1alpha1.ConditionBackupSettingsKept)).To(BeNil())
		Expect(condition(s, lasuitev1alpha1.ConditionBackupKeyUnverified)).To(BeNil())
	})

	It("asks a PostgreSQL again when only its password, its CA or its SSL mode changes, whatever the floor of a good answer (S4 of lsn-security)", func() {
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-fd-pg"},
			StringData: map[string]string{"username": "app", "password": "pw-1"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-fd-ca"}, StringData: map[string]string{"ca.crt": "CA-1"}}
		Expect(k8sClient.Create(ctx, ca)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, ca) })
		key := setup("inf-fd", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL,
				External: &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.example.com:5433", CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-fd-pg"},
					CASecretRef: &corev1.LocalObjectReference{Name: "inf-fd-ca"}}})
		})
		logins := 0
		r := suiteReconciler(allProviders)
		r.PostgreSQLLogin = func(context.Context, infra.PostgreSQLTarget) error { logins++; return nil }
		run(r, key)
		first := logins
		Expect(first).To(BeNumerically(">", 0))
		run(r, key)
		Expect(logins).To(Equal(first), "the same inputs: a good answer of a moment ago is served")

		changes := []struct {
			name string
			do   func()
		}{
			{"the password", func() {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
				creds.Data = map[string][]byte{"username": []byte("app"), "password": []byte("pw-2")}
				Expect(k8sClient.Update(ctx, creds)).To(Succeed())
			}},
			{"the CA", func() {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ca), ca)).To(Succeed())
				ca.Data = map[string][]byte{"ca.crt": []byte("CA-2")}
				Expect(k8sClient.Update(ctx, ca)).To(Succeed())
			}},
			{"the SSL mode", func() {
				editSuiteComponent := func(s *lasuitev1alpha1.Suite) {
					for i := range s.Spec.Components {
						if s.Spec.Components[i].Kind == lasuitev1alpha1.ComponentPostgreSQL && s.Spec.Components[i].External != nil {
							s.Spec.Components[i].External.SSLMode = lasuitev1alpha1.PostgreSQLSSLMode("verify-ca")
						}
					}
				}
				s := &lasuitev1alpha1.Suite{}
				Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
				editSuiteComponent(s)
				Expect(k8sClient.Update(ctx, s)).To(Succeed())
			}},
		}
		for _, change := range changes {
			before := logins
			change.do()
			run(r, key)
			Expect(logins).To(BeNumerically(">", before), "a changed "+change.name+" is another question: the service is asked, not served the good answer of the old one")
		}
	})

	It("checks an external PostgreSQL and copies its credentials into the connection Secrets", func() {
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-ext-pg"},
			StringData: map[string]string{"username": "app", "password": "s3cret-value"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		caSecret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-ext-pg-ca"},
			StringData: map[string]string{"ca.crt": "EXTERNAL CA"}}
		Expect(k8sClient.Create(ctx, caSecret)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, caSecret) })
		key := setup("inf-ext", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{
				Kind: lasuitev1alpha1.ComponentPostgreSQL,
				External: &lasuitev1alpha1.ExternalComponent{
					Endpoint:             "pg.example.com:5433",
					Settings:             map[string]string{"database.drive": "drive_prod"},
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-ext-pg"},
					CASecretRef:          &corev1.LocalObjectReference{Name: "inf-ext-pg-ca"},
				},
			})
		})

		var logins []string
		var loginErr error
		r := suiteReconciler(allProviders)
		r.PostgreSQLLogin = func(_ context.Context, t infra.PostgreSQLTarget) error {
			logins = append(logins, fmt.Sprintf("%s:%d/%s as %s/%s, %s with %s",
				t.Host, t.Port, t.Database, t.User, t.Password, t.TLS.Mode, t.TLS.CA))
			return loginErr
		}
		run(r, key)
		valkeyReady("inf-ext")
		forgetGood()
		logins = nil
		s := run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
		Expect(logins).To(Equal([]string{
			"pg.example.com:5433/docs as app/s3cret-value, verify-full with EXTERNAL CA",
			"pg.example.com:5433/docs_yhub as app/s3cret-value, verify-full with EXTERNAL CA",
			"pg.example.com:5433/drive_prod as app/s3cret-value, verify-full with EXTERNAL CA",
			"pg.example.com:5433/messages as app/s3cret-value, verify-full with EXTERNAL CA",
		}))
		drive := secret("inf-ext-drive-database")
		Expect(string(drive.Data["host"])).To(Equal("pg.example.com"))
		Expect(string(drive.Data["port"])).To(Equal("5433"))
		Expect(string(drive.Data["dbname"])).To(Equal("drive_prod"))
		Expect(string(drive.Data["username"])).To(Equal("app"))
		Expect(string(drive.Data["password"])).To(Equal("s3cret-value"))
		Expect(drive.Labels).NotTo(HaveKey(infra.LabelCNPGReload))
		Expect(string(drive.Data["sslmode"])).To(Equal("verify-full"))
		Expect(string(drive.Data["ca.crt"])).To(Equal("EXTERNAL CA"))

		By("reporting a failed login without the password")
		forgetGood()
		loginErr = errors.New("password authentication failed for user \"app\"")
		s = run(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(HavePrefix("postgresql: cannot connect to the external service (the detail is in the operator log); next check at "))
		for _, leaked := range []string{"s3cret", "pg.example.com", "5433", "password authentication", "docs", "app"} {
			Expect(c.Message).NotTo(ContainSubstring(leaked))
		}
		Expect(externalBackoffWait(bucketKey(testNamespace, "postgresql", "pg.example.com:5433/app/docs"))).To(BeNumerically(">", 0),
			"the wait is the one of this host, port, user and database")

		By("reporting missing credentials")
		Expect(k8sClient.Delete(ctx, creds)).To(Succeed())
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(Equal("postgresql: credentials Secret default/inf-ext-pg not found"))
	})

	It("never refuses or makes again the cluster of a Suite that v0.10 made: conditions, a cluster that it controls, no record, the key no longer opens the bucket", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-v10-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "backup-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://v10-bucket", CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-v10-creds"}}
		key := setup("inf-v10", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg", Backup: &backup}}
		})
		opens := true
		r := suiteReconciler(withPlugin)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: opens}, nil
		}
		s := run(r, key)
		live := cnpg("Cluster", "inf-v10-postgresql")
		storeKey := client.ObjectKey{Namespace: testNamespace, Name: "inf-v10-postgresql-backup"}
		destination := func() string {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(infra.BarmanObjectStore)
			Expect(k8sClient.Get(ctx, storeKey, u)).To(Succeed())
			d, _, _ := unstructured.NestedString(u.Object, "spec", "configuration", "destinationPath")
			return d
		}
		forgetTheRecord := func() {
			GinkgoHelper()
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			s.Status.Backup = nil
			Expect(k8sClient.Status().Update(ctx, s)).To(Succeed())
		}
		reasonOf := func(s *lasuitev1alpha1.Suite) string {
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
			Expect(c).NotTo(BeNil())
			return c.Message
		}
		noRefusal := func(s *lasuitev1alpha1.Suite) {
			GinkgoHelper()
			Expect(reasonOf(s)).NotTo(ContainSubstring("cannot be reached"), "a database that runs is not refused for a key")
			Expect(reasonOf(s)).NotTo(ContainSubstring("a path"))
			again := cnpg("Cluster", "inf-v10-postgresql")
			Expect(again.GetUID()).To(Equal(live.GetUID()), "the cluster was made again")
			Expect(metav1.IsControlledBy(again, s)).To(BeTrue())
		}

		By("what v0.10 left: the cluster and its store, the conditions, no record; the key no longer opens the bucket")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		Expect(s.Status.Conditions).NotTo(BeEmpty())
		forgetTheRecord()
		opens = false
		resetBucketChecks()
		for pass := 1; pass <= 2; pass++ {
			s = run(r, key)
			noRefusal(s)
			Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupKeyUnverified)).NotTo(BeNil(),
				"pass %d: a database that runs is kept, with the warning, where a new one would be refused", pass)
		}

		By("what v0.10 really wrote: the object store under the prefix of the namespace and the name, and a platform that delists its service")
		store := &unstructured.Unstructured{}
		store.SetGroupVersionKind(infra.BarmanObjectStore)
		Expect(k8sClient.Get(ctx, storeKey, store)).To(Succeed())
		Expect(k8sClient.Delete(ctx, store)).To(Succeed())
		legacy := infra.BackupObjectStore(testNamespace, "inf-v10-postgresql", infra.Labels("inf-v10"), backup, testNamespace+"/inf-v10")
		Expect(controllerutil.SetControllerReference(s, legacy, k8sClient.Scheme())).To(Succeed())
		Expect(k8sClient.Create(ctx, legacy)).To(Succeed())
		forgetTheRecord()
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "inf-v10"}, sp)).To(Succeed())
		sp.Spec.AllowedS3Endpoints = []string{"https://s3.example.com"} // AWS is not listed any more
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		resetBucketChecks()
		s = run(r, key)
		noRefusal(s)
		Expect(s.Status.Backup).NotTo(BeNil())
		Expect(s.Status.Backup.Prefixed).To(BeTrue(), "the prefix of v0.10 is kept")
		Expect(destination()).To(Equal("s3://v10-bucket/" + testNamespace + "/inf-v10"))
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupBucketShared)).NotTo(BeNil())
		warn := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionBackupKeyUnverified)
		Expect(warn).NotTo(BeNil(), "the platform that no longer lists the service says so, for a database under a prefix too")
		Expect(warn.Reason).To(Equal(lasuitev1alpha1.ReasonBackupEndpointNotAllowed))
	})

	It("gives a Suite that is made again its kept cluster back after deletionPolicy Retain, with its backups (the recovery of infrastructure.md)", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-rt-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "backup-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		edit := func(s *lasuitev1alpha1.Suite) {
			s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyRetain
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://rt-bucket",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-rt-creds"}}}}
		}
		key := setup("inf-rt", edit)
		r := suiteReconciler(withPlugin)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			return infra.S3Bucket{Exists: true}, nil
		}
		s := run(r, key)
		kept := cnpg("Cluster", "inf-rt-postgresql")
		Expect(metav1.IsControlledBy(kept, s)).To(BeTrue())

		By("deleting the Suite: the infrastructure is kept, and no longer owned")
		Expect(k8sClient.Delete(ctx, s)).To(Succeed())
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, key, &lasuitev1alpha1.Suite{}))).To(BeTrue())
		orphan := cnpg("Cluster", "inf-rt-postgresql")
		Expect(orphan.GetOwnerReferences()).To(BeEmpty())
		Expect(orphan.GetUID()).To(Equal(kept.GetUID()))

		By("making the Suite again: it takes its cluster back, and applies its backups again")
		again := newSuite("inf-rt")
		again.Spec.PlatformRef.Name = "inf-rt"
		again.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate, Realm: "acme",
			Clients: &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "acme-oidc"},
				Drive: &corev1.LocalObjectReference{Name: "acme-oidc"}, Messages: &corev1.LocalObjectReference{Name: "acme-oidc"}}}
		edit(again)
		Expect(k8sClient.Create(ctx, again)).To(Succeed())
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(again), again)
			if controllerutil.RemoveFinalizer(again, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, again)
			}
			_ = k8sClient.Delete(ctx, again)
		})
		s = run(r, key)
		back := cnpg("Cluster", "inf-rt-postgresql")
		Expect(back.GetUID()).To(Equal(kept.GetUID()), "the data of the kept cluster is the one that the Suite gets back")
		Expect(metav1.IsControlledBy(back, s)).To(BeTrue(), "the cluster is the Suite's again")
		Expect(meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady).Message).NotTo(ContainSubstring("take over"))
		Expect(s.Status.Backup).NotTo(BeNil())
		store := &unstructured.Unstructured{}
		store.SetGroupVersionKind(infra.BarmanObjectStore)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-rt-postgresql-backup"}, store)).To(Succeed())
		Expect(metav1.IsControlledBy(store, s)).To(BeTrue(), "the object store of the backups is the Suite's again")
	})

	It("puts the turns of a Suite's backups at their bucket under the backoff of its namespace, and says when it is asked again (MF2 of lsn-security)", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-bw-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA-BW", "AWS_SECRET_ACCESS_KEY": "guess"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key := setup("inf-bw", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bw-bucket", EndpointURL: "https://s3.example.com",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-bw-creds"}}}}
		})
		var asked atomic.Int32
		r := suiteReconciler(withPlugin)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asked.Add(1)
			return infra.S3Bucket{}, errors.New("AccessDenied")
		}
		run(r, key)
		first := asked.Load()
		Expect(first).To(BeNumerically(">", 0))
		wait := bucketKey(testNamespace, "s3", normalTarget(infra.EndpointLabel("https://s3.example.com")+"/AKIA-BW/bw-bucket"))
		Expect(externalBackoffWait(wait)).To(BeNumerically(">", 0), "a refusal of the bucket of the backups starts the wait of its target")
		run(r, key)
		Expect(asked.Load()).To(Equal(first), "the bucket is not asked again before its wait is over")
	})

	It("does not ask the bucket of the backups when the pass has less time than a check needs, and asks the Suite again after a delay that grows (MF2, E3 of lsn-security)", func() {
		withPlugin := platform.StaticProviders{"cnpg": true, "opensearch-operator": true, infra.ProviderBarmanCloud: true}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-bc-creds"},
			StringData: map[string]string{"AWS_ACCESS_KEY_ID": "AKIA-BC", "AWS_SECRET_ACCESS_KEY": "x"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key := setup("inf-bc", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bc-bucket", EndpointURL: "https://s3.example.com",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-bc-creds"}}}}
		})
		previous := probePassBudget
		probePassBudget = infra.CheckTimeout - time.Second // less than a check may take
		DeferCleanup(func() { probePassBudget = previous })
		var asked atomic.Int32
		r := suiteReconciler(withPlugin)
		r.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asked.Add(1)
			return infra.S3Bucket{Exists: true}, nil
		}
		again := func() time.Duration {
			res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			return res.RequeueAfter
		}
		first, second, third := again(), again(), again()
		Expect(asked.Load()).To(BeZero(), "a check that the deadline would cut is not started")
		Expect(first).To(BeNumerically(">=", retryWait))
		Expect(second).To(BeNumerically(">", first))
		Expect(third).To(BeNumerically(">", second), "a question that was not asked for lack of time is a cut, and the delay grows")
	})

	It("reads the defaults that the platform writes as the admin wrote them: no rule on the names of a team, no wait (a Suite does not name them)", func() {
		key := setup("inf-pd", func(s *lasuitev1alpha1.Suite) { s.Spec.Components = nil })
		ns := "lasuite-inf-pd"
		for name, data := range map[string]map[string]string{
			"pd-pg": {"username": "app", "password": "pd-secret"}, "pd-os": {"username": "messages", "password": "pd-os-secret"}} {
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, StringData: data}
			Expect(k8sClient.Create(ctx, sec)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, sec) })
		}
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "inf-pd"}, sp)).To(Succeed())
		sp.Spec.Components = []lasuitev1alpha1.Component{
			{Kind: lasuitev1alpha1.ComponentPostgreSQL, External: &lasuitev1alpha1.ExternalComponent{Endpoint: "pg.shared-db.svc:5432", SSLMode: "disable",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "pd-pg"}}},
			{Kind: lasuitev1alpha1.ComponentValkey, Managed: true, Provider: "builtin"},
			{Kind: lasuitev1alpha1.ComponentOpenSearch, External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://search.shared-db.svc:9200",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "pd-os"}}},
		}
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		var teamLogin, teamPing []bool
		r := suiteReconciler(allProviders)
		r.PostgreSQLLogin = func(c context.Context, _ infra.PostgreSQLTarget) error {
			_, team := infra.TeamNamespace(c)
			teamLogin = append(teamLogin, team)
			return errors.New("refused")
		}
		r.OpenSearchPing = func(c context.Context, _, _, _ string) error {
			_, team := infra.TeamNamespace(c)
			teamPing = append(teamPing, team)
			return errors.New("refused")
		}
		run(r, key)
		run(r, key)
		Expect(teamLogin).NotTo(BeEmpty())
		Expect(teamPing).NotTo(BeEmpty())
		Expect(teamLogin).NotTo(ContainElement(true), "the PostgreSQL of the platform is not checked as the name of a team")
		Expect(teamPing).NotTo(ContainElement(true), "the OpenSearch of the platform is not checked as the name of a team")
		Expect(len(teamLogin)).To(BeNumerically(">=", 2), "and a failure of it does not put it off: it is asked at each pass")
		Expect(len(teamPing)).To(BeNumerically(">=", 2))
	})

	It("reports a missing provider instead of creating the cluster", func() {
		key := setup("inf-nocnpg", nil)
		s := run(suiteReconciler(platform.StaticProviders{"opensearch-operator": true}), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(HavePrefix("postgresql: CloudNativePG is not installed; valkey: "))
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(infra.CNPGCluster)
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-nocnpg-postgresql"}, u)
		Expect(err).To(HaveOccurred())
	})

	It("runs a durable Valkey and a Valkey cache, and writes the cache Secrets", func() {
		key := setup("inf-vk", nil)
		s := run(suiteReconciler(allProviders), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(ContainSubstring("valkey: inf-vk-valkey-cache: 0 of 1 ready"))
		Expect(c.Message).To(ContainSubstring("valkey: inf-vk-valkey-durable: 0 of 1 ready"))

		durable := &appsv1.StatefulSet{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-vk-valkey-durable"}, durable)).To(Succeed())
		Expect(durable.OwnerReferences).To(HaveLen(1))
		Expect(durable.Spec.VolumeClaimTemplates).To(HaveLen(1))
		Expect(durable.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests.Storage().String()).To(Equal("1Gi"))
		Expect(durable.Spec.PersistentVolumeClaimRetentionPolicy.WhenDeleted).To(Equal(appsv1.RetainPersistentVolumeClaimRetentionPolicyType))
		Expect(durable.Spec.Template.Spec.Containers[0].Image).To(Equal(infra.ValkeyImage))
		Expect(*durable.Spec.Template.Spec.SecurityContext.RunAsUser).To(Equal(int64(999)))
		svc := &corev1.Service{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-vk-valkey-cache"}, svc)).To(Succeed())

		conf := secret("inf-vk-valkey-durable")
		password := string(conf.Data["password"])
		Expect(password).To(HaveLen(26))
		Expect(string(conf.Data["valkey.conf"])).To(ContainSubstring("requirepass " + password + "\n"))
		cachePW := string(secret("inf-vk-valkey-cache").Data["password"])
		Expect(cachePW).NotTo(Equal(password))

		for app, db := range map[string][2]string{"docs": {"1", "0"}, "drive": {"2", "2"}, "messages": {"3", "3"}} {
			Expect(string(secret("inf-vk-" + app + "-cache").Data["url"])).To(Equal(
				"redis://default:"+cachePW+"@inf-vk-valkey-cache.default.svc:6379/"+db[0]), app)
			// The Celery queues of every app are in the durable instance.
			Expect(string(secret("inf-vk-" + app + "-durable-cache").Data["url"])).To(Equal(
				"redis://default:"+password+"@inf-vk-valkey-durable.default.svc:6379/"+db[1]), app)
		}

		By("keeping the volume of an existing durable Valkey when its size changes")
		s = &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		big := resource.MustParse("9Gi")
		s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentValkey,
			Managed: true, Storage: &lasuitev1alpha1.DatabaseStorage{Size: &big}})
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		run(suiteReconciler(allProviders), key)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(durable), durable)).To(Succeed())
		Expect(durable.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests.Storage().String()).To(Equal("1Gi"))
		Expect(string(secret("inf-vk-valkey-durable").Data["password"])).To(Equal(password), "the password is generated once")
	})

	It("does not start a check that the pass has no time for, and asks the Suite again after a delay that grows (the tarpit)", func() {
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-slow-valkey"},
			StringData: map[string]string{"username": "app", "password": "vk-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key := setup("inf-slow", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{
				Kind: lasuitev1alpha1.ComponentValkey,
				External: &lasuitev1alpha1.ExternalComponent{
					Endpoint:             "cache.example.com",
					Settings:             map[string]string{"durableEndpoint": "durable.example.com:6380"},
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-slow-valkey"},
				},
			})
		})
		previous := probePassBudget
		probePassBudget = callRoomNeeded - time.Second // the pass has less time than a check needs
		DeferCleanup(func() { probePassBudget = previous })
		var pings atomic.Int32
		r := suiteReconciler(allProviders)
		r.ValkeyPing = func(context.Context, infra.ValkeyTarget) error {
			pings.Add(1)
			return nil
		}
		started := time.Now()
		s := run(r, key)
		Expect(time.Since(started)).To(BeNumerically("<", 3*time.Second))
		Expect(pings.Load()).To(BeZero(), "a check that the pass has no time for is not started: its end would be a cut, which is free")
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Message).To(ContainSubstring("valkey: the checks of this pass ran out of time"), "what is not started is not a failure of the service")
		Expect(c.Message).NotTo(ContainSubstring("cannot connect"))
		Expect(externalBackoffWait(bucketKey(testNamespace, "valkey", "cache.example.com:6379/app"))).To(BeZero(),
			"and it does not start the wait")

		By("a Suite whose checks are cut again and again is asked again after a delay that grows, and a pass with no cut gives it back")
		again := func() time.Duration {
			res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			return res.RequeueAfter
		}
		first, second, third := again(), again(), again()
		Expect(first).To(BeNumerically(">=", 5*time.Second))
		Expect(second).To(BeNumerically(">", first))
		Expect(third).To(BeNumerically(">", second))
		probePassBudget = previous // the pass has the time again
		again()
		Expect(pings.Load()).To(BeNumerically(">=", 1))
		Expect(cuts.next(testNamespace+"/inf-slow")).To(Equal(retryWait), "the delay was given back by a pass with no cut")
	})

	It("serves a good answer for a minute to the same inputs, asks again when the Secret changes, and leaves a running Suite as it is when its namespace has used its probing time (lsn-main)", func() {
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-fl-valkey"},
			StringData: map[string]string{"username": "app", "password": "fl-secret-1"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key := setup("inf-fl", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{
				Kind: lasuitev1alpha1.ComponentValkey,
				External: &lasuitev1alpha1.ExternalComponent{Endpoint: "cache.example.com",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-fl-valkey"}},
			})
		})
		var pings []string
		r := suiteReconciler(allProviders)
		r.ValkeyPing = func(_ context.Context, t infra.ValkeyTarget) error {
			pings = append(pings, t.Password)
			return nil
		}
		run(r, key)
		Expect(pings).To(Equal([]string{"fl-secret-1"}))
		cacheSecret := func() error {
			return k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-fl-drive-cache"}, &corev1.Secret{})
		}
		Expect(cacheSecret()).To(Succeed())

		By("the floor: the same inputs are not asked again")
		run(r, key)
		Expect(pings).To(HaveLen(1), "a good answer of a moment ago is served")

		By("a changed Secret is another question")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		creds.Data = map[string][]byte{"username": []byte("app"), "password": []byte("fl-secret-2")}
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		run(r, key)
		Expect(pings).To(Equal([]string{"fl-secret-1", "fl-secret-2"}), "a good answer never outlives the password that it was for")

		By("the namespace has used its probing time: nothing is asked, nothing is written or removed, and it says when it is asked again")
		forgetGood()
		externalBackoff.begin("burn", testNamespace)
		externalBackoff.finishFor("burn", testNamespace, callOK, 2*probeBudget)
		DeferCleanup(externalBackoff.forget)
		s := run(r, key)
		Expect(pings).To(HaveLen(2), "the service is not asked")
		Expect(cacheSecret()).To(Succeed(), "the connection Secret of a running Suite is kept")
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(c).NotTo(BeNil())
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Reason).To(Equal(lasuitev1alpha1.ReasonComponentNotReady))
		Expect(c.Message).NotTo(ContainSubstring("valkey"), "the Valkey that answered to these inputs keeps its answer: a Suite that runs is not shown as not ready for it")

		By("a Secret that changed has no answer to keep: it is pending, with the time of its next check, and is not asked")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		creds.Data = map[string][]byte{"username": []byte("app"), "password": []byte("fl-secret-3")}
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		s = run(r, key)
		Expect(pings).To(HaveLen(2), "the service is not asked")
		c = meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(c.Message).To(ContainSubstring("valkey: not asked again before this time; next check at"))
	})

	It("checks an external Valkey, with a durable endpoint of its own", func() {
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-xvk-valkey"},
			StringData: map[string]string{"username": "app", "password": "vk-secret"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key := setup("inf-xvk", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{
				Kind: lasuitev1alpha1.ComponentValkey,
				External: &lasuitev1alpha1.ExternalComponent{
					Endpoint:             "cache.example.com",
					Settings:             map[string]string{"durableEndpoint": "durable.example.com:6380"},
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "inf-xvk-valkey"},
				},
			})
		})
		var pings []string
		var pingErr error
		r := suiteReconciler(allProviders)
		r.ValkeyPing = func(_ context.Context, t infra.ValkeyTarget) error {
			pings = append(pings, fmt.Sprintf("%s:%d as %s/%s", t.Host, t.Port, t.Username, t.Password))
			return pingErr
		}
		s := run(r, key)
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
		Expect(c.Message).NotTo(ContainSubstring("valkey"))
		Expect(pings).To(Equal([]string{"cache.example.com:6379 as app/vk-secret", "durable.example.com:6380 as app/vk-secret"}))
		Expect(string(secret("inf-xvk-drive-cache").Data["url"])).To(Equal("redis://app:vk-secret@cache.example.com:6379/2"))
		Expect(string(secret("inf-xvk-docs-durable-cache").Data["url"])).To(Equal("redis://app:vk-secret@durable.example.com:6380/0"))
		Expect(string(secret("inf-xvk-messages-durable-cache").Data["url"])).To(Equal("redis://app:vk-secret@durable.example.com:6380/3"))
		sts := &appsv1.StatefulSet{}
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-xvk-valkey-cache"}, sts)
		Expect(err).To(HaveOccurred(), "no built-in Valkey for an external one")

		forgetGood()
		pingErr = errors.New("WRONGPASS invalid username-password pair")
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(HavePrefix("valkey: cannot connect to the external service (the detail is in the operator log); next check at "))
		for _, leaked := range []string{"vk-secret", "cache.example.com", "6379", "WRONGPASS"} {
			Expect(c.Message).NotTo(ContainSubstring(leaked))
		}
		Expect(externalBackoffWait(bucketKey(testNamespace, "valkey", "cache.example.com:6379/app"))).To(BeNumerically(">", 0),
			"the wait is the one of the target that failed")
		Expect(externalBackoffWait(bucketKey(testNamespace, "valkey", "durable.example.com:6380/app"))).To(BeZero(), "and not of the other")
	})

	It("checks the external buckets and the CORS rules of the browser uploads", func() {
		key := setup("inf-s3", func(s *lasuitev1alpha1.Suite) {
			s.Spec.Apps.Drive.Hostname = "files.acme.example.com"
		})
		var reads []string
		r := suiteReconciler(allProviders)
		r.S3Inspect = func(_ context.Context, t infra.S3Target, bucket string, cors bool) (infra.S3Bucket, error) {
			reads = append(reads, fmt.Sprintf("%s %s cors=%t", t.Endpoint, bucket, cors))
			switch bucket {
			case "acme-messages":
				return infra.S3Bucket{}, nil // does not exist
			case "acme-denied":
				return infra.S3Bucket{Exists: true, CORSError: errors.New("Access Denied.")}, nil
			case "acme-drive":
				return infra.S3Bucket{Exists: true, CORS: []infra.CORSRule{{
					AllowedOrigins: []string{"https://drive.acme.example.com"}, AllowedMethods: []string{"PUT"}}}}, nil
			}
			return infra.S3Bucket{Exists: true}, nil
		}
		s := run(r, key)
		Expect(reads).To(Equal([]string{
			"https://s3.example.com acme-docs cors=false",
			"https://s3.example.com acme-drive cors=true",
			"https://s3.example.com acme-messages cors=true",
		}))
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		// The expected origin is the hostname of the app, here its own.
		Expect(c.Message).To(ContainSubstring(`objectStorage: bucket acme-drive has no CORS rule allowing PUT from ` +
			`https://files.acme.example.com; expected rule: [{"AllowedOrigins":["https://files.acme.example.com"],` +
			`"AllowedMethods":["PUT"],"AllowedHeaders":["*"],"ExposeHeaders":["ETag"]}]`))
		Expect(c.Message).To(ContainSubstring("objectStorage: bucket acme-messages does not exist"))
		Expect(c.Message).NotTo(ContainSubstring("s3.example.com"), "the condition does not say which host was called")
		Expect(c.Message).NotTo(ContainSubstring("s3-secret-key"))

		docs := secret("inf-s3-docs-object-storage")
		Expect(docs.Data).To(Equal(map[string][]byte{
			"endpoint": []byte("https://s3.example.com"), "region": []byte("eu-west-3"), "bucket": []byte("acme-docs"),
			"AWS_ACCESS_KEY_ID": []byte("AKIA"), "AWS_SECRET_ACCESS_KEY": []byte("s3-secret-key"),
		}))
		Expect(string(secret("inf-s3-drive-object-storage").Data["bucket"])).To(Equal("acme-drive"),
			"a missing CORS rule does not keep the app from its bucket")
		missing := &corev1.Secret{}
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-s3-messages-object-storage"}, missing)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "no Secret for a missing bucket")

		By("reporting CORS rules that the credentials cannot read, and writing the Secret anyway")
		s = &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0].External.Settings["bucket.messages"] = "acme-denied"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(ContainSubstring("objectStorage: cannot read the CORS rules of bucket acme-denied " +
			"(the credentials need s3:GetBucketCORS)"))
		Expect(c.Message).NotTo(ContainSubstring("Access Denied"), "what the service said goes to the log only")
		Expect(string(secret("inf-s3-messages-object-storage").Data["bucket"])).To(Equal("acme-denied"))

		By("calling only the services that the platform lists: another endpoint gets no request and is refused")
		before := len(reads)
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0].External.Endpoint = "https://s3.other.example.com"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(ContainSubstring("objectStorage: the endpoint of the external object storage is not one that the platform allows"))
		Expect(reads).To(HaveLen(before), "the operator did not call a service that the platform does not list")
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		s.Spec.Components[0].External.Endpoint = "https://S3.example.com/"
		Expect(k8sClient.Update(ctx, s)).To(Succeed())
		resetBucketChecks()
		run(r, key)
		Expect(len(reads)).To(BeNumerically(">", before), "a listed service is called again, whatever the case and the slash")
		after := len(reads)
		run(r, key)
		Expect(reads).To(HaveLen(after), "and not again within the floor")

		By("telling a team only a fixed class of failure, never what the network said about a host, an address or a port (N8)")
		resetBucketChecks()
		probe := suiteReconciler(allProviders)
		calls := 0
		probe.S3Inspect = func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			calls++
			return infra.S3Bucket{}, errors.New("Head \"https://s3.example.com/acme-docs\": dial tcp 10.1.2.3:6379: connect: connection refused")
		}
		s = run(probe, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(ContainSubstring("objectStorage: cannot read bucket acme-docs: " + infra.S3FailureUnreachable))
		for _, leak := range []string{"10.1.2.3", "6379", "dial tcp", "connection refused", "s3.example.com"} {
			Expect(c.Message).NotTo(ContainSubstring(leak))
		}
		asked := calls
		Expect(asked).To(BeNumerically(">", 0))
		run(probe, key)
		Expect(calls).To(Equal(asked), "a service that failed is not asked again on every pass: there is a floor")
	})

	DescribeTable("keeps or leaves the infrastructure on deletion",
		func(name string, policy lasuitev1alpha1.DeletionPolicy, kept bool) {
			key := setup(name, func(s *lasuitev1alpha1.Suite) { s.Spec.DeletionPolicy = policy })
			r := suiteReconciler(allProviders)
			run(r, key)
			s := &lasuitev1alpha1.Suite{}
			Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
			Expect(k8sClient.Delete(ctx, s)).To(Succeed())
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())

			refs := cnpg("Cluster", name+"-postgresql").GetOwnerReferences()
			secretRefs := secret(name + "-docs-database").OwnerReferences
			if kept {
				Expect(refs).To(BeEmpty())
				Expect(secretRefs).To(BeEmpty())
			} else {
				Expect(refs).To(HaveLen(1))
				Expect(secretRefs).To(HaveLen(1))
			}
		},
		Entry("Retain", "inf-retain", lasuitev1alpha1.DeletionPolicyRetain, true),
		Entry("Delete", "inf-delete", lasuitev1alpha1.DeletionPolicyDelete, false),
	)
})
