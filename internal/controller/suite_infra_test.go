/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("Suite infrastructure", func() {
	ctx := context.Background()

	// setup creates an Available platform and a Suite on it, changed by edit.
	setup := func(name string, edit func(*lasuitev1alpha1.Suite)) client.ObjectKey {
		GinkgoHelper()
		sp := newSuitePlatform(name)
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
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

	It("creates a CloudNativePG cluster, a role and a database per app, and their Secrets", func() {
		key := setup("inf-pg", nil)
		r := suiteReconciler(allProviders)
		s := run(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady)
		Expect(c.Message).To(Equal("postgresql: PostgreSQL cluster inf-pg-postgresql: starting"))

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
		Expect(c.Message).To(Equal("postgresql: waiting for the CA of the cluster (Secret inf-pg-postgresql-ca)"))
		Expect(docs.Data).NotTo(HaveKey(infra.KeySSLMode))

		By("verifying the server against the CA of the cluster, without its key")
		ca := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "inf-pg-postgresql-ca"},
			Data: map[string][]byte{"ca.crt": []byte("CA CERTIFICATE"), "ca.key": []byte("CA KEY")}}
		Expect(k8sClient.Create(ctx, ca)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, ca) })
		s = run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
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
		loginErr = errors.New("password authentication failed for user \"app\"")
		s = run(r, key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(Equal(`postgresql: cannot log in to database docs on pg.example.com:5433 as app ` +
			`(sslmode verify-full): password authentication failed for user "app"`))
		Expect(c.Message).NotTo(ContainSubstring("s3cret"))

		By("reporting missing credentials")
		Expect(k8sClient.Delete(ctx, creds)).To(Succeed())
		s = run(r, key)
		c = expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(c.Message).To(Equal("postgresql: credentials Secret default/inf-ext-pg not found"))
	})

	It("reports a missing provider instead of creating the cluster", func() {
		key := setup("inf-nocnpg", nil)
		s := run(suiteReconciler(platform.StaticProviders{"opensearch-operator": true}), key)
		c := expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady,
			metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(Equal("postgresql: CloudNativePG is not installed"))
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(infra.CNPGCluster)
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "inf-nocnpg-postgresql"}, u)
		Expect(err).To(HaveOccurred())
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
