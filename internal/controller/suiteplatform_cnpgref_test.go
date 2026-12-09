/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"time"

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
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("Keycloak database in an existing CloudNativePG cluster", func() {
	ctx := context.Background()

	// setup creates the namespace and the cluster of the customer, with one role of its own
	// when roles is true, and a platform that references it.
	setup := func(name string, mode lasuitev1alpha1.RoleManagement, roles bool) (*SuitePlatformReconciler, client.ObjectKey) {
		GinkgoHelper()
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name + "-db"}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		cluster := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"instances": int64(1)}}}
		if roles {
			cluster.Object["spec"].(map[string]any)["managed"] = map[string]any{"roles": []any{
				map[string]any{"name": "app", "ensure": "present", "login": true}}}
		}
		cluster.SetGroupVersionKind(infra.CNPGCluster)
		cluster.SetNamespace(ns.Name)
		cluster.SetName("shared")
		Expect(k8sClient.Create(ctx, cluster)).To(Succeed())

		sp := newSuitePlatform(name)
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: false,
			CNPGClusterRef: &lasuitev1alpha1.CNPGClusterReference{Name: "shared", Namespace: ns.Name, RoleManagement: mode}}
		Expect(k8sClient.Create(ctx, sp)).To(Succeed())
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders,
			Identity: keycloakChecker{}}
		return r, client.ObjectKey{Name: name}
	}
	reconcileOnce := func(r *SuitePlatformReconciler, key client.ObjectKey) (*lasuitev1alpha1.SuitePlatform, time.Duration) {
		GinkgoHelper()
		res, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
		return sp, res.RequeueAfter
	}
	getCluster := func(ns string) *unstructured.Unstructured {
		GinkgoHelper()
		c := &unstructured.Unstructured{}
		c.SetGroupVersionKind(infra.CNPGCluster)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "shared"}, c)).To(Succeed())
		return c
	}
	roleNames := func(c *unstructured.Unstructured) []string {
		roles, _, _ := unstructured.NestedSlice(c.Object, "spec", "managed", "roles")
		out := make([]string, 0, len(roles))
		for _, r := range roles {
			out = append(out, r.(map[string]any)["name"].(string))
		}
		return out
	}

	It("adds its role and database to the cluster, and runs Keycloak on them", func() {
		r, key := setup("ref-op", lasuitev1alpha1.RoleManagementOperator, true)
		ns := "ref-op-db"
		sp, requeue := reconcileOnce(r, key)
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(ContainSubstring("the role ref_op_keycloak is being added"))
		Expect(requeue).To(BeNumerically(">", 0))
		Expect(roleNames(getCluster(ns))).To(Equal([]string{"app", "ref_op_keycloak"}), "the other roles are kept")

		role := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ref-op-keycloak-db-role"}, role)).To(Succeed())
		Expect(role.Labels).To(HaveKeyWithValue(infra.LabelCNPGReload, "true"))
		creds := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "lasuite-ref-op", Name: "ref-op-keycloak-db-credentials"}, creds)).To(Succeed())
		Expect(creds.Data["password"]).To(Equal(role.Data["password"]))
		Expect(string(creds.Data["username"])).To(Equal("ref_op_keycloak"))

		By("waiting for CloudNativePG")
		sp, _ = reconcileOnce(r, key)
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(ContainSubstring("PostgreSQL cluster shared"))
		db := &unstructured.Unstructured{}
		db.SetGroupVersionKind(infra.CNPGDatabase)
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ref-op-keycloak"}, db)).To(Succeed())
		owner, _, _ := unstructured.NestedString(db.Object, "spec", "owner")
		reclaim, _, _ := unstructured.NestedString(db.Object, "spec", "databaseReclaimPolicy")
		Expect(owner).To(Equal("ref_op_keycloak"))
		Expect(reclaim).To(Equal("retain"))

		cluster := getCluster(ns)
		Expect(unstructured.SetNestedField(cluster.Object, map[string]any{
			"conditions":         []any{map[string]any{"type": "Ready", "status": "True"}},
			"managedRolesStatus": map[string]any{"byStatus": map[string]any{"reconciled": []any{"app", "ref_op_keycloak"}}},
		}, "status")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, cluster)).To(Succeed())
		Expect(unstructured.SetNestedField(db.Object, map[string]any{"applied": true}, "status")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, db)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "shared-ca"},
			Data: map[string][]byte{"ca.crt": []byte("cert"), "ca.key": []byte("key")}})).To(Succeed())

		By("running Keycloak on the cluster, verify-full with its CA only")
		sp, _ = reconcileOnce(r, key)
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentNotReady)
		kc := &unstructured.Unstructured{}
		kc.SetAPIVersion("k8s.keycloak.org/v2alpha1")
		kc.SetKind("Keycloak")
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "lasuite-ref-op", Name: "ref-op-keycloak"}, kc)).To(Succeed())
		url, _, _ := unstructured.NestedString(kc.Object, "spec", "db", "url")
		Expect(url).To(Equal("jdbc:postgresql://shared-rw.ref-op-db.svc:5432/ref_op_keycloak?sslmode=verify-full" +
			"&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory"))
		user, _, _ := unstructured.NestedString(kc.Object, "spec", "db", "usernameSecret", "name")
		Expect(user).To(Equal("ref-op-keycloak-db-credentials"))
		trust := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "lasuite-ref-op", Name: "ref-op-keycloak-db-trust"}, trust)).To(Succeed())
		Expect(trust.Data).To(Equal(map[string][]byte{"ca.crt": []byte("cert")}))

		By("running Keycloak, with the operator's client")
		fake := keycloak.NewFake()
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return fake, nil }
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-ref-op", Name: "ref-op-keycloak-initial-admin"},
			Data:       map[string][]byte{"username": []byte("admin"), "password": []byte("initial")},
		})).To(Succeed())
		Expect(unstructured.SetNestedSlice(kc.Object, []any{map[string]any{"type": "Ready", "status": "True"}},
			"status", "conditions")).To(Succeed())
		Expect(k8sClient.Status().Update(ctx, kc)).To(Succeed())
		removeRole := func() {
			GinkgoHelper()
			cluster := getCluster(ns)
			Expect(unstructured.SetNestedSlice(cluster.Object, []any{map[string]any{"name": "app", "ensure": "present"}},
				"spec", "managed", "roles")).To(Succeed())
			Expect(k8sClient.Update(ctx, cluster)).To(Succeed())
		}

		By("looking again every few minutes once Keycloak works, since nothing watches the cluster")
		sp, requeue = reconcileOnce(r, key)
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		Expect(requeue).To(Equal(keycloakRecheck))
		r.roleReadds.Store(sp.UID, time.Now().Add(-roleConflictWindow)) // the role was added long ago
		removeRole()
		reconcileOnce(r, key) // the recheck, without any event
		Expect(roleNames(getCluster(ns))).To(Equal([]string{"app", "ref_op_keycloak"}), "put back at the recheck")

		By("reporting another tool that keeps removing the role, without fighting it")
		removeRole()
		sp, requeue = reconcileOnce(r, key)
		Expect(requeue).To(Equal(keycloakRecheck))
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonDatabaseRoleConflict)
		Expect(c.Message).To(ContainSubstring("another tool keeps removing the role ref_op_keycloak"))
		Expect(roleNames(getCluster(ns))).To(Equal([]string{"app"}), "not put back again within the window")
		expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled)
	})

	It("lets the customer declare the role, and never patches the cluster", func() {
		r, key := setup("ref-cu", lasuitev1alpha1.RoleManagementCustomer, false)
		before := getCluster("ref-cu-db").GetResourceVersion()
		sp, _ := reconcileOnce(r, key)
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonDatabaseRoleMissing)
		Expect(c.Message).To(ContainSubstring(`"name":"ref_cu_keycloak"`))
		Expect(c.Message).To(ContainSubstring(`"passwordSecret":{"name":"ref-cu-keycloak-db-role"}`))
		Expect(getCluster("ref-cu-db").GetResourceVersion()).To(Equal(before))
		role := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: "ref-cu-db", Name: "ref-cu-keycloak-db-role"}, role)).To(Succeed())
	})

	It("adds the roles list to a cluster that has none", func() {
		r, key := setup("ref-new", lasuitev1alpha1.RoleManagementOperator, false)
		reconcileOnce(r, key)
		Expect(roleNames(getCluster("ref-new-db"))).To(Equal([]string{"ref_new_keycloak"}))
	})
})
