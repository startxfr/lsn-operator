/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

var _ = Describe("Keycloak database on an external PostgreSQL", func() {
	ctx := context.Background()

	It("tests a connection before Keycloak uses it, and restarts Keycloak on new credentials", func() {
		sp := newSuitePlatform("ext-pg")
		sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: false,
			External: &lasuitev1alpha1.ExternalPostgreSQL{Host: "pg.example.com", Database: "keycloak",
				CredentialsSecretRef: corev1.LocalObjectReference{Name: "kc-db"},
				SSLMode:              "verify-full", CASecretRef: &corev1.LocalObjectReference{Name: "kc-db-ca"}}}
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		var targets []infra.PostgreSQLTarget
		var loginErr error
		r := &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes), Providers: allProviders,
			Identity: keycloakChecker{},
			PostgreSQLLogin: func(_ context.Context, t infra.PostgreSQLTarget) error {
				targets = append(targets, t)
				return loginErr
			}}
		key := client.ObjectKey{Name: "ext-pg"}
		ns := "lasuite-ext-pg"
		identityReady := func(reason string) *metav1.Condition {
			GinkgoHelper()
			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
			return expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady, metav1.ConditionFalse, reason)
		}
		keycloak := func() *unstructured.Unstructured {
			kc := &unstructured.Unstructured{}
			kc.SetAPIVersion("k8s.keycloak.org/v2beta1")
			kc.SetKind("Keycloak")
			if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ext-pg-keycloak"}, kc); err != nil {
				Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
				return nil
			}
			return kc
		}

		c := identityReady(lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(Equal("waiting for the CA of the Keycloak database (Secret lasuite-ext-pg/kc-db-ca)"))
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "kc-db-ca"},
			Data: map[string][]byte{"ca.crt": []byte("customer CA"), "ca.key": []byte("not for Keycloak")}})).To(Succeed())
		c = identityReady(lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(ContainSubstring("waiting for the Keycloak database credentials (Secret lasuite-ext-pg/kc-db"))
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "kc-db"},
			Data: map[string][]byte{"username": []byte("keycloak"), "password": []byte("first")}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())

		By("refusing a connection that fails the operator's own test")
		loginErr = errors.New("password authentication failed")
		c = identityReady(lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(c.Message).To(ContainSubstring("the Keycloak database: cannot connect to the external service (the detail is in the operator log)"))
		for _, leaked := range []string{"pg.example.com", "5432", "password authentication", "first"} {
			Expect(c.Message).NotTo(ContainSubstring(leaked))
		}
		Expect(keycloak()).To(BeNil())
		Expect(targets).To(HaveLen(1))
		Expect(targets[0]).To(Equal(infra.PostgreSQLTarget{Host: "pg.example.com", Port: 5432, Database: "keycloak",
			User: "keycloak", Password: "first", TLS: infra.DatabaseTLS{Mode: "verify-full", CA: []byte("customer CA")}}))

		By("creating Keycloak once the connection works, with the CA only")
		loginErr = nil
		identityReady(lasuitev1alpha1.ReasonComponentNotReady)
		kc := keycloak()
		Expect(kc).NotTo(BeNil())
		url, _, _ := unstructured.NestedString(kc.Object, "spec", "db", "url")
		Expect(url).To(Equal("jdbc:postgresql://pg.example.com:5432/keycloak?sslmode=verify-full" +
			"&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory"))
		user, _, _ := unstructured.NestedString(kc.Object, "spec", "db", "usernameSecret", "name")
		Expect(user).To(Equal("kc-db"))
		trust := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ext-pg-keycloak-db-trust"}, trust)).To(Succeed())
		Expect(trust.Data).To(Equal(map[string][]byte{"ca.crt": []byte("customer CA")}))
		hash := kc.GetAnnotations()["lasuite.startx.fr/database-hash"]
		hashKey := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "ext-pg-keycloak-hash-key"}, hashKey)).To(Succeed())
		Expect(hashKey.Data["key"]).To(HaveLen(32))
		Expect(hashKey.OwnerReferences).To(HaveLen(1))

		By("not testing again while nothing changes: the keyed hash is stable")
		identityReady(lasuitev1alpha1.ReasonComponentNotReady)
		Expect(targets).To(HaveLen(2))
		Expect(keycloak().GetAnnotations()["lasuite.startx.fr/database-hash"]).To(Equal(hash))

		By("keeping Keycloak as it is when new credentials fail, and restarting it when they work")
		creds.Data["password"] = []byte("second")
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		loginErr = errors.New("password authentication failed")
		identityReady(lasuitev1alpha1.ReasonDatabaseUnavailable)
		Expect(keycloak().GetAnnotations()["lasuite.startx.fr/database-hash"]).To(Equal(hash))
		loginErr = nil
		identityReady(lasuitev1alpha1.ReasonComponentNotReady)
		kc = keycloak()
		newHash := kc.GetAnnotations()["lasuite.startx.fr/database-hash"]
		Expect(newHash).NotTo(Equal(hash))
		env, _, _ := unstructured.NestedSlice(kc.Object, "spec", "env")
		Expect(env).To(ContainElement(map[string]any{"name": "LSN_DATABASE_HASH", "value": newHash}),
			"a changed environment makes the Keycloak operator restart the pods")

		By("connecting without verifying the server with sslMode require")
		Expect(k8sClient.Get(ctx, key, sp)).To(Succeed())
		sp.Spec.Identity.Keycloak.Database.External.SSLMode = "require"
		sp.Spec.Identity.Keycloak.Database.External.CASecretRef = nil
		Expect(k8sClient.Update(ctx, sp)).To(Succeed())
		identityReady(lasuitev1alpha1.ReasonComponentNotReady)
		kc = keycloak()
		url, _, _ = unstructured.NestedString(kc.Object, "spec", "db", "url")
		Expect(url).To(Equal("jdbc:postgresql://pg.example.com:5432/keycloak?sslmode=require"))
		_, found, _ := unstructured.NestedFieldNoCopy(kc.Object, "spec", "truststores")
		Expect(found).To(BeFalse())
		Expect(targets[len(targets)-1].TLS).To(Equal(infra.DatabaseTLS{Mode: "require"}))

		By("taking over a Keycloak resource that v0.5.0 applied as v2alpha1")
		spec, _, _ := unstructured.NestedMap(keycloak().Object, "spec")
		old := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
		old.SetAPIVersion("k8s.keycloak.org/v2alpha1")
		old.SetKind("Keycloak")
		old.SetNamespace(ns)
		old.SetName("ext-pg-keycloak")
		Expect(unstructured.SetNestedStringSlice(old.Object, []string{"preview"}, "spec", "features", "enabled")).To(Succeed())
		Expect(k8sClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(old), client.FieldOwner(apply.FieldOwner),
			client.ForceOwnership)).To(Succeed())
		_, found, _ = unstructured.NestedFieldNoCopy(keycloak().Object, "spec", "features")
		Expect(found).To(BeTrue())
		identityReady(lasuitev1alpha1.ReasonComponentNotReady)
		kc = keycloak()
		Expect(kc.GetAPIVersion()).To(Equal(identity.KeycloakAPIVersion))
		_, found, _ = unstructured.NestedFieldNoCopy(kc.Object, "spec", "features")
		Expect(found).To(BeFalse(), "a field that the operator no longer applies is removed, across the versions")
		url, _, _ = unstructured.NestedString(kc.Object, "spec", "db", "url")
		Expect(url).To(Equal("jdbc:postgresql://pg.example.com:5432/keycloak?sslmode=require"))
	})
})
