/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

var _ = Describe("OpenSearch", func() {
	ctx := context.Background()

	// fetch serves a suite release whose Messages declares the given capabilities.
	fetch := func(capabilities ...string) ReleaseFetcher {
		return func(context.Context, release.Source, string) (*release.Resolved, error) {
			return &release.Resolved{Release: &release.SuiteRelease{Apps: map[string]release.App{
				release.AppMessages: {Capabilities: capabilities},
			}}}, nil
		}
	}
	platformReconciler := func(detected lasuitev1alpha1.PlatformType) *SuitePlatformReconciler {
		return &SuitePlatformReconciler{Client: k8sClient, Scheme: k8sClient.Scheme(),
			Detector: platform.Static(detected), Providers: allProviders}
	}
	// setup creates a platform with a connection-only Keycloak and a Suite with Messages.
	setup := func(name string, detected lasuitev1alpha1.PlatformType, edit func(*lasuitev1alpha1.Suite)) (client.ObjectKey, *SuitePlatformReconciler) {
		GinkgoHelper()
		createSecret := func(ns, n string, data map[string]string) {
			if err := k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: n},
				StringData: data}); err != nil {
				Expect(apierrors.IsAlreadyExists(err)).To(BeTrue(), "%v", err)
			}
		}
		createSecret(testNamespace, "acme-s3", map[string]string{"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "s3-secret-key"})
		createSecret(testNamespace, "acme-oidc", map[string]string{"clientId": "acme", "clientSecret": "acme-secret"})
		sp := newSuitePlatform(name)
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://auth.example.com", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		createPlatform(ctx, sp)
		DeferCleanup(func() {
			_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(sp), sp)
			if controllerutil.RemoveFinalizer(sp, lasuitev1alpha1.Finalizer) {
				_ = k8sClient.Update(ctx, sp)
			}
			_ = k8sClient.Delete(ctx, sp)
		})
		pr := platformReconciler(detected)
		_, err := pr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())

		s := newSuite(name)
		s.Spec.PlatformRef.Name = name
		ref := &corev1.LocalObjectReference{Name: "acme-oidc"}
		s.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate, Realm: "acme",
			Clients: &lasuitev1alpha1.SuiteClients{Docs: ref, Drive: ref, Messages: ref}}
		if edit != nil {
			edit(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		DeferCleanup(func() {
			if k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s) == nil {
				if controllerutil.RemoveFinalizer(s, lasuitev1alpha1.Finalizer) {
					_ = k8sClient.Update(ctx, s)
				}
				_ = k8sClient.Delete(ctx, s)
			}
		})
		return client.ObjectKeyFromObject(s), pr
	}
	run := func(r *SuiteReconciler, key client.ObjectKey) *lasuitev1alpha1.Suite {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		s := &lasuitev1alpha1.Suite{}
		Expect(k8sClient.Get(ctx, key, s)).To(Succeed())
		return s
	}
	infraMessage := func(s *lasuitev1alpha1.Suite) string {
		c := metaCondition(s.Status.Conditions, lasuitev1alpha1.ConditionSearchReady)
		Expect(c).NotTo(BeNil())
		return c.Message
	}
	get := func(gvk schema.GroupVersionKind, ns, name string) *unstructured.Unstructured {
		GinkgoHelper()
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(gvk)
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, u); err != nil {
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%v", err)
			return nil
		}
		return u
	}

	It("shares the cluster of the platform, with a user limited to the prefix of each Suite", func() {
		key, pr := setup("os-shared", lasuitev1alpha1.PlatformKubernetes, nil)
		ns, cluster := "lasuite-os-shared", "os-shared-opensearch"
		r := suiteReconciler(allProviders)

		By("refusing the shared cluster when the release does not declare the index prefix, for search only")
		r.Fetch = fetch()
		s := run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionSearchReady, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonComponentCheckFailed)
		Expect(infraMessage(s)).To(ContainSubstring("does not declare the capability opensearch-index-prefix"))
		Expect(metaCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady).Message).
			NotTo(ContainSubstring("opensearch"), "search does not gate the infrastructure")

		By("waiting for the cluster that the platform creates for its first Suite with Messages")
		r = suiteReconciler(allProviders)
		r.Fetch = fetch(release.CapabilityOpenSearchIndexPrefix)
		Expect(infraMessage(run(r, key))).To(ContainSubstring("waiting for the shared OpenSearch cluster os-shared-opensearch"))
		Expect(get(infra.OpenSearchCluster, ns, cluster)).To(BeNil(), "not before a reconcile of the platform")
		_, err := pr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "os-shared"}})
		Expect(err).NotTo(HaveOccurred())
		os := get(infra.OpenSearchCluster, ns, cluster)
		Expect(os).NotTo(BeNil())
		Expect(os.GetOwnerReferences()).To(HaveLen(1))
		Expect(os.GetOwnerReferences()[0].Name).To(Equal("os-shared"))
		version, _, _ := unstructured.NestedString(os.Object, "spec", "general", "version")
		Expect(version).To(Equal(infra.OpenSearchVersion))
		_, onOpenShift, _ := unstructured.NestedString(os.Object, "spec", "general", "serviceAccount")
		Expect(onOpenShift).To(BeFalse(), "no ServiceAccount on Kubernetes")
		pools, _, _ := unstructured.NestedSlice(os.Object, "spec", "nodePools")
		Expect(pools).To(HaveLen(1))
		Expect(pools[0].(map[string]any)["nodeSelector"]).To(HaveKey("node-role.kubernetes.io/lasuite-os-shared"),
			"the placement of the platform")
		// ADR-0019: the cluster pods let in their namespace, and on the HTTP port the
		// OpenSearch operator and the namespaces of the Messages Suites.
		np := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "os-shared-opensearch-ingress"}, np)).To(Succeed())
		Expect(metav1.IsControlledBy(np, os)).To(BeFalse())
		Expect(np.GetOwnerReferences()[0].Name).To(Equal("os-shared"))
		Expect(np.Spec.PodSelector.MatchLabels).To(Equal(map[string]string{"opensearch.org/opensearch-cluster": cluster}))
		Expect(np.Spec.Ingress[1].From[1].NamespaceSelector.MatchExpressions[0].Values).To(ContainElement(key.Namespace))
		adminRef, _, _ := unstructured.NestedString(os.Object, "spec", "security", "config", "adminCredentialsSecret", "name")
		admin := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: adminRef}, admin)).To(Succeed())
		Expect(string(admin.Data["username"])).To(Equal("admin"))
		Expect(admin.Data["password"]).NotTo(BeEmpty())

		By("giving the Suite its user, role and binding once the cluster runs, then its Secrets")
		sharedOpenSearchReady(ctx, "os-shared", r, key)
		s = run(r, key)
		expectCondition(s.Status.Conditions, lasuitev1alpha1.ConditionSearchReady, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonReconciled)
		role := get(infra.OpenSearchRole, ns, "default.os-shared")
		Expect(role).NotTo(BeNil())
		_, hasCluster, _ := unstructured.NestedFieldNoCopy(role.Object, "spec", "clusterPermissions")
		Expect(hasCluster).To(BeFalse(), "no cluster permission")
		perms, _, _ := unstructured.NestedSlice(role.Object, "spec", "indexPermissions")
		Expect(perms).To(Equal([]any{map[string]any{"indexPatterns": []any{"default_os-shared_*"},
			"allowedActions": []any{"crud", "create_index", "indices:admin/get", "indices:admin/delete"}}}))
		search := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "os-shared-messages-search"}, search)).To(Succeed())
		password := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: "default.os-shared.opensearch-user"}, password)).To(Succeed())
		Expect(string(search.Data["url"])).To(Equal("https://default.os-shared:" + string(password.Data["password"]) +
			"@os-shared-opensearch.lasuite-os-shared.svc:9200"))
		Expect(string(search.Data["indexPrefix"])).To(Equal("default_os-shared_"))
		Expect(string(search.Data["ca.crt"])).To(Equal("OPENSEARCH CA"))
		ca := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "os-shared-opensearch-ca"}, ca)).To(Succeed())
		Expect(ca.Data).To(Equal(map[string]string{"ca.crt": "OPENSEARCH CA"}), "never the CA key")

		By("reading its role back from the API server, not from a cache that still holds it as created (S4)")
		stale := get(infra.OpenSearchRole, ns, "default.os-shared")
		pending := stale.DeepCopy()
		pending.Object["status"] = map[string]any{}
		Expect(k8sClient.Status().Update(ctx, pending)).To(Succeed())
		r.Client = laggingCache{Client: k8sClient, stale: []client.Object{stale}}
		r.APIReader = k8sClient
		s = run(r, key)
		searchReady := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionSearchReady)
		Expect(searchReady).NotTo(BeNil())
		Expect(searchReady.Status).To(Equal(metav1.ConditionFalse))
		Expect(searchReady.Message).To(ContainSubstring("OpenSearch Role default.os-shared: pending"))
		r.Client, r.APIReader = k8sClient, nil
		created := get(infra.OpenSearchRole, ns, "default.os-shared")
		created.Object["status"] = map[string]any{"state": "CREATED"}
		Expect(k8sClient.Status().Update(ctx, created)).To(Succeed())

		By("deleting the access of the Suite with the Suite, and keeping the cluster")
		Expect(k8sClient.Delete(ctx, s)).To(Succeed())
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		for _, gvk := range []schema.GroupVersionKind{infra.OpenSearchUser, infra.OpenSearchRole, infra.OpenSearchUserRoleBinding} {
			Expect(get(gvk, ns, "default.os-shared")).To(BeNil(), gvk.Kind)
		}
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(password), password))).To(BeTrue())
		Expect(get(infra.OpenSearchCluster, ns, cluster)).NotTo(BeNil())
	})

	It("asks an external OpenSearch again when its password changes, whatever the floor of a good answer (S4 of lsn-security)", func() {
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "os-fd-creds"},
			StringData: map[string]string{"username": "messages", "password": "pw-1"}}
		Expect(k8sClient.Create(ctx, creds)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, creds) })
		key, _ := setup("os-fd", lasuitev1alpha1.PlatformKubernetes, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentOpenSearch,
				External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://search.example.com:9200",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "os-fd-creds"}}})
		})
		asked := 0
		r := suiteReconciler(allProviders)
		r.OpenSearchPing = func(context.Context, string, string, string) error { asked++; return nil }
		run(r, key)
		Expect(asked).To(Equal(1))
		run(r, key)
		Expect(asked).To(Equal(1), "the same inputs: a good answer of a moment ago is served")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(creds), creds)).To(Succeed())
		creds.Data = map[string][]byte{"username": []byte("messages"), "password": []byte("pw-2")}
		Expect(k8sClient.Update(ctx, creds)).To(Succeed())
		run(r, key)
		Expect(asked).To(Equal(2), "a changed password is another question")
	})

	It("runs a dedicated cluster in the Suite namespace on request, without the capability", func() {
		key, _ := setup("os-ded", lasuitev1alpha1.PlatformKubernetes, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentOpenSearch,
				Managed: true, Dedicated: true})
			s.Spec.Placement = &lasuitev1alpha1.Placement{NodeSelector: map[string]string{"pool": "acme"}}
		})
		r := suiteReconciler(allProviders)
		r.Fetch = fetch()
		s := run(r, key)
		Expect(infraMessage(s)).To(ContainSubstring("OpenSearch cluster default/os-ded-opensearch: starting"))
		os := get(infra.OpenSearchCluster, testNamespace, "os-ded-opensearch")
		Expect(os).NotTo(BeNil())
		Expect(os.GetOwnerReferences()[0].Name).To(Equal("os-ded"))
		pools, _, _ := unstructured.NestedSlice(os.Object, "spec", "nodePools")
		Expect(pools[0].(map[string]any)["nodeSelector"]).To(HaveKeyWithValue("pool", "acme"), "the placement of the Suite")
		Expect(get(infra.OpenSearchCluster, "lasuite-os-ded", "os-ded-opensearch")).To(BeNil(), "no shared cluster")
	})

	It("writes the search connection of an external OpenSearch", func() {
		key, _ := setup("os-ext", lasuitev1alpha1.PlatformKubernetes, func(s *lasuitev1alpha1.Suite) {
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentOpenSearch,
				External: &lasuitev1alpha1.ExternalComponent{Endpoint: "https://search.example.com:9200",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "os-ext-creds"}}})
		})
		r := suiteReconciler(allProviders)
		Expect(infraMessage(run(r, key))).To(ContainSubstring("waiting for the credentials Secret default/os-ext-creds"))
		Expect(k8sClient.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: testNamespace, Name: "os-ext-creds"},
			StringData: map[string]string{"username": "messages", "password": "p@ss"}})).To(Succeed())
		var teams []string
		r.OpenSearchPing = func(c context.Context, _, _, _ string) error {
			ns, _ := infra.TeamNamespace(c)
			teams = append(teams, ns)
			return errors.New("https://search.example.com:9200 refuses the user messages (HTTP 401)")
		}
		msg := infraMessage(run(r, key))
		Expect(msg).To(HavePrefix("opensearch: cannot connect to the external service (the detail is in the operator log); next check at "))
		for _, leaked := range []string{"p@ss", "search.example.com", "9200", "messages", "401"} {
			Expect(msg).NotTo(ContainSubstring(leaked))
		}
		Expect(teams).To(Equal([]string{testNamespace}), "the check runs under the names that the team of the Suite may use")
		var asked int
		r.OpenSearchPing = func(context.Context, string, string, string) error { asked++; return nil }
		By("not asking again right after a failure, whatever the team edits: the answer of the service cannot be guessed at")
		Expect(infraMessage(run(r, key))).To(HavePrefix("opensearch: cannot connect to the external service (the detail is in the operator log); next check at "))
		Expect(asked).To(BeZero())
		Expect(externalBackoffWait(bucketKey(testNamespace, "opensearch", "https://search.example.com:9200/messages"))).To(
			BeNumerically(">", 50*time.Second))
		By("asking again once the wait is over")
		externalBackoff.forget()
		run(r, key)
		Expect(asked).To(Equal(1))
		search := &corev1.Secret{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: testNamespace, Name: "os-ext-messages-search"}, search)).To(Succeed())
		Expect(string(search.Data["url"])).To(Equal("https://messages:p%40ss@search.example.com:9200"))
		Expect(string(search.Data["indexPrefix"])).To(Equal("default_os-ext_"))
		Expect(search.Data).NotTo(HaveKey("ca.crt"))
	})

	It("needs the ServiceAccount of OpenSearch on OpenShift, and creates nothing without it", func() {
		key, pr := setup("os-ocp", lasuitev1alpha1.PlatformOpenShift, nil)
		_, err := pr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "os-ocp"}})
		Expect(err).NotTo(HaveOccurred())
		sp := &lasuitev1alpha1.SuitePlatform{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "os-ocp"}, sp)).To(Succeed())
		c := expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(ContainSubstring("the ServiceAccount opensearch does not exist in the namespace lasuite-os-ocp"))
		Expect(get(infra.OpenSearchCluster, "lasuite-os-ocp", "os-ocp-opensearch")).To(BeNil())

		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-os-ocp",
			Name: "opensearch"}})).To(Succeed())
		_, err = pr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "os-ocp"}})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "os-ocp"}, sp)).To(Succeed())
		c = expectCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionProviderAvailable, metav1.ConditionFalse,
			lasuitev1alpha1.ReasonProviderMissing)
		Expect(c.Message).To(ContainSubstring("the ServiceAccount opensearch may not use the SCC lsn-opensearch"))
		Expect(get(infra.OpenSearchCluster, "lasuite-os-ocp", "os-ocp-opensearch")).To(BeNil())

		By("creating the cluster once the baseline grants the SCC to the ServiceAccount")
		Expect(k8sClient.Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-os-ocp", Name: "use-scc-lsn-opensearch"},
			Rules: []rbacv1.PolicyRule{{APIGroups: []string{"security.openshift.io"}, Resources: []string{"securitycontextconstraints"},
				ResourceNames: []string{"lsn-opensearch"}, Verbs: []string{"use"}}}})).To(Succeed())
		Expect(k8sClient.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-os-ocp", Name: "use-scc-lsn-opensearch"},
			RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "use-scc-lsn-opensearch"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "opensearch", Namespace: "lasuite-os-ocp"}}})).To(Succeed())
		_, err = pr.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKey{Name: "os-ocp"}})
		Expect(err).NotTo(HaveOccurred())
		os := get(infra.OpenSearchCluster, "lasuite-os-ocp", "os-ocp-opensearch")
		Expect(os).NotTo(BeNil())
		sa, _, _ := unstructured.NestedString(os.Object, "spec", "general", "serviceAccount")
		Expect(sa).To(Equal("opensearch"))
		uid, _, _ := unstructured.NestedInt64(os.Object, "spec", "general", "podSecurityContext", "runAsUser")
		Expect(uid).To(Equal(int64(1000)))
		_ = key
	})
})

// metaCondition finds a condition, or nil.
func metaCondition(conds []metav1.Condition, t string) *metav1.Condition {
	for i := range conds {
		if strings.EqualFold(conds[i].Type, t) {
			return &conds[i]
		}
	}
	return nil
}
