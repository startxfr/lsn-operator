/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// These tests run the CRD schemas and CEL rules of api/v1alpha1 in a real API server
// (envtest), so they check what users get, not only the Go types.
var _ = Describe("v1alpha1 validation", func() {
	ctx := context.Background()

	expectInvalid := func(err error, substr string) {
		GinkgoHelper()
		Expect(err).To(HaveOccurred())
		Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected Invalid, got %v", err)
		Expect(err.Error()).To(ContainSubstring(substr))
	}

	cleanup := func(obj client.Object) {
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
		})
	}

	Context("SuitePlatform", func() {
		It("accepts the documented example and applies defaults", func() {
			p := newSuitePlatform("val-ok")
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
			Expect(p.Spec.Platform).To(Equal(lasuitev1alpha1.PlatformAuto))
			Expect(p.Spec.Releases.Repository).To(Equal("oci://quay.io/startx_lsn/releases/suite"))
		})

		It("bounds the retention of the backups as the record of the status does, so that no valid spec freezes the status (B6 of lsn-security)", func() {
			p := newSuitePlatform("val-ret")
			p.Spec.Components = []lasuitev1alpha1.Component{{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true, Provider: "cnpg",
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://val-ret", RetentionPolicy: "1234567890123456d",
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "s3"}}}}
			expectInvalid(k8sClient.Create(ctx, p), "retentionPolicy")
			p.Spec.Components[0].Backup.RetentionPolicy = "123456789012345d"
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
			p.Status.KeycloakBackup = &lasuitev1alpha1.BackupRecord{DestinationPath: "s3://val-ret", RetentionPolicy: "123456789012345d"}
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed(), "the longest retention that the spec allows is one that the status can record")
		})

		It("refuses a change of namespace", func() {
			p := newSuitePlatform("val-ns")
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
			p.Spec.Namespace = "elsewhere"
			expectInvalid(k8sClient.Update(ctx, p), "namespace is immutable")
		})

		It("requires external settings for an unmanaged Keycloak", func() {
			p := newSuitePlatform("val-kc")
			p.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false}
			expectInvalid(k8sClient.Create(ctx, p), "external is required when managed is false")
		})

		It("refuses a component listed twice", func() {
			p := newSuitePlatform("val-dup")
			p.Spec.Components = append(p.Spec.Components, p.Spec.Components[0])
			expectInvalid(k8sClient.Create(ctx, p), "Duplicate value")
		})

		It("moves the transport of the Keycloak forward only, and never removes it (M1, S5)", func() {
			p := newSuitePlatform("val-transport")
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
			set := func(transport string) error {
				p.Status.IdentityTransport = transport
				return k8sClient.Status().Update(ctx, p)
			}
			Expect(set("https")).To(Succeed(), "the first value is set from nothing")
			expectInvalid(set("http"), "the transport never goes back from https")
			expectInvalid(set(""), "identityTransport is never removed once it is set")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(p), p)).To(Succeed())
			Expect(set("httpsOnly")).To(Succeed(), "https goes to httpsOnly")
			expectInvalid(set("https"), "the HTTP port of Keycloak is closed")
			expectInvalid(set("http"), "the HTTP port of Keycloak is closed")
			expectInvalid(set(""), "identityTransport is never removed once it is set")
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(p), p)).To(Succeed())
			Expect(p.Status.IdentityTransport).To(Equal("httpsOnly"))
			Expect(set("httpsOnly")).To(Succeed(), "the same value again is no change")
			p.Status.IdentityTransport = "opaque"
			expectInvalid(k8sClient.Status().Update(ctx, p), "Unsupported value")
		})

		It("does not let the whole status go, which would take the transport with it (S3)", func() {
			p := newSuitePlatform("val-transport-null")
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
			p.Status.IdentityTransport = "httpsOnly"
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
			for name, patch := range map[string]string{
				"a merge patch that sets the status to null":    `{"status":null}`,
				"a merge patch that sets the transport to null": `{"status":{"identityTransport":null}}`,
				"a merge patch that replaces the whole status":  `{"status":{"observedGeneration":1,"identityTransport":null}}`,
			} {
				err := k8sClient.Status().Patch(ctx, p, client.RawPatch(types.MergePatchType, []byte(patch)))
				expectInvalid(err, "is never removed once it is set")
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(p), p)).To(Succeed(), name)
				Expect(p.Status.IdentityTransport).To(Equal("httpsOnly"), name)
			}
			By("a status with no transport yet is still free to be written and changed")
			q := newSuitePlatform("val-transport-null-free")
			Expect(k8sClient.Create(ctx, q)).To(Succeed())
			cleanup(q)
			Expect(k8sClient.Status().Patch(ctx, q, client.RawPatch(types.MergePatchType, []byte(`{"status":null}`)))).To(Succeed())
		})

		It("sets httpsOnly at once from nothing, which is the case of a Keycloak that was found closed", func() {
			p := newSuitePlatform("val-transport-closed")
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
			p.Status.IdentityTransport = "httpsOnly"
			Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
		})

		It("refuses a trusted proxy that is not a CIDR of 8 bits or more (IPv4) or 32 bits or more (IPv6), and an IPv4 range written as IPv6 is refused (N2, S-5)", func() {
			for _, bad := range []string{"0.0.0.0/0", "10.0.0.0/7", "::/0", "fc00::/7", "10.0.0.1", "not a cidr", "10.0.0.0/33",
				"2000::/8", "fd00::/8", "2001:db8::/31", "::ffff:0:0/96", "::ffff:10.0.0.0/100", "::ffff:10.0.0.0/104"} {
				p := newSuitePlatform("val-proxy-bad")
				p.Spec.Identity.Keycloak.TrustedProxies = []string{"192.168.10.0/24", bad}
				err := k8sClient.Create(ctx, p)
				expectInvalid(err, "trustedProxies")
			}
			p := newSuitePlatform("val-proxy-ok")
			p.Spec.Identity.Keycloak.TrustedProxies = []string{"10.0.0.0/8", "192.168.10.0/24", "2001:db8::/32", "fd00::/32"}
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
		})

		It("refuses a hostname of Keycloak that is not a DNS name (S-4)", func() {
			for _, bad := range []string{"a.b/c", "x.example.com/p?", "https://sso.example.com", "sso.example.com:8443", "a@b.example.com",
				"sso.example.com#x", "-sso.example.com", "Sso.Example.com", "sso..example.com", "sso example.com"} {
				p := newSuitePlatform("val-host-bad")
				p.Spec.Identity.Keycloak.Hostname = bad
				expectInvalid(k8sClient.Create(ctx, p), "hostname")
			}
			p := newSuitePlatform("val-host-ok")
			p.Spec.Identity.Keycloak.Hostname = "sso-1.apps.example.com"
			Expect(k8sClient.Create(ctx, p)).To(Succeed())
			cleanup(p)
		})

		It("refuses an unknown platform", func() {
			p := newSuitePlatform("val-pf")
			p.Spec.Platform = "nomad"
			expectInvalid(k8sClient.Create(ctx, p), "Unsupported value")
		})
	})

	Context("Suite", func() {
		It("refuses a backup destination or endpoint that is longer than the API allows, so that a name of a megabyte is never read", func() {
			s := newSuite("val-bk-long")
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentPostgreSQL, Managed: true,
				Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://" + strings.Repeat("a", 1020),
					CredentialsSecretRef: corev1.LocalObjectReference{Name: "bk"}}})
			expectInvalid(k8sClient.Create(ctx, s), "destinationPath")
			s.Spec.Components[1].Backup.DestinationPath = "s3://bucket"
			s.Spec.Components[1].Backup.EndpointURL = "https://" + strings.Repeat("a", 2048)
			expectInvalid(k8sClient.Create(ctx, s), "endpointURL")
			s.Spec.Components[1].Backup.EndpointURL = "https://s3.example.com"
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			cleanup(s)
		})

		It("accepts the documented example and defaults deletionPolicy to Retain", func() {
			s := newSuite("val-ok")
			s.Spec.DeletionPolicy = ""
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			cleanup(s)
			Expect(s.Spec.DeletionPolicy).To(Equal(lasuitev1alpha1.DeletionPolicyRetain))
		})

		It("refuses a change of platformRef", func() {
			s := newSuite("val-pref")
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			cleanup(s)
			s.Spec.PlatformRef.Name = "dev"
			expectInvalid(k8sClient.Update(ctx, s), "platformRef is immutable")
		})

		It("refuses a change of realm once set, but allows setting it", func() {
			s := newSuite("val-realm")
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			cleanup(s)
			s.Spec.Identity.Realm = "default-val-realm"
			Expect(k8sClient.Update(ctx, s)).To(Succeed())
			s.Spec.Identity.Realm = "other"
			expectInvalid(k8sClient.Update(ctx, s), "realm is immutable once set")
		})

		It("requires ProConnect in public-sector mode", func() {
			s := newSuite("val-pc")
			s.Spec.Identity.ProConnect = nil
			expectInvalid(k8sClient.Create(ctx, s), "public-sector mode needs proconnect")
		})

		It("keeps the client IDs of the apps, and needs a realm managed by the operator for extraClients", func() {
			extra := func(id string) lasuitev1alpha1.ExtraClient {
				return lasuitev1alpha1.ExtraClient{ClientID: id, RootURL: "https://app.example.com",
					RedirectURIs: []string{"https://app.example.com/callback"}}
			}
			s := newSuite("val-xc")
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra("docs")}
			expectInvalid(k8sClient.Create(ctx, s), "kept for the apps of the Suite")
			s = newSuite("val-xc")
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra("grist")}
			expectInvalid(k8sClient.Create(ctx, s), "kept for the apps of the Suite")
			s = newSuite("val-xc")
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra("serviceaccount-app")}
			expectInvalid(k8sClient.Create(ctx, s), "kept for the apps of the Suite")
			s = newSuite("val-xc")
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra("app")}
			s.Spec.Identity.ProConnect = nil
			s.Spec.Identity.Realm = "acme"
			s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{Docs: &corev1.LocalObjectReference{Name: "docs"}}
			expectInvalid(k8sClient.Create(ctx, s), "extraClients needs a platform Keycloak whose realms the operator manages")
			s = newSuite("val-xc")
			bad := extra("app")
			bad.RootURL = "http://app.example.com"
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{bad}
			expectInvalid(k8sClient.Create(ctx, s), "rootUrl")
			s = newSuite("val-xc")
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra("app"), extra("app")}
			expectInvalid(k8sClient.Create(ctx, s), "Duplicate value")
			s = newSuite("val-xc")
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra("app")}
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			cleanup(s)
		})

		It("allows instances for opensearch, not for valkey", func() {
			three := int32(3)
			s := newSuite("val-os")
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentOpenSearch,
				Managed: true, Instances: &three})
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
			cleanup(s)
			s = newSuite("val-os-vk")
			s.Spec.Components = append(s.Spec.Components, lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentValkey,
				Managed: true, Instances: &three})
			expectInvalid(k8sClient.Create(ctx, s), "instances is only allowed for postgresql and opensearch")
		})

		It("requires external settings for an unmanaged component", func() {
			s := newSuite("val-ext")
			s.Spec.Components[0].External = nil
			expectInvalid(k8sClient.Create(ctx, s), "external is required when managed is false")
		})

		It("refuses external settings on a managed component", func() {
			s := newSuite("val-mext")
			s.Spec.Components[0].Managed = true
			expectInvalid(k8sClient.Create(ctx, s), "external is only allowed when managed is false")
		})

		It("refuses a version that is not a calendar version", func() {
			s := newSuite("val-ver")
			s.Spec.Version = "v1.2.3"
			expectInvalid(k8sClient.Create(ctx, s), "spec.version")
		})

		// ADR-0012: full placement on the Suite, AppPlacement below it.
		It("keeps affinity on the Suite and has no affinity field for an app", func() {
			affinity := map[string]any{"nodeAffinity": map[string]any{
				"requiredDuringSchedulingIgnoredDuringExecution": map[string]any{
					"nodeSelectorTerms": []any{map[string]any{"matchExpressions": []any{
						map[string]any{"key": "zone", "operator": "In", "values": []any{"a"}},
					}}},
				},
			}}
			toUnstructured := func(s *lasuitev1alpha1.Suite) *unstructured.Unstructured {
				GinkgoHelper()
				m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(s)
				Expect(err).NotTo(HaveOccurred())
				u := &unstructured.Unstructured{Object: m}
				u.SetGroupVersionKind(lasuitev1alpha1.GroupVersion.WithKind("Suite"))
				return u
			}
			strict := client.FieldValidation(metav1.FieldValidationStrict)

			bad := toUnstructured(newSuite("val-appaff"))
			Expect(unstructured.SetNestedMap(bad.Object, affinity,
				"spec", "apps", "docs", "placement", "affinity")).To(Succeed())
			err := k8sClient.Create(ctx, bad, strict)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring(`unknown field "spec.apps.docs.placement.affinity"`))

			good := toUnstructured(newSuite("val-suiteaff"))
			Expect(unstructured.SetNestedMap(good.Object, affinity, "spec", "placement", "affinity")).To(Succeed())
			Expect(k8sClient.Create(ctx, good, strict)).To(Succeed())
			cleanup(good)
			_, found, err := unstructured.NestedMap(good.Object, "spec", "placement", "affinity", "nodeAffinity")
			Expect(err).NotTo(HaveOccurred())
			Expect(found).To(BeTrue())
		})
	})

	Context("app resources", func() {
		It("accept a Docs resource with hand-written connection Secrets", func() {
			d := &lasuitev1alpha1.Docs{
				ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: testNamespace},
				Spec: lasuitev1alpha1.DocsSpec{AppSpec: lasuitev1alpha1.AppSpec{
					Version: testVersion,
					Connections: lasuitev1alpha1.AppConnections{
						Database: &corev1.LocalObjectReference{Name: "docs-db"},
						OIDC:     &corev1.LocalObjectReference{Name: "docs-oidc"},
					},
				}},
			}
			Expect(k8sClient.Create(ctx, d)).To(Succeed())
			cleanup(d)
		})

		It("refuse a chart override that is not an OCI or HTTP repository", func() {
			m := &lasuitev1alpha1.Messages{
				ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: testNamespace},
				Spec: lasuitev1alpha1.MessagesSpec{AppSpec: lasuitev1alpha1.AppSpec{
					Version: testVersion,
					AppSettings: lasuitev1alpha1.AppSettings{
						Chart: &lasuitev1alpha1.ChartSource{Repository: "file:///tmp/chart", Version: "1.0.0"},
					},
				}},
			}
			expectInvalid(k8sClient.Create(ctx, m), "spec.chart.repository")
		})
	})
})
