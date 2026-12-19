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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// The API of Grist (lsn-operator ADR-0031, WP-0014 T3) as the API server of the envtest answers it: the rules of the schema and of the
// CEL validations, all by server-side dry run, so that nothing is left in the cluster.
var _ = Describe("Grist API", func() {
	ctx := context.Background()
	digest := "@sha256:" + strings.Repeat("ab", 32)
	image := "registry.example.com/team/grist" + digest

	sample := func(file string) *unstructured.Unstructured {
		GinkgoHelper()
		data, err := os.ReadFile(filepath.Join("..", "..", "config", "samples", file))
		Expect(err).NotTo(HaveOccurred())
		obj := &unstructured.Unstructured{}
		Expect(yaml.Unmarshal(data, &obj.Object)).To(Succeed())
		if obj.GetKind() != "SuitePlatform" {
			obj.SetNamespace(testNamespace)
		}
		return obj
	}
	grist := func(settings map[string]any) *unstructured.Unstructured {
		GinkgoHelper()
		obj := sample("lasuite_v1alpha1_grist.yaml")
		obj.SetName("grist-api")
		spec := obj.Object["spec"].(map[string]any)
		delete(spec, "edition")
		delete(spec, "auth")
		delete(spec, "docWorkers")
		for k, v := range settings {
			spec[k] = v
		}
		return obj
	}
	suiteWith := func(grist map[string]any) *unstructured.Unstructured {
		GinkgoHelper()
		obj := sample("lasuite_v1alpha1_suite.yaml")
		obj.SetName("suite-grist-api")
		Expect(unstructured.SetNestedField(obj.Object, grist, "spec", "apps", "grist")).To(Succeed())
		return obj
	}
	dry := func(obj *unstructured.Unstructured) error { return k8sClient.Create(ctx, obj, client.DryRunAll) }
	refused := func(obj *unstructured.Unstructured, text string) {
		GinkgoHelper()
		err := dry(obj)
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring(text))
	}
	key := map[string]any{"name": "grist-activation"}

	It("accepts the community edition by default, with the defaults filled in", func() {
		obj := grist(map[string]any{})
		Expect(dry(obj)).To(Succeed())
		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
		edition, _, _ := unstructured.NestedString(obj.Object, "spec", "edition")
		Expect(edition).To(Equal("community"))
	})

	It("accepts the full edition with an image by digest and an activation key reference", func() {
		Expect(dry(grist(map[string]any{
			"edition": "full", "fullEditionImage": image, "auth": map[string]any{"mode": "oidc", "activationKeySecretRef": key},
		}))).To(Succeed())
	})

	It("refuses the full edition without its image or without its key", func() {
		refused(grist(map[string]any{"edition": "full", "auth": map[string]any{"activationKeySecretRef": key}}), "edition full needs fullEditionImage")
		refused(grist(map[string]any{"edition": "full", "fullEditionImage": image}), "edition full needs fullEditionImage")
	})

	It("refuses an image or a key with the community edition", func() {
		refused(grist(map[string]any{"fullEditionImage": image}), "are for edition full only")
		refused(grist(map[string]any{"auth": map[string]any{"activationKeySecretRef": key}}), "are for edition full only")
	})

	It("refuses an image by tag, and an unknown edition or login mode", func() {
		refused(grist(map[string]any{
			"edition": "full", "fullEditionImage": "registry.example.com/team/grist:latest", "auth": map[string]any{"activationKeySecretRef": key},
		}), "fullEditionImage")
		refused(grist(map[string]any{"edition": "enterprise"}), "Unsupported value")
		refused(grist(map[string]any{"auth": map[string]any{"mode": "forwardAuth"}}), "Unsupported value")
	})

	It("refuses a number of doc workers that is not between 1 and 20", func() {
		refused(grist(map[string]any{"docWorkers": map[string]any{"replicas": int64(0)}}), "replicas")
		refused(grist(map[string]any{"docWorkers": map[string]any{"replicas": int64(21)}}), "replicas")
		Expect(dry(grist(map[string]any{"docWorkers": map[string]any{"replicas": int64(20)}}))).To(Succeed())
	})

	It("takes the untrusted host and the workers domain as host names with a domain", func() {
		Expect(dry(grist(map[string]any{"untrustedHostname": "grist-content.example.net", "workersDomain": "example.org"}))).To(Succeed())
		for _, bad := range []string{"localhost", "https://content.example.net", "content.example.net/path", "Content.Example.net", "content.example.net:8443"} {
			refused(grist(map[string]any{"untrustedHostname": bad}), "untrustedHostname")
			refused(grist(map[string]any{"workersDomain": bad}), "workersDomain")
		}
	})

	It("takes one address as the first administrator and refuses a list or a name", func() {
		Expect(dry(grist(map[string]any{"adminEmail": "first.admin+grist@example.org"}))).To(Succeed())
		for _, bad := range []string{"admin", "a@b", "a@example.org, b@example.org", "a@example.org;b@example.org", "Name <a@example.org>", " a@example.org", "a b@example.org", "@example.org",
			"First.Admin@example.org", "no-admin@grist.invalid", "support@getgrist.com"} {
			refused(grist(map[string]any{"adminEmail": bad}), "adminEmail")
		}
		Expect(dry(suiteWith(map[string]any{"enabled": true, "adminEmail": "first.admin@example.org"}))).To(Succeed())
		refused(suiteWith(map[string]any{"enabled": true, "adminEmail": "a@example.org,b@example.org"}), "adminEmail")
	})

	It("holds the same rules in Suite.spec.apps.grist", func() {
		Expect(dry(suiteWith(map[string]any{"enabled": true, "docWorkers": map[string]any{"replicas": int64(2)}}))).To(Succeed())
		Expect(dry(suiteWith(map[string]any{
			"enabled": true, "edition": "full", "fullEditionImage": image, "auth": map[string]any{"activationKeySecretRef": key},
		}))).To(Succeed())
		refused(suiteWith(map[string]any{"enabled": true, "edition": "full"}), "edition full needs fullEditionImage")
		refused(suiteWith(map[string]any{"enabled": true, "fullEditionImage": image}), "are for edition full only")
		refused(suiteWith(map[string]any{"enabled": true, "auth": map[string]any{"mode": "forwardAuth"}}), "Unsupported value")
	})

	It("takes the list of full edition images on the SuitePlatform, by digest or registry path, and refuses a tag", func() {
		platform := sample("lasuite_v1alpha1_suiteplatform.yaml")
		platform.SetName("platform-grist-images")
		Expect(unstructured.SetNestedStringSlice(platform.Object, []string{image, "registry.example.com/team/"}, "spec", "allowedGristFullEditionImages")).To(Succeed())
		Expect(dry(platform)).To(Succeed())
		Expect(unstructured.SetNestedStringSlice(platform.Object, []string{"registry.example.com/team/grist:latest"}, "spec", "allowedGristFullEditionImages")).To(Succeed())
		refused(platform, "allowedGristFullEditionImages")
	})
})
