/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// The samples of config/samples and the invalid cases of test/e2e/testdata are also used by
// the kind e2e test. Checking them here keeps them right without a cluster.
var _ = Describe("Samples and e2e test data", func() {
	ctx := context.Background()

	load := func(path string) *unstructured.Unstructured {
		GinkgoHelper()
		data, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		obj := &unstructured.Unstructured{}
		Expect(yaml.Unmarshal(data, &obj.Object)).To(Succeed())
		if obj.GetKind() != "SuitePlatform" {
			obj.SetNamespace(testNamespace)
		}
		obj.SetName("samples-" + obj.GetName())
		return obj
	}

	It("accepts every sample", func() {
		files, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "lasuite_*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(files).To(HaveLen(6))
		for _, f := range files {
			obj := load(f)
			Expect(k8sClient.Create(ctx, obj)).To(Succeed(), f)
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
		}
	})

	It("accepts the platforms and Suites of the e2e tests", func() {
		for _, dir := range []string{"docs", "providers", "identity"} {
			for _, f := range []string{"platform.yaml", "suite.yaml"} {
				path := filepath.Join("..", "..", "test", "e2e", "testdata", dir, f)
				obj := load(path)
				if obj.GetKind() == "Suite" {
					obj.SetNamespace(testNamespace)
				}
				Expect(k8sClient.Create(ctx, obj, client.DryRunAll)).To(Succeed(), path)
			}
		}
	})

	It("accepts every identity case of the user guide", func() {
		files, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "identity", "*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(files).To(HaveLen(5))
		for i, f := range files {
			data, err := os.ReadFile(f)
			Expect(err).NotTo(HaveOccurred())
			prefix := fmt.Sprintf("identity%d-", i+1)
			for _, doc := range strings.Split(string(data), "\n---\n") {
				obj := &unstructured.Unstructured{}
				Expect(yaml.Unmarshal([]byte(doc), &obj.Object)).To(Succeed(), f)
				obj.SetName(prefix + obj.GetName())
				if obj.GetKind() == "Suite" {
					obj.SetNamespace(testNamespace)
					platform, _, _ := unstructured.NestedString(obj.Object, "spec", "platformRef", "name")
					Expect(unstructured.SetNestedField(obj.Object, prefix+platform, "spec", "platformRef", "name")).To(Succeed())
				} else {
					ns, _, _ := unstructured.NestedString(obj.Object, "spec", "namespace")
					Expect(unstructured.SetNestedField(obj.Object, "samples-"+ns, "spec", "namespace")).To(Succeed())
				}
				Expect(k8sClient.Create(ctx, obj)).To(Succeed(), "%s: %s", f, obj.GetName())
				DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
			}
		}
	})

	It("shows each identity case in the user guide as it is in the samples", func() {
		guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "identity.md"))
		Expect(err).NotTo(HaveOccurred())
		files, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "identity", "*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		for _, f := range files {
			data, err := os.ReadFile(f)
			Expect(err).NotTo(HaveOccurred())
			lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
			for len(lines) > 0 && strings.HasPrefix(lines[0], "#") {
				lines = lines[1:]
			}
			Expect(string(guide)).To(ContainSubstring("```yaml\n"+strings.Join(lines, "\n")+"\n```"),
				"docs/user-guide/identity.md no longer matches %s", f)
		}
	})

	It("refuses every invalid case with its expected message", func() {
		files, err := filepath.Glob(filepath.Join("..", "..", "test", "e2e", "testdata", "invalid", "*.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(files).NotTo(BeEmpty())
		for _, f := range files {
			data, err := os.ReadFile(f)
			Expect(err).NotTo(HaveOccurred())
			first, _, _ := bufio.NewReader(bytes.NewReader(data)).ReadLine()
			want, ok := strings.CutPrefix(string(first), "# expect: ")
			Expect(ok).To(BeTrue(), "%s needs a '# expect: <message>' first line", f)
			err = k8sClient.Create(ctx, load(f))
			Expect(err).To(HaveOccurred(), f)
			Expect(err.Error()).To(ContainSubstring(want), f)
		}
	})
})
