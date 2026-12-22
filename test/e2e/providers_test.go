//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// providersNamespace holds the Suite and the test S3 of the provider removal test.
const providersNamespace = "lsn-e2e-providers"

// CloudNativePG is uninstalled with its CRDs while a Suite uses it, then installed again
// (WP-0003 done criteria). The Suite must report it missing at once, while the API server
// still serves the API of the terminating CRDs, and recover once it is back. The test
// installs CloudNativePG itself: Ginkgo shuffles the top-level containers, and the Docs
// test uninstalls it when it ends.
// cnpgFinalizedKinds are the kinds of CloudNativePG whose objects carry a finalizer of its
// operator in the e2e tests.
var cnpgFinalizedKinds = []string{"clusters.postgresql.cnpg.io", "databases.postgresql.cnpg.io"}

var _ = Describe("A Suite when CloudNativePG is removed and installed again", Ordered, func() {
	const interval = 2 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "providers"))
	s3, _ := filepath.Abs(filepath.Join("testdata", "s3.yaml"))
	ns := func(args ...string) []string { return append(args, "-n", providersNamespace) }
	suite := ns("suite", "providers")
	var cnpg string

	install := func() {
		GinkgoHelper()
		_, err := kubectl("apply", "--server-side", "-f", cnpg)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("rollout", "status", "deployment/cnpg-controller-manager", "-n", "cnpg-system", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
	}

	BeforeAll(func() {
		tenantNamespace(providersNamespace, "e2e-providers")
		platformNamespace("lsn-e2e-providers-platform")
		cnpg = cnpgManifest()
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			out, _ := kubectl(ns("get", "suite", "providers", "-o", "yaml")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Suite:\n%s\n", out)
		}
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "suite", "providers", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-providers", "--ignore-not-found", "--timeout=2m")
		_, _ = kubectl("delete", "namespace", providersNamespace, "lsn-e2e-providers-platform",
			"--ignore-not-found", "--timeout=5m")
		// As the Docs test: the other tests expect CloudNativePG absent.
		if cnpg != "" {
			_, _ = kubectl("delete", "-f", cnpg, "--ignore-not-found", "--timeout=5m")
			_ = os.RemoveAll(filepath.Dir(cnpg))
		}
	})

	It("has a Suite with a managed PostgreSQL ready", func() {
		install()
		_, err := kubectl(ns("apply", "-f", s3)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("create", "secret", "generic", "e2e-s3",
			"--from-literal=AWS_ACCESS_KEY_ID=docs", "--from-literal=AWS_SECRET_ACCESS_KEY=docs-e2e-password")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("create", "secret", "generic", "e2e-oidc",
			"--from-literal=clientId=docs", "--from-literal=clientSecret=docs-e2e-client-secret")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("rollout", "status", "deployment/s3", "--timeout=10m")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("wait", "--for=condition=complete", "job/s3-bucket", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())

		_, err = kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "suite.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("InfrastructureReady", suite...)).WithTimeout(15 * time.Minute).WithPolling(5 * time.Second).
			Should(Equal("True/Reconciled"))
	})

	It("reports CloudNativePG missing within 15 seconds of its uninstall", func() {
		// --wait=false: the deletion of the CRDs starts at once, and the test measures from
		// here, while the API server cleans up their objects.
		_, err := kubectl("delete", "-f", cnpg, "--wait=false")
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("ProviderAvailable", suite...)).WithTimeout(15 * time.Second).WithPolling(interval).
			Should(Equal("False/ProviderMissing"))
		for _, c := range []string{"InfrastructureReady", "Available"} {
			Expect(condition(c, suite...)()).To(Equal("False/ProviderMissing"), c)
		}
		Expect(condition("Degraded", suite...)()).To(Equal("True/ProviderMissing"))
		Expect(jsonpath(`{.status.conditions[?(@.type=="ProviderAvailable")].message}`, suite...)()).
			To(ContainSubstring("CloudNativePG"))
	})

	It("recovers once CloudNativePG is installed again", func() {
		// The CRDs go only once their objects are gone, and the finalizers of the clusters
		// and databases of CloudNativePG wait for its operator, which the uninstall removes
		// too: whether it handles them before it stops is a race. Nothing runs them now, so
		// the test strips them, as an administrator would after an uninstall.
		for _, kind := range cnpgFinalizedKinds {
			out, _ := kubectl("get", kind, "--all-namespaces", "-o",
				`jsonpath={range .items[*]}{.metadata.namespace}{"/"}{.metadata.name}{"\n"}{end}`)
			for _, item := range strings.Fields(out) {
				namespace, name, _ := strings.Cut(item, "/")
				_, _ = kubectl("-n", namespace, "patch", kind, name, "--type=merge",
					"-p", `{"metadata":{"finalizers":null}}`)
			}
		}
		_, err := kubectl("wait", "--for=delete", "namespace/cnpg-system",
			"crd/clusters.postgresql.cnpg.io", "crd/databases.postgresql.cnpg.io", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
		Expect(condition("ProviderAvailable", suite...)()).To(Equal("False/ProviderMissing"))
		install()
		Eventually(condition("ProviderAvailable", suite...)).WithTimeout(30 * time.Second).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		Eventually(condition("InfrastructureReady", suite...)).WithTimeout(10 * time.Minute).WithPolling(5 * time.Second).
			Should(Equal("True/Reconciled"))
		// The Suite then waits for its Docs, which cannot become Available in this test (see
		// suite.yaml): it is no longer degraded.
		Eventually(condition("Degraded", suite...)).WithTimeout(time.Minute).WithPolling(interval).
			Should(HavePrefix("False/"))
	})
})
