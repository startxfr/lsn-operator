/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// docsNamespace holds the Docs resource of the e2e test and its test backends.
const docsNamespace = "lsn-e2e-docs"

// Docs deployed by the operator from the published suite release, with hand-written
// connection Secrets to test backends (ADR-0013, WP-0002 step 6), then checked as the
// reference install is (lsn-startx-context WP-0004): sign-in through Keycloak, media proxy
// with and without a session, collaboration WebSocket through the in-cluster door.
var _ = Describe("Docs on kind", Ordered, func() {
	const interval = 5 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "docs"))
	docs := []string{"docs", "docs", "-n", docsNamespace}
	ns := func(args ...string) []string { return append(args, "-n", docsNamespace) }

	BeforeAll(func() {
		_, err := kubectl("create", "namespace", docsNamespace)
		Expect(err).NotTo(HaveOccurred())
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			out, _ := kubectl(ns("get", "docs,pods,jobs", "-o", "wide")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "docs namespace:\n%s\n", out)
			out, _ = kubectl(ns("get", "docs", "docs", "-o", "yaml")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Docs:\n%s\n", out)
		}
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "docs", "docs", "--ignore-not-found", "--timeout=2m")...)
		_, _ = kubectl("delete", "namespace", docsNamespace, "--ignore-not-found", "--timeout=5m")
	})

	It("starts the test backends", func() {
		_, err := kubectl(ns("apply", "-f", filepath.Join(testdata, "backends.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		for _, d := range []string{"postgres", "valkey", "s3", "keycloak"} {
			_, err = kubectl(ns("rollout", "status", "deployment/"+d, "--timeout=10m")...)
			Expect(err).NotTo(HaveOccurred(), d)
		}
		_, err = kubectl(ns("wait", "--for=condition=complete", "job/s3-bucket", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())
	})

	It("writes the connection Secrets by hand", func() {
		secrets := map[string][]string{
			"docs-database":      {"host=postgres", "port=5432", "dbname=docs", "username=docs", "password=docs-e2e"},
			"docs-cache":         {"url=redis://valkey:6379/1"},
			"docs-durable-cache": {"url=redis://valkey:6379/2"},
			"docs-object-storage": {"endpoint=http://s3." + docsNamespace + ".svc.cluster.local:9000",
				"bucket=docs-media", "AWS_ACCESS_KEY_ID=docs", "AWS_SECRET_ACCESS_KEY=docs-e2e-password"},
			"docs-oidc": {"issuer=http://keycloak." + docsNamespace + ".svc.cluster.local:8080/realms/docs",
				"clientId=docs", "clientSecret=docs-e2e-client-secret"},
		}
		for name, data := range secrets {
			args := ns("create", "secret", "generic", name)
			for _, kv := range data {
				args = append(args, "--from-literal="+kv)
			}
			_, err := kubectl(args...)
			Expect(err).NotTo(HaveOccurred(), name)
		}
	})

	It("deploys Docs from the suite release until it is Available", func() {
		_, err := kubectl(ns("apply", "-f", filepath.Join(testdata, "docs.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("ReleaseResolved", docs...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True/Resolved"))
		Eventually(condition("Available", docs...)).WithTimeout(20 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))

		Expect(jsonpath("{.status.succeeded}", ns("job", "docs-backend-migrate")...)()).To(Equal("1"))
		Expect(jsonpath("{.status.url}", docs...)()).To(Equal("https://docs.e2e.test"))
		inventory, err := jsonpath("{.status.inventory[*].name}", docs...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Fields(inventory)).To(ContainElements("docs-backend", "docs-yhub", "docs-media-proxy"))
	})

	It("reverts a manual edit of a Deployment", func() {
		_, err := kubectl(ns("scale", "deployment/docs-frontend", "--replicas=2")...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.spec.replicas}", ns("deployment", "docs-frontend")...)).
			WithTimeout(2 * time.Minute).WithPolling(2 * time.Second).Should(Equal("1"))
	})

	It("signs in, serves media through the proxy and accepts the collaboration WebSocket", func() {
		_, err := kubectl(ns("create", "configmap", "docs-checks",
			"--from-file=checks.sh="+filepath.Join(testdata, "checks.sh"))...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "checks-job.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.status.succeeded}{.status.failed}", ns("job", "docs-checks")...)).
			WithTimeout(5 * time.Minute).WithPolling(interval).ShouldNot(BeEmpty())
		logs, _ := kubectl(ns("logs", "job/docs-checks")...)
		_, _ = fmt.Fprintf(GinkgoWriter, "checks:\n%s\n", logs)
		Expect(logs).To(ContainSubstring("OK media with a session (200, same content)"))
		Expect(logs).To(ContainSubstring("OK media without a session (403)"))
		Expect(logs).To(ContainSubstring("OK WebSocket (101)"))
		Expect(logs).To(ContainSubstring("ALL CHECKS PASSED"))
	})
})
