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

// docsNamespace holds the Suite, the Docs resource and the test backends of the e2e test.
const docsNamespace = "lsn-e2e-docs"

// CloudNativePG of the e2e test: the release the SNO lab runs, its manifest checked by
// digest, and the operator image pinned by digest in it. 1.31.0 revokes CONNECT from PUBLIC on
// the databases that it creates (cloudnative-pg#11976): the role of an app connects only to the
// databases that it owns. The manifest digest is the one that GitHub gives for the asset, and the
// image verifies with cosign against the workflows of cloudnative-pg/cloudnative-pg.
const (
	cnpgManifestURL    = "https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v1.31.0/cnpg-1.31.0.yaml"
	cnpgManifestSHA256 = "8c21ba315125dc9b32f7c7e91dd25afd417b13865d5d4b1fd924b3387a404520"
	cnpgImage          = "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0"
	cnpgImageDigest    = "sha256:6ed63fb1eabc68487e1abdc5ca70973ccb8caced885f887a8953f0260ca9293e"
)

// cnpgManifest downloads the CloudNativePG manifest, checks it, pins the operator image
// by digest and returns the path of the result.
func cnpgManifest() string {
	GinkgoHelper()
	data := download(cnpgManifestURL, cnpgManifestSHA256)
	pinned := strings.ReplaceAll(string(data), cnpgImage+"\n", cnpgImage+"@"+cnpgImageDigest+"\n")
	Expect(strings.Count(pinned, cnpgImageDigest)).To(Equal(2), "the operator image and OPERATOR_IMAGE_NAME")
	// Kept until AfterAll uninstalls CloudNativePG with it.
	dir, err := os.MkdirTemp("", "lsn-e2e-cnpg-")
	Expect(err).NotTo(HaveOccurred())
	path := filepath.Join(dir, "cnpg.yaml")
	Expect(os.WriteFile(path, []byte(pinned), 0o600)).To(Succeed())
	return path
}

// A Suite on kind provides Docs with its infrastructure (ADR-0015, WP-0003 step 8):
// PostgreSQL from CloudNativePG, verified with verify-full, the built-in Valkey and the
// external test S3. Docs is then deployed from the suite release on the connection
// Secrets that the Suite writes, and checked as the reference install is
// (lsn-startx-context WP-0004): sign-in through Keycloak, media proxy with and without a
// session, collaboration WebSocket through the in-cluster door.
var _ = Describe("A Suite with Docs on kind", Ordered, func() {
	const interval = 5 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "docs"))
	ns := func(args ...string) []string { return append(args, "-n", docsNamespace) }
	suite := ns("suite", "e2e")
	docs := ns("docs", "docs")
	var cnpg string

	BeforeAll(func() {
		tenantNamespace(docsNamespace, "e2e-docs")
		platformNamespace("lsn-e2e-docs-platform")
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			out, _ := kubectl(ns("get", "suite,docs,clusters.postgresql.cnpg.io,statefulsets,pods,jobs", "-o", "wide")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "docs namespace:\n%s\n", out)
			out, _ = kubectl(ns("get", "suite", "e2e", "-o", "yaml")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Suite:\n%s\n", out)
			out, _ = kubectl(ns("get", "docs", "docs", "-o", "yaml")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Docs:\n%s\n", out)
		}
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "docs", "docs", "--ignore-not-found", "--timeout=2m")...)
		_, _ = kubectl(ns("delete", "suite", "e2e", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-docs", "--ignore-not-found", "--timeout=2m")
		_, _ = kubectl("delete", "namespace", docsNamespace, "lsn-e2e-docs-platform", "--ignore-not-found", "--timeout=5m")
		// The other e2e tests apply samples with a managed PostgreSQL: without CloudNativePG
		// they only report it missing.
		if cnpg != "" {
			_, _ = kubectl("delete", "-f", cnpg, "--ignore-not-found", "--timeout=5m")
			_ = os.RemoveAll(filepath.Dir(cnpg))
		}
	})

	It("installs CloudNativePG", func() {
		cnpg = cnpgManifest()
		_, err := kubectl("apply", "--server-side", "-f", cnpg)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("rollout", "status", "deployment/cnpg-controller-manager", "-n", "cnpg-system", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
	})

	It("starts the test S3 and Keycloak", func() {
		for _, f := range []string{filepath.Join(testdata, "..", "s3.yaml"), filepath.Join(testdata, "backends.yaml")} {
			_, err := kubectl(ns("apply", "-f", f)...)
			Expect(err).NotTo(HaveOccurred(), f)
		}
		for _, d := range []string{"s3", "keycloak"} {
			_, err := kubectl(ns("rollout", "status", "deployment/"+d, "--timeout=10m")...)
			Expect(err).NotTo(HaveOccurred(), d)
		}
		_, err := kubectl(ns("wait", "--for=condition=complete", "job/s3-bucket", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())
	})

	It("provides PostgreSQL, Valkey and the S3 connection from the Suite", func() {
		for name, data := range map[string][]string{
			"e2e-s3": {"AWS_ACCESS_KEY_ID=docs", "AWS_SECRET_ACCESS_KEY=docs-e2e-password"},
			"docs-oidc": {"issuer=http://keycloak." + docsNamespace + ".svc.cluster.local:8080/realms/docs",
				"clientId=docs", "clientSecret=docs-e2e-client-secret"},
		} {
			args := ns("create", "secret", "generic", name)
			for _, kv := range data {
				args = append(args, "--from-literal="+kv)
			}
			_, err := kubectl(args...)
			Expect(err).NotTo(HaveOccurred(), name)
		}
		_, err := kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "suite.yaml"))...)
		Expect(err).NotTo(HaveOccurred())

		Eventually(condition("ProviderAvailable", suite...)).WithTimeout(2 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		Eventually(condition("InfrastructureReady", suite...)).WithTimeout(15 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))

		By("verifying the server against the CA of the cluster")
		// base64 of verify-full
		Expect(jsonpath("{.data.sslmode}", ns("secret", "e2e-docs-database")...)()).To(Equal("dmVyaWZ5LWZ1bGw="),
			"the database Secret asks for verify-full")
		for _, name := range []string{"e2e-docs-cache", "e2e-docs-durable-cache", "e2e-docs-object-storage",
			"e2e-docs-collaboration-database"} {
			_, err := kubectl(ns("get", "secret", name)...)
			Expect(err).NotTo(HaveOccurred(), name)
		}
	})

	It("creates Docs, which deploys from the suite release on the Secrets of the Suite until it is Available", func() {
		Eventually(condition("ReleaseResolved", docs...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True/Resolved"))
		Eventually(condition("Available", docs...)).WithTimeout(20 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))
		Eventually(condition("Available", suite...)).WithTimeout(2 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		Expect(jsonpath(`{.status.apps[?(@.name=="docs")].ready}`, suite...)()).To(Equal("true"))
		Expect(jsonpath("{.metadata.ownerReferences[0].kind}", docs...)()).To(Equal("Suite"))
		Expect(jsonpath("{.spec.suiteValues.backend.replicas}", docs...)()).To(Equal("1"))
		Expect(jsonpath("{.status.valuesSecret}", docs...)()).To(Equal("docs-values"))

		Expect(jsonpath("{.status.succeeded}", ns("job", "docs-backend-migrate")...)()).To(Equal("1"))
		Expect(jsonpath("{.status.url}", docs...)()).To(Equal("https://docs.e2e.test"))
		inventory, err := jsonpath("{.status.inventory[*].name}", docs...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Fields(inventory)).To(ContainElements("docs-backend", "docs-yhub", "docs-media-proxy"))
		Expect(jsonpath(`{.spec.template.spec.containers[0].env[?(@.name=="PGSSLMODE")].value}`,
			ns("deployment", "docs-backend")...)()).To(Equal("verify-full"))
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

	It("connects Docs to PostgreSQL over TLS only", func() {
		pod, err := kubectl(ns("get", "pod", "-l", "cnpg.io/cluster=e2e-postgresql,cnpg.io/instanceRole=primary",
			"-o", "jsonpath={.items[0].metadata.name}")...)
		Expect(err).NotTo(HaveOccurred())
		// yhub keeps its connections open; the backend opens them per request.
		query := "select count(*) filter (where not s.ssl), count(*) from pg_stat_ssl s " +
			"join pg_stat_activity a using (pid) where a.usename = 'docs'"
		Eventually(func() (string, error) {
			// -n before "--": what follows goes to psql.
			out, err := kubectl("exec", "-n", docsNamespace, pod, "-c", "postgres", "--", "psql", "-tAc", query)
			return strings.TrimSpace(out), err
		}).WithTimeout(2*time.Minute).WithPolling(interval).Should(MatchRegexp(`^0\|[1-9][0-9]*$`),
			"connections of docs without TLS | all connections of docs")
	})

	// CloudNativePG 1.31 revokes CONNECT from PUBLIC on the databases that it creates, and the operator grants nothing
	// back: yhub reaches its own database without the maintenance database (the init-db Job and the WebSocket checks
	// above pass), the role of Docs cannot connect to "postgres", and no database but template0 lets PUBLIC connect.
	It("grants no CONNECT: the role of Docs reaches only the databases that it owns", func() {
		pod, err := kubectl(ns("get", "pod", "-l", "cnpg.io/cluster=e2e-postgresql,cnpg.io/instanceRole=primary",
			"-o", "jsonpath={.items[0].metadata.name}")...)
		Expect(err).NotTo(HaveOccurred())
		psql := func(query string) string {
			GinkgoHelper()
			out, err := kubectl("exec", "-n", docsNamespace, pod, "-c", "postgres", "--", "psql", "-tAc", query)
			Expect(err).NotTo(HaveOccurred(), query)
			return strings.TrimSpace(out)
		}
		Expect(psql("select has_database_privilege('docs', 'postgres', 'CONNECT')")).To(Equal("f"),
			"the role of Docs can connect to the maintenance database")
		Expect(psql("select string_agg(datname, ',') from pg_database where datname <> 'template0' "+
			"and has_database_privilege('public', datname, 'CONNECT')")).To(BeEmpty(), "databases open to PUBLIC")
		Expect(psql("select string_agg(datname, ',' order by datname) from pg_database "+
			"where has_database_privilege('docs', datname, 'CONNECT') and datname <> 'template0'")).
			To(Equal("docs,docs_yhub"), "the databases that the role of Docs can connect to")
	})
})
