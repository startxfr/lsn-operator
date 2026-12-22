//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// backupNamespace holds the Suite, Docs and the test backends of the upgrade and backup e2e.
const backupNamespace = "lsn-e2e-backup"

// cert-manager and the Barman Cloud plugin of CloudNativePG, which the backups of ADR-0021 need
// on the cluster: the operator checks them and never installs them. cert-manager is the
// upstream v1.21.3 (chosen 2026-12-12 because the lab runs the Red Hat cert-manager operator
// 1.21.0, the same minor); the plugin is v0.16.0, whose manifest names the namespace of the
// CloudNativePG operator. Each manifest is checked by SHA-256 and its images are pinned by
// digest (the digests of the multi-architecture indexes).
const (
	certManagerURL    = "https://github.com/cert-manager/cert-manager/releases/download/v1.21.3/cert-manager.yaml"
	certManagerSHA256 = "c04a51295adda2b1a775146751f973e787190778c7f35180861d9678876e5c74"
	barmanPluginURL   = "https://github.com/cloudnative-pg/plugin-barman-cloud/releases/download/v0.16.0/manifest.yaml"
	barmanPluginSHA   = "aee614683892dd4b44ff9f7afaca55254f1c28de17abbaa0552bf2e1228f7155"
)

// certManagerImages and barmanImages map the images that the manifests name by tag to their digests.
var (
	certManagerImages = map[string]string{
		"quay.io/jetstack/cert-manager-controller:v1.21.3": "sha256:" +
			"9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc",
		"quay.io/jetstack/cert-manager-cainjector:v1.21.3": "sha256:" +
			"083d0e906f8eb44e255fe4ff817ae54e49f9ed82e22f1011bb4e9e4f4b8a641f",
		"quay.io/jetstack/cert-manager-webhook:v1.21.3": "sha256:" +
			"055ac8e9de6a0ba6763794838fe38944acc650f68ebe1b01dd8be079e580f458",
	}
	barmanPluginImage  = "ghcr.io/cloudnative-pg/plugin-barman-cloud:v0.16.0"
	barmanPluginDigest = "sha256:6404a416718bd7aad943c67a25a7bb20d0558b43edfeab0bf167f013ca435882"
	barmanSidecar      = "ghcr.io/cloudnative-pg/plugin-barman-cloud-sidecar:v0.16.0"
	barmanSidecarSum   = "sha256:c669259e20ed1e11fad821f735c396c19d929985aa05b9544b13ecc8b5a386d0"
)

// pinnedManifest downloads a manifest, checks it, writes it with its images pinned by digest
// and returns the path. The caller removes the directory.
func pinnedManifest(url, sum, name string, edit func(string) string) string {
	GinkgoHelper()
	manifest := edit(string(download(url, sum)))
	dir, err := os.MkdirTemp("", "lsn-e2e-"+name+"-")
	Expect(err).NotTo(HaveOccurred())
	path := filepath.Join(dir, name+".yaml")
	Expect(os.WriteFile(path, []byte(manifest), 0o600)).To(Succeed())
	return path
}

func certManagerManifest() string {
	GinkgoHelper()
	return pinnedManifest(certManagerURL, certManagerSHA256, "cert-manager", func(m string) string {
		for image, digest := range certManagerImages {
			Expect(strings.Count(m, `"`+image+`"`)).To(Equal(1), image)
			m = strings.ReplaceAll(m, `"`+image+`"`, `"`+strings.Split(image, ":")[0]+"@"+digest+`"`)
		}
		return m
	})
}

// barmanManifest pins the image of the plugin and the one of its sidecar, which the manifest
// carries as the base64 of a Secret that the plugin hands to the Pods of the clusters.
func barmanManifest() string {
	GinkgoHelper()
	return pinnedManifest(barmanPluginURL, barmanPluginSHA, "barman-plugin", func(m string) string {
		Expect(strings.Count(m, barmanPluginImage)).To(Equal(1), barmanPluginImage)
		m = strings.ReplaceAll(m, barmanPluginImage, strings.Split(barmanPluginImage, ":")[0]+"@"+barmanPluginDigest)
		old := base64.StdEncoding.EncodeToString([]byte(barmanSidecar))
		wrapped := old[:70] + "\n    " + old[70:]
		Expect(m).To(ContainSubstring(wrapped), "the sidecar image of the plugin Secret")
		pinned := base64.StdEncoding.EncodeToString([]byte(strings.Split(barmanSidecar, ":")[0] + "@" + barmanSidecarSum))
		return strings.Replace(m, wrapped, pinned, 1)
	})
}

// A Suite upgrade, with the backup before it (ADR-0021), on kind: Docs on the release before
// the last, its PostgreSQL archived and backed up to the test S3 through the Barman Cloud
// plugin, then the last release asked for: the Suite takes a real CloudNativePG Backup, waits
// for it, moves Docs, and records the release; a downgrade is refused and moves nothing. The
// refusal of a release that does not list the running one (UpgradePathMissing) is tested in
// envtest only: every published release lists the ones before it.
var _ = Describe("A Suite upgrade with a backup on kind", Ordered, func() {
	const interval = 5 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "backup"))
	docsdata, _ := filepath.Abs(filepath.Join("testdata", "docs"))
	ns := func(args ...string) []string { return append(args, "-n", backupNamespace) }
	suite := ns("suite", "e2e")
	docs := ns("docs", "docs")
	var cnpg, certManager, barman string

	BeforeAll(func() {
		tenantNamespace(backupNamespace, "e2e-backup")
		platformNamespace("lsn-e2e-backup-platform")
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "docs", "docs", "--ignore-not-found", "--timeout=2m")...)
		_, _ = kubectl(ns("delete", "suite", "e2e", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-backup", "--ignore-not-found", "--timeout=2m")
		_, _ = kubectl("delete", "namespace", backupNamespace, "lsn-e2e-backup-platform",
			"--ignore-not-found", "--timeout=5m")
		// The other e2e tests expect CloudNativePG, cert-manager and the plugin absent.
		for _, path := range []string{barman, certManager, cnpg} {
			if path != "" {
				_, _ = kubectl("delete", "-f", path, "--ignore-not-found", "--timeout=5m")
				_ = os.RemoveAll(filepath.Dir(path))
			}
		}
	})

	It("installs CloudNativePG, cert-manager and the Barman Cloud plugin", func() {
		cnpg = cnpgManifest()
		_, err := kubectl("apply", "--server-side", "-f", cnpg)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("rollout", "status", "deployment/cnpg-controller-manager", "-n", "cnpg-system", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())

		certManager = certManagerManifest()
		_, err = kubectl("apply", "--server-side", "-f", certManager)
		Expect(err).NotTo(HaveOccurred())
		for _, d := range []string{"cert-manager", "cert-manager-cainjector", "cert-manager-webhook"} {
			_, err = kubectl("rollout", "status", "deployment/"+d, "-n", "cert-manager", "--timeout=5m")
			Expect(err).NotTo(HaveOccurred(), d)
		}

		// The plugin asks cert-manager for two certificates: its webhook must answer first.
		barman = barmanManifest()
		Eventually(func() error {
			_, err := kubectl("apply", "--server-side", "-f", barman)
			return err
		}).WithTimeout(3 * time.Minute).WithPolling(10 * time.Second).Should(Succeed())
		_, err = kubectl("rollout", "status", "deployment/barman-cloud", "-n", "cnpg-system", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
	})

	It("starts the test S3 and Keycloak, and the bucket of the backups", func() {
		for _, f := range []string{filepath.Join(testdata, "..", "s3.yaml"), filepath.Join(docsdata, "backends.yaml"),
			filepath.Join(testdata, "bucket.yaml")} {
			_, err := kubectl(ns("apply", "-f", f)...)
			Expect(err).NotTo(HaveOccurred(), f)
		}
		for _, d := range []string{"s3", "keycloak"} {
			_, err := kubectl(ns("rollout", "status", "deployment/"+d, "--timeout=10m")...)
			Expect(err).NotTo(HaveOccurred(), d)
		}
		for _, job := range []string{"s3-bucket", "backup-bucket"} {
			_, err := kubectl(ns("wait", "--for=condition=complete", "job/"+job, "--timeout=5m")...)
			Expect(err).NotTo(HaveOccurred(), job)
		}
	})

	It("runs the Suite on the release before the last, with its PostgreSQL archived to the bucket", func() {
		for name, data := range map[string][]string{
			"e2e-s3": {"AWS_ACCESS_KEY_ID=docs", "AWS_SECRET_ACCESS_KEY=docs-e2e-password"},
			"docs-oidc": {"issuer=http://keycloak." + backupNamespace + ".svc.cluster.local:8080/realms/docs",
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

		Eventually(condition("ProviderAvailable", suite...)).WithTimeout(2*time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"), "CloudNativePG and the plugin are both found")
		Eventually(condition("InfrastructureReady", suite...)).WithTimeout(15 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))
		Eventually(condition("Available", docs...)).WithTimeout(20 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))
		Eventually(condition("Available", suite...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		Eventually(jsonpath("{.status.version}", suite...)).WithTimeout(2*time.Minute).WithPolling(interval).
			Should(Equal("2027.1.0-alpha.10"), "the Suite records the release it runs")

		By("archiving the WAL to the bucket through the plugin")
		store := ns("objectstore.barmancloud.cnpg.io", "e2e-postgresql-backup")
		Expect(jsonpath("{.spec.configuration.destinationPath}", store...)()).
			To(Equal("s3://backups"), "a bucket of its own, with no prefix; the key opens it")
		Expect(jsonpath("{.spec.plugins[0].name}", ns("cluster.postgresql.cnpg.io", "e2e-postgresql")...)()).
			To(Equal("barman-cloud.cloudnative-pg.io"))
		Eventually(jsonpath(`{.status.conditions[?(@.type=="ContinuousArchiving")].status}`,
			ns("cluster.postgresql.cnpg.io", "e2e-postgresql")...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True"))
	})

	It("takes a real backup before it moves Docs to the last release, then records it", func() {
		_, err := kubectl(ns("patch", "suite", "e2e", "--type=merge", "-p", `{"spec":{"version":"2027.1.0-alpha.11"}}`)...)
		Expect(err).NotTo(HaveOccurred())

		backup := ns("backup.postgresql.cnpg.io", "e2e-pre-2027-1-0-alpha-11")
		Eventually(jsonpath("{.spec.method}", backup...)).WithTimeout(3*time.Minute).WithPolling(interval).
			Should(Equal("plugin"), "the Suite takes a CloudNativePG Backup through the plugin")
		Expect(jsonpath("{.metadata.ownerReferences[0].kind}", backup...)()).To(Equal("Suite"))
		Eventually(jsonpath("{.status.phase}", backup...)).WithTimeout(10*time.Minute).WithPolling(interval).
			Should(Equal("completed"), "the backup reaches the bucket")

		Eventually(condition("ReleaseResolved", suite...)).WithTimeout(3 * time.Minute).WithPolling(interval).
			Should(Equal("True/Resolved"))
		Eventually(jsonpath("{.spec.version}", docs...)).WithTimeout(3 * time.Minute).WithPolling(interval).
			Should(Equal("2027.1.0-alpha.11"))
		Eventually(jsonpath("{.status.version}", suite...)).WithTimeout(10*time.Minute).WithPolling(10*time.Second).
			Should(Equal("2027.1.0-alpha.11"), "recorded once Docs runs the release and is Available")
		Eventually(condition("Available", docs...)).WithTimeout(10 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
	})

	It("refuses a downgrade, and moves nothing", func() {
		_, err := kubectl(ns("patch", "suite", "e2e", "--type=merge", "-p", `{"spec":{"version":"2027.1.0-alpha.10"}}`)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("ReleaseResolved", suite...)).WithTimeout(3 * time.Minute).WithPolling(interval).
			Should(Equal("False/DowngradeRefused"))
		Expect(jsonpath(`{.status.conditions[?(@.type=="ReleaseResolved")].message}`, suite...)()).
			To(ContainSubstring("set spec.version to 2027.1.0-alpha.11"))
		Consistently(jsonpath("{.spec.version}", docs...)).WithTimeout(30 * time.Second).WithPolling(interval).
			Should(Equal("2027.1.0-alpha.11"))
		Expect(jsonpath("{.status.version}", suite...)()).To(Equal("2027.1.0-alpha.11"))
		Expect(jsonpath(`{.status.conditions[?(@.type=="Available")].status}`, suite...)()).To(Equal("True"),
			"a refusal does not make the Suite unavailable")

		By("clearing the refusal when the Suite asks for the release it runs")
		_, err = kubectl(ns("patch", "suite", "e2e", "--type=merge", "-p", `{"spec":{"version":"2027.1.0-alpha.11"}}`)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("ReleaseResolved", suite...)).WithTimeout(3 * time.Minute).WithPolling(interval).
			Should(Equal("True/Resolved"))
	})
})
