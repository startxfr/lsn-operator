/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The managed identity e2e test (WP-0004 T12).
const (
	identityNamespace         = "lsn-e2e-identity"
	identityPlatformNamespace = "lsn-e2e-identity-platform"
)

// The community Keycloak operator of the e2e test: the release of the Keycloak minor that
// the Red Hat build of Keycloak 26.6 of the SNO lab runs, its manifests checked by digest,
// and its images pinned by digest.
const keycloakOperatorRelease = "26.6.4"

// curlImage runs the checks in the cluster.
const curlImage = "docker.io/curlimages/curl:8.23.0" +
	"@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"

// keycloakOperatorManifests lists the SHA-256 and the name of each manifest.
var keycloakOperatorManifests = []struct{ sha256, name string }{
	{"846783b8de418a5b4187705d9f651af46d1740df58fa4b4348b5e10a91e1678a", "keycloaks.k8s.keycloak.org-v1.yml"},
	{"4b2220309a91f04e7b561fe1c3bdabe112612842d3e2658193e364721579d762", "keycloakrealmimports.k8s.keycloak.org-v1.yml"},
	{"b363f8032616bb8b3c6d33fc83af32e89fa72d48c064c33aa56055f3d310a14c", "kubernetes.yml"},
}

var keycloakImages = map[string]string{
	"quay.io/keycloak/keycloak-operator:26.6.4": "sha256:831827a0a267805d0e5bef00e402d99f728ce7fc4caa62d486a9114912412434",
	"quay.io/keycloak/keycloak:26.6.4":          "sha256:0aae0de7fca85525f727d3354df17896092de8bb26ae4c12d89c77e5df8cbce4",
}

// keycloakOperatorManifest downloads the manifests of the community Keycloak operator,
// checks them, installs the operator in namespace (it watches its own namespace), pins its
// images by digest, and returns the path of the result.
func keycloakOperatorManifest(namespace string) string {
	GinkgoHelper()
	docs := make([]string, 0, len(keycloakOperatorManifests))
	for _, m := range keycloakOperatorManifests {
		url := "https://raw.githubusercontent.com/keycloak/keycloak-k8s-resources/" + keycloakOperatorRelease +
			"/kubernetes/" + m.name
		resp, err := http.Get(url) //nolint:noctx // a test download
		Expect(err).NotTo(HaveOccurred())
		data, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		Expect(err).NotTo(HaveOccurred())
		Expect(resp.StatusCode).To(Equal(http.StatusOK), url)
		sum := sha256.Sum256(data)
		Expect(hex.EncodeToString(sum[:])).To(Equal(m.sha256), "the manifest %s changed", m.name)
		docs = append(docs, string(data))
	}
	all := strings.Join(docs, "\n---\n")
	// The ClusterRoleBinding names the ServiceAccount in the namespace "keycloak".
	Expect(strings.Count(all, "namespace: keycloak\n")).To(Equal(1))
	all = strings.ReplaceAll(all, "namespace: keycloak\n", "namespace: "+namespace+"\n")
	for image, digest := range keycloakImages {
		Expect(all).To(ContainSubstring(image + "\n"))
		all = strings.ReplaceAll(all, image+"\n", image+"@"+digest+"\n")
	}
	dir, err := os.MkdirTemp("", "lsn-e2e-keycloak-")
	Expect(err).NotTo(HaveOccurred())
	path := filepath.Join(dir, "keycloak-operator.yaml")
	Expect(os.WriteFile(path, []byte(all), 0o600)).To(Succeed())
	return path
}

// A SuitePlatform runs a managed Keycloak on a managed CloudNativePG database, with the
// community Keycloak operator; a Suite gets its realm and the client of Docs; a test user
// signs in; a client deleted in the console comes back with a new secret, which rolls the
// Docs pods (the done criterion of WP-0004).
var _ = Describe("A managed Keycloak gives a Suite its realm and the client of Docs", Ordered, func() {
	const interval = 5 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "identity"))
	s3, _ := filepath.Abs(filepath.Join("testdata", "s3.yaml"))
	ns := func(args ...string) []string { return append(args, "-n", identityNamespace) }
	pns := func(args ...string) []string { return append(args, "-n", identityPlatformNamespace) }
	platform := []string{"suiteplatform", "e2e-identity"}
	suite := ns("suite", "idp")
	var cnpg, keycloakOperator string
	jobs := 0

	// checks runs checks.sh in the platform namespace with mode, and returns its log.
	checks := func(mode string) string {
		GinkgoHelper()
		jobs++
		name := fmt.Sprintf("identity-checks-%d", jobs)
		job := fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: checks
          image: %s
          command: [sh, /checks/checks.sh]
          env:
            - {name: MODE, value: %s}
            - {name: KC, value: "http://e2e-identity-keycloak-service.%s.svc:8080"}
            - {name: REALM, value: %s-idp}
            - name: OP_ID
              valueFrom: {secretKeyRef: {name: e2e-identity-keycloak-operator-client, key: clientId}}
            - name: OP_SECRET
              valueFrom: {secretKeyRef: {name: e2e-identity-keycloak-operator-client, key: clientSecret}}
            - {name: DOCS_ID, valueFrom: {secretKeyRef: {name: e2e-docs-client, key: clientId}}}
            - {name: DOCS_SECRET, valueFrom: {secretKeyRef: {name: e2e-docs-client, key: clientSecret}}}
          volumeMounts: [{name: checks, mountPath: /checks}]
      volumes: [{name: checks, configMap: {name: identity-checks}}]
`, name, curlImage, mode, identityPlatformNamespace, identityNamespace)
		path := filepath.Join(GinkgoT().TempDir(), name+".yaml")
		Expect(os.WriteFile(path, []byte(job), 0o600)).To(Succeed())
		_, err := kubectl(pns("apply", "-f", path)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.status.succeeded}{.status.failed}", pns("job", name)...)).
			WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(BeEmpty())
		logs, _ := kubectl(pns("logs", "job/"+name)...)
		_, _ = fmt.Fprintf(GinkgoWriter, "%s:\n%s\n", name, logs)
		return logs
	}

	// copyDocsClient copies the Docs client of the Suite to the platform namespace, for the
	// checks; it returns its secret.
	copyDocsClient := func() string {
		GinkgoHelper()
		data := map[string]string{}
		for _, k := range []string{"clientId", "clientSecret"} {
			v, err := jsonpath("{.data."+k+"}", ns("secret", "idp-docs-oidc")...)()
			Expect(err).NotTo(HaveOccurred())
			b, err := base64.StdEncoding.DecodeString(v)
			Expect(err).NotTo(HaveOccurred())
			data[k] = string(b)
		}
		_, _ = kubectl(pns("delete", "secret", "e2e-docs-client", "--ignore-not-found")...)
		_, err := kubectl(pns("create", "secret", "generic", "e2e-docs-client",
			"--from-literal=clientId="+data["clientId"], "--from-literal=clientSecret="+data["clientSecret"])...)
		Expect(err).NotTo(HaveOccurred())
		return data["clientSecret"]
	}

	backendHash := jsonpath(`{.spec.template.metadata.annotations.lasuite\.startx\.fr/connections-hash}`,
		ns("deployment", "docs-backend")...)

	BeforeAll(func() {
		for _, n := range []string{identityNamespace, identityPlatformNamespace} {
			_, err := kubectl("create", "namespace", n)
			Expect(err).NotTo(HaveOccurred())
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			for _, obj := range [][]string{platform, suite, ns("docs", "docs")} {
				out, _ := kubectl(append([]string{"get"}, append(obj, "-o", "yaml")...)...)
				_, _ = fmt.Fprintf(GinkgoWriter, "%v:\n%s\n", obj, out)
			}
			out, _ := kubectl(pns("get", "keycloak,clusters.postgresql.cnpg.io,pods", "-o", "wide")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "platform namespace:\n%s\n", out)
			out, _ = kubectl(pns("logs", "deployment/keycloak-operator", "--tail=50")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Keycloak operator:\n%s\n", out)
		}
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "docs", "docs", "--ignore-not-found", "--timeout=2m")...)
		_, _ = kubectl(ns("delete", "suite", "idp", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-identity", "--ignore-not-found", "--timeout=3m")
		_, _ = kubectl("delete", "namespace", identityNamespace, identityPlatformNamespace,
			"--ignore-not-found", "--timeout=5m")
		if keycloakOperator != "" {
			_, _ = kubectl("delete", "-f", keycloakOperator, "--ignore-not-found", "--timeout=2m")
			_ = os.RemoveAll(filepath.Dir(keycloakOperator))
		}
		// As the Docs test: the other tests expect CloudNativePG absent.
		if cnpg != "" {
			_, _ = kubectl("delete", "-f", cnpg, "--ignore-not-found", "--timeout=5m")
			_ = os.RemoveAll(filepath.Dir(cnpg))
		}
	})

	It("installs CloudNativePG and the community Keycloak operator in the platform namespace", func() {
		cnpg = cnpgManifest()
		_, err := kubectl("apply", "--server-side", "-f", cnpg)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("rollout", "status", "deployment/cnpg-controller-manager", "-n", "cnpg-system", "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
		keycloakOperator = keycloakOperatorManifest(identityPlatformNamespace)
		_, err = kubectl(pns("apply", "--server-side", "-f", keycloakOperator)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(pns("rollout", "status", "deployment/keycloak-operator", "--timeout=5m")...)
		Expect(err).NotTo(HaveOccurred())
	})

	It("runs Keycloak on its database and bootstraps its own client", func() {
		_, err := kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("IdentityReady", platform...)).
			WithTimeout(15 * time.Minute).WithPolling(10 * time.Second).Should(Equal("True/Reconciled"))
		Expect(jsonpath(`{.status.conditions[?(@.type=="IdentityReady")].message}`, platform...)()).
			To(ContainSubstring("the lsn-operator client works"))
		Expect(condition("Available", platform...)()).To(Equal("True/Reconciled"))
	})

	It("gives the Suite its realm and the client of Docs", func() {
		_, err := kubectl(ns("apply", "-f", s3)...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("create", "secret", "generic", "e2e-s3",
			"--from-literal=AWS_ACCESS_KEY_ID=docs", "--from-literal=AWS_SECRET_ACCESS_KEY=docs-e2e-password")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("wait", "--for=condition=complete", "job/s3-bucket", "--timeout=10m")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "suite.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("IdentityReady", suite...)).WithTimeout(5 * time.Minute).WithPolling(interval).
			Should(Equal("True/Reconciled"))
		Eventually(condition("Available", suite...)).WithTimeout(15 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))
		issuer, err := jsonpath("{.data.issuer}", ns("secret", "idp-docs-oidc")...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(base64.StdEncoding.DecodeString(issuer)).
			To(BeEquivalentTo("https://auth.e2e.test/realms/" + identityNamespace + "-idp"))
	})

	It("deploys Docs on the Secrets of the Suite, its OIDC client included", func() {
		_, err := kubectl(ns("apply", "-f", filepath.Join(testdata, "docs.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("Available", ns("docs", "docs")...)).WithTimeout(20 * time.Minute).WithPolling(10 * time.Second).
			Should(Equal("True/Reconciled"))
		Expect(backendHash()).NotTo(BeEmpty())
	})

	It("signs a test user in, and authenticates the Docs client with its Secret", func() {
		_, err := kubectl(pns("create", "configmap", "identity-checks",
			"--from-file=checks.sh="+filepath.Join(testdata, "checks.sh"))...)
		Expect(err).NotTo(HaveOccurred())
		copyDocsClient()
		logs := checks("login")
		Expect(logs).To(ContainSubstring("OK sign-in of the test user"))
		Expect(logs).To(ContainSubstring("OK the Docs client authenticates with its connection Secret"))
		Expect(logs).To(ContainSubstring("ALL CHECKS PASSED"))
	})

	It("creates a client deleted in the console again, with a new secret that rolls the Docs pods", func() {
		oldSecret := copyDocsClient()
		oldHash, err := backendHash()
		Expect(err).NotTo(HaveOccurred())
		Expect(checks("delete-docs-client")).To(ContainSubstring("OK the Docs client is deleted"))
		// The Suite looks at its realm every 10 minutes; a change of the Suite brings it now.
		poke := "e2e.lasuite.startx.fr/poke=" + time.Now().Format(time.RFC3339Nano)
		_, err = kubectl(ns("annotate", "suite", "idp", "--overwrite", poke)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() (string, error) {
			v, err := jsonpath("{.data.clientSecret}", ns("secret", "idp-docs-oidc")...)()
			b, _ := base64.StdEncoding.DecodeString(v)
			return string(b), err
		}).WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(Equal(oldSecret))
		Expect(copyDocsClient()).NotTo(Equal(oldSecret))
		Expect(checks("login")).To(ContainSubstring("OK the Docs client authenticates with its connection Secret"))
		Eventually(backendHash).WithTimeout(10 * time.Minute).WithPolling(interval).ShouldNot(Equal(oldHash))
		_, err = kubectl(ns("rollout", "status", "deployment/docs-backend", "--timeout=10m")...)
		Expect(err).NotTo(HaveOccurred())
	})
})
