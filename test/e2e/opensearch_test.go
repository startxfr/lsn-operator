//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/memory"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/startxfr/lsn-operator/internal/release"
)

// The OpenSearch operator of the e2e test: chart 3.0.14 of opensearch-k8s-operator, the
// version the SNO lab runs, checked by digest, with its operator image pinned by digest.
const (
	openSearchChartURL = "https://github.com/opensearch-project/opensearch-k8s-operator/releases/download/" +
		"opensearch-operator-3.0.14/opensearch-operator-3.0.14.tgz"
	openSearchChartSHA256 = "0327d449ab61e112e0c13d54408bef396706c500cbf9211da965aa3ae94f9a68"
	openSearchOperatorTag = "3.0.0@sha256:99d4fb8144cd3555dcf0c2f5a9f89b310c43293227f2244e0aad05f7343d10d9"
	openSearchOperatorNS  = "opensearch-operator"
)

// The namespaces of the e2e test: the two Suites and the registry, and the platform.
const (
	searchNamespace         = "lsn-e2e-search"
	searchPlatformNamespace = "lsn-e2e-search-platform"
	// searchRelease is a suite release served by a registry in the cluster, whose Messages
	// declares the capability opensearch-index-prefix.
	searchRelease = "2027.1.0-e2e.1"
)

// The registry image of the lsn-startx-context kind environment.
const registryImage = "quay.io/startx_lsn/e2e/registry:3.1.3" +
	"@sha256:29172d09b5bc18e830ee72cb587f969766f6305b479daacab52575e1bbc27469"

// searchChecks proves the role of a Suite as its own user, as Messages calls OpenSearch
// (lsn-startx-context opensearch-role-proof.md): each line starts with OK or FAIL.
const searchChecks = `set -u
check() { # check <description> <expected HTTP code> <curl arguments>
  desc=$1; want=$2; shift 2
  got=$(curl -s -o /tmp/out -w '%{http_code}' --cacert /ca/ca.crt "$@")
  if [ "$got" = "$want" ]; then echo "OK $desc"; else echo "FAIL $desc: HTTP $got $(head -c 300 /tmp/out)"; fi
}
A="${URL_A}/${PREFIX_A}messages"
B="${URL_B}/${PREFIX_B}messages"
check "A creates its index with a join field" 200 -X PUT "$A" -H 'Content-Type: application/json' \
  -d '{"mappings":{"properties":{"relation":{"type":"join","relations":{"thread":"message"}},
       "subject":{"type":"text"}}}}'
check "A sees its index" 200 -I "$A"
printf '%s\n' "{\"index\":{\"_index\":\"${PREFIX_A}messages\",\"_id\":\"t1\",\"routing\":\"t1\"}}" \
  '{"subject":"hello","relation":{"name":"thread"}}' \
  "{\"index\":{\"_index\":\"${PREFIX_A}messages\",\"_id\":\"m1\",\"routing\":\"t1\"}}" \
  '{"subject":"world","relation":{"name":"message","parent":"t1"}}' \
  "{\"delete\":{\"_index\":\"${PREFIX_A}messages\",\"_id\":\"m1\",\"routing\":\"t1\"}}" > /tmp/bulk
check "A bulk-indexes and deletes" 200 -X POST "${URL_A}/_bulk?refresh=true" \
  -H 'Content-Type: application/x-ndjson' --data-binary @/tmp/bulk
grep -q '"errors":false' /tmp/out && echo "OK A bulk has no error" ||
  echo "FAIL A bulk has errors: $(head -c 300 /tmp/out)"
check "A searches its index" 200 -X POST "$A/_search" -H 'Content-Type: application/json' \
  -d '{"query":{"match":{"subject":"hello"}}}'
grep -q '"value":1' /tmp/out && echo "OK A finds its thread" || echo "FAIL A finds its thread: $(head -c 300 /tmp/out)"
check "B creates its own index" 200 -X PUT "$B"
check "A cannot create in the prefix of B" 403 -X PUT "${URL_A}/${PREFIX_B}other"
check "A cannot search the index of B" 403 -X POST "${URL_A}/${PREFIX_B}messages/_search"
check "A cannot write the index of B" 403 -X PUT "${URL_A}/${PREFIX_B}messages/_doc/x" \
  -H 'Content-Type: application/json' -d '{}'
check "A cannot list the indices" 403 "${URL_A}/_cat/indices"
check "A deletes its index" 200 -X DELETE "$A"
`

var _ = Describe("OpenSearch shared by two Suites on kind", Ordered, func() {
	const timeout, interval = 10 * time.Minute, 5 * time.Second
	ns := func(args ...string) []string { return append(args, "-n", searchNamespace) }
	var operatorManifest string

	BeforeAll(func() {
		By("checking vm.max_map_count, which OpenSearch needs and the kind node shares with the host")
		raw, err := os.ReadFile("/proc/sys/vm/max_map_count")
		Expect(err).NotTo(HaveOccurred())
		count, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		Expect(err).NotTo(HaveOccurred())
		Expect(count).To(BeNumerically(">=", 262144),
			"OpenSearch needs vm.max_map_count >= 262144: run sudo sysctl -w vm.max_map_count=262144")

		tenantNamespace(searchNamespace, "e2e-search")
		platformNamespace(searchPlatformNamespace)
		_, err = kubectl("create", "namespace", openSearchOperatorNS)
		Expect(err).NotTo(HaveOccurred())

		By("letting the operator read the releases of the local registry, which has no TLS")
		_, err = kubectl("-n", operatorNamespace, "patch", "deployment/lsn-operator-controller-manager", "--type=json",
			"-p", `[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--allow-plain-http-registries"}]`)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("-n", operatorNamespace, "rollout", "status", "deployment/lsn-operator-controller-manager",
			"--timeout=3m")
		Expect(err).NotTo(HaveOccurred())

		By("installing the OpenSearch operator")
		dir, err := os.MkdirTemp("", "lsn-e2e-opensearch-")
		Expect(err).NotTo(HaveOccurred())
		chartPath := filepath.Join(dir, "opensearch-operator.tgz")
		Expect(os.WriteFile(chartPath, download(openSearchChartURL, openSearchChartSHA256), 0o600)).To(Succeed())
		rendered, err := exec.Command("helm", "template", "opensearch-operator", chartPath, "-n", openSearchOperatorNS,
			"--set", "webhook.enabled=false", "--set", "legacyAPI.enabled=false",
			"--set", "manager.image.tag="+openSearchOperatorTag, "--set", "manager.image.pullPolicy=IfNotPresent").Output()
		Expect(err).NotTo(HaveOccurred(), "helm template")
		operatorManifest = filepath.Join(dir, "operator.yaml")
		Expect(os.WriteFile(operatorManifest, rendered, 0o600)).To(Succeed())
		_, err = kubectl("apply", "--server-side", "-f", operatorManifest)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("-n", openSearchOperatorNS, "wait", "--for=condition=Available", "deployment", "--all",
			"--timeout=5m")
		Expect(err).NotTo(HaveOccurred())

		By("serving a suite release whose Messages declares the capability opensearch-index-prefix")
		serveSearchRelease()
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			out, _ := kubectl("get", "suite,opensearchcluster,opensearchuser,opensearchrole,pods", "-A", "-o", "wide")
			_, _ = fmt.Fprintf(GinkgoWriter, "%s\n", out)
			out, _ = kubectl("-n", openSearchOperatorNS, "logs", "deployment/opensearch-operator-controller-manager",
				"--tail=100")
			_, _ = fmt.Fprintf(GinkgoWriter, "OpenSearch operator logs:\n%s\n", out)
		}
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "suite", "--all", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-search", "--ignore-not-found", "--timeout=3m")
		_, _ = kubectl("delete", "namespace", searchNamespace, searchPlatformNamespace, "--ignore-not-found", "--timeout=5m")
		if operatorManifest != "" {
			_, _ = kubectl("delete", "-f", operatorManifest, "--ignore-not-found", "--timeout=3m")
		}
		_, _ = kubectl("delete", "namespace", openSearchOperatorNS, "--ignore-not-found", "--timeout=3m")
	})

	It("gives each Suite its user in the shared cluster, limited to its own indices", func() {
		manifest := fmt.Sprintf(`apiVersion: lasuite.startx.fr/v1alpha1
kind: SuitePlatform
metadata: {name: e2e-search}
spec:
  namespace: %[1]s
  releases: {repository: "oci://registry.%[2]s.svc:5000/releases/suite", plainHTTP: true}
  identity:
    keycloak:
      managed: false
      external: {url: "https://auth.example.com", realmManagement: None}
`, searchPlatformNamespace, searchNamespace)
		for _, name := range []string{"a", "b"} {
			manifest += fmt.Sprintf(`---
apiVersion: lasuite.startx.fr/v1alpha1
kind: Suite
metadata: {name: %[1]s, namespace: %[2]s}
spec:
  platformRef: {name: e2e-search}
  version: %[3]s
  domain: %[1]s.example.com
  identity:
    mode: private
    realm: %[1]s
    clients: {messages: {name: oidc}}
  apps:
    messages: {enabled: true}
`, name, searchNamespace, searchRelease)
		}
		path := filepath.Join(GinkgoT().TempDir(), "search.yaml")
		Expect(os.WriteFile(path, []byte(manifest), 0o600)).To(Succeed())
		_, err := kubectl(ns("create", "secret", "generic", "oidc", "--from-literal=clientId=messages",
			"--from-literal=clientSecret=not-used")...)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("apply", "-f", path)
		Expect(err).NotTo(HaveOccurred())

		By("waiting for the shared cluster, then the search connection of each Suite")
		for _, name := range []string{"a", "b"} {
			Eventually(condition("SearchReady", ns("suite", name)...)).WithTimeout(timeout).WithPolling(interval).
				Should(Equal("True/Reconciled"))
		}
		pods := []string{"-n", searchPlatformNamespace, "get", "pods",
			"-l", "opster.io/opensearch-cluster=e2e-search-opensearch"}
		opts, _ := kubectl(append(pods, "-o",
			`jsonpath={range .items[*].spec.containers[0].env[?(@.name=="OPENSEARCH_JAVA_OPTS")]}{.value}{end}`)...)
		resources, _ := kubectl(append(pods, "-o", "jsonpath={.items[*].spec.containers[0].resources}")...)
		_, _ = fmt.Fprintf(GinkgoWriter, "OpenSearch JVM options %q, resources %s\n", opts, resources)
		prefix, err := jsonpath("{.data.indexPrefix}", ns("secret", "a-messages-search")...)()
		Expect(err).NotTo(HaveOccurred())
		Expect(prefix).To(Equal("bHNuLWUyZS1zZWFyY2hfYV8="), "base64 of lsn-e2e-search_a_")

		By("proving the role as each Suite's user: its own index works, the other's is refused")
		job := fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata: {name: search-checks}
data:
  checks.sh: |
%s
---
apiVersion: batch/v1
kind: Job
metadata: {name: search-checks}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: checks
          image: %s
          command: [sh, /checks/checks.sh]
          # The restricted Pod Security standard that the namespace warns about (user 100 is curl_user).
          securityContext:
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            runAsUser: 100
            capabilities: {drop: [ALL]}
            seccompProfile: {type: RuntimeDefault}
          env:
            - {name: URL_A, valueFrom: {secretKeyRef: {name: a-messages-search, key: url}}}
            - {name: PREFIX_A, valueFrom: {secretKeyRef: {name: a-messages-search, key: indexPrefix}}}
            - {name: URL_B, valueFrom: {secretKeyRef: {name: b-messages-search, key: url}}}
            - {name: PREFIX_B, valueFrom: {secretKeyRef: {name: b-messages-search, key: indexPrefix}}}
          volumeMounts:
            - {name: checks, mountPath: /checks}
            - {name: ca, mountPath: /ca}
      volumes:
        - {name: checks, configMap: {name: search-checks}}
        - {name: ca, configMap: {name: a-opensearch-ca}}
`, indent(searchChecks, "    "), curlImage)
		jobPath := filepath.Join(GinkgoT().TempDir(), "checks.yaml")
		Expect(os.WriteFile(jobPath, []byte(job), 0o600)).To(Succeed())
		_, err = kubectl(ns("apply", "-f", jobPath)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(jsonpath("{.status.succeeded}{.status.failed}", ns("job", "search-checks")...)).
			WithTimeout(3 * time.Minute).WithPolling(interval).ShouldNot(BeEmpty())
		logs, _ := kubectl(ns("logs", "job/search-checks")...)
		_, _ = fmt.Fprintf(GinkgoWriter, "search checks:\n%s\n", logs)
		Expect(logs).NotTo(ContainSubstring("FAIL"))
		Expect(strings.Count(logs, "OK ")).To(Equal(12))

		By("deleting the user of a Suite with the Suite, and keeping the cluster")
		_, err = kubectl(ns("delete", "suite", "b", "--timeout=3m")...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() (string, error) {
			out, err := kubectl("-n", searchPlatformNamespace, "get", "opensearchuser", "-o", "name")
			return strings.TrimSpace(out), err
		}).WithTimeout(time.Minute).WithPolling(interval).Should(Equal("opensearchuser.opensearch.org/lsn-e2e-search.a"))
		_, err = kubectl("-n", searchPlatformNamespace, "get", "opensearchcluster", "e2e-search-opensearch")
		Expect(err).NotTo(HaveOccurred())
	})
})

// indent prefixes each line of s.
func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}

// serveSearchRelease runs a registry in the search namespace and pushes to it, through a
// port-forward, the suite release searchRelease: Messages with the capability
// opensearch-index-prefix. The chart is not pulled: only the Suite reads this release.
func serveSearchRelease() {
	GinkgoHelper()
	registry := fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata: {name: registry}
spec:
  selector: {matchLabels: {app: registry}}
  template:
    metadata: {labels: {app: registry}}
    spec:
      containers:
        - {name: registry, image: %s, ports: [{containerPort: 5000}]}
---
apiVersion: v1
kind: Service
metadata: {name: registry}
spec:
  selector: {app: registry}
  ports: [{port: 5000, targetPort: 5000}]
`, registryImage)
	path := filepath.Join(GinkgoT().TempDir(), "registry.yaml")
	Expect(os.WriteFile(path, []byte(registry), 0o600)).To(Succeed())
	_, err := kubectl("-n", searchNamespace, "apply", "-f", path)
	Expect(err).NotTo(HaveOccurred())
	_, err = kubectl("-n", searchNamespace, "rollout", "status", "deployment/registry", "--timeout=3m")
	Expect(err).NotTo(HaveOccurred())

	l, err := net.Listen("tcp", "127.0.0.1:0")
	Expect(err).NotTo(HaveOccurred())
	port := l.Addr().(*net.TCPAddr).Port
	Expect(l.Close()).To(Succeed())
	forward := exec.Command("kubectl", "-n", searchNamespace, "port-forward", "svc/registry", fmt.Sprintf("%d:5000", port))
	Expect(forward.Start()).To(Succeed())
	defer func() { _ = forward.Process.Kill(); _ = forward.Wait() }()
	host := fmt.Sprintf("127.0.0.1:%d", port)
	Eventually(func() error {
		c, err := net.DialTimeout("tcp", host, time.Second)
		if err == nil {
			_ = c.Close()
		}
		return err
	}).WithTimeout(30 * time.Second).WithPolling(time.Second).Should(Succeed())

	manifest := []byte(fmt.Sprintf(`apiVersion: %s
kind: %s
version: %s
minOperatorVersion: 0.6.0
apps:
  messages:
    chart:
      repository: oci://registry.example.com/charts/messages
      version: 0.1.0
      digest: sha256:%s
    capabilities: [%s]
`, release.APIVersion, release.Kind, searchRelease, strings.Repeat("0", 64), release.CapabilityOpenSearchIndexPrefix))
	_, err = release.Parse(manifest)
	Expect(err).NotTo(HaveOccurred(), "the test release is valid")

	ctx := context.Background()
	store := memory.New()
	layer := ocispec.Descriptor{MediaType: release.LayerMediaType, Digest: digest.FromBytes(manifest),
		Size: int64(len(manifest))}
	Expect(store.Push(ctx, layer, bytes.NewReader(manifest))).To(Succeed())
	desc, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, release.ArtifactType,
		oras.PackManifestOptions{Layers: []ocispec.Descriptor{layer}})
	Expect(err).NotTo(HaveOccurred())
	Expect(store.Tag(ctx, desc, searchRelease)).To(Succeed())
	repo, err := remote.NewRepository(host + "/releases/suite")
	Expect(err).NotTo(HaveOccurred())
	repo.PlainHTTP = true
	Eventually(func() error {
		_, err := oras.Copy(ctx, store, searchRelease, repo, searchRelease, oras.DefaultCopyOptions)
		return err
	}).WithTimeout(time.Minute).WithPolling(2 * time.Second).Should(Succeed())
}
