//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	networkingv1 "k8s.io/api/networking/v1"
	"sigs.k8s.io/yaml"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// N1 and N2-min of WP-0013, on a kind cluster whose CNI enforces NetworkPolicy. The policies are
// the ones of infra.SuitePolicies, applied as the operator applies them, without the operator:
//   - N1: the pods of the CloudNativePG operator are let in to the PostgreSQL pods of a Suite from
//     the namespace that runs the operator, and not from another namespace where a pod carries the
//     same label.
//   - N2-min: with the egress policy, a pod of the Suite namespace still reaches DNS and the pods
//     of another namespace, and the object holds the exceptions for the metadata addresses. kind
//     cannot prove the block of the address itself: kindnet does not apply a policy to the traffic
//     from a pod to the node (a deny-all egress still reaches a server on the host network of the
//     node, seen by hand when this test was written, and not part of it), and the metadata service
//     of a cloud is served by the node. That block is proven on the OpenShift lab (OVN-Kubernetes),
//     by hand (hack of lsn-startx-context, imds-check).
var _ = Describe("NetworkPolicies of the operator: N1 and N2-min on kind", Ordered, func() {
	const (
		suiteNS   = "lsn-e2e-np-suite"
		cnpgNS    = "lsn-e2e-np-cnpg"
		otherNS   = "lsn-e2e-np-other"
		serveHTTP = `while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n` +
			`Connection: close\r\n\r\nok' | nc -l -p %s; done`
	)

	params := infra.SuitePolicyParams{
		Namespace: suiteNS, Suite: "np",
		CloudNativePGNamespace: cnpgNS, OpenSearchOperatorNamespace: "lsn-e2e-np-search",
	}

	// probe answers the HTTP status that curl gets, or "000" when the connection is refused or
	// times out. kubectl adds "command terminated with exit code ..." after the code.
	probe := func(ns, url string) func() string {
		return func() string {
			out, _ := kubectl("-n", ns, "exec", "cli", "--", "curl", "-s", "-k", "-o", "/dev/null", "-m", "3",
				"-w", "%{http_code}", url)
			out = strings.TrimSpace(out)
			if len(out) > 3 {
				out = out[:3]
			}
			return out
		}
	}
	applyPolicies := func(policies ...*networkingv1.NetworkPolicy) {
		GinkgoHelper()
		docs := make([]string, 0, len(policies))
		for _, np := range policies {
			raw, err := yaml.Marshal(np)
			Expect(err).NotTo(HaveOccurred())
			docs = append(docs, string(raw))
		}
		path := filepath.Join(GinkgoT().TempDir(), "policies.yaml")
		Expect(os.WriteFile(path, []byte(strings.Join(docs, "---\n")), 0o600)).To(Succeed())
		_, err := kubectl("apply", "-f", path)
		Expect(err).NotTo(HaveOccurred())
	}
	named := func(suffix string) *networkingv1.NetworkPolicy {
		GinkgoHelper()
		if suffix == infra.EgressNoMetadataSuffix {
			return infra.EgressNoMetadata(suiteNS, "np-"+suffix, infra.PolicyLabels("np"))
		}
		for _, np := range infra.SuitePolicies(params) {
			if np.Name == "np-"+suffix {
				return np
			}
		}
		Fail("no policy np-" + suffix)
		return nil
	}
	serve := func(ns, name, port string, labels ...string) {
		GinkgoHelper()
		args := make([]string, 0, 6+2*len(labels))
		args = append(args, "-n", ns, "run", name, "--image="+curlImage, "--command")
		for _, l := range labels {
			args = append(args, "-l", l)
		}
		_, err := kubectl(append(args, "--", "sh", "-c", strings.Replace(serveHTTP, "%s", port, 1))...)
		Expect(err).NotTo(HaveOccurred())
	}
	client := func(ns string, labels ...string) {
		GinkgoHelper()
		args := make([]string, 0, 6+2*len(labels))
		args = append(args, "-n", ns, "run", "cli", "--image="+curlImage, "--command")
		for _, l := range labels {
			args = append(args, "-l", l)
		}
		_, err := kubectl(append(args, "--", "sleep", "3600")...)
		Expect(err).NotTo(HaveOccurred())
	}

	BeforeAll(func() {
		for _, ns := range []string{suiteNS, cnpgNS, otherNS} {
			_, err := kubectl("create", "namespace", ns)
			Expect(err).NotTo(HaveOccurred())
		}
		// the PostgreSQL pod of the Suite: the label of a CloudNativePG cluster, the instance manager port
		serve(suiteNS, "pg", "8000", "cnpg.io/cluster=db")
		// a client in the Suite namespace, to test the egress
		client(suiteNS, "app=cli")
		// the CloudNativePG operator, in its namespace, and a pod with the same label elsewhere
		client(cnpgNS, "app.kubernetes.io/name=cloudnative-pg")
		client(otherNS, "app.kubernetes.io/name=cloudnative-pg")
		// a server of another namespace, with no policy, that the Suite namespace must still reach
		serve(otherNS, "srv", "8000", "app=srv")
		var err error
		for _, ns := range []string{suiteNS, cnpgNS, otherNS} {
			_, err = kubectl("-n", ns, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=5m")
			Expect(err).NotTo(HaveOccurred())
		}
	})

	AfterAll(func() {
		for _, ns := range []string{suiteNS, cnpgNS, otherNS} {
			_, _ = kubectl("delete", "namespace", ns, "--ignore-not-found", "--wait=false")
		}
	})

	pg := "http://pg." + suiteNS + ".svc:8000/"
	It("reaches the PostgreSQL pod from anywhere before a policy", func() {
		_, err := kubectl("-n", suiteNS, "expose", "pod", "pg", "--port=8000")
		Expect(err).NotTo(HaveOccurred())
		Eventually(probe(cnpgNS, pg)).WithTimeout(time.Minute).Should(Equal("200"))
		Eventually(probe(otherNS, pg)).WithTimeout(time.Minute).Should(Equal("200"))
	})

	It("N1: lets in the CloudNativePG operator of its namespace, and not the same label elsewhere", func() {
		applyPolicies(named("deny-ingress"), named("allow-cloudnative-pg"))
		Eventually(probe(otherNS, pg)).WithTimeout(time.Minute).WithPolling(3 * time.Second).Should(Equal("000"))
		Consistently(probe(cnpgNS, pg)).WithTimeout(10 * time.Second).WithPolling(3 * time.Second).Should(Equal("200"))
	})

	It("N2-min: the egress policy keeps the cluster, DNS and the API server reachable and holds the exceptions", func() {
		applyPolicies(named("egress-no-metadata"))
		out, err := kubectl("-n", suiteNS, "get", "networkpolicy", "np-egress-no-metadata", "-o",
			"jsonpath={.spec.policyTypes} {range .spec.egress[0].to[*]}{.ipBlock.cidr}={.ipBlock.except} {end}")
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(ContainSubstring(`["Egress"]`))
		Expect(out).To(MatchRegexp(`0\.0\.0\.0/0=\[[^\]]*"169\.254\.169\.254/32"`))
		Expect(out).To(MatchRegexp(`::/0=\[[^\]]*"fd00:ec2::254/128"`))
		By("DNS and the pods of another namespace are still reached")
		_, err = kubectl("-n", otherNS, "expose", "pod", "srv", "--port=8000")
		Expect(err).NotTo(HaveOccurred())
		Eventually(probe(suiteNS, "http://srv."+otherNS+".svc:8000/")).WithTimeout(time.Minute).
			WithPolling(3 * time.Second).Should(Equal("200"))
		By("the API server is reached from a Suite pod: 200 or 401, 403 (an answer), never 000")
		// This runs on kindnet, which does not police the traffic to the node: the probe only catches an egress
		// policy that cuts everything. It does not catch the Cilium case (the pods lose the API server with the
		// default policy-cidr-match-mode); that advice is documented and untested.
		Expect(probe(suiteNS, "https://kubernetes.default.svc/livez")()).To(BeElementOf("200", "401", "403"),
			"the API server must answer a pod of the namespace with the egress policy")
	})
})
