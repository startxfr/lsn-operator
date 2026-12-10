//go:build e2e
// +build e2e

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
)

// The NetworkPolicies of a Suite (ADR-0019, v0.8) are only tested where the CNI enforces
// them. This container checks it on the kind cluster of the e2e tests, without the
// operator: a server in one namespace, a client in it and one in another namespace, then
// a default deny of ingress, an allow from the same namespace, and an allow from the
// other namespace by its name (kubernetes.io/metadata.name), the way the operator will
// name the Suite namespaces. If kind stops enforcing NetworkPolicy, this fails first.
var _ = Describe("NetworkPolicy enforcement on kind", Ordered, func() {
	const (
		server = "lsn-e2e-netpol-a"
		other  = "lsn-e2e-netpol-b"
	)

	BeforeAll(func() {
		for _, ns := range []string{server, other} {
			_, err := kubectl("create", "namespace", ns)
			Expect(err).NotTo(HaveOccurred())
		}
		_, err := kubectl("-n", server, "run", "srv", "--image="+proxyImage, "--port=8080", "-l", "app=srv")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("-n", server, "expose", "pod", "srv", "--port=80", "--target-port=8080")
		Expect(err).NotTo(HaveOccurred())
		for _, ns := range []string{server, other} {
			_, err = kubectl("-n", ns, "run", "cli", "--image="+curlImage, "-l", "app=cli", "--command", "--", "sleep", "3600")
			Expect(err).NotTo(HaveOccurred())
		}
		for _, ns := range []string{server, other} {
			_, err = kubectl("-n", ns, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=3m")
			Expect(err).NotTo(HaveOccurred())
		}
	})

	AfterAll(func() {
		for _, ns := range []string{server, other} {
			_, _ = kubectl("delete", "namespace", ns, "--ignore-not-found", "--wait=false")
		}
	})

	// probe answers the HTTP status that the client of ns gets from the server, or "000"
	// when the connection is refused or times out.
	probe := func(ns string) func() string {
		return func() string {
			out, _ := kubectl("-n", ns, "exec", "cli", "--", "curl", "-s", "-o", "/dev/null", "-m", "3",
				"-w", "%{http_code}", "http://srv."+server+".svc/")
			// On a refused connection kubectl adds "command terminated with exit code
			// ..." after the code that curl prints.
			out = strings.TrimSpace(out)
			if len(out) > 3 {
				out = out[:3]
			}
			return out
		}
	}
	apply := func(manifest string) {
		GinkgoHelper()
		path := filepath.Join(GinkgoT().TempDir(), "policy.yaml")
		Expect(os.WriteFile(path, []byte(manifest), 0o600)).To(Succeed())
		_, err := kubectl("-n", server, "apply", "-f", path)
		Expect(err).NotTo(HaveOccurred())
	}

	It("lets every namespace in without a policy", func() {
		Eventually(probe(server)).WithTimeout(time.Minute).Should(Equal("200"))
		Eventually(probe(other)).WithTimeout(time.Minute).Should(Equal("200"))
	})

	It("refuses another namespace under a default deny with an allow from the same namespace", func() {
		apply(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny-ingress}
spec: {podSelector: {}, policyTypes: [Ingress]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-same-namespace}
spec:
  podSelector: {}
  ingress: [{from: [{podSelector: {}}]}]
`)
		Eventually(probe(other)).WithTimeout(time.Minute).WithPolling(3 * time.Second).Should(Equal("000"))
		Consistently(probe(server)).WithTimeout(10 * time.Second).WithPolling(3 * time.Second).Should(Equal("200"))
	})

	It("lets a namespace in by its name", func() {
		apply(`apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-other}
spec:
  podSelector: {matchLabels: {app: srv}}
  ingress:
    - from:
        - namespaceSelector:
            matchExpressions:
              - {key: kubernetes.io/metadata.name, operator: In, values: [` + other + `]}
      ports: [{port: 8080}]
`)
		Eventually(probe(other)).WithTimeout(time.Minute).WithPolling(3 * time.Second).Should(Equal("200"))
	})
})
