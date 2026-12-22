//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/startxfr/lsn-operator/test/utils"
)

// operatorNamespace is where "make deploy" installs the operator (config/default).
const operatorNamespace = "lsn-operator-system"

// reconcileNamespace holds the Suite of the reconciliation tests.
const reconcileNamespace = "lsn-e2e-reconcile"

// kubectl runs kubectl from the project root and returns its output.
func kubectl(args ...string) (string, error) {
	return utils.Run(exec.Command("kubectl", args...))
}

// jsonpath reads one field of an object.
func jsonpath(path string, object ...string) func() (string, error) {
	return func() (string, error) {
		return kubectl(append(append([]string{"get"}, object...), "-o", "jsonpath="+path)...)
	}
}

// condition reads "<status>/<reason>" of one condition of an object.
func condition(condType string, object ...string) func() (string, error) {
	sel := fmt.Sprintf(`{.status.conditions[?(@.type==%q)]`, condType)
	return jsonpath(sel+".status}/"+sel+".reason}", object...)
}

// dumpOperatorLogs writes the operator logs and events to the Ginkgo output.
func dumpOperatorLogs() {
	out, _ := kubectl("-n", operatorNamespace, "logs", "deployment/lsn-operator-controller-manager", "--tail=200")
	_, _ = fmt.Fprintf(GinkgoWriter, "operator logs:\n%s\n", out)
	out, _ = kubectl("get", "events", "--all-namespaces", "--sort-by=.lastTimestamp")
	_, _ = fmt.Fprintf(GinkgoWriter, "events:\n%s\n", out)
}

var _ = Describe("reconciliation on kind", Ordered, func() {
	const timeout, interval = 2 * time.Minute, 2 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "reconcile"))
	platform := []string{"suiteplatform", "e2e"}
	suite := []string{"suite", "e2e", "-n", reconcileNamespace}

	BeforeAll(func() {
		tenantNamespace(reconcileNamespace, "e2e")
		platformNamespace("lasuite-e2e")
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
		}
	})

	AfterAll(func() {
		_, _ = kubectl("delete", "-f", filepath.Join(testdata, "suite.yaml"), "-n", reconcileNamespace,
			"--ignore-not-found", "--timeout=1m")
		_, _ = kubectl("delete", "-f", filepath.Join(testdata, "platform.yaml"), "--ignore-not-found", "--timeout=1m")
		_, _ = kubectl("delete", "namespace", reconcileNamespace, "lasuite-e2e", "--ignore-not-found")
	})

	It("detects Kubernetes, labels the platform namespace and makes the SuitePlatform Available", func() {
		_, err := kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())

		Eventually(condition("Available", platform...), timeout, interval).Should(Equal("True/Reconciled"))
		Expect(jsonpath("{.status.detectedPlatform}", platform...)()).To(Equal("kubernetes"))
		Expect(jsonpath("{.metadata.finalizers}", platform...)()).To(ContainSubstring("lasuite.startx.fr/finalizer"))
		Expect(jsonpath(`{.metadata.labels.lasuite\.startx\.fr/platform}`, "namespace", "lasuite-e2e")()).
			To(Equal("e2e"))
	})

	It("does not create the platform namespace again when it is deleted, and goes on when the cluster admin does", func() {
		_, err := kubectl("delete", "namespace", "lasuite-e2e", "--timeout=2m")
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("Degraded", platform...), timeout, interval).Should(Equal("True/NamespaceNotManaged"))
		gone, err := kubectl("get", "namespace", "lasuite-e2e", "--ignore-not-found", "-o", "name")
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.TrimSpace(gone)).To(BeEmpty(), "the operator created a namespace")
		platformNamespace("lasuite-e2e")
		Eventually(condition("Available", platform...), timeout, interval).Should(Equal("True/Reconciled"))
		Eventually(jsonpath(`{.metadata.labels.lasuite\.startx\.fr/platform}`, "namespace", "lasuite-e2e"),
			timeout, interval).Should(Equal("e2e"))
	})

	It("makes a Suite Available once its SuitePlatform is", func() {
		_, err := kubectl("apply", "-n", reconcileNamespace, "-f", filepath.Join(testdata, "suite.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("Available", suite...), timeout, interval).Should(Equal("True/Reconciled"))
		Expect(jsonpath("{.status.observedGeneration}", suite...)()).To(Equal("1"))
	})

	It("keeps the SuitePlatform while a Suite references it, then deletes it", func() {
		_, err := kubectl("delete", "suiteplatform", "e2e", "--wait=false")
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("Degraded", platform...), timeout, interval).Should(Equal("True/InUse"))
		Eventually(condition("Degraded", suite...), timeout, interval).Should(Equal("True/PlatformNotReady"))

		By("deleting the Suite, which releases the SuitePlatform")
		_, err = kubectl("delete", "suite", "e2e", "-n", reconcileNamespace, "--timeout=1m")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("wait", "--for=delete", "suiteplatform/e2e", "--timeout=1m")
		Expect(err).NotTo(HaveOccurred())

		By("checking that the platform namespace is kept")
		Expect(jsonpath("{.status.phase}", "namespace", "lasuite-e2e")()).To(Equal("Active"))
	})
})
