/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"fmt"
	"os/exec"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/startxfr/lsn-operator/test/utils"
)

// TestE2E runs the end-to-end tests on a kind cluster (KIND_CLUSTER, default "lsn").
// v0.1 installs the CRDs and checks the API on real objects. The manager image, its
// deployment and the reconciliation tests arrive with v0.2 (WP-0001).
func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting lsn-operator e2e suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	By("installing the CRDs")
	_, err := utils.Run(exec.Command("make", "install"))
	Expect(err).NotTo(HaveOccurred(), "failed to install the CRDs")

	By("waiting for the CRDs to be established")
	args := []string{"wait", "--for=condition=Established", "--timeout=2m"}
	for _, r := range []string{"suiteplatforms", "suites", "docs", "drives", "messages", "filescanners"} {
		args = append(args, "crd/"+r+".lasuite.startx.fr")
	}
	_, err = utils.Run(exec.Command("kubectl", args...))
	Expect(err).NotTo(HaveOccurred(), "the CRDs are not established")
})

var _ = AfterSuite(func() {
	By("removing the CRDs")
	_, _ = utils.Run(exec.Command("make", "uninstall", "ignore-not-found=true"))
})
