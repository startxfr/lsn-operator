/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/startxfr/lsn-operator/test/utils"
)

// defaultManagerImage is the operator image built and loaded into kind for the tests. It
// is never pushed: the tag only exists on this machine and in the kind node.
const defaultManagerImage = "localhost/lsn-operator:e2e"

// managerImage is the operator image of the tests. With E2E_IMAGE, an image already in the
// local container engine (built once by CI for every e2e job), the tests do not build one.
var managerImage = func() string {
	if img := os.Getenv("E2E_IMAGE"); img != "" {
		return img
	}
	return defaultManagerImage
}()

// lasuiteResources are the plural names of the six kinds. Suites come before suiteplatforms,
// the order in which AfterSuite deletes them (a SuitePlatform waits for its Suites).
var lasuiteResources = []string{"suites", "suiteplatforms", "docs", "drives", "messages", "filescanners"}

// TestE2E runs the end-to-end tests on a kind cluster (KIND_CLUSTER, default "lsn-operator-e2e"):
// the operator image is built, loaded into kind and deployed with "make deploy", then the
// tests check the API on real objects and the reconciliation (WP-0001, v0.2). E2E_IMAGE
// names an image to use instead of building one.
func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting lsn-operator e2e suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	if os.Getenv("E2E_IMAGE") == "" {
		By("building the operator image")
		_, err := utils.Run(exec.Command("make", "docker-build", "IMG="+managerImage))
		Expect(err).NotTo(HaveOccurred(), "failed to build the operator image")
	} else {
		By("using the operator image of E2E_IMAGE: " + managerImage)
	}

	By("loading the operator image into kind")
	Expect(utils.LoadImageToKindClusterWithName(managerImage)).To(Succeed(), "failed to load the image into kind")

	By("deploying the operator and its CRDs")
	_, err := utils.Run(exec.Command("make", "deploy", "IMG="+managerImage))
	Expect(err).NotTo(HaveOccurred(), "failed to deploy the operator")

	// The e2e tests run the suite releases that are published, which are signed from devel or not at all,
	// and some run a release from a registry without TLS: the signature check has its own tests (unit, and
	// the real signature of a published image). Here it is off.
	By("turning the check of the signature of the releases off for these tests")
	_, err = utils.Run(exec.Command("kubectl", "-n", operatorNamespace, "patch",
		"deployment/lsn-operator-controller-manager", "--type=json",
		"-p", `[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--release-signature=off"}]`))
	Expect(err).NotTo(HaveOccurred(), "failed to turn the signature check off")

	By("waiting for the CRDs to be established")
	args := make([]string, 0, 3+len(lasuiteResources))
	args = append(args, "wait", "--for=condition=Established", "--timeout=2m")
	for _, r := range lasuiteResources {
		args = append(args, "crd/"+r+".lasuite.startx.fr")
	}
	_, err = utils.Run(exec.Command("kubectl", args...))
	Expect(err).NotTo(HaveOccurred(), "the CRDs are not established")

	By("waiting for the operator to be ready")
	_, err = utils.Run(exec.Command("kubectl", "-n", operatorNamespace, "rollout", "status",
		"deployment/lsn-operator-controller-manager", "--timeout=3m"))
	Expect(err).NotTo(HaveOccurred(), "the operator is not ready")
})

var _ = AfterSuite(func() {
	By("deleting the lasuite objects while the operator still runs, for their finalizers")
	for _, kind := range lasuiteResources[:2] {
		_, _ = utils.Run(exec.Command("kubectl", "delete", kind, "--all", "--all-namespaces",
			"--ignore-not-found", "--timeout=2m"))
	}
	By("checking that the operator was never refused by the API server (ADR-0028: the tenant role is enough)")
	logs, err := utils.Run(exec.Command("kubectl", "-n", operatorNamespace, "logs",
		"deployment/lsn-operator-controller-manager", "--tail=-1"))
	if err == nil {
		var refused []string
		for _, line := range strings.Split(logs, "\n") {
			if strings.Contains(line, " is forbidden: ") {
				refused = append(refused, line)
			}
		}
		_, _ = fmt.Fprintf(GinkgoWriter, "%d lines of the operator log say forbidden\n", len(refused))
		Expect(refused).To(BeEmpty(), "the operator lacks a right: add it to the markers of the controllers")
	}
	By("removing the operator and its CRDs")
	_, _ = utils.Run(exec.Command("make", "undeploy", "ignore-not-found=true"))
})
