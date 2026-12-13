/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"encoding/json"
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
	// The API server never refuses the operator when the tenant role is enough (ADR-0028). The refusals can show in the
	// conditions and in the events, which are read before the objects go, and in the log, read after. A check that cannot
	// read what it checks fails. The operator is removed first of all, so that a failure leaves nothing behind.
	problems := refusalsInObjects()
	By("deleting the lasuite objects while the operator still runs, for their finalizers")
	for _, kind := range lasuiteResources[:2] {
		_, _ = utils.Run(exec.Command("kubectl", "delete", kind, "--all", "--all-namespaces",
			"--ignore-not-found", "--timeout=2m"))
	}
	problems = append(problems, refusalsInLogs()...)
	By("removing the operator and its CRDs")
	_, _ = utils.Run(exec.Command("make", "undeploy", "ignore-not-found=true"))
	_, _ = fmt.Fprintf(GinkgoWriter, "%d signs that the operator was refused by the API server\n", len(problems))
	Expect(problems).To(BeEmpty(), "the operator lacks a right: add it to the markers of the controllers")
})

const forbidden = " is forbidden: "

// refusalsInObjects looks for a refusal of the API server in the messages of the conditions of the lasuite
// resources and in the events that the operator emitted.
func refusalsInObjects() []string {
	By("checking the conditions and the events for refusals of the API server")
	var problems []string
	out, err := utils.Run(exec.Command("kubectl", "get", strings.Join(lasuiteResources, ","), "--all-namespaces",
		"-o", "json"))
	if err != nil {
		return append(problems, "the lasuite resources cannot be read: "+err.Error())
	}
	var list struct {
		Items []struct {
			Kind     string `json:"kind"`
			Metadata struct{ Namespace, Name string }
			Status   struct {
				Conditions []struct{ Type, Message string }
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return append(problems, "the lasuite resources cannot be decoded: "+err.Error())
	}
	for _, item := range list.Items {
		for _, c := range item.Status.Conditions {
			if strings.Contains(c.Message, forbidden) {
				problems = append(problems, fmt.Sprintf("%s %s/%s condition %s: %s", item.Kind, item.Metadata.Namespace,
					item.Metadata.Name, c.Type, c.Message))
			}
		}
	}
	out, err = utils.Run(exec.Command("kubectl", "get", "events", "--all-namespaces", "-o", "json"))
	if err != nil {
		return append(problems, "the events cannot be read: "+err.Error())
	}
	var events struct {
		Items []struct {
			Message             string `json:"message"`
			Note                string `json:"note"`
			ReportingController string `json:"reportingController"`
			Source              struct{ Component string }
		}
	}
	if err := json.Unmarshal([]byte(out), &events); err != nil {
		return append(problems, "the events cannot be decoded: "+err.Error())
	}
	for _, e := range events.Items {
		fromOperator := strings.Contains(e.ReportingController, "lsn-operator") ||
			strings.Contains(e.Source.Component, "lsn-operator")
		if fromOperator &&
			(strings.Contains(e.Message, forbidden) || strings.Contains(e.Note, forbidden)) {
			problems = append(problems, "event: "+e.Message+e.Note)
		}
	}
	return problems
}

// refusalsInLogs looks for a refusal of the API server in the log of the operator, and in the log of its previous
// container when it restarted.
func refusalsInLogs() []string {
	By("checking the log of the operator for refusals of the API server")
	var problems []string
	scan := func(what string, args ...string) {
		logs, err := utils.Run(exec.Command("kubectl", append([]string{"-n", operatorNamespace, "logs",
			"deployment/lsn-operator-controller-manager", "--tail=-1"}, args...)...))
		if err != nil {
			problems = append(problems, what+" cannot be read: "+err.Error())
			return
		}
		for _, line := range strings.Split(logs, "\n") {
			if strings.Contains(line, forbidden) {
				problems = append(problems, what+": "+line)
			}
		}
	}
	scan("the log of the operator")
	restarts, err := utils.Run(exec.Command("kubectl", "-n", operatorNamespace, "get", "pods", "-o",
		"jsonpath={.items[*].status.containerStatuses[*].restartCount}"))
	switch {
	case err != nil:
		problems = append(problems, "the restarts of the operator cannot be read: "+err.Error())
	case strings.TrimSpace(strings.NewReplacer("0", "", " ", "").Replace(restarts)) != "":
		scan("the previous log of the operator", "--previous")
	}
	return problems
}
