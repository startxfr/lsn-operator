//go:build e2e

/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The operator writes only in a namespace that the cluster admin enrolled (ADR-0028): the label of the platform for the
// namespace of a Suite, and the RoleBinding that gives the operator its tenant role. The tests do for their namespaces
// what the cluster admin does; the operator does not create the namespace of a platform either.
const (
	tenantRole             = "lsn-operator-tenant"
	operatorServiceAccount = "lsn-operator-controller-manager"
	// asOperator makes kubectl act as the ServiceAccount of the operator.
	asOperator = "--as=system:serviceaccount:" + operatorNamespace + ":" + operatorServiceAccount
)

// patchNamespace patches the Namespace object as the operator would: only the tenant role allows it.
func patchNamespace(name string) error {
	_, err := kubectl("patch", "namespace", name, asOperator, "--type=merge",
		"-p", `{"metadata":{"annotations":{"lasuite.startx.fr/e2e":"patched"}}}`)
	return err
}

// bindOperator gives the operator the right to write in a namespace.
func bindOperator(namespace string) {
	GinkgoHelper()
	_, err := kubectl("-n", namespace, "create", "rolebinding", tenantRole, "--clusterrole="+tenantRole,
		"--serviceaccount="+operatorNamespace+":"+operatorServiceAccount)
	Expect(err).NotTo(HaveOccurred())
}

// tenantNamespace makes the namespace of a Suite, enrolled for a platform.
func tenantNamespace(name, platform string) {
	GinkgoHelper()
	_, err := kubectl("create", "namespace", name)
	Expect(err).NotTo(HaveOccurred())
	_, err = kubectl("label", "namespace", name, "lasuite.startx.fr/tenant-of="+platform)
	Expect(err).NotTo(HaveOccurred())
	bindOperator(name)
}

// platformNamespace makes the namespace of a SuitePlatform, where the operator may write.
func platformNamespace(name string) {
	GinkgoHelper()
	_, err := kubectl("create", "namespace", name)
	Expect(err).NotTo(HaveOccurred())
	bindOperator(name)
}

var _ = Describe("Enrolment of the namespaces on kind", Ordered, func() {
	const timeout, interval = 2 * time.Minute, 2 * time.Second
	const (
		enrolled   = "lsn-e2e-enrolled"    // the label and the RoleBinding
		noBinding  = "lsn-e2e-no-binding"  // the label, no RoleBinding
		noLabel    = "lsn-e2e-no-label"    // the RoleBinding, no label
		otherLabel = "lsn-e2e-other-label" // the RoleBinding and the label of another platform
		adminOnly  = "lsn-e2e-admin-only"  // the operator bound to the admin role by the namespace admin, nothing else
	)
	testdata, _ := filepath.Abs(filepath.Join("testdata", "enrol"))
	suiteIn := func(namespace string) []string { return []string{"suite", "enrol", "-n", namespace} }

	BeforeAll(func() {
		platformNamespace("lasuite-enrol")
		_, err := kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())
		tenantNamespace(enrolled, "enrol")
		for _, ns := range []string{noBinding, noLabel, otherLabel} {
			_, err = kubectl("create", "namespace", ns)
			Expect(err).NotTo(HaveOccurred())
		}
		_, err = kubectl("label", "namespace", noBinding, "lasuite.startx.fr/tenant-of=enrol")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("label", "namespace", otherLabel, "lasuite.startx.fr/tenant-of=another")
		Expect(err).NotTo(HaveOccurred())
		bindOperator(noLabel)
		bindOperator(otherLabel)
		// What the admin of a namespace can do alone: give the operator every right that they hold themselves.
		_, err = kubectl("create", "namespace", adminOnly)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("-n", adminOnly, "create", "rolebinding", "self-made", "--clusterrole=admin",
			"--serviceaccount="+operatorNamespace+":"+operatorServiceAccount)
		Expect(err).NotTo(HaveOccurred())
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
		}
	})

	AfterAll(func() {
		for _, ns := range []string{enrolled, noBinding, noLabel, otherLabel} {
			_, _ = kubectl("delete", "suite", "enrol", "-n", ns, "--ignore-not-found", "--timeout=1m")
		}
		_, _ = kubectl("delete", "-f", filepath.Join(testdata, "platform.yaml"), "--ignore-not-found", "--timeout=1m")
		_, _ = kubectl("delete", "namespace", enrolled, noBinding, noLabel, otherLabel, adminOnly, "lasuite-enrol",
			"--ignore-not-found")
	})

	It("gives the operator the right to write only where the RoleBinding is", func() {
		// kubectl auth can-i exits with 1 on "no": the answer is read from the output.
		can := func(args ...string) string {
			out, _ := kubectl(append([]string{"auth", "can-i", asOperator}, args...)...)
			// For a resource that is not namespaced, kubectl warns first: the answer is the last line.
			lines := strings.Split(strings.TrimSpace(out), "\n")
			return strings.TrimSpace(lines[len(lines)-1])
		}
		Expect(can("create", "configmaps", "-n", enrolled)).To(Equal("yes"))
		// kubectl auth can-i cannot ask about the Namespace object of a namespace: it does the patch itself.
		patch := patchNamespace
		Expect(patch(enrolled)).To(Succeed())
		for _, ns := range []string{noBinding, "kube-system"} {
			Expect(can("create", "configmaps", "-n", ns)).To(Equal("no"), ns)
			Expect(patch(ns)).NotTo(Succeed(), ns)
		}
		// The binding of a namespace is not a right in the others, whatever they are labelled.
		Expect(can("create", "deployments.apps", "-n", noBinding)).To(Equal("no"))
		Expect(can("create", "namespaces")).To(Equal("no"))
		Expect(can("create", "clusterrolebindings.rbac.authorization.k8s.io")).To(Equal("no"))
	})

	It("applies nothing in a namespace that is not enrolled for the platform", func() {
		for _, ns := range []string{noBinding, noLabel, otherLabel} {
			_, err := kubectl("apply", "-n", ns, "-f", filepath.Join(testdata, "suite.yaml"))
			Expect(err).NotTo(HaveOccurred(), ns)
		}
		Eventually(condition("Degraded", suiteIn(noBinding)...), timeout, interval).Should(Equal("True/NamespaceNotManaged"))
		Eventually(condition("Degraded", suiteIn(noLabel)...), timeout, interval).Should(Equal("True/NamespaceNotEnrolled"))
		Eventually(condition("Degraded", suiteIn(otherLabel)...), timeout, interval).
			Should(Equal("True/NamespaceNotEnrolled"))
		// The operator reads, so the lists are the same as the ones of an empty namespace: no ConfigMap of its own,
		// no Secret, no workload, and no label other than the ones that the admin set.
		for _, ns := range []string{noBinding, noLabel, otherLabel} {
			out, err := kubectl("get", "configmaps,secrets,deployments,services,networkpolicies,roles,rolebindings",
				"-n", ns, "-l", "app.kubernetes.io/managed-by", "-o", "name")
			Expect(err).NotTo(HaveOccurred(), ns)
			Expect(strings.TrimSpace(out)).To(BeEmpty(), ns)
		}
		Expect(jsonpath(`{.metadata.labels}`, "namespace", noLabel)()).NotTo(ContainSubstring("tenant-of"))
	})

	It("does not take a right that the namespace admin gave for the tenant role (lsn-security F2)", func() {
		// The operator may create Secrets here, and everything else of the admin role, but not patch the Namespace object.
		out, _ := kubectl("auth", "can-i", asOperator, "create", "secrets", "-n", adminOnly)
		Expect(strings.TrimSpace(out)).To(Equal("yes"))
		Expect(patchNamespace(adminOnly)).NotTo(Succeed())
		_, err := kubectl("apply", "-n", adminOnly, "-f", filepath.Join(testdata, "docs.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("Degraded", "docs", "docs", "-n", adminOnly), timeout, interval).
			Should(Equal("True/NamespaceNotManaged"))
		out, err = kubectl("get", "deployments,jobs,configmaps,networkpolicies", "-n", adminOnly,
			"-l", "app.kubernetes.io/managed-by", "-o", "name")
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.TrimSpace(out)).To(BeEmpty())
	})

	It("works in the enrolled namespace", func() {
		_, err := kubectl("apply", "-n", enrolled, "-f", filepath.Join(testdata, "suite.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("Available", suiteIn(enrolled)...), timeout, interval).Should(Equal("True/Reconciled"))
	})
})
