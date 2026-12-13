/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// The operator writes only in a namespace that the cluster admin enrolled (ADR-0028): the label of the platform for the
// namespace of a Suite, and the RoleBinding that gives the operator its tenant role. The tests do for their namespaces
// what the cluster admin does; the operator does not create the namespace of a platform either.
const (
	tenantRole             = "lsn-operator-tenant"
	operatorServiceAccount = "lsn-operator-controller-manager"
)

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
