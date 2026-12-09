/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/startxfr/lsn-operator/test/utils"
)

const testNamespace = "lsn-e2e"

var _ = Describe("v1alpha1 API on kind", Ordered, func() {
	BeforeAll(func() {
		_, err := utils.Run(exec.Command("kubectl", "create", "namespace", testNamespace))
		Expect(err).NotTo(HaveOccurred())
	})

	AfterAll(func() {
		_, _ = utils.Run(exec.Command("kubectl", "delete", "-k", "config/samples", "-n", testNamespace,
			"--ignore-not-found"))
		_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", testNamespace, "--ignore-not-found"))
	})

	It("serves the six kinds", func() {
		out, err := utils.Run(exec.Command("kubectl", "api-resources", "--api-group=lasuite.startx.fr",
			"-o", "name"))
		Expect(err).NotTo(HaveOccurred())
		for _, r := range lasuiteResources {
			Expect(out).To(ContainSubstring(r + ".lasuite.startx.fr"))
		}
	})

	It("accepts the samples", func() {
		_, err := utils.Run(exec.Command("kubectl", "apply", "-k", "config/samples", "-n", testNamespace))
		Expect(err).NotTo(HaveOccurred())
	})

	// A namespace of its own: the samples reuse Suite names, such as acme, that the
	// samples above created in testNamespace with another platform. Not lsn-e2e-identity:
	// the managed Keycloak spec deletes that one, and the specs run in random order.
	It("accepts the identity cases of the user guide", func() {
		const ns = "lsn-e2e-identity-samples"
		_, err := utils.Run(exec.Command("kubectl", "create", "namespace", ns))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() {
			_, _ = utils.Run(exec.Command("kubectl", "delete", "namespace", ns, "--ignore-not-found"))
		})
		_, err = utils.Run(exec.Command("kubectl", "apply", "--dry-run=server", "-n", ns,
			"-f", "config/samples/identity"))
		Expect(err).NotTo(HaveOccurred())
	})

	It("applies the defaults", func() {
		out, err := utils.Run(exec.Command("kubectl", "get", "suiteplatform", "prod",
			"-o", "jsonpath={.spec.releases.repository}"))
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(Equal("oci://quay.io/startx_lsn/releases/suite"))
	})

	It("refuses to change an immutable field", func() {
		_, err := utils.Run(exec.Command("kubectl", "patch", "suite", "acme", "-n", testNamespace,
			"--type=merge", "-p", `{"spec":{"platformRef":{"name":"dev"}}}`))
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("platformRef is immutable"))
	})

	// Absolute paths: utils.Run runs kubectl from the project root.
	dir, _ := filepath.Abs(filepath.Join("testdata", "invalid"))
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	for _, f := range files {
		It("refuses "+filepath.Base(f), func() {
			want := expectedMessage(f)
			Expect(want).NotTo(BeEmpty(), "%s needs a '# expect: <message>' first line", f)
			_, err := utils.Run(exec.Command("kubectl", "apply", "-n", testNamespace, "-f", f))
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring(want))
		})
	}
})

// expectedMessage reads the "# expect: <message>" first line of a test case.
func expectedMessage(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	if s.Scan() {
		if msg, ok := strings.CutPrefix(s.Text(), "# expect: "); ok {
			return msg
		}
	}
	return ""
}
