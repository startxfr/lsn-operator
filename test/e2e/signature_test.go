/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package e2e

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"oras.land/oras-go/v2/errdef"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// signatureNamespace holds the Suite of the signature test.
const signatureNamespace = "lsn-e2e-signature"

// The operator verifies the signature of the suite releases it reads (ADR-0027): against the real registry,
// the release that was published from devel is refused, and the release that was published from main is
// accepted. The e2e operator runs with the check off; this test turns it on for its own duration, by
// adding the flag last (the last one wins), and puts it off again at the end.
var _ = Describe("The signature of the suite releases on kind", Ordered, func() {
	const interval = 2 * time.Second
	testdata, _ := filepath.Abs(filepath.Join("testdata", "signature"))
	ns := func(args ...string) []string { return append(args, "-n", signatureNamespace) }
	suite := ns("suite", "signature")

	setMode := func(mode string) {
		GinkgoHelper()
		patch := fmt.Sprintf(`[{"op":"add","path":"/spec/template/spec/containers/0/args/-",`+
			`"value":"--release-signature=%s"}]`, mode)
		_, err := kubectl("-n", operatorNamespace, "patch", "deployment/lsn-operator-controller-manager",
			"--type=json", "-p", patch)
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("-n", operatorNamespace, "rollout", "status", "deployment/lsn-operator-controller-manager",
			"--timeout=3m")
		Expect(err).NotTo(HaveOccurred())
	}

	// alpha.12 is published from main when main is promoted. Until it is on the registry, the second spec is
	// skipped and says so, so that a CI run is not red on purpose; the first spec runs.
	alpha12 := false

	BeforeAll(func() {
		_, err := release.Fetch(context.Background(), release.Source{Repository: lasuitev1alpha1.DefaultReleaseRepository},
			"2027.1.0-alpha.12")
		// Only "not found" means that main has not published it. Any other error (a limit of the registry, a
		// timeout, DNS) fails the test: it must not skip the one test that proves the enforcement.
		if err != nil && !errors.Is(err, errdef.ErrNotFound) {
			Fail(fmt.Sprintf("cannot tell whether suite release 2027.1.0-alpha.12 is published: %v", err))
		}
		alpha12 = err == nil
		_, err = kubectl("create", "namespace", signatureNamespace)
		Expect(err).NotTo(HaveOccurred())
		setMode("enforce")
		_, err = kubectl("apply", "-f", filepath.Join(testdata, "platform.yaml"))
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl(ns("apply", "-f", filepath.Join(testdata, "suite.yaml"))...)
		Expect(err).NotTo(HaveOccurred())
	})

	AfterAll(func() {
		_, _ = kubectl(ns("delete", "suite", "signature", "--ignore-not-found", "--timeout=3m")...)
		_, _ = kubectl("delete", "suiteplatform", "e2e-signature", "--ignore-not-found", "--timeout=2m")
		_, _ = kubectl("delete", "namespace", signatureNamespace, "lsn-e2e-signature-platform", "--ignore-not-found",
			"--timeout=3m")
		setMode("off")
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			dumpOperatorLogs()
			out, _ := kubectl(ns("get", "suite", "signature", "-o", "yaml")...)
			_, _ = fmt.Fprintf(GinkgoWriter, "Suite:\n%s\n", out)
		}
	})

	It("refuses a release that was published from devel", func() {
		Eventually(condition("ReleaseResolved", suite...)).WithTimeout(3 * time.Minute).WithPolling(interval).
			Should(Equal("False/SignatureInvalid"))
		Expect(jsonpath(`{.status.conditions[?(@.type=="ReleaseResolved")].message}`, suite...)()).
			To(ContainSubstring("refs/heads/main"), "the message names the signer that is expected")
	})

	It("accepts the release that was published from main", func() {
		if !alpha12 {
			Skip("suite release 2027.1.0-alpha.12 is not published yet: it is published when main is promoted")
		}
		_, err := kubectl(ns("patch", "suite", "signature", "--type=merge", "-p",
			`{"spec":{"version":"2027.1.0-alpha.12"}}`)...)
		Expect(err).NotTo(HaveOccurred())
		Eventually(condition("ReleaseResolved", suite...)).WithTimeout(3 * time.Minute).WithPolling(interval).
			Should(Equal("True/Resolved"))
		Eventually(jsonpath("{.status.releaseDigests}", suite...)).WithTimeout(time.Minute).WithPolling(interval).
			Should(ContainSubstring("2027.1.0-alpha.12"), "the digest of the verified release is recorded")
	})
})
