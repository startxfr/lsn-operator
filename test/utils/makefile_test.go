/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package utils

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// makeDryRun runs `make -n` on targets in the root of the repository, with no cluster and no kind: -n prints the
// recipes and runs none of them.
func makeDryRun(t *testing.T, args ...string) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("make", append([]string{"-n"}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "KUBECONFIG=/dev/null", "E2E_KUBECONFIG=/e2e.kubeconfig")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %v: %v\n%s", args, err, out)
	}
	return string(out), root
}

// TestE2EKubeconfigPath: make test-e2e hands kind and the tests one kubeconfig, an absolute file in bin/ of the
// checkout, whatever the environment says. On 2026-12-22 a := of LOCALBIN, defined further down, gave
// /e2e.kubeconfig and every e2e shard of CI failed in setup-test-e2e.
func TestE2EKubeconfigPath(t *testing.T) {
	// The command line cannot point it elsewhere either (override), nor through bin/.. (lsn-security on 260b993).
	out, root := makeDryRun(t, "setup-test-e2e", "test-e2e", "KIND_CLUSTER=x", "KIND_NODE_IMAGE=img", "E2E_PREPARE=",
		"E2E_KUBECONFIG=/e2e.kubeconfig")
	want := filepath.Join(root, "bin", "e2e.kubeconfig")
	for _, line := range []string{
		"--kubeconfig " + want,
		"kind get kubeconfig --name x > " + want,
		"LSN_E2E=1 KUBECONFIG=" + want + " KIND_CLUSTER=x go test -tags e2e ./test/e2e/",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("make -n test-e2e does not run %q:\n%s", line, out)
		}
	}
	if strings.Contains(out, " /e2e.kubeconfig") || strings.Contains(out, "=/e2e.kubeconfig") {
		t.Errorf("a kubeconfig at the root, from the environment or an unset variable:\n%s", out)
	}
	if strings.Count(out, "not a file in "+root+"/bin: refused") != 2 || strings.Count(out, "has a ..: refused") != 2 {
		t.Errorf("setup-test-e2e and test-e2e must both check the path first, .. included:\n%s", out)
	}
}
