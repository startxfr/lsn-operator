/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on d11615fd (zz_revb22_warn_test.go), with TestRevB22TheWarningMarginAndTheCRDBound only (N-8 of lsn-main's addendum 1).

// Reviewer B (RBAC and failure modes) of the gate on d11615fd: Q4, the bound of endpointChangedWarning. Fake names only.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// Q4: the fixed text, the margin left under capNote with a realm of 255 bytes and a platform of 253, the CRD bound of the realm, and
// the first realm length (with a platform of 253) whose Warning loses its guard. Expected: PASS on d11615fd (a measurement).
func TestRevB22TheWarningMarginAndTheCRDBound(t *testing.T) {
	const guard = ", at the address of your records, under the guard of identity.md"
	fixed := len(fmt.Sprintf(endpointChangedWarning, "", ""))
	margin := eventNoteMax - fixed - 255 - 253
	crd, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suites.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	bound := strings.Contains(string(crd), "it names an existing realm.\n                    maxLength: 255\n"+
		"                    pattern: ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
	first := 0
	for r := 255; r <= 1024 && first == 0; r++ {
		rec := events.NewFakeRecorder(1)
		(&SuiteReconciler{Recorder: rec}).warn(&lasuitev1alpha1.Suite{}, "IdentityEndpointChanged", endpointChangedWarning,
			strings.Repeat("r", r), strings.Repeat("p", 253))
		if note := <-rec.Events; !strings.HasSuffix(note, guard) {
			first = r
		}
	}
	t.Logf("fixed text %d bytes; margin with 255+253: %d bytes; spec.identity.realm maxLength 255 and ASCII pattern in the CRD: %v; "+
		"first realm length that loses the guard with a platform of 253: %d", fixed, margin, bound, first)
	if margin < 0 || !bound {
		t.Errorf("margin %d, CRD bound %v", margin, bound)
	}
}
