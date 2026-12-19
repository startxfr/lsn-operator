/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"strings"
	"testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestViolationsShownAreBounded (review R1 of lsn-security): the names that a violation prints come from the object that is read, and a writer can make them any length. An event note is limited to 1024 bytes
// and a condition message to 32 768: a message over the limit is refused by the API, the status keeps its old value and the verdict is silenced. Each violation is cut, and only a few are shown.
func TestViolationsShownAreBounded(t *testing.T) {
	long := strings.Repeat("N", 20000)
	violations := []string{"Pod/x: the variable " + long + " is not one that the operator renders", "Pod/x: the variable " + long + "2 is not one that the operator renders",
		"Pod/x: the variable " + long + "3 is not one that the operator renders", "a", "b", "c", "d"}
	shown := boundedViolations(violations, 3)
	if len(shown) != 4 || shown[3] != "and 4 more" {
		t.Fatalf("shown = %d entries, last %q", len(shown), shown[len(shown)-1])
	}
	if note := strings.Join(shown[:3], "; "); len(note) > 1024 {
		t.Errorf("the event note is %d bytes", len(note))
	}
	var message string
	step := effectStep(violations, "the pods in the cluster", func(_ string, _ bool, _, m string) { message = m })
	if step == nil || len(message) > 2000 || len(step.message) > 2000 {
		t.Errorf("the condition message is %d bytes", len(message))
	}
	if !strings.Contains(message, "the variable NNNN") {
		t.Errorf("the message does not name the variable any more: %.100s", message)
	}
	// a name with a multi-byte character cut in the middle stays valid UTF-8
	cut := boundedViolations([]string{strings.Repeat("é", 300)}, 1)[0]
	if strings.ToValidUTF8(cut, "?") != cut {
		t.Error("a cut violation is not valid UTF-8")
	}
	_ = lasuitev1alpha1.ReasonPolicyRefused
}
