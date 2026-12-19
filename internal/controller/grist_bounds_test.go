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
	// a name with a multi-byte character cut in the middle stays valid UTF-8, at an even and at an odd byte
	for _, prefix := range []string{"", "x"} {
		cut := boundedViolations([]string{prefix + strings.Repeat("é", 300)}, 1)[0]
		if strings.ToValidUTF8(cut, "?") != cut {
			t.Errorf("prefix %q: a cut violation is not valid UTF-8", prefix)
		}
	}
	// three violations of one Pod whose name is 253 characters long stay three texts, each with its reason (review C5)
	pod := "Pod/" + strings.Repeat("p", 253)
	reasons := []string{": the volume persist is missing", ": readinessProbe is missing: the operator renders it", ": enableServiceLinks is not false"}
	three := make([]string, 0, len(reasons))
	for _, r := range reasons {
		three = append(three, pod+r)
	}
	for i, v := range boundedViolations(three, 3) {
		if len(v) > maxViolationText || !strings.HasSuffix(v, reasons[i]) || !strings.HasPrefix(v, "Pod/ppp") {
			t.Errorf("violation %d shown as %q", i, v)
		}
	}
	// a violation within the limit is shown byte for byte, even when it is not valid UTF-8 (it is not passed through ToValidUTF8)
	if raw := "Pod/x: \xff"; boundedViolations([]string{raw}, 1)[0] != raw {
		t.Error("a short violation was changed")
	}
	_ = lasuitev1alpha1.ReasonPolicyRefused
}
