/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R11 on 6d5953e3 (revc_tag19_cap_test.go), renamed and adapted where said.

// Reviewer C of the gate on 6d5953e3 (scratch spec, not for the commit): capProof's cut "at the last space before the bound, with …,
// never mid-word" (M13, lsn-main's nit on e7df48ba) is pinned by no spec of the commit: the mutants that drop the cut at a word, or the
// "…", survive. This pin kills both.

import (
	"strings"
	"testing"
)

func TestR19CCapProofCutsAtAWordWithAnEllipsis(t *testing.T) {
	long := strings.Repeat("word ", 200) // 1000 bytes, past maxProof
	got := capProof(long)
	if !strings.HasSuffix(got, "word…") || len(got) > maxProof || strings.HasSuffix(strings.TrimSuffix(got, "…"), " ") {
		t.Errorf("capProof of %d bytes: %d bytes, ends %q", len(long), len(got), got[max(0, len(got)-12):])
	}
	// Observation: one early space and a long token (a clientId of the Secret, or an answer text with no space) keep the head only.
	early := "no answer " + strings.Repeat("x", 3000)
	t.Logf("capProof(%d bytes, one space at 9) = %q", len(early), capProof(early))
}
