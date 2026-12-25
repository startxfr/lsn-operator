/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's R11 on 6d5953e3 (zz_sec19_*), renamed.

// lsn-security R11 on 6d5953e3, killer of mutant P19: capProof says it ends "at the last space before the bound, with …, never
// mid-word"; nothing pinned the word boundary.

import (
	"strings"
	"testing"
)

func TestR19SecABoundedProofEndsAtAWordBoundary(t *testing.T) {
	// 7, 9 and 12 bytes: the bound (637) falls inside a word, and inside a rune for 12.
	for _, unit := range []string{"abcdef ", "abcdefgh ", "é-fake-wor "} {
		v := strings.Repeat(unit, 2*maxProof/len(unit))
		got := capProof(v)
		if len(got) > maxProof {
			t.Fatalf("%q: %d bytes over the bound %d", unit, len(got), maxProof)
		}
		body, ok := strings.CutSuffix(got, "…")
		if !ok {
			t.Fatalf("%q: no … at the end: %q", unit, got[len(got)-8:])
		}
		if !strings.HasPrefix(v, body) || len(body) >= len(v) || v[len(body)] != ' ' {
			t.Errorf("%q: the bound cuts a word: ...%q", unit, body[len(body)-12:])
		}
	}
}
