/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 7fb78708 (zz_revc24_text_test.go), as given.

// Reviewer C of lsn-security's gate on 7fb78708: the code texts that the negative spec (P4) does not list.

import (
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevC24NoMoveTextSaysToRemoveTheMark (user decision: the annotate command is gone, step c drops the mark, and d keeps it while
// another platform may log in with a tagged lsn-operator): keptForeignNote, shown in the pass of a move that keeps a mark of another
// Keycloak, still says "once you remove that mark", a way that identity.md no longer gives and that skips the gate of d (on a Keycloak
// that the operator runs, the check then runs at the next pass where an admin is about to go). TestTheMarkGoesOnlyThroughStepC reads
// identity.md only. Expected: FAIL on 7fb78708 (NIT).
func TestRevC24NoMoveTextSaysToRemoveTheMark(t *testing.T) {
	ext := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin")
	for name, s := range map[string]string{
		"keptForeignNote external": keptForeignNote(ext, false),
		"keptForeignNote managed":  keptForeignNote(bootstrapTarget{givenSecret: "fake-boot", marker: "kc-uid"}, false),
	} {
		if strings.Contains(s, "remove that mark") || strings.Contains(s, "remove the mark") {
			t.Errorf("%s: %q", name, s)
		}
	}
}
