/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn security's round on 11809675 (zz_revc32_w1_reach_test.go), as given unless said below.

// Reviewer C of lsn-security's round on 11809675 (Q3, M8, mutant W1): the note of a pass whose DisableUser of the initial admin
// failed (a 500), on a Keycloak that the operator runs, as TestADisableThatFailsIsRetried reaches it, read whole. It must hold no
// ask for an admin outside the gate of step d. PASSES on 11809675; FAILS with mutant W1 (no new literal, M8 passes).

import (
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestRevC32TheNoteOfAFailedDisableHasNoUngatedAsk(t *testing.T) {
	d := newD3(t)
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return failDisable{Admin: d.fake, fail: func() bool { return true }}, nil
	}
	why, note := d.pass()
	t.Logf("why %q note %q", why, note)
	if !strings.Contains(note, "not disabled yet") {
		t.Fatalf("setup: not the branch of a failed disable: why %q note %q", why, note)
	}
	if strings.Contains(note, "with an admin given in the Secret") && !strings.Contains(note, "give the operator no admin") {
		t.Errorf("the note of a failed disable asks for an admin with no gate of step d: %q", note)
	}
}
