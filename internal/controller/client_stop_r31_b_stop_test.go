/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 55ee97a5 (zz_revb31_stop_test.go), as given unless said below.

// Reviewer B, round 31 (55ee97a5, Q2): the doubt of a revocation before the ask of an admin in the first refused pass.
// Fake data only (example.org, fake-* names).

import (
	"strings"
	"testing"
)

// TestRevB31TheFirstRefusedPassWithNoAdminSecretAsksWithNoRevocationDoubt (S6, revocationStop "before every way out that undoes a
// change"): the client of the operator is refused as gone or disabled (a disable may be a stop), and no admin Secret is there. The
// reason asks for an admin (managed: targetAdmin's new wait, "give an admin that you made in the Secret ..."; external: "an admin of
// the master realm is needed"); the admin given makes the next pass bootstrap the client again (Enabled: true), which undoes a disable.
// With the admin Secrets there and refused, the same pass gets the hint, which now opens with revocationStop (the control).
// Expected on 55ee97a5: FAIL for "no admin Secret" (managed and external); PASS for the control.
func TestRevB31TheFirstRefusedPassWithNoAdminSecretAsksWithNoRevocationDoubt(t *testing.T) {
	asks := []string{"give an admin", "an admin of the master realm is needed", "restore the admin"}
	for wname, w := range map[string]revB31World{
		"no admin Secret": {bootstrapped: true, clientErr: invalidClient()},
		"control, admins refused": {bootstrapped: true, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()},
	} {
		for _, external := range []bool{false, true} {
			w.external, w.adminRef = external, "fake-admin-ref"
			why, _ := revB31Pass(t, "dev", "lasuite-dev", w)
			low := revb27Fold(why)
			// The pointer of the first refused pass is no ask of its own (lsn-main's nit on 343cbc4c): masked, same length.
			for _, p := range []string{"before you give an admin", "before you restore the admin of adminsecretref"} {
				low = strings.ReplaceAll(low, p, strings.Repeat("x", len(p)))
			}
			if !strings.Contains(low, "refused as gone or disabled") {
				t.Fatalf("setup: %s, external %v: not the first refused pass: %q", wname, external, why)
			}
			first, which := -1, ""
			for _, ask := range asks {
				if i := strings.Index(low, ask); i >= 0 && (first < 0 || i < first) {
					first, which = i, ask
				}
			}
			if first < 0 {
				t.Fatalf("setup: %s, external %v: no ask: %q", wname, external, why)
			}
			if stop := strings.Index(low, "if it may be a revocation"); stop < 0 || stop > first {
				t.Errorf("%s, external %v: %q with no doubt of a revocation before it: %q", wname, external, which, why)
			}
			// The new wait asks for a Secret with a password: its stdin clause (S1), logged.
			if i := strings.Index(low, "give an admin that you made in the secret"); i >= 0 {
				t.Logf("%s, external %v: the wait's ask, stdin clause in it: %v: %q", wname, external,
					strings.Contains(low[i:], "from stdin"), why[i:])
			}
		}
	}
}
