/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn main's R2 on 11809675 (zz_r2r31_pending_len_test.go), as given unless said below.
// Adapted: the stop that it looks for is externalAdminLever, the stop of pendingWhy after F1 ("keep it out, tell the owners and
// stop there" on 11809675).

// R2 of round 31, measurement only (not for the repo): the note of legacyPendingHere with no working admin (pendingWhy, M2a), on an
// external Keycloak with the mark of this target, at the longest names, as IdentityReady writes it (URL of 2048 bytes, capped).

import (
	"net/http"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestR2R31PendingWhyAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	urlASCII := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	urlMB := "https://kc.example.org/" + strings.Repeat("é", 2048-len("https://kc.example.org/"))
	noAnswer := &keycloak.Error{Op: strings.Repeat("o", 1024), Status: http.StatusInternalServerError, Message: strings.Repeat("m", 256)}
	stop := externalAdminLever // the stop of pendingWhy since F1 of lsn-main's verdict on 11809675 ("keep it out ..." before)
	for _, ref := range []string{"fake-admin-ref", dnsName253(), strings.Repeat("r", 3800)} {
		for wname, w := range map[string]revB31World{
			"no admin Secret":        {bootstrapped: true},
			"admin refused":          {bootstrapped: true, initial: true, initialErr: wrongPassword()},
			"admin login, an answer": {bootstrapped: true, initial: true, initialErr: noAnswer},
		} {
			w.external, w.adminRef, w.mark = true, ref, "own"
			why, note := revB31Pass(t, name, ns, w)
			if why != "" {
				t.Errorf("%s: setup: why %q", wname, why)
				continue
			}
			low := strings.ToLower(note)
			for _, ask := range []string{"restore", "give an admin", "is needed", "from stdin"} {
				if strings.Contains(low, ask) {
					t.Errorf("%s (ref %d): an ask %q in the note: %q", wname, len(ref), ask, note)
				}
			}
			for uname, u := range map[string]string{"ascii": urlASCII, "multibyte": urlMB} {
				msg := capCondition("external Keycloak " + capText(u) + ": the lsn-operator client works" + withNote(note))
				end := strings.Index(msg, stop)
				if end < 0 {
					t.Errorf("CUT %s (ref %d, %s): the stop of pendingWhy is lost (%d bytes)", wname, len(ref), uname, len(msg))
					continue
				}
				t.Logf("%s (ref %d, %s): len %d, stop ends at %d, margin %d", wname, len(ref), uname, len(msg), end+len(stop),
					maxConditionMessage-end-len(stop))
			}
		}
	}
}
