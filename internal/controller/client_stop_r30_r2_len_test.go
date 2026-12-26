/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-main's R2 on 55ee97a5 (zz_r2len_test.go), as given unless said below.
// Changed: gofmt only (alignment of a map literal).

// Changed: the licence header; this line said "R2 reviewer measurement only (not for the repo)": lsn-main's verdict on 55ee97a5
// adopts it (the lengths at the longest names).

import (
	"net/http"
	"strings"
	"testing"
)

func TestR2LengthsAtLongestAdminSecretRef(t *testing.T) {
	limit := maxConditionMessage - tag30Margin
	ns := strings.Repeat("n", 63)
	for _, ext := range []string{"", "fake-admin-ref", dnsName253(), strings.Repeat("s", 3800)} {
		for _, mark := range []string{"", "this", "url:https://old.example.org"} {
			at := " (extlen " + itoa(len(ext)) + ", mark " + mark + ")"
			rs := map[string]string{
				"unauthorized_client" + at:             capCondition(revb25UnauthorizedWhy(t, dnsName253(), ns, ext, mark)),
				"first refused" + at:                   revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusUnauthorized, "invalid_client"), false, true),
				"second refused" + at:                  revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusUnauthorized, "invalid_client"), true, true),
				"second refused, no admin Secret" + at: revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusUnauthorized, "invalid_client"), true, false),
				"first refused, no admin Secret" + at:  revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusUnauthorized, "invalid_client"), false, false),
				"invalid_request" + at:                 revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusUnauthorized, "invalid_request"), false, true),
				"400 invalid_client" + at:              revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusBadRequest, "invalid_client"), false, true),
				"400 invalid_request" + at:             revb26Pass(t, dnsName253(), ns, ext, mark, revb26Login(http.StatusBadRequest, "invalid_request"), true, true),
			}
			for name, why := range rs {
				low := strings.ToLower(why)
				worst := 0
				for clause, re := range tag44Safety {
					for _, m := range re.FindAllStringIndex(low, -1) {
						end := tag44SuitePrefix + m[1]
						if end > worst {
							worst = end
						}
						if end > limit {
							t.Errorf("PAST: %s: %s ends at %d in the Suite copy, past %d", name, clause, end, limit)
						}
					}
				}
				t.Logf("%s: len %d (suite copy %d), last safety end %d (margin %d)", name, len(why), len(why)+tag44SuitePrefix, worst, limit-worst)
				if strings.HasSuffix(why, "…") {
					t.Errorf("CUT: %s: the platform condition is cut at %d", name, len(why))
				}
			}
		}
	}
}

func itoa(n int) string {
	s := ""
	if n == 0 {
		return "0"
	}
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
