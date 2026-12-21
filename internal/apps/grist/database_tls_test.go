/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import "testing"

func TestDatabaseTLSIsRefusedWhenGristCannotUseIt(t *testing.T) {
	for _, tc := range []struct {
		mode string
		ca   bool
		ok   bool
	}{
		{"", false, false},
		{"disable", false, true},
		{"", true, false},
		{"disable", true, false},
		{"require", false, false},
		{"verify-ca", false, false},
		{"verify-full", true, false},
		{"prefer", false, false},
		{"no-verify", false, false},
		{"allow", false, false},
		{"verify-fully", false, false},
		{"DISABLE", false, false},
		{" disable", false, false},
	} {
		err := CheckDatabaseTLS(tc.mode, tc.ca)
		if tc.ok && err != nil {
			t.Errorf("sslmode %q ca %v: refused: %v", tc.mode, tc.ca, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("sslmode %q ca %v: accepted, Grist would stay in cleartext", tc.mode, tc.ca)
		}
	}
}
