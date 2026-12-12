/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import "testing"

func TestCompare(t *testing.T) {
	// Each row is older than the next one: the whole list must be in order.
	ordered := []string{
		"2026.12.0",
		"2027.1.0-alpha.1",
		"2027.1.0-alpha.2",
		"2027.1.0-alpha.9",
		"2027.1.0-alpha.10",
		"2027.1.0-alpha.11",
		"2027.1.0-beta.1",
		"2027.1.0-rc.1",
		"2027.1.0-rc.2",
		"2027.1.0",
		"2027.1.1-alpha.1",
		"2027.1.1",
		"2027.2.0-alpha.1",
		"2027.10.0",
		"2028.1.0-alpha.1",
	}
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			got, err := Compare(a, b)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", a, b, got, want)
			}
		}
	}
	for _, bad := range []string{"", "latest", "2027.1", "v2027.1.0", "../2027.1.0", "2027.01.0", "2027.1.00",
		"2027.1.0-RC.1", "2027.1.0-Alpha.1"} {
		if _, err := Compare(bad, "2027.1.0"); err == nil {
			t.Errorf("Compare(%q) accepts a version that is not a calendar version", bad)
		}
		if _, err := Compare("2027.1.0", bad); err == nil {
			t.Errorf("Compare(.., %q) accepts a version that is not a calendar version", bad)
		}
	}
}
