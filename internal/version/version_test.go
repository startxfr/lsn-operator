/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package version

import "testing"

func TestParseAndCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"0.9.0", "0.9.0", 0},
		{"0.9.0-rc.1", "0.9.0", 0},
		{"v0.10.0-rc.2", "0.10.0", 0},
		{"0.9.1", "0.10.0", -1},
		{"0.10.0", "0.9.9", 1},
		{"1.0.0", "0.99.99", 1},
	} {
		a, err := Parse(tc.a)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Parse(tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.Compare(b); got != tc.want {
			t.Errorf("%s compared with %s = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	for _, bad := range []string{"", "dev", "0.9", "a.b.c", "0.9.0.1"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepts a non-semantic version", bad)
		}
	}
	if c, _ := Parse("0.10.0-rc.1"); c.String() != "0.10.0" {
		t.Errorf("String() = %s", c)
	}
}

func TestCurrent(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "dev"
	if _, ok := Current(); ok {
		t.Error("a dev build is enforced")
	}
	Version = "0.10.0-rc.1"
	if c, ok := Current(); !ok || c.String() != "0.10.0" {
		t.Errorf("Current() = %v, %v", c, ok)
	}
}
