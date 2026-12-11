/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package version holds the version of the operator binary, which the upgrade gate
// compares with the minOperatorVersion of a suite release (ADR-0026).
package version

import (
	"fmt"
	"regexp"
	"strconv"
)

// Version is the version of the operator without the leading v, such as 0.10.0 or
// 0.10.0-rc.1. The image build sets it with -ldflags; a binary built without it is "dev".
var Version = "dev"

var semver = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

// Core is the MAJOR.MINOR.PATCH of a semantic version. A release candidate is its release:
// the prerelease part is ignored, so that 0.10.0-rc.1 accepts a release that needs 0.10.0.
type Core [3]int

// Parse reads a semantic version such as 0.10.0, v0.10.0 or 0.10.0-rc.1.
func Parse(v string) (Core, error) {
	m := semver.FindStringSubmatch(v)
	if m == nil {
		return Core{}, fmt.Errorf("%q is not a semantic version", v)
	}
	var c Core
	for i := range c {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return Core{}, fmt.Errorf("%q: %w", v, err)
		}
		c[i] = n
	}
	return c, nil
}

// Compare returns -1, 0 or 1 as c is older than, the same as, or newer than other.
func (c Core) Compare(other Core) int {
	for i := range c {
		switch {
		case c[i] < other[i]:
			return -1
		case c[i] > other[i]:
			return 1
		}
	}
	return 0
}

// String is the MAJOR.MINOR.PATCH.
func (c Core) String() string { return fmt.Sprintf("%d.%d.%d", c[0], c[1], c[2]) }

// Current is the version of this binary. ok is false for a build without a version (dev,
// tests) or one that is not a semantic version: the upgrade gate is then not enforced.
func Current() (v Core, ok bool) {
	v, err := Parse(Version)
	return v, err == nil
}
