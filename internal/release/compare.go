/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"fmt"
	"strconv"
	"strings"
)

// Compare orders two suite release versions, such as 2027.1.0-alpha.9 and 2027.1.0: -1 when a
// is older than b, 0 when they are the same, 1 when a is newer. The numbers of the
// calendar version come first. A prerelease is older than its release, and prereleases are
// ordered as in semantic versioning: field by field, numbers as numbers (alpha.9 before
// alpha.10), names by their letters (alpha, then beta, then rc).
func Compare(a, b string) (int, error) {
	pa, err := splitVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := splitVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range pa.core {
		switch {
		case pa.core[i] < pb.core[i]:
			return -1, nil
		case pa.core[i] > pb.core[i]:
			return 1, nil
		}
	}
	switch {
	case pa.pre == nil && pb.pre == nil:
		return 0, nil
	case pa.pre == nil:
		return 1, nil
	case pb.pre == nil:
		return -1, nil
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if c := comparePrerelease(pa.pre[i], pb.pre[i]); c != 0 {
			return c, nil
		}
	}
	switch {
	case len(pa.pre) < len(pb.pre):
		return -1, nil
	case len(pa.pre) > len(pb.pre):
		return 1, nil
	}
	return 0, nil
}

type parsedVersion struct {
	core [3]int
	pre  []string
}

func splitVersion(v string) (parsedVersion, error) {
	if !calver.MatchString(v) {
		return parsedVersion{}, fmt.Errorf("release version %q is not a calendar version such as 2027.1.0", v)
	}
	core, pre, hasPre := strings.Cut(v, "-")
	var p parsedVersion
	for i, field := range strings.Split(core, ".") {
		n, err := strconv.Atoi(field)
		if err != nil {
			return parsedVersion{}, fmt.Errorf("release version %q: %w", v, err)
		}
		p.core[i] = n
	}
	if hasPre {
		p.pre = strings.Split(pre, ".")
	}
	return p, nil
}

// comparePrerelease orders two prerelease fields: numbers before names, numbers as numbers,
// names in ASCII order.
func comparePrerelease(a, b string) int {
	na, errA := strconv.Atoi(a)
	nb, errB := strconv.Atoi(b)
	switch {
	case errA == nil && errB == nil:
		return cmpInt(na, nb)
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
