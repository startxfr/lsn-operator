/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security (round 34), file zz_revb34_len_test.go. Adapted anchors: none.
// Reviewer B of lsn-security, round 33: the exits that the fold newly wraps (bootstrapWith's why: bootstrap's 401 and the untagged
// client), in both refused passes and in case (iii), at the longest names. Fake data only.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestRevB34WrappedExitsAtTheLongestNames: every safety clause of the text (revB31Safety, refusedRevocationStop whole, the stop of the
// mark whole) ends in the copy of a Suite at least tag30Margin bytes before the cap, and the platform condition is whole.
func TestRevB34WrappedExitsAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	limit := maxConditionMessage - tag30Margin
	least, leastAt := map[string]int{}, map[string]string{}
	platform, platformAt := maxConditionMessage, ""
	for _, external := range []bool{true, false} {
		refs := []string{"fake-admin-ref", dnsName253(), strings.Repeat("s", 3800)}
		if !external {
			refs = []string{""}
		}
		for _, ref := range refs {
			for _, state := range []string{"pass 1", "pass 2", "neither"} {
				for _, mark := range []string{"", "own", "foreign"} {
					for _, admins := range []string{"bootstrap 401", "untagged"} {
						w := revB31World{external: external, adminRef: ref, mark: mark, initial: true, given: true}
						switch state {
						case "pass 1":
							w.bootstrapped, w.clientErr = true, invalidClient()
						case "pass 2":
							w.bootstrapped, w.refused, w.clientErr = true, true, invalidClient()
						}
						if admins == "bootstrap 401" {
							w.adminFindErr = revB31Long401()
						} else {
							w.untagged = true
						}
						why, _ := revB31Pass(t, name, ns, w)
						key := map[bool]string{false: "managed", true: "external"}[external] + ", ref " + strconv.Itoa(len(ref)) + ", " +
							state + ", mark " + mark + ", " + admins
						if capCondition(why) != why {
							t.Errorf("%s: the platform condition is cut: %d bytes", key, len(why))
						}
						if p := maxConditionMessage - len(why); p < platform {
							platform, platformAt = p, key
						}
						tg := bootstrapTarget{givenSecret: "x"}
						if external {
							tg = bootstrapTarget{}
						}
						safety := revB31Safety()
						safety["refusedRevocationStop"] = regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(refusedRevocationStop(tg))))
						safety["legacyDeleteOnceStop"] = regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(legacyDeleteOnceStop)))
						low := strings.ToLower(why)
						for clause, re := range safety {
							for _, m := range re.FindAllStringIndex(low, -1) {
								end := tag44SuitePrefix + m[1]
								if l, ok := least[clause]; !ok || limit-end < l {
									least[clause], leastAt[clause] = limit-end, key
								}
								if end > limit {
									t.Errorf("%s: %s ends at %d in the copy of a Suite, past %d", key, clause, end, limit)
								}
							}
						}
					}
				}
			}
		}
	}
	for clause, l := range least {
		t.Logf("least margin of %q: %d at %s", clause, l, leastAt[clause])
	}
	t.Logf("least platform margin: %d at %s", platform, platformAt)
}
