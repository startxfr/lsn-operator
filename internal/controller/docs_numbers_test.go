/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// docsRead reads a document of the repository with its white space made one space, so that a phrase that a line break cuts is found.
func docsRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`\s+`).ReplaceAllString(string(raw), " ")
}

// Every number that the documents state about the checks of the services of a team is the number of the code: a number that changes in one
// and not in the other fails here (round of the independent review, C: the guide said five seconds where the code needs six). Each line
// is the phrase of the document, the value that the code has, and the value that the phrase says.
func TestTheNumbersOfTheDocumentsAreTheNumbersOfTheCode(t *testing.T) {
	guide := docsRead(t, "../../docs/user-guide/upgrading.md")
	adr := docsRead(t, "../../docs/adr/ADR-0024-per-suite-isolation-of-external-data.md")
	// The ladder of the waits of a key that fails, as the code gives it.
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	ladder := make([]time.Duration, 0, 6)
	for range 6 {
		b.begin("k", "ns")
		wait := b.finish("k", "ns", callFailed)
		ladder = append(ladder, wait)
		now = now.Add(wait)
	}
	for _, tc := range []struct {
		doc    *string
		phrase string
		got    any
		want   any
	}{
		{&guide, "starts a check of a team only with six seconds left", callRoomNeeded, 6 * time.Second},
		{&adr, "at least the time of a check and a second left (six seconds)", callRoomNeeded, 6 * time.Second},
		{&guide, "spends at most twelve seconds of a pass on probes", probePassBudget, 12 * time.Second},
		{&adr, "A pass spends at most twelve seconds on all its checks", probePassBudget, 12 * time.Second},
		{&guide, "gives up on a probe after five seconds", teamCallTimeout, 5 * time.Second},
		{&adr, "Each check is at most five seconds", teamCallTimeout, 5 * time.Second},
		{&guide, "**600 seconds of the workers an hour for a namespace**", probeBudget, 600 * time.Second},
		{&adr, "limited to 600 seconds an hour", probeBudget, 600 * time.Second},
		{&guide, "use 288 seconds", time.Duration(4*(time.Hour/infraResyncDelay)) * probePassBudget, 288 * time.Second},
		{&guide, "cut at 512 characters", logTextMax, 512},
		{&guide, "at most 40 buckets that are not there an hour", namespaceNotThere, 40},
		{&adr, "40 an hour for a namespace", namespaceNotThere, 40},
		{&guide, "remembers at most 64 answers per namespace of the Suite that asks and 1024 in all", [2]int{bucketCheckPerNamespace, bucketCheckMax}, [2]int{64, 1024}},
		{&guide, "keeps an answer for a minute for a bucket", bucketCheckFloor, time.Minute},
		{&guide, "is not asked again for a minute with the same credentials", goodFloor, time.Minute},
		{&guide, "for up to thirty minutes", okKeep, 30 * time.Minute},
		{&adr, "for up to thirty minutes: `okKeep`", okKeep, 30 * time.Minute},
		{&guide, "has at most twenty failed checks an hour", 2 * namespaceFailures, 20},
		{&guide, "(ten for the targets that did not answer in the hour, ten more for the failures of those whose last result is an answer)", namespaceFailures, 10},
		{&adr, "**at most twenty failed tries an hour for a namespace** (ten for the targets", namespaceFailures, 10},
		{&guide, "after a minute, then two, four, eight and fifteen at most", ladder,
			[]time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}},
		{&adr, "not asked again for a minute, then two, four, eight and fifteen", backoffFirst, time.Minute},
		{&guide, "reconciled by four workers and the platforms by two", [2]int{suiteWorkers, platformWorkers}, [2]int{4, 2}},
		{&adr, "reconciled by four workers and the platforms by two", [2]int{suiteWorkers, platformWorkers}, [2]int{4, 2}},
		{&guide, "asked again after a delay that doubles to five minutes", cutDelayMax, 5 * time.Minute},
		{&adr, "asked again every ten minutes (`infraResyncDelay`)", infraResyncDelay, 10 * time.Minute},
		{&adr, "at most 256 for a namespace and 4096 in all", [2]int{namespaceEntries, backoffEntries}, [2]int{256, 4096}},
	} {
		if !strings.Contains(*tc.doc, tc.phrase) {
			t.Errorf("the phrase %q is no longer in the document: the document and the code are no longer checked against one another", tc.phrase)
			continue
		}
		if !equal(tc.got, tc.want) {
			t.Errorf("the document says %q and the code has %v, want %v", tc.phrase, tc.got, tc.want)
		}
	}
}

func equal(a, b any) bool {
	switch x := a.(type) {
	case []time.Duration:
		y, ok := b.([]time.Duration)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if x[i] != y[i] {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}
