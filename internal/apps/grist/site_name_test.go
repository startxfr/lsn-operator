/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

func TestCheckSiteNameRefusesWhatGristTakesForAnotherModeOrRefuses(t *testing.T) {
	for name, ok := range map[string]bool{
		"acme": true, "suite-a": true, "team42": true, "42team": true, "abc": true, "a-b": true, strings.Repeat("a", 63): true,
		"docs": false, // the merged personal-site pseudo-organisation: personal sites are pinned off, so a broken instance
		"api":  false, "www": false, "static": false, "admin": false, "test": false, "dev": false, "mail": false, "login": false,
		"docs-1": false, "docs-acme": false, "o-1": false, "o-2": false, "docs-": false, "o-": false, "doc-worker-x": false, "v1-x": false, "_x": false,
		"ab": false, "a": false, "": false, strings.Repeat("a", 64): false,
		"Acme": false, "ac_me": false, "-acme": false, "acme.example": false,
		"docsx": true, "documents": true, "oxy": true, "dev-team": true, // near misses that Grist accepts
	} {
		err := CheckSiteName(name)
		if ok && err != nil {
			t.Errorf("%q: refused: %v", name, err)
		}
		if !ok && err == nil {
			t.Errorf("%q: accepted", name)
		}
	}
	if err := CheckSiteName("docs"); err == nil || !strings.Contains(err.Error(), "personal-site") {
		t.Errorf("docs: the message does not say why: %v", err)
	}
}

func TestEveryReservedSiteNameIsRefused(t *testing.T) {
	for _, n := range ReservedSiteNames {
		if len(n) > 2 && CheckSiteName(n) == nil {
			t.Errorf("%q is reserved and accepted", n)
		}
	}
	if !sort.StringsAreSorted(ReservedSiteNames) {
		t.Error("ReservedSiteNames is not sorted")
	}
}

// TestReservedSiteNamesAreTheReviewedOnes: the list of the operator is the list of the reviewed file, which hack/grist-settings.py checks against the fork (app/common/orgNameUtils.ts).
func TestReservedSiteNamesAreTheReviewedOnes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "hack", "grist-settings-reviewed.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	var names, prefixes []string
	for _, line := range strings.Split(string(b), "\n") {
		cols := strings.Split(line, "\t")
		if len(cols) != 4 {
			continue
		}
		switch cols[0] {
		case "sitename":
			names = append(names, cols[1])
		case "siteprefix":
			prefixes = append(prefixes, cols[1])
		}
	}
	sort.Strings(names)
	if !slices.Equal(names, ReservedSiteNames) {
		t.Errorf("the reserved site names of the operator %v are not the reviewed ones %v", ReservedSiteNames, names)
	}
	if !slices.Equal(prefixes, ReservedSitePrefixes) {
		t.Errorf("the reserved site prefixes of the operator %v are not the reviewed ones %v", ReservedSitePrefixes, prefixes)
	}
}

// TestEmptyPinsAreTheReviewedOnes (round 3 of lsn-security): the names that the operator pins to the empty string are the `emptypin` rows of the reviewed file, which hack/grist-settings.py checks
// against the way that the fork reads them (an empty value must count as set). The pins of pinTable with an empty value must all be there, and a row of the file is a pin of the table or one of the two
// names that the chart or the operator sets to empty in the render (the widget list, the webhook domains).
func TestEmptyPinsAreTheReviewedOnes(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "hack", "grist-settings-reviewed.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	var reviewed []string
	for _, line := range strings.Split(string(b), "\n") {
		if cols := strings.Split(line, "\t"); len(cols) == 4 && cols[0] == "emptypin" {
			reviewed = append(reviewed, cols[1])
		}
	}
	var pinned []string
	for _, pn := range pinTable(Effect(testParams(false))) {
		if pn.want == "" {
			pinned = append(pinned, pn.name)
		}
	}
	rendered := []string{EnvWidgetList, "ALLOWED_WEBHOOK_DOMAINS"}
	for _, n := range pinned {
		if !slices.Contains(reviewed, n) {
			t.Errorf("%s is pinned to the empty string by the operator and is not an emptypin row of the reviewed file", n)
		}
	}
	for _, n := range reviewed {
		if !slices.Contains(pinned, n) && !slices.Contains(rendered, n) {
			t.Errorf("%s is an emptypin row of the reviewed file and the operator pins no empty value of that name", n)
		}
	}
}
