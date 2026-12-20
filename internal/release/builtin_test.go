/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"fmt"
	"os"
	"slices"
	"testing"
)

// TestTheBuiltinListsAreThoseOfAlpha13 keeps one source of truth: the lists that the operator holds are those of the published
// release 2027.1.0-alpha.13, app by app and path by path.
func TestTheBuiltinListsAreThoseOfAlpha13(t *testing.T) {
	data, err := os.ReadFile("../../releases/" + BuiltinReleaseVersion + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	rel, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for name, app := range rel.Apps {
		list, ok := BuiltinAllowedValues(name)
		if app.Restricts() != ok || !slices.Equal(list, app.AllowedValues) {
			t.Errorf("%s: the operator holds %v (%v), the release lists %v (%v)", name, list, ok, app.AllowedValues, app.Restricts())
		}
	}
	for name := range builtinAllowedValues {
		if _, ok := rel.Apps[name]; !ok {
			t.Errorf("%s: held by the operator, not in the release", name)
		}
	}
	// A copy: the caller may not change the list of the operator.
	list, _ := BuiltinAllowedValues(AppDocs)
	list[0] = "changed"
	if again, _ := BuiltinAllowedValues(AppDocs); again[0] == "changed" {
		t.Error("the list of the operator was changed through its copy")
	}
}

// TestTheBuiltinListsServeTheChartsOfAlpha1To12 keeps the charts that the lists serve equal to those that the releases without a
// list pin, app by app: every one of them, and no other (A-L1 of lsn-security, 7629c43f).
func TestTheBuiltinListsServeTheChartsOfAlpha1To12(t *testing.T) {
	pinned := map[string][]string{}
	for n := 1; n <= 12; n++ {
		version := fmt.Sprintf("2027.1.0-alpha.%d", n)
		data, err := os.ReadFile("../../releases/" + version + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		rel, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		for name, app := range rel.Apps {
			if _, held := builtinAllowedValues[name]; !held {
				continue
			}
			if app.Restricts() {
				t.Errorf("%s: %s has a list", version, name)
			}
			if !BuiltinListServes(name, app.Chart.Digest) {
				t.Errorf("%s: the chart of %s is not served", version, name)
			}
			if !slices.Contains(pinned[name], app.Chart.Digest) {
				pinned[name] = append(pinned[name], app.Chart.Digest)
			}
		}
	}
	for name, digests := range listlessCharts {
		for _, d := range digests {
			if !slices.Contains(pinned[name], d) {
				t.Errorf("%s: %s is served and pinned by no release without a list", name, d)
			}
		}
	}
	// alpha.13 has its lists: its charts are not served.
	data, err := os.ReadFile("../../releases/" + BuiltinReleaseVersion + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	rel, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for name, app := range rel.Apps {
		if BuiltinListServes(name, app.Chart.Digest) {
			t.Errorf("the chart of %s in alpha.13 is served", name)
		}
	}
}
