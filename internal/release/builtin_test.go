/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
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
