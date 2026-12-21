/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// TestGristSettingsAreClassified is the check of ADR-0031 (the residual "settings that the operator does not pin"): every variable of the
// settings list of the fork, at the commit that the table names, has a class (pinned, refused or free), and the operator code and the table
// say the same thing about the first two. The names themselves come from hack/grist-settings.py, which reads the fork; this test reads the
// table that it checks, so it runs offline in CI. When the pinned commit of the fork changes, run
// hack/grist-settings.py --repo FORK --ref COMMIT --table hack/grist-settings.tsv first.
func TestGristSettingsAreClassified(t *testing.T) {
	path := filepath.Join("..", "..", "..", "hack", "grist-settings.tsv")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("the settings table: %v", err)
	}
	defer func() { _ = f.Close() }()

	nameRe := regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,}$`)
	commitRe := regexp.MustCompile(`^# fork commit: [0-9a-f]{40}$`)
	classes := map[string]string{}
	var order []string
	commit := false
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		if commitRe.MatchString(text) {
			commit = true
		}
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		cols := strings.Split(text, "\t")
		if len(cols) != 3 {
			t.Errorf("line %d: %d columns, want NAME, CLASS, NOTE", line, len(cols))
			continue
		}
		name, class := cols[0], cols[1]
		if !nameRe.MatchString(name) {
			t.Errorf("line %d: %q is not a variable name", line, name)
		}
		if class != "pinned" && class != "refused" && class != "free" {
			t.Errorf("line %d: %s has the class %q; it must be pinned, refused or free", line, name, class)
		}
		if _, dup := classes[name]; dup {
			t.Errorf("line %d: %s is listed twice", line, name)
		}
		classes[name] = class
		order = append(order, name)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if !commit {
		t.Error("the table has no line '# fork commit: <40 hex>': the list is not tied to a commit of the fork")
	}
	if !sort.StringsAreSorted(order) {
		t.Error("the names are not sorted: keep the table sorted so that a diff shows what changed")
	}

	// What the operator pins is what the table calls pinned, no more and no less.
	var pinned []string
	for n, c := range classes {
		if c == "pinned" {
			pinned = append(pinned, n)
		}
	}
	sort.Strings(pinned)
	want := PinnedNames()
	if !slices.Equal(pinned, want) {
		t.Errorf("the pinned variables of the table are %v; PinnedNames() says %v", pinned, want)
	}

	// The variables that the effect assertion refuses outside the operator's own value are refused, and not free.
	for _, n := range []string{EnvSessionSecret, EnvWidgetList, EnvRequestFunc, "GRIST_DOC_WORKER_ID", "APP_DOC_URL", "APP_DOC_INTERNAL_URL"} {
		if classes[n] != "refused" {
			t.Errorf("%s is constrained by the effect assertion, so its class must be refused, not %q", n, classes[n])
		}
	}
}
