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

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// The classes of hack/grist-settings.tsv (ADR-0031, the residual "settings that the operator does not pin"):
//
//	pinned   the operator sets it, in every Grist container, to its own value (PinnedNames)
//	refused  the effect assertion refuses any value or source other than the operator's own
//	rendered the operator or the chart sets it, and the render comparison holds it
//	absent   it must never be set: the chart render must not carry it
//	free     nothing sets or refuses it; the code default applies
const (
	classPinned   = "pinned"
	classRefused  = "refused"
	classRendered = "rendered"
	classAbsent   = "absent"
	classFree     = "free"
)

type settingsTable struct {
	classes map[string]string
	order   []string
	commit  string
}

func readSettingsTable(t *testing.T) settingsTable {
	t.Helper()
	path := filepath.Join("..", "..", "..", "hack", "grist-settings.tsv")
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("the settings table: %v", err)
	}
	defer func() { _ = f.Close() }()

	nameRe := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{2,}$`)
	commitRe := regexp.MustCompile(`^# fork commit: ([0-9a-f]{40})$`)
	tab := settingsTable{classes: map[string]string{}}
	sc := bufio.NewScanner(f)
	for line := 1; sc.Scan(); line++ {
		text := sc.Text()
		if m := commitRe.FindStringSubmatch(text); m != nil {
			tab.commit = m[1]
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
		if !slices.Contains([]string{classPinned, classRefused, classRendered, classAbsent, classFree}, class) {
			t.Errorf("line %d: %s has the class %q; it must be pinned, refused, rendered, absent or free", line, name, class)
		}
		if _, dup := tab.classes[name]; dup {
			t.Errorf("line %d: %s is listed twice", line, name)
		}
		tab.classes[name] = class
		tab.order = append(tab.order, name)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return tab
}

// TestGristSettingsAreClassified is the check of ADR-0031 (the residual "settings that the operator does not pin"): every variable of the
// settings list of the fork has a class, and the operator code and the table say the same thing about the pinned and the refused ones.
// The names come from hack/grist-settings.py, which reads the fork; the Lint workflow runs it on the fork at the commit that the table names
// (hack/grist-settings-check.sh), so a name that the table lacks fails there. This test reads the table, offline.
func TestGristSettingsAreClassified(t *testing.T) {
	tab := readSettingsTable(t)
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(tab.commit) || strings.Trim(tab.commit, "0") == "" {
		t.Errorf("the table has no line '# fork commit: <40 hex>' that names a commit: the list is not tied to the fork")
	}
	if !sort.StringsAreSorted(tab.order) {
		t.Error("the names are not sorted: keep the table sorted so that a diff shows what changed")
	}

	// What the operator pins is what the table calls pinned, no more and no less.
	var pinned []string
	for n, c := range tab.classes {
		if c == classPinned {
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
		if tab.classes[n] != classRefused {
			t.Errorf("%s is constrained by the effect assertion, so its class must be refused, not %q", n, tab.classes[n])
		}
	}
}

// renderedEnvNames lists the names of the variables that the pods of the render carry, in every container and init container.
func renderedEnvNames(objs []*unstructured.Unstructured) map[string]bool {
	out := map[string]bool{}
	for _, u := range objs {
		path, ok := podSpecPaths[u.GetKind()]
		if !ok {
			continue
		}
		spec, _, _ := unstructured.NestedMap(u.Object, path...)
		for _, key := range []string{"containers", "initContainers"} {
			list, _ := spec[key].([]any)
			for _, it := range list {
				c, _ := it.(map[string]any)
				for n := range envByName(c) {
					out[n] = true
				}
			}
		}
	}
	return out
}

// TestRenderedGristEnvIsClassified: every variable that the chart render sets is pinned, refused or rendered in the table, and none is
// absent; a rendered row that no render sets is stale. A new variable in the chart, or one that a fork bump makes the chart need, fails here
// until someone classifies it.
func TestRenderedGristEnvIsClassified(t *testing.T) {
	tab := readSettingsTable(t)
	variants := map[string]Params{}
	variants["kubernetes"] = testParams(false)
	variants["openshift"] = testParams(true)
	admin := testParams(true)
	admin.AdminEmail = "admin@example.org"
	admin.OIDC.CA = false
	variants["openshift with an administrator and no CA"] = admin

	seen := map[string]bool{}
	for name, p := range variants {
		for n := range renderedEnvNames(objects(renderGrist(t, p, nil))) {
			seen[n] = true
			switch tab.classes[n] {
			case classPinned, classRefused, classRendered:
			case "":
				t.Errorf("%s: the chart render sets %s and the table does not list it", name, n)
			case classAbsent:
				t.Errorf("%s: the chart render sets %s, which the table says must be absent", name, n)
			default:
				t.Errorf("%s: the chart render sets %s, which the table calls %s: say rendered, or take it out of the chart", name, n, tab.classes[n])
			}
		}
	}
	for n, c := range tab.classes {
		if c == classRendered && !seen[n] {
			t.Errorf("%s is rendered in the table and no render sets it: the row is stale", n)
		}
	}
}
