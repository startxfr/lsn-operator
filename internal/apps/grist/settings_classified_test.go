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

	// The variables that the effect assertion refuses outside the operator's own value are refused, and not free; and nothing else is.
	refused := []string{EnvSessionSecret, EnvWidgetList, EnvRequestFunc, "GRIST_DOC_WORKER_ID", "APP_DOC_URL", "APP_DOC_INTERNAL_URL"}
	for _, n := range refused {
		if tab.classes[n] != classRefused {
			t.Errorf("%s is constrained by the effect assertion, so its class must be refused, not %q", n, tab.classes[n])
		}
	}
	for n, c := range tab.classes {
		if c == classRefused && !slices.Contains(refused, n) {
			t.Errorf("%s is refused in the table and the effect assertion does not constrain it: the refused class holds the six names of the effect assertion only", n)
		}
	}
	// The names that the chart sets and the fork does not read are listed in the reviewed file, and are rendered.
	for _, n := range readOutsideNames(t) {
		if tab.classes[n] != classRendered {
			t.Errorf("%s is in the reviewed outside list, so its class must be rendered, not %q", n, tab.classes[n])
		}
	}
}

// readOutsideNames reads the `outside` lines of hack/grist-settings-reviewed.tsv: the variables that the chart sets and that the fork does not read.
func readOutsideNames(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "hack", "grist-settings-reviewed.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if cols := strings.Split(line, "\t"); len(cols) == 4 && cols[0] == "outside" {
			out = append(out, cols[1])
		}
	}
	return out
}

// TestGristSettingsTableIsTheCommitOfTheTestChart (review MF4 of lsn-security): the commit that the table classifies is the commit that the test chart comes
// from, so what the operator renders, tests and later ships is tied to one fork hash.
func TestGristSettingsTableIsTheCommitOfTheTestChart(t *testing.T) {
	tab := readSettingsTable(t)
	b, err := os.ReadFile(filepath.Join("testdata", "grist-chart.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(b), "\n")
	chart, ok := strings.CutPrefix(first, "# fork lsn-grist-core ")
	if !ok || tab.commit == "" || chart != tab.commit {
		t.Errorf("the test chart comes from the fork commit %q and the settings table classifies %q: they must be one commit", chart, tab.commit)
	}
}

// TestGristPinsOfTheImageSettersAreInTheTableAndTheRender: the image can set the switch of the edition, the version check and NODE_ENV, and the
// environment of the pod wins over the ENV of the image. The three are pinned to their safe value, in the pin table and in the chart render.
func TestGristPinsOfTheImageSettersAreInTheTableAndTheRender(t *testing.T) {
	tab := readSettingsTable(t)
	want := map[string]string{EnvForceEnterprise: "false", EnvVersionCheck: "false", EnvNodeEnv: "production"}
	got := map[string]string{}
	for _, pn := range pinTable(EffectParams{}) {
		got[pn.name] = pn.want
	}
	for n, v := range want {
		if got[n] != v {
			t.Errorf("pinTable says %s=%q, want %q", n, got[n], v)
		}
		if tab.classes[n] != classPinned {
			t.Errorf("%s is not pinned in the settings table (%q)", n, tab.classes[n])
		}
		for _, openshift := range []bool{false, true} {
			found := false
			for _, u := range objects(renderGrist(t, testParams(openshift), nil)) {
				path, ok := podSpecPaths[u.GetKind()]
				if !ok {
					continue
				}
				spec, _, _ := unstructured.NestedMap(u.Object, path...)
				containers, _ := spec["containers"].([]any)
				for _, it := range containers {
					c, _ := it.(map[string]any)
					entries := envByName(c)[n]
					if len(entries) != 1 || literal(entries[0]) != v {
						t.Errorf("%s of %s carries %v, want one literal %q", n, u.GetName(), entries, v)
					}
					found = true
				}
			}
			if !found {
				t.Errorf("no container in the render of %s", n)
			}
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
	type variant struct {
		p    Params
		user map[string]any
	}
	admin := testParams(true)
	admin.AdminEmail = "admin@example.org"
	admin.OIDC.CA = false
	// Every value that the release allows a user to set, at once: a template gated on one of them (home.replicas above one, say) must not hide a variable.
	allowed := map[string]any{
		"home": map[string]any{"replicas": 3, "resources": map[string]any{"requests": map[string]any{"cpu": "100m", "memory": "256Mi"}, "limits": map[string]any{"memory": "512Mi"}}},
		"docWorkers": map[string]any{"resources": map[string]any{"requests": map[string]any{"cpu": "100m", "memory": "256Mi"}},
			"persistence": map[string]any{"size": "5Gi", "storageClassName": "standard"}},
	}
	variants := map[string]variant{
		"kubernetes": {testParams(false), nil},
		"openshift":  {testParams(true), nil},
		"openshift with an administrator and no CA": {admin, nil},
		"kubernetes with every allowed value":       {testParams(false), allowed},
		"openshift with every allowed value":        {testParams(true), allowed},
	}

	seen := map[string]bool{}
	for name, v := range variants {
		res, err := renderGristErr(v.p, v.user, true)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for n := range renderedEnvNames(objects(res)) {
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

// TestExpectedGristHoldsTheSecurityValues (review SF5 of lsn-security): the expected pods carry, as literals, the values that a chart must not change. The render
// comparison holds the value, not only the name: a chart that rendered "*" for the webhook domains, or "true" for the TypeORM logging, would be refused.
func TestExpectedGristHoldsTheSecurityValues(t *testing.T) {
	p := testParams(true)
	e := ExpectedFor(p)
	for role, want := range map[string]map[string]string{
		roleHome: {"ALLOWED_WEBHOOK_DOMAINS": "", "TYPEORM_LOGGING": "false", "GRIST_SERVERS": "home,static", "APP_UNTRUSTED_URL": "https://grist-content.acme-example.net",
			"GRIST_SINGLE_ORG": "acme", "NODE_EXTRA_CA_CERTS": "/etc/lsn/oidc-ca/ca.crt", "GRIST_OIDC_IDP_ISSUER": "https://sso.example.com/realms/acme",
			"GRIST_ENABLE_REQUEST_FUNCTION": "false", "GRIST_WIDGET_LIST_URL": "", "GRIST_FORCE_ENABLE_ENTERPRISE": "false"},
		roleDoc: {"ALLOWED_WEBHOOK_DOMAINS": "", "TYPEORM_LOGGING": "false", "GRIST_SERVERS": "docs", "APP_UNTRUSTED_URL": "https://grist-content.acme-example.net",
			"GRIST_SINGLE_ORG": "acme", "GRIST_DOC_WORKER_ID": "$(POD_NAME)", "GRIST_FORCE_ENABLE_ENTERPRISE": "false"},
	} {
		for name, v := range want {
			got, ok := e.Env[role][name]
			if !ok || !got.isLiteral() || got.value != v {
				t.Errorf("%s of the %s pods is %+v, want the literal %q", name, role, got, v)
			}
		}
	}
	if _, ok := e.Env[roleDoc]["NODE_EXTRA_CA_CERTS"]; ok {
		t.Error("the doc workers carry the CA of Keycloak: only the home servers talk to it")
	}
}
