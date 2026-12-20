/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package onboard tests hack/onboard-namespace.sh with a kubectl that reads canned answers and logs what it is asked.
package onboard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeKubectl answers the reads of the script from files of the directory: namespaces (one "name label" per line, label
// may be "-"), suites ("namespace platform name" per line), platforms ("namespace [namespace of its CloudNativePG
// cluster]" per SuitePlatform, named p1, p2...), apps ("plural namespace [apiVersions of its Suite owners]" per line),
// missing (the plurals of the app kinds whose CRD the
// cluster does not have, one per line, as a v0.10 cluster has no grists) and undiscovered (the plurals whose CRD exists
// but whose discovery fails: kubectl gives the same error as for a kind it does not know).
// A platform or an apiVersion of the files may hold \n or \x20: kubectl prints them as the team wrote them, a newline
// or a space, wherever the query prints that field (printf %b), as the jsonpath of the real kubectl does.
// Every call is appended to calls.log, with the standard input of "apply".
const fakeKubectl = `#!/usr/bin/env bash
d="$(dirname "$0")"
echo "$*" >>"$d/calls.log"
if [[ -f "$d/warn" && "$1 $2" == "get namespace" ]]; then echo "Warning: a warning of the API server" >&2; fi
if [[ -f "$d/fail" ]] && [[ "$2" == "$(cat "$d/fail")" ]]; then
  echo "kubectl: the API server does not answer" >&2
  exit 1
fi
case "$1 $2" in
  "get namespace")
    line="$(grep -m1 "^$3 " "$d/namespaces" || true)"
    if [[ -z "$line" ]]; then
      [[ "$*" == *--ignore-not-found* ]] && exit 0
      echo "Error from server (NotFound): namespaces \"$3\" not found" >&2
      exit 1
    fi
    read -r _ tenant platform <<<"$line"
    case "$*" in
      *tenant-of*) [[ "${tenant:--}" == "-" ]] || printf '%s' "$tenant" ;;
      *platform*) [[ "${platform:--}" == "-" ]] || printf '%s' "$platform" ;;
    esac
    ;;
  "get suites.lasuite.startx.fr")
    if [[ "$3" == "--all-namespaces" ]]; then
      while read -r ns plat name; do
        [[ -n "$ns" ]] || continue
        if [[ "$*" == *platformRef* ]]; then printf '%b\n' "$ns $plat $name"; else printf '%s\n' "$ns $name"; fi
      done <"$d/suites"
    else
      # get suites.lasuite.startx.fr -n NAMESPACE NAME: the platform of that Suite, as a whole value.
      while read -r ns plat name; do
        if [[ "$ns" == "$4" && "$name" == "$5" ]]; then printf '%b' "$plat"; fi
      done <"$d/suites"
    fi
    ;;
  "get suiteplatforms.lasuite.startx.fr")
    if [[ "$3" == p* ]]; then
      line="$(sed -n "${3#p}p" "$d/platforms")"
      read -r pns cnpg <<<"$line"
      case "$*" in
        *cnpgClusterRef*) printf '%s' "$cnpg" ;;
        *) printf '%s' "$pns" ;;
      esac
    else
      n=0
      while read -r pns cnpg; do
        n=$((n + 1))
        case "$*" in
          *metadata.name*) echo "p$n" ;;
          *cnpgClusterRef*) [[ -z "$cnpg" ]] || echo "$cnpg" ;;
          *) echo "$pns" ;;
        esac
      done < <(grep -v '^$' "$d/platforms")
    fi
    ;;
  "get docs.lasuite.startx.fr" | "get drives.lasuite.startx.fr" | "get messages.lasuite.startx.fr" | \
  "get filescanners.lasuite.startx.fr" | "get grists.lasuite.startx.fr")
    kind="${2%%.*}"
    if grep -qx "$kind" "$d/missing" "$d/undiscovered" 2>/dev/null; then
      echo "error: the server doesn't have a resource type \"$kind\"" >&2
      exit 1
    fi
    [[ -f "$d/apps" ]] || exit 0
    while read -r k ns owners; do
      [[ "$k" == "$kind" ]] || continue
      if [[ "$*" == *'{"s"}'* ]]; then
        # The query of constant marks: s per owner of kind Suite, g per owner of apiVersion lasuite.startx.fr/v1alpha1.
        marks_s="" marks_g=""
        for o in $owners; do
          marks_s+="s"
          [[ "$o" == "lasuite.startx.fr/v1alpha1" ]] && marks_g+="g"
        done
        printf '%s|%s|%s\n' "$ns" "$marks_s" "$marks_g"
      else
        printf '%b\n' "$ns $owners"
      fi
    done <"$d/apps"
    ;;
  "get customresourcedefinition")
    if grep -qx "${3%%.*}" "$d/missing" 2>/dev/null; then
      [[ "$*" == *--ignore-not-found* ]] && exit 0
      echo "Error from server (NotFound): customresourcedefinitions.apiextensions.k8s.io \"$3\" not found" >&2
      exit 1
    fi
    echo "customresourcedefinition.apiextensions.k8s.io/$3"
    ;;
  "apply --server-side") echo "--- applied:" >>"$d/calls.log"; cat >>"$d/calls.log" ;;
esac
`

type result struct {
	out, calls string
	code       int
}

func run(t *testing.T, files map[string]string, args ...string) result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(fakeKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs("../onboard-namespace.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Opened, not only run by bash: go test then keys its cache on the script, and a change of it reruns the tests.
	if _, err := os.ReadFile(script); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls.log"))
	return result{string(out), string(calls), code}
}

func TestOperatorNamespaceIsRequired(t *testing.T) {
	// A second Deployment of the operator's name in another namespace must never be taken for the operator: the script
	// does not look for one at all, and asks for the namespace.
	r := run(t, map[string]string{"namespaces": "team-a -\n"}, "--platform", "main", "team-a")
	if r.code != 2 || !strings.Contains(r.out, "--operator-namespace is required") {
		t.Fatalf("exit %d, output %q", r.code, r.out)
	}
	if strings.Contains(r.calls, "deployments") {
		t.Errorf("the script looked for the operator: %s", r.calls)
	}
}

func TestPrintsTheSubjectAndTheManifests(t *testing.T) {
	r := run(t, map[string]string{"namespaces": "team-a -\n"},
		"--operator-namespace", "lsn-operator-system", "--platform", "main", "team-a")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	subject := "# The tenant role goes to the ServiceAccount lsn-operator-controller-manager of the namespace "
	if !strings.HasPrefix(r.out, subject+"lsn-operator-system") {
		t.Errorf("the subject is not the first line: %q", r.out)
	}
	for _, want := range []string{"lasuite.startx.fr/tenant-of: main", "name: lsn-operator-tenant", "namespace: team-a"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	if strings.Contains(r.calls, "apply") {
		t.Errorf("nothing is applied without --apply: %s", r.calls)
	}
}

func TestApplyKeepsTheLabelsOfAnExistingNamespace(t *testing.T) {
	r := run(t, map[string]string{"namespaces": "team-a -\n"},
		"--apply", "--operator-namespace", "ops", "--platform", "main", "team-a")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	// An existing namespace is not applied (a client-side apply deletes the labels that its last-applied annotation
	// holds):
	// the label is added alone, and the RoleBinding is applied server-side.
	for _, want := range []string{"label namespace team-a lasuite.startx.fr/tenant-of=main",
		"apply --server-side --field-manager=lsn-onboard -f -"} {
		if !strings.Contains(r.calls, want) {
			t.Errorf("calls lack %q:\n%s", want, r.calls)
		}
	}
	if strings.Contains(r.calls, "create namespace") || strings.Contains(r.calls, "kind: Namespace") {
		t.Errorf("an existing namespace was created or applied:\n%s", r.calls)
	}
	if strings.Contains(r.calls, "--overwrite") {
		t.Errorf("--overwrite without --reassign:\n%s", r.calls)
	}
}

func TestApplyCreatesAMissingNamespace(t *testing.T) {
	r := run(t, map[string]string{"namespaces": ""}, "--apply", "--operator-namespace", "ops", "--platform", "main", "new")
	if r.code != 0 || !strings.Contains(r.calls, "create namespace new") {
		t.Fatalf("exit %d, calls %s, output %s", r.code, r.calls, r.out)
	}
}

func TestRefusesToChangeThePlatformOfANamespace(t *testing.T) {
	files := map[string]string{"namespaces": "team-a other\n"}
	r := run(t, files, "--apply", "--operator-namespace", "ops", "--platform", "main", "team-a")
	if r.code == 0 || !strings.Contains(r.out, "already enrolled for the platform other") {
		t.Fatalf("exit %d, output %q", r.code, r.out)
	}
	if strings.Contains(r.calls, "label namespace") {
		t.Errorf("a namespace was labelled despite the refusal:\n%s", r.calls)
	}
	r = run(t, files, "--apply", "--reassign", "--operator-namespace", "ops", "--platform", "main", "team-a")
	if r.code != 0 || !strings.Contains(r.calls, "label namespace team-a --overwrite lasuite.startx.fr/tenant-of=main") {
		t.Fatalf("--reassign: exit %d, calls %s, output %s", r.code, r.calls, r.out)
	}
}

func TestRefusesTheNamespacesOfTheCluster(t *testing.T) {
	for _, ns := range []string{"default", "kube-system", "openshift-config", "ops"} {
		r := run(t, map[string]string{"namespaces": ""}, "--operator-namespace", "ops", "--platform", "main", ns)
		if r.code == 0 {
			t.Errorf("%s was accepted: %s", ns, r.out)
		}
	}
}

func TestAllShowsThePairsAndRefusesTwoPlatforms(t *testing.T) {
	files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n",
		"suites": "team-a main docs\nteam-b main drive\n"}
	r := run(t, files, "--operator-namespace", "ops", "--all")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	for _, want := range []string{"# namespace team-a: Suite docs names the platform main",
		"# namespace team-b: Suite drive names the platform main", "namespace: lasuite-platform"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	files["suites"] = "team-a main docs\nteam-a evil drive\n"
	r = run(t, files, "--operator-namespace", "ops", "--all")
	if r.code == 0 || !strings.Contains(r.out, "name two platforms") {
		t.Fatalf("two platforms in one namespace: exit %d, output %q", r.code, r.out)
	}
}

func TestASecondApplyLeavesTheLabelAlone(t *testing.T) {
	r := run(t, map[string]string{"namespaces": "team-a main\n"},
		"--apply", "--operator-namespace", "ops", "--platform", "main", "team-a")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	if strings.Contains(r.calls, "label namespace") {
		t.Errorf("a namespace that is enrolled for the platform was labelled again:\n%s", r.calls)
	}
	if !strings.Contains(r.calls, "apply --server-side") {
		t.Errorf("the RoleBinding was not applied:\n%s", r.calls)
	}
}

func TestRefusesAPlatformNamespaceForSuitesAndTheOtherWayRound(t *testing.T) {
	files := map[string]string{"namespaces": "lasuite-platform - main\nteam-a main -\n", "suites": "", "platforms": ""}
	// A Suite namespace that is the namespace of a SuitePlatform (lsn-security S8).
	r := run(t, files, "--operator-namespace", "ops", "--platform", "main", "lasuite-platform")
	if r.code == 0 || !strings.Contains(r.out, "is the namespace of the SuitePlatform main") {
		t.Errorf("a platform namespace taken for a Suite namespace: exit %d, %q", r.code, r.out)
	}
	// A platform namespace that is enrolled for a platform.
	r = run(t, files, "--operator-namespace", "ops", "--platform-namespace", "team-a")
	if r.code == 0 || !strings.Contains(r.out, "is enrolled for the platform main") {
		t.Errorf("a Suite namespace taken for a platform namespace: exit %d, %q", r.code, r.out)
	}
	// A namespace where the operator writes with no platform is fine, enrolled or not.
	r = run(t, files, "--operator-namespace", "ops", "--bind-only", "team-a")
	if r.code != 0 || strings.Contains(r.out, "tenant-of:") {
		t.Errorf("bind-only: exit %d, %q", r.code, r.out)
	}
}

func TestAllCoversTheCNPGClusterAndTheAppsWithoutASuite(t *testing.T) {
	files := map[string]string{"namespaces": "", "platforms": "lasuite-platform customer-db\n",
		"suites": "team-a main docs\n", "apps": "docs alone\ndrives alone\ndocs team-a\n"}
	r := run(t, files, "--operator-namespace", "ops", "--all")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	for _, want := range []string{"namespace: customer-db", "# namespace customer-db: holds a CloudNativePG cluster",
		"namespace: alone", "# namespace alone: holds an app without a Suite"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	// team-a is a Suite namespace already: one entry, with its label, not a second one without.
	if strings.Count(r.out, "name: team-a\n") != 1 {
		t.Errorf("team-a appears more than once:\n%s", r.out)
	}
	if strings.Contains(r.out, "lsn-operator-system") {
		t.Errorf("the namespace of the operator is not hard-coded:\n%s", r.out)
	}
}

// TestAFailingQueryStopsTheScript checks that --all does not go on with a partial list when kubectl fails (lsn-main
// R8): the command of a process substitution is not seen by set -e, so each query is read into a variable first.
func TestAFailingQueryStopsTheScript(t *testing.T) {
	for _, query := range []string{"suites.lasuite.startx.fr", "suiteplatforms.lasuite.startx.fr",
		"customresourcedefinition",
		"docs.lasuite.startx.fr", "drives.lasuite.startx.fr", "messages.lasuite.startx.fr",
		"filescanners.lasuite.startx.fr", "grists.lasuite.startx.fr"} {
		files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n", "suites": "team-a main docs\n",
			"fail": query}
		r := run(t, files, "--apply", "--operator-namespace", "ops", "--all")
		if r.code == 0 || strings.Contains(r.calls, "apply --server-side") ||
			strings.Contains(r.calls, "create namespace") {
			t.Errorf("%s: exit %d, calls %s, output %s", query, r.code, r.calls, r.out)
		}
	}
}

// TestAnErrorOtherThanNotFoundStopsTheScript checks that reading the label of a namespace does not take any error
// for an empty answer (lsn-main): a missing namespace is "not enrolled", an API server that does not answer is not.
func TestAnErrorOtherThanNotFoundStopsTheScript(t *testing.T) {
	files := map[string]string{"namespaces": "team-a main -\n", "fail": "namespace"}
	r := run(t, files, "--apply", "--operator-namespace", "ops", "--platform", "main", "team-a")
	if r.code == 0 || !strings.Contains(r.out, "cannot read the namespace team-a") ||
		strings.Contains(r.calls, "label namespace") {
		t.Errorf("exit %d, output %q, calls %s", r.code, r.out, r.calls)
	}
	// A missing namespace is the normal case of a new one: it is created.
	r = run(t, map[string]string{"namespaces": ""}, "--apply", "--operator-namespace", "ops", "--platform", "main", "new")
	if r.code != 0 || !strings.Contains(r.calls, "create namespace new") {
		t.Errorf("a missing namespace: exit %d, output %q, calls %s", r.code, r.out, r.calls)
	}
}

// TestAWarningOfKubectlIsNotPartOfTheLabel checks that what kubectl writes on its error output does not become the
// value of a label (lsn-main A4): a namespace that is enrolled stays so when the API server sends a warning.
func TestAWarningOfKubectlIsNotPartOfTheLabel(t *testing.T) {
	r := run(t, map[string]string{"namespaces": "team-a main -\n", "warn": "yes"},
		"--apply", "--operator-namespace", "ops", "--platform", "main", "team-a")
	if r.code != 0 || strings.Contains(r.calls, "label namespace") {
		t.Errorf("exit %d, output %q, calls %s", r.code, r.out, r.calls)
	}
}

// TestAllSkipsAKindTheClusterDoesNotServe checks that --all runs on a v0.10 cluster, which has no grists (lsn-main F1
// of the v0.11.0-rc.1 gate): the upgrade guide enrols the namespaces before the operator moves, so a kind whose CRD
// comes with the new bundle counts as empty, and the other kinds are still read.
func TestAllSkipsAKindTheClusterDoesNotServe(t *testing.T) {
	files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n", "suites": "team-a main docs\n",
		"apps": "docs alone\ngrists never\n", "missing": "grists\n"}
	r := run(t, files, "--operator-namespace", "ops", "--all")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	if !strings.Contains(r.out, "namespace: alone") || strings.Contains(r.out, "never") {
		t.Errorf("the docs of alone are enrolled, nothing comes from the grists:\n%s", r.out)
	}
	if !strings.Contains(r.out, "# the cluster has no CRD grists.lasuite.startx.fr: no app of that kind is listed") {
		t.Errorf("the kind that is skipped is not shown to the admin:\n%s", r.out)
	}
	for _, kind := range []string{"docs", "drives", "messages", "filescanners"} {
		if !strings.Contains(r.calls, "get "+kind+".lasuite.startx.fr --all-namespaces") {
			t.Errorf("the %s were not asked for:\n%s", kind, r.calls)
		}
	}
	if strings.Contains(r.calls, "get grists.lasuite.startx.fr") {
		t.Errorf("a kind without a CRD was asked for:\n%s", r.calls)
	}
	// A cluster without any app kind (the CRDs not installed yet) still enrols the Suites and the platforms.
	files["missing"] = "docs\ndrives\nmessages\nfilescanners\ngrists\n"
	r = run(t, files, "--operator-namespace", "ops", "--all")
	if r.code != 0 || !strings.Contains(r.out, "namespace: team-a") ||
		!strings.Contains(r.out, "namespace: lasuite-platform") {
		t.Errorf("no app kind: exit %d, output %s", r.code, r.out)
	}
	if strings.Contains(r.out, "namespace: alone") {
		t.Errorf("an app of a kind that is not served was listed:\n%s", r.out)
	}
}

// TestAFailedDiscoveryIsNotAMissingKind checks that the error of kubectl get on a kind it cannot map, which a failed
// discovery of the group also gives (an API server that answers 503 for lasuite.startx.fr/v1alpha1 while OLM updates
// the CRDs), stops the script: only a NotFound of the CRD means that the cluster has no such kind (review of 9326732).
func TestAFailedDiscoveryIsNotAMissingKind(t *testing.T) {
	files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n", "suites": "team-a main docs\n",
		"apps": "docs alone\n", "undiscovered": "docs\n"}
	r := run(t, files, "--apply", "--operator-namespace", "ops", "--all")
	if r.code == 0 || strings.Contains(r.calls, "apply --server-side") || strings.Contains(r.calls, "create namespace") {
		t.Errorf("exit %d, calls %s, output %s", r.code, r.calls, r.out)
	}
}

// TestAllNamesOnlyTheNamespacesOfAppsWithoutASuite checks the comment of the pairs (lsn-main F2 of the v0.11.0-rc.1
// gate): a namespace whose apps are all owned by a Suite is a Suite namespace, not one that "holds an app without a
// Suite". An owner of another group, or of another kind, is not a Suite.
func TestAllNamesOnlyTheNamespacesOfAppsWithoutASuite(t *testing.T) {
	files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n",
		"suites": "team-a main docs\nteam-b main drive\n",
		"apps": "docs team-a lasuite.startx.fr/v1alpha1\ndrives team-a example.com/v1 lasuite.startx.fr/v1alpha1\n" +
			"docs team-b lasuite.startx.fr/v1alpha1\ndrives team-b\n" +
			"docs alone\ndrives alone\ndocs other example.com/v1\ndrives other example.com/v1\n" +
			"docs leaving lasuite.startx.fr/v1alpha1\ndocs mixed\ndrives mixed example.com/v1\n"}
	r := run(t, files, "--operator-namespace", "ops", "--all")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
	if strings.Contains(r.out, "# namespace team-a: holds") {
		t.Errorf("team-a holds only apps of its Suite, one of them with a second owner first:\n%s", r.out)
	}
	for _, want := range []string{"# namespace team-b: holds an app without a Suite",
		"# namespace other: holds an app without a Suite", "namespace: other"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	for _, ns := range []string{"alone", "other", "mixed"} {
		if n := strings.Count(r.out, "# namespace "+ns+": holds an app without a Suite"); n != 1 {
			t.Errorf("%s is named %d times:\n%s", ns, n, r.out)
		}
	}
	// An app whose Suite is not listed (deleted, the app not collected yet) is still in a namespace where the operator
	// writes, to finish it: the namespace is bound, and the comment says why.
	if !strings.Contains(r.out, "namespace: leaving") ||
		!strings.Contains(r.out, "# namespace leaving: holds an app of a Suite that is not listed (being deleted?)") ||
		strings.Contains(r.out, "# namespace leaving: holds an app without a Suite") {
		t.Errorf("leaving: bound, with the comment of an app whose Suite is not listed:\n%s", r.out)
	}
	// The namespace of a Suite keeps its label: an app does not turn it into a namespace without a platform.
	if strings.Count(r.out, "name: team-b\n") != 1 {
		t.Errorf("team-b appears more than once:\n%s", r.out)
	}
}

// TestATeamCannotWriteANamespaceIntoThePlan checks the must-fix of lsn-security on 829c388: a field that a team writes
// (the apiVersion of an ownerReference, the platform that a Suite names) may hold a newline or a space, which the
// jsonpath of kubectl prints as it is. The plan takes the namespaces from names that the API server checks only, and
// the platform is read as a whole value and checked: no line that a team writes adds a namespace.
func TestATeamCannotWriteANamespaceIntoThePlan(t *testing.T) {
	for _, forged := range []string{`lasuite.startx.fr/v1alpha1\nvictim-ns`, `lasuite.startx.fr/v1alpha1\x20victim-ns`} {
		files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n", "suites": "team-a main docs\n",
			"apps": "docs team-a lasuite.startx.fr/v1alpha1\ndocs team-b " + forged + "\n"}
		r := run(t, files, "--operator-namespace", "ops", "--all")
		if r.code != 0 {
			t.Fatalf("%s: exit %d: %s", forged, r.code, r.out)
		}
		if strings.Contains(r.out, "victim-ns") {
			t.Errorf("%s: a namespace written by a team is in the plan:\n%s", forged, r.out)
		}
		for _, want := range []string{"namespace: team-b", "# namespace team-b: holds an app without a Suite"} {
			if !strings.Contains(r.out, want) {
				t.Errorf("%s: output lacks %q:\n%s", forged, want, r.out)
			}
		}
	}
	for _, forged := range []string{`main\nvictim2 main x`, `main\x20victim2`, `Main`} {
		files := map[string]string{"namespaces": "", "platforms": "lasuite-platform\n",
			"suites": "team-a " + forged + " docs\n"}
		r := run(t, files, "--apply", "--operator-namespace", "ops", "--all")
		if r.code == 0 || !strings.Contains(r.out, "which is not the name of a SuitePlatform") {
			t.Errorf("%s: a platform that is not a name: exit %d, output %s", forged, r.code, r.out)
		}
		if strings.Contains(r.calls, "victim2") || strings.Contains(r.calls, "label namespace") ||
			strings.Contains(r.calls, "apply --server-side") {
			t.Errorf("%s: something was written:\n%s", forged, r.calls)
		}
	}
}

// TestANameThatIsNotANamespaceIsRefused checks that every namespace that goes in the plan is a DNS-1123 label, and the
// platform of a tenant a DNS-1123 subdomain, given on the command line or read.
func TestANameThatIsNotANamespaceIsRefused(t *testing.T) {
	for _, args := range [][]string{
		{"--platform", "main", "Team-A"},
		{"--platform", "main", "team_a"},
		{"--platform", "Main", "team-a"},
		{"--platform", "main", strings.Repeat("a", 64)},
		{"--bind-only", "-team"},
	} {
		r := run(t, map[string]string{"namespaces": ""}, append([]string{"--operator-namespace", "ops"}, args...)...)
		if r.code == 0 {
			t.Errorf("%v: accepted:\n%s", args, r.out)
		}
	}
	r := run(t, map[string]string{"namespaces": ""},
		"--operator-namespace", "ops", "--platform", "main.example-1", "team-a")
	if r.code != 0 {
		t.Errorf("a platform name with dots, a DNS-1123 subdomain: exit %d, %s", r.code, r.out)
	}
}
