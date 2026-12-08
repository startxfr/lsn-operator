/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/common"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const appLabel = "Docs.acme.docs"

// testChart builds a chart from templates given by file name.
func testChart(templates map[string]string) *chartv2.Chart {
	c := &chartv2.Chart{Metadata: &chartv2.Metadata{APIVersion: "v2", Name: "demo", Version: "1.0.0"}}
	for name, data := range templates {
		c.Templates = append(c.Templates, &common.File{Name: "templates/" + name, Data: []byte(data)})
	}
	return c
}

func job(name, annotations string) string {
	return fmt.Sprintf("apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: %s\n  annotations: {%s}\n", name, annotations)
}

func TestRenderPhasesAndChecks(t *testing.T) {
	c := testChart(map[string]string{
		"_helpers.tpl":   `{{- define "demo.name" -}}demo{{- end -}}`,
		"NOTES.txt":      "thanks",
		"migrate.yaml":   job("migrate", `argocd.argoproj.io/sync-options: "Replace=true"`),
		"superuser.yaml": job("superuser", ""),
		"stray.yaml":     job("stray", ""),
		"keys.yaml":      job("keys", `argocd.argoproj.io/sync-wave: "-2"`),
		"wopi.yaml":      job("wopi", `argocd.argoproj.io/hook: PostSync`),
		"pull-secret.yaml": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: pull\n  annotations:\n" +
			"    helm.sh/hook: pre-install,pre-upgrade\n    helm.sh/hook-weight: \"-5\"\n",
		"test.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: test\n  annotations: {helm.sh/hook: test}\n",
		"app.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: '{{ include \"demo.name\" . }}'}\n---\n" +
			"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: demo}\n---\n",
		"cronjobs.yaml": "apiVersion: batch/v1\nkind: CronJobList\nitems:\n" +
			"- {apiVersion: batch/v1, kind: CronJob, metadata: {name: clean}}\n" +
			"- {apiVersion: batch/v1, kind: CronJob, metadata: {name: index}}\n",
		"crd.yaml":   "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: x.example.com}\n",
		"other.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: elsewhere, namespace: kube-system}\n",
	})
	app := release.App{Jobs: []release.Job{
		{Template: "templates/migrate.yaml", Phase: release.PhasePre},
		{Template: "templates/superuser.yaml", Phase: release.PhasePost},
	}}
	res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "docs", Namespace: "acme", AppLabel: appLabel})
	if err != nil {
		t.Fatal(err)
	}

	got := make([]string, 0, len(res.Objects))
	for _, o := range res.Objects {
		got = append(got, fmt.Sprintf("%s %d %s/%s", o.Phase, o.Weight, o.GetKind(), o.GetName()))
		if o.GetNamespace() != "acme" || o.GetLabels()[lasuitev1alpha1.LabelApp] != appLabel ||
			o.GetLabels()[lasuitev1alpha1.LabelManagedBy] != lasuitev1alpha1.ManagedByValue {
			t.Errorf("%s/%s: namespace %q, labels %v", o.GetKind(), o.GetName(), o.GetNamespace(), o.GetLabels())
		}
	}
	want := []string{
		"pre -5 Secret/pull",
		"pre -2 Job/keys",
		"pre 0 Job/migrate",
		"main 0 Service/demo",
		"main 0 Deployment/demo",
		"main 0 Job/stray",
		"main 0 CronJob/clean",
		"main 0 CronJob/index",
		"post 0 Job/superuser",
		"post 0 Job/wopi",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("objects:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !reflect.DeepEqual(res.UnlistedJobs, []string{"templates/stray.yaml"}) {
		t.Errorf("UnlistedJobs = %v", res.UnlistedJobs)
	}
	if !reflect.DeepEqual(res.Skipped, []string{"ConfigMap test: Helm hook test"}) {
		t.Errorf("Skipped = %v", res.Skipped)
	}
	refused := make([]string, 0, len(res.Refused))
	for _, r := range res.Refused {
		refused = append(refused, r.String())
	}
	wantRefused := []string{
		"CustomResourceDefinition.apiextensions.k8s.io x.example.com from templates/crd.yaml: kind not supported",
		"ConfigMap elsewhere from templates/other.yaml: namespace kube-system is not the app namespace",
	}
	if !reflect.DeepEqual(refused, wantRefused) {
		t.Errorf("Refused = %v", refused)
	}
}

func TestRenderIsRepeatable(t *testing.T) {
	in := docsInput(t)
	first, err := Render(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Render(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if a, b := golden(t, first), golden(t, second); a != b {
		t.Error("two renders of the same input differ")
	}
}

// TestGoldenDocs renders the Docs chart of the test release, as published on Quay, and
// compares it with testdata/docs/golden.yaml. Run with -update to rewrite it, then review
// the diff. It also fails when a chart Job is placed in no phase.
func TestGoldenDocs(t *testing.T) {
	res, err := Render(context.Background(), docsInput(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.UnlistedJobs) > 0 {
		t.Errorf("Jobs neither listed in the release nor annotated: %v", res.UnlistedJobs)
	}
	if len(res.Refused) > 0 {
		t.Errorf("refused objects: %v", res.Refused)
	}
	if !reflect.DeepEqual(res.Conflicts, []string{"ingress.host"}) {
		t.Errorf("Conflicts = %v", res.Conflicts)
	}

	got := golden(t, res)
	path := filepath.Join("testdata", "docs", "golden.yaml")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/render -run TestGoldenDocs -update)", err)
	}
	if got != string(want) {
		t.Errorf("render differs from %s; run with -update and review the diff", path)
	}
}

func docsInput(t *testing.T) Input {
	t.Helper()
	c, err := loader.Load(filepath.Join("testdata", "charts", "docs-6.1.1-startx.5.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "releases", "2027.1.0-alpha.2.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := release.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	app := rel.Apps[release.AppDocs]
	if c.Metadata.Version != app.Chart.Version {
		t.Fatalf("testdata chart %s does not match the release chart %s", c.Metadata.Version, app.Chart.Version)
	}
	kv, err := common.ParseKubeVersion("v1.33.1")
	if err != nil {
		t.Fatal(err)
	}
	return Input{
		Chart:          c,
		App:            app,
		Name:           "docs",
		Namespace:      "acme",
		AppLabel:       appLabel,
		UserValues:     readValues(t, "user-values.yaml"),
		OperatorValues: readValues(t, "operator-values.yaml"),
		Placements: map[string]lasuitev1alpha1.Placement{
			"backend": {
				NodeSelector: map[string]string{"node-role.kubernetes.io/lasuite-prod": ""},
				Tolerations: []corev1.Toleration{{Key: "lasuite", Operator: corev1.TolerationOpEqual,
					Value: "prod", Effect: corev1.TaintEffectNoSchedule}},
			},
		},
		Capabilities: &common.Capabilities{
			KubeVersion: *kv,
			APIVersions: common.DefaultVersionSet,
			HelmVersion: common.DefaultCapabilities.HelmVersion,
		},
	}
}

func readValues(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "docs", name))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// golden prints a render: a header with what the render reports, then each object in
// apply order, preceded by its phase, weight and template.
func golden(t *testing.T, res *Result) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("# Golden render of the Docs chart of suite release 2027.1.0-alpha.2.\n")
	b.WriteString("# Generated by go test ./internal/render -run TestGoldenDocs -update.\n")
	fmt.Fprintf(&b, "# conflicts: %v\n# skipped: %v\n", res.Conflicts, res.Skipped)
	for _, o := range res.Objects {
		data, err := yaml.Marshal(o.Object)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "---\n# phase: %s, weight: %d, template: %s\n%s", o.Phase, o.Weight, o.Template, data)
	}
	return b.String()
}
