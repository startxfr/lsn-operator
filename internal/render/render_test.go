/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package render

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/common"
	chartv2 "helm.sh/helm/v4/pkg/chart/v2"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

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
		"token.yaml": "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/service-account-token\n" +
			"metadata:\n  name: stolen\n  annotations: {kubernetes.io/service-account.name: default}\n",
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
		"Secret stolen from templates/token.yaml: Secret of type kubernetes.io/service-account-token is not allowed",
	}
	if !reflect.DeepEqual(refused, wantRefused) {
		t.Errorf("Refused = %v", refused)
	}
}

func TestRenderOperatorDefaults(t *testing.T) {
	c := testChart(map[string]string{
		"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}\ndata:\n" +
			"  silent: '{{ .Values.oidc.silentLogin }}'\n  engine: '{{ .Values.oidc.sessionEngine }}'\n" +
			"  issuer: '{{ .Values.oidc.issuer }}'\n",
	})
	defaults := map[string]any{"oidc": map[string]any{"silentLogin": true, "sessionEngine": "db", "issuer": "default"}}
	render := func(app release.App, user map[string]any) map[string]any {
		t.Helper()
		res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "docs", Namespace: "acme", AppLabel: appLabel,
			UserValues: user, OperatorDefaults: defaults,
			OperatorValues: map[string]any{"oidc": map[string]any{"issuer": "operator"}}})
		if err != nil {
			t.Fatal(err)
		}
		return res.Objects[0].Object["data"].(map[string]any)
	}
	if got := render(release.App{}, nil); got["silent"] != "true" || got["engine"] != "db" || got["issuer"] != "operator" {
		t.Errorf("defaults: %v", got)
	}
	rel := release.App{Values: map[string]any{"oidc": map[string]any{"sessionEngine": "release"}}}
	if got := render(rel, map[string]any{"oidc": map[string]any{"silentLogin": false}}); got["silent"] != "false" ||
		got["engine"] != "release" || got["issuer"] != "operator" {
		t.Errorf("the release and the user win over the defaults, not over the operator values: %v", got)
	}
	if defaults["oidc"].(map[string]any)["sessionEngine"] != "db" {
		t.Error("the defaults were modified")
	}
}

// TestRenderSuiteValues checks the layers of ADR-0017: the values of the Suite override
// the release, the values of the app resource override those of the Suite, the operator
// values override both, and the overridden and conflicting paths are reported.
func TestRenderSuiteValues(t *testing.T) {
	c := testChart(map[string]string{
		"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}\ndata:\n" +
			"  replicas: '{{ .Values.backend.replicas }}'\n  workers: '{{ .Values.backend.workers }}'\n" +
			"  level: '{{ .Values.log.level }}'\n  host: '{{ .Values.ingress.host }}'\n",
	})
	rel := release.App{Values: map[string]any{
		"backend": map[string]any{"replicas": 3, "workers": 4}, "log": map[string]any{"level": "info"}}}
	suite := map[string]any{"backend": map[string]any{"replicas": 2, "workers": 2}, "ingress": map[string]any{"host": "suite.example.com"}}
	user := map[string]any{"backend": map[string]any{"replicas": 1}, "log": map[string]any{"level": "debug"}}
	res, err := Render(context.Background(), Input{Chart: c, App: rel, Name: "docs", Namespace: "acme", AppLabel: appLabel,
		SuiteValues: suite, UserValues: user,
		OperatorValues: map[string]any{"ingress": map[string]any{"host": "docs.example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	got := res.Objects[0].Object["data"].(map[string]any)
	want := map[string]any{"replicas": "1", "workers": "2", "level": "debug", "host": "docs.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rendered %v, want %v", got, want)
	}
	if !reflect.DeepEqual(res.Overridden, []string{"backend.replicas"}) {
		t.Errorf("Overridden = %v", res.Overridden)
	}
	if !reflect.DeepEqual(res.Conflicts, []string{"ingress.host"}) {
		t.Errorf("Conflicts = %v", res.Conflicts)
	}
	if res.Values["backend"].(map[string]any)["workers"] != 2 {
		t.Errorf("Values = %v", res.Values)
	}
	if suite["backend"].(map[string]any)["replicas"] != 2 {
		t.Error("the Suite values were modified")
	}
}
