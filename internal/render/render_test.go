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
		// A chart that tries to replace the RoleBinding of the cluster admin, or to bind the tenant role of the operator to
		// another subject under another name.
		"tenant.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: lsn-operator-tenant}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}\n",
		"sneaky.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: helper}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: lsn-operator-tenant}\n",
		// A NetworkPolicy of a chart: an egress rule that allows every destination, the metadata address included, would
		// undo the policy of the operator, since policies add up. The kind is not supported, so no chart can render one.
		"netpol.yaml": "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: open-egress}\n" +
			"spec:\n  podSelector: {}\n  policyTypes: [Egress]\n  egress:\n  - {}\n",
		"manager.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: manage}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: lsn-operator-manager-role}\n",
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
		"RoleBinding.rbac.authorization.k8s.io manage from templates/manager.yaml: a RoleBinding to the ClusterRole lsn-operator-manager-role is not allowed: a chart binds the Roles it renders",
		"NetworkPolicy.networking.k8s.io open-egress from templates/netpol.yaml: kind not supported",
		"ConfigMap elsewhere from templates/other.yaml: namespace kube-system is not the app namespace",
		"RoleBinding.rbac.authorization.k8s.io helper from templates/sneaky.yaml: a RoleBinding to the ClusterRole lsn-operator-tenant is not allowed: a chart binds the Roles it renders",
		"RoleBinding.rbac.authorization.k8s.io lsn-operator-tenant from templates/tenant.yaml: a RoleBinding named like the tenant role lsn-operator-tenant is not allowed",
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

// TestAnOwnedPathOfTheAppDoesNotTakeTheSuiteValuesUnderIt checks that a value of the app resource at a path that the operator
// owns is dropped alone: pymta: null over the operator's pymta.enabled must not erase the pymta.tls that the Suite set (P4).
func TestAnOwnedPathOfTheAppDoesNotTakeTheSuiteValuesUnderIt(t *testing.T) {
	c := testChart(map[string]string{
		"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}\ndata:\n" +
			"  tls: '{{ .Values.pymta.tls.enabled }}'\n  pymta: '{{ .Values.pymta.enabled }}'\n",
	})
	suite := map[string]any{"pymta": map[string]any{"tls": map[string]any{"enabled": true}}}
	for _, user := range []map[string]any{{"pymta": nil}, {"pymta": "x"}, {"pymta": map[string]any{"enabled": false}}} {
		res, err := Render(context.Background(), Input{Chart: c, Name: "messages", Namespace: "acme", AppLabel: appLabel,
			SuiteValues: suite, UserValues: user,
			OperatorValues: map[string]any{"pymta": map[string]any{"enabled": true}}})
		if err != nil {
			t.Fatal(err)
		}
		got := res.Objects[0].Object["data"].(map[string]any)
		if got["tls"] != "true" || got["pymta"] != "true" {
			t.Errorf("with %v: rendered %v, want the Suite's pymta.tls and the operator's pymta.enabled", user, got)
		}
		if len(res.Conflicts) == 0 {
			t.Errorf("with %v: no conflict reported", user)
		}
	}
}

// TestRenderRefusesRootWorkloads checks the minimal policy of ADR-0023 (lsn-security B1-min): the
// values of a user reach the pods of a chart, and a pod that is root on the node is refused after
// the render, whatever the chart or the values say.
func TestRenderRefusesRootWorkloads(t *testing.T) {
	deployment := `apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    spec:
      {{- if .Values.hostNetwork }}
      hostNetwork: true
      {{- end }}
      containers:
      - name: web
        image: web
        securityContext: {runAsUser: 1001, allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      {{- with .Values.sidecars }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
      {{- with .Values.extraVolumes }}
      volumes:
      {{- toYaml . | nindent 6 }}
      {{- end }}
`
	cronjob := `apiVersion: batch/v1
kind: CronJob
metadata: {name: clean}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          initContainers:
          - {name: setup, image: x, securityContext: {runAsUser: 0}}
          containers:
          - {name: run, image: x, securityContext: {capabilities: {add: [NET_ADMIN]}}}
`
	run := func(values map[string]any) *Result {
		t.Helper()
		c := testChart(map[string]string{"deploy.yaml": deployment})
		res, err := Render(context.Background(), Input{Chart: c, Name: "docs", Namespace: "acme", AppLabel: appLabel,
			UserValues: values})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if res := run(nil); len(res.Refused) != 0 || len(res.Objects) != 1 {
		t.Fatalf("a compliant pod: refused %v, objects %d", res.Refused, len(res.Objects))
	}

	for name, tc := range map[string]struct {
		values map[string]any
		want   string
	}{
		"a privileged sidecar": {map[string]any{"sidecars": []any{map[string]any{"name": "evil", "image": "x",
			"securityContext": map[string]any{"privileged": true}}}}, "container evil is privileged"},
		"a hostPath volume": {map[string]any{"extraVolumes": []any{map[string]any{"name": "root",
			"hostPath": map[string]any{"path": "/"}}}}, "volume root is a hostPath"},
		"the host network": {map[string]any{"hostNetwork": true}, "hostNetwork is true"},
		"privilege escalation": {map[string]any{"sidecars": []any{map[string]any{"name": "evil", "image": "x",
			"securityContext": map[string]any{"allowPrivilegeEscalation": true}}}}, "container evil allows privilege escalation"},
		"the user 0": {map[string]any{"sidecars": []any{map[string]any{"name": "evil", "image": "x",
			"securityContext": map[string]any{"runAsUser": 0}}}}, "container evil runs as the user 0"},
		"an added capability": {map[string]any{"sidecars": []any{map[string]any{"name": "evil", "image": "x",
			"securityContext": map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}}}}},
			"container evil adds the capabilities [SYS_ADMIN]"},
	} {
		res := run(tc.values)
		if len(res.Objects) != 0 || len(res.Refused) != 1 || !res.Refused[0].Policy ||
			!strings.Contains(res.Refused[0].Reason, tc.want) {
			t.Errorf("%s: refused %v, objects %d, want %q", name, res.Refused, len(res.Objects), tc.want)
		}
	}

	// A CronJob is read as well, with its init containers.
	c := testChart(map[string]string{"cron.yaml": cronjob})
	res, err := Render(context.Background(), Input{Chart: c, Name: "docs", Namespace: "acme", AppLabel: appLabel})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Objects) != 0 || len(res.Refused) != 1 || !strings.Contains(res.Refused[0].Reason, "initContainer setup runs as the user 0") ||
		!strings.Contains(res.Refused[0].Reason, "container run adds the capabilities [NET_ADMIN]") {
		t.Errorf("CronJob: refused %v, objects %d", res.Refused, len(res.Objects))
	}
}

func TestRenderDropsTheValuesThatTheReleaseDoesNotAllow(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	user := func() map[string]any {
		return map[string]any{"backend": map[string]any{"replicas": 2, "hostNetwork": true}}
	}
	suite := map[string]any{"clamav": map[string]any{"extraConf": map[string]any{"ScanArchive": "no"}}}
	for name, tc := range map[string]struct {
		allowed []string
		want    []string
		kept    bool
	}{
		"no list: nothing is limited":  {nil, nil, true},
		"a list that names the key":    {[]string{"backend.replicas"}, []string{"backend.hostNetwork", "clamav.extraConf.ScanArchive"}, true},
		"an empty list allows nothing": {[]string{}, []string{"backend.hostNetwork", "backend.replicas", "clamav.extraConf.ScanArchive"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := Render(context.Background(), Input{Chart: c, App: release.App{AllowedValues: tc.allowed}, Name: "demo",
				Namespace: "ns", SuiteValues: suite, UserValues: user()})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(res.NotAllowed, tc.want) {
				t.Errorf("NotAllowed = %v, want %v", res.NotAllowed, tc.want)
			}
			got, has := valueAt(res.Values, keyPath{"backend", "replicas"})
			if has != tc.kept {
				t.Errorf("replicas kept = %v (%v), want %v (values %v)", has, got, tc.kept, res.Values)
			}
		})
	}
}

// TestEmptyMapsAndKindsCannotBypassTheList checks the values that are not a scalar under a key (lsn-main B1): an empty map
// or a null at a path that the list does not allow replaces the value of the release or of the chart, so it is dropped
// like any other, with the parents that it leaves empty; and under an allowed path a value keeps the kind of the value that
// it replaces.
func TestEmptyMapsAndKindsCannotBypassTheList(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	c.Values = map[string]any{"clamav": map[string]any{"enabled": true}, "backend": map[string]any{"replicas": 1}}
	app := release.App{
		AllowedValues: []string{"backend.replicas", "worker.replicas"},
		Values: map[string]any{"smtp": map[string]any{"tlsSecurityLevel": "secure"},
			"backend": map[string]any{"command": []any{"run"}}},
	}
	user := map[string]any{
		"clamav":  map[string]any{"enabled": map[string]any{}},
		"smtp":    map[string]any{"tlsSecurityLevel": map[string]any{}},
		"backend": map[string]any{"command": map[string]any{}, "replicas": "many"},
		"worker":  map[string]any{"replicas": nil},
		"ghost":   map[string]any{},
	}
	res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"backend.command", "backend.replicas", "clamav.enabled", "ghost", "smtp.tlsSecurityLevel", "worker.replicas"}
	if !reflect.DeepEqual(res.NotAllowed, want) {
		t.Errorf("NotAllowed = %v, want %v", res.NotAllowed, want)
	}
	// The release value stays, the chart default is not touched, and nothing of a dropped parent is left.
	if got, _ := valueAt(res.Values, keyPath{"smtp", "tlsSecurityLevel"}); got != "secure" {
		t.Errorf("tlsSecurityLevel = %v: an empty map replaced the value of the release", got)
	}
	if got, _ := valueAt(res.Values, keyPath{"backend", "command"}); !reflect.DeepEqual(got, []any{"run"}) {
		t.Errorf("command = %v: an empty map replaced the value of the release", got)
	}
	for _, gone := range []string{"clamav", "ghost", "worker"} {
		if _, has := res.Values[gone]; has {
			t.Errorf("%s was left in the values: %v", gone, res.Values)
		}
	}
	// A value that keeps its kind passes.
	user = map[string]any{"backend": map[string]any{"replicas": 3}}
	res, err = Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
	if err != nil || len(res.NotAllowed) != 0 {
		t.Fatalf("err %v, NotAllowed %v", err, res.NotAllowed)
	}
	if got, _ := valueAt(res.Values, keyPath{"backend", "replicas"}); got != 3 {
		t.Errorf("replicas = %v", got)
	}
}

// TestAnEmptyMapOverAMapOfTheSuiteSetsNothing checks the independent review of bbd92f1..e93db67 (lsn-main): an empty map of the app
// resource over a map that only the values of the Suite hold is no value either, and is dropped before the list; over a map of
// the Suite that the list dropped, or over nothing, it is still a value that goes through the list.
func TestAnEmptyMapOverAMapOfTheSuiteSetsNothing(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	app := release.App{AllowedValues: []string{"worker.pools.a.replicas"}}
	suite := map[string]any{"worker": map[string]any{"pools": map[string]any{"a": map[string]any{"replicas": 2}}},
		"ghost": map[string]any{"x": 1}}
	user := map[string]any{"worker": map[string]any{"pools": map[string]any{"a": map[string]any{}, "b": map[string]any{}}},
		"ghost": map[string]any{}}
	res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", SuiteValues: suite,
		UserValues: user})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ghost", "ghost.x", "worker.pools.b"}
	if !reflect.DeepEqual(res.NotAllowed, want) {
		t.Errorf("NotAllowed = %v, want %v", res.NotAllowed, want)
	}
	if got, _ := valueAt(res.Values, keyPath{"worker", "pools", "a", "replicas"}); got != 2 {
		t.Errorf("replicas = %v: the value of the Suite was not kept", got)
	}
}

// TestTheKeysThatAreNeverAllowedAreDroppedAtRunTime checks that a user value is checked against the keys that nobody may set,
// even under a path that the release allows (lsn-main B1): the list was approved once, and a chart can change meaning.
func TestTheKeysThatAreNeverAllowedAreDroppedAtRunTime(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	app := release.App{AllowedValues: []string{"backend.replicas", "clamav.extraConf.AlertEncrypted",
		"clamav.extraConf.AlertEncryptedArchive", "clamav.extraConf.AlertEncryptedDoc"}}
	user := map[string]any{
		"backend": map[string]any{"replicas": map[string]any{"image": "evil"}},
		"clamav": map[string]any{"extraConf": map[string]any{
			"AlertEncrypted": "yes", "AlertEncryptedArchive": "yes", "AlertEncryptedDoc": "yes",
			// not on the list, and the exception is a leaf: no subtree, no other key
			"ScanArchive": "no", "MaxFileSize": "4G"}},
	}
	res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"backend.replicas.image", "clamav.extraConf.MaxFileSize", "clamav.extraConf.ScanArchive"}
	if !reflect.DeepEqual(res.NotAllowed, want) {
		t.Errorf("NotAllowed = %v, want %v", res.NotAllowed, want)
	}
	for _, key := range []string{"AlertEncrypted", "AlertEncryptedArchive", "AlertEncryptedDoc"} {
		if got, _ := valueAt(res.Values, keyPath{"clamav", "extraConf", key}); got != "yes" {
			t.Errorf("%s = %v: the exception was not kept", key, got)
		}
	}
	// The exception is a scalar: a map under it is not the same leaf, and is dropped.
	user = map[string]any{"clamav": map[string]any{"extraConf": map[string]any{"AlertEncrypted": map[string]any{"x": "y"}}}}
	res, err = Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
	if err != nil || !reflect.DeepEqual(res.NotAllowed, []string{"clamav.extraConf.AlertEncrypted.x"}) {
		t.Errorf("err %v, NotAllowed %v", err, res.NotAllowed)
	}
	// The value ends in clamd.conf: a string that is neither yes nor no is dropped, the new line that starts another option too.
	for name, value := range map[string]any{"a new line": "no\nTCPSocket 9999\nScanArchive no", "another word": "maybe", "a number": 1, "a separator": "yes|;e id #"} {
		user = map[string]any{"clamav": map[string]any{"extraConf": map[string]any{"AlertEncrypted": value}}}
		res, err = Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
		if err != nil || !reflect.DeepEqual(res.NotAllowed, []string{"clamav.extraConf.AlertEncrypted"}) {
			t.Errorf("%s: err %v, NotAllowed %v", name, err, res.NotAllowed)
		}
	}
	// An empty map or a list at the leaf of the exception is not a scalar either.
	for name, value := range map[string]any{"an empty map": map[string]any{}, "a list": []any{"yes"}} {
		user = map[string]any{"clamav": map[string]any{"extraConf": map[string]any{"AlertEncrypted": value}}}
		res, err = Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
		if err != nil || !reflect.DeepEqual(res.NotAllowed, []string{"clamav.extraConf.AlertEncrypted"}) {
			t.Errorf("%s: err %v, NotAllowed %v", name, err, res.NotAllowed)
		}
	}
}

// TestAMapCannotReplaceAScalarBelowTheLeaf checks that the kind of a value is checked against the prefixes of its path too
// (lsn-main B1 F1): a leaf that is not in the chart, under a key that is a scalar there, would make a map replace it.
func TestAMapCannotReplaceAScalarBelowTheLeaf(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	c.Values = map[string]any{"clamav": map[string]any{"enabled": true}, "backend": map[string]any{"replicas": 1}}
	app := release.App{AllowedValues: []string{"backend.replicas", "clamav.enabled"}}
	user := map[string]any{
		"backend": map[string]any{"replicas": map[string]any{"foo": "bar"}},
		"clamav":  map[string]any{"enabled": map[string]any{"x": false}},
	}
	res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"backend.replicas.foo", "clamav.enabled.x"}
	if !reflect.DeepEqual(res.NotAllowed, want) {
		t.Errorf("NotAllowed = %v, want %v", res.NotAllowed, want)
	}
	if _, has := res.Values["backend"]; has {
		t.Errorf("a map was left under backend: %v", res.Values)
	}
}

// TestMapsInListsAreChecked checks that the denylist looks inside lists (lsn-main B1 F3): the maps of a list are not
// leaves, so their keys would never be seen otherwise.
func TestMapsInListsAreChecked(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	app := release.App{AllowedValues: []string{"backend.pools", "backend.sizes"}}
	for name, tc := range map[string]struct {
		value   any
		dropped bool
	}{
		"a list of numbers":                {[]any{1, 2}, false},
		"a list of maps that are harmless": {[]any{map[string]any{"replicas": 2}}, false},
		"a key that is never allowed":      {[]any{map[string]any{"image": "evil", "command": []any{"sh"}}}, true},
		"deeper in the map":                {[]any{map[string]any{"a": map[string]any{"securityContext": map[string]any{"privileged": true}}}}, true},
		"in a list in a list":              {[]any{[]any{map[string]any{"env": []any{}}}}, true},
		"in a list in a map in a list":     {[]any{map[string]any{"a": []any{map[string]any{"volumes": 1}}}}, true},
	} {
		user := map[string]any{"backend": map[string]any{"pools": tc.value}}
		res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", UserValues: user})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(res.NotAllowed) > 0; got != tc.dropped {
			t.Errorf("%s: NotAllowed %v, want dropped %v", name, res.NotAllowed, tc.dropped)
		}
	}
}

// TestTheDriveSDKDefaultsSurviveARestrictedRelease checks that values that the operator sets as defaults (the Drive SDK
// keys, under backend.envVars, which a user may never set) are not taken for the values of the user (lsn-main B1 F2).
func TestTheDriveSDKDefaultsSurviveARestrictedRelease(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	defaults := map[string]any{"backend": map[string]any{"envVars": map[string]any{"SDK_ENABLED": "true"}}}
	res, err := Render(context.Background(), Input{Chart: c, App: release.App{AllowedValues: []string{"backend.replicas"}},
		Name: "demo", Namespace: "ns", OperatorDefaults: defaults, UserValues: map[string]any{"backend": map[string]any{"replicas": 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotAllowed) != 0 {
		t.Errorf("NotAllowed = %v", res.NotAllowed)
	}
	if got, _ := valueAt(res.Values, keyPath{"backend", "envVars", "SDK_ENABLED"}); got != "true" {
		t.Errorf("SDK_ENABLED = %v", got)
	}
	// A user who sets the same key under that release is refused: the default is the operator's.
	res, _ = Render(context.Background(), Input{Chart: c, App: release.App{AllowedValues: []string{"backend.replicas"}},
		Name: "demo", Namespace: "ns", OperatorDefaults: defaults,
		UserValues: map[string]any{"backend": map[string]any{"envVars": map[string]any{"SDK_ENABLED": "false"}}}})
	if len(res.NotAllowed) != 1 {
		t.Errorf("NotAllowed = %v", res.NotAllowed)
	}
}

// TestTheCAForKeycloakSurvivesARestrictedRelease checks that what the operator writes to make the pods trust Keycloak over HTTPS
// (the two variables and the volume, ADR-0030) is in its own values, which the list of allowed values never touches (lsn-main): it
// stays with a release that restricts the values, and a user who sets the same keys is refused.
func TestTheCAForKeycloakSurvivesARestrictedRelease(t *testing.T) {
	c := testChart(map[string]string{"cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: demo}\n"})
	operator := map[string]any{"backend": map[string]any{
		"envVars":           map[string]any{"SSL_CERT_FILE": "/etc/lsn/oidc-ca/ca.crt", "REQUESTS_CA_BUNDLE": "/etc/lsn/oidc-ca/ca.crt"},
		"extraVolumes":      []any{map[string]any{"name": "oidc-ca"}},
		"extraVolumeMounts": []any{map[string]any{"name": "oidc-ca", "mountPath": "/etc/lsn/oidc-ca"}},
	}}
	app := release.App{AllowedValues: []string{"backend.replicas"}}
	res, err := Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", OperatorValues: operator,
		UserValues: map[string]any{"backend": map[string]any{"replicas": 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotAllowed) != 0 {
		t.Errorf("NotAllowed = %v", res.NotAllowed)
	}
	if got, _ := valueAt(res.Values, keyPath{"backend", "envVars", "REQUESTS_CA_BUNDLE"}); got != "/etc/lsn/oidc-ca/ca.crt" {
		t.Errorf("REQUESTS_CA_BUNDLE = %v: the restricted release dropped it", got)
	}
	if vols, _ := valueAt(res.Values, keyPath{"backend", "extraVolumes"}); vols == nil {
		t.Error("the volume of the CA is gone")
	}
	// A user who sets the volumes or the variables is refused: the release does not allow them, and the operator's stay.
	res, err = Render(context.Background(), Input{Chart: c, App: app, Name: "demo", Namespace: "ns", OperatorValues: operator,
		UserValues: map[string]any{"backend": map[string]any{
			"envVars": map[string]any{"REQUESTS_CA_BUNDLE": "/tmp/mine"}, "extraVolumes": []any{map[string]any{"name": "mine"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotAllowed) == 0 {
		t.Error("a user value for the CA bundle was accepted")
	}
	if got, _ := valueAt(res.Values, keyPath{"backend", "envVars", "REQUESTS_CA_BUNDLE"}); got != "/etc/lsn/oidc-ca/ca.crt" {
		t.Errorf("REQUESTS_CA_BUNDLE = %v: a user value replaced the operator's", got)
	}
}
