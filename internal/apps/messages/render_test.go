/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package messages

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
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// backendImage is the STARTX backend of the release: the chart drops the tag when a digest
// is set.
const backendImage = "quay.io/startx_lsn/messages-backend@sha256:632e5b5765ad443f730f2646e2ca138773f880a5205ebb81917b6e774b1b7011"

func testParams(openshift bool) Params {
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
	return Params{
		Name:      "messages",
		Hostname:  "messages.acme.example.com",
		OpenShift: openshift,
		Connections: lasuitev1alpha1.AppConnections{
			Database:      ref("messages-db"),
			Cache:         ref("messages-cache"),
			DurableCache:  ref("messages-durable-cache"),
			ObjectStorage: ref("messages-s3"),
			Search:        ref("messages-search"),
			OIDC:          ref("messages-oidc"),
			Apps:          ref("messages-apps"),
		},
		Database: Database{Host: "acme-postgresql-rw.acme.svc", Port: "5432", DBName: "messages",
			SSLMode: "verify-full", CA: true},
		ObjectStorage:   ObjectStorage{Endpoint: "https://s3.eu-west-3.amazonaws.com", Region: "eu-west-3", Bucket: "acme-messages"},
		OIDC:            OIDC{Issuer: "https://sso.example.com/realms/acme", InternalIssuer: "http://kc.idp.svc:8080/realms/acme"},
		IndexPrefix:     "acme_acme_",
		ConnectionsHash: "0123abcd",
	}
}

func TestValuesNeedConnections(t *testing.T) {
	p := testParams(false)
	p.Connections.Cache, p.Connections.OIDC = nil, nil
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "missing connections: cache, oidc") {
		t.Errorf("Values() error = %v", err)
	}
	p = testParams(false)
	p.Database.Port = "x"
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "not a number") {
		t.Errorf("Values() error = %v", err)
	}
}

// TestValuesSearchAndBroker checks that search is off without a search connection, and
// that Celery uses the durable cache when the Suite gives one (ADR-0015).
func TestValuesSearchAndBroker(t *testing.T) {
	p := testParams(false)
	v, err := Values(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := v["celery"].(map[string]any)["broker"].(map[string]any)["existingSecret"]; got != "messages-durable-cache" {
		t.Errorf("broker = %v", got)
	}
	if got := v["opensearch"].(map[string]any)["indexPrefix"]; got != "acme_acme_" {
		t.Errorf("indexPrefix = %v", got)
	}
	p.Connections.Search, p.Connections.DurableCache = nil, nil
	v, err = Values(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := v["opensearch"]; !reflect.DeepEqual(got, map[string]any{"enabled": false}) {
		t.Errorf("opensearch without a search connection = %v", got)
	}
	if got := v["celery"].(map[string]any)["broker"].(map[string]any)["existingSecret"]; got != "messages-cache" {
		t.Errorf("broker without a durable cache = %v", got)
	}
}

// TestGoldenMessages renders the Messages chart, as published on Quay, with the Messages
// entry of testdata/release.yaml and the values the operator builds, and compares it with
// testdata/golden-<platform>.yaml. Run with -update to rewrite them, then review the
// diff.
func TestGoldenMessages(t *testing.T) {
	for _, platform := range []string{"kubernetes", "openshift"} {
		t.Run(platform, func(t *testing.T) {
			res := renderMessages(t, testParams(platform == "openshift"))
			if len(res.UnlistedJobs) > 0 {
				t.Errorf("Jobs neither listed in the release nor annotated: %v", res.UnlistedJobs)
			}
			if len(res.Refused) > 0 {
				t.Errorf("refused objects: %v", res.Refused)
			}
			if !reflect.DeepEqual(res.Conflicts, []string{"host"}) {
				t.Errorf("Conflicts = %v", res.Conflicts)
			}
			got := golden(t, res)
			path := filepath.Join("testdata", "golden-"+platform+".yaml")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/apps/messages -run TestGoldenMessages -update)", err)
			}
			if got != string(want) {
				t.Errorf("render differs from %s; run with -update and review the diff", path)
			}
		})
	}
}

func TestRenderIsRepeatable(t *testing.T) {
	if a, b := golden(t, renderMessages(t, testParams(false))), golden(t, renderMessages(t, testParams(false))); a != b {
		t.Error("two renders of the same input differ")
	}
}

// TestBackendPods checks every pod of the backend image (the backend, the workers and
// beat, the Jobs and the CronJob): the STARTX image, the single sign-on and global logout
// settings, the database TLS with its CA mounted from the database Secret, the search
// prefix, and no inbound mail.
func TestBackendPods(t *testing.T) {
	res := renderMessages(t, testParams(true))
	pods := 0
	for _, o := range res.Objects {
		if strings.Contains(o.GetName(), "pymta") || strings.Contains(o.GetName(), "mpa") {
			t.Errorf("%s %s: inbound mail is rendered", o.GetKind(), o.GetName())
		}
		podPath := []string{"spec", "template", "spec"}
		if o.GetKind() == "CronJob" {
			podPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
		}
		pod, found, _ := unstructured.NestedMap(o.Object, podPath...)
		if !found {
			continue
		}
		containers, _ := pod["containers"].([]any)
		for _, ctr := range containers {
			m := ctr.(map[string]any)
			if !strings.Contains(fmt.Sprint(m["image"]), "messages-backend") {
				continue
			}
			pods++
			name := o.GetKind() + "/" + o.GetName()
			if m["image"] != backendImage {
				t.Errorf("%s: image %v", name, m["image"])
			}
			env := map[string]any{}
			envList, _ := m["env"].([]any)
			for _, e := range envList {
				em := e.(map[string]any)
				env[em["name"].(string)] = em["value"]
				if vf, ok := em["valueFrom"].(map[string]any); ok {
					env[em["name"].(string)] = vf["secretKeyRef"].(map[string]any)["name"]
				}
			}
			for k, want := range map[string]any{
				"SESSION_ENGINE":          SessionEngine,
				"OIDC_OP_URL":             "https://sso.example.com/realms/acme",
				"PGSSLMODE":               "verify-full",
				"PGSSLROOTCERT":           "/etc/lasuite/postgresql/ca.crt",
				"OPENSEARCH_INDEX_PREFIX": "acme_acme_",
				"DRIVE_BASE_URL":          "messages-apps",
				"SALT_KEY":                "messages-generated",
				"DJANGO_SECRET_KEY":       "messages-generated",
			} {
				if env[k] != want {
					t.Errorf("%s: %s = %v, want %v", name, k, env[k], want)
				}
			}
			mounted := false
			mounts, _ := m["volumeMounts"].([]any)
			for _, mt := range mounts {
				if mt.(map[string]any)["mountPath"] == "/etc/lasuite/postgresql" {
					mounted = true
				}
			}
			if !mounted {
				t.Errorf("%s: the database CA is not mounted", name)
			}
		}
	}
	if pods < 4 {
		t.Errorf("found %d containers of the backend image, want the backend, the workers and the Jobs", pods)
	}
}

func renderMessages(t *testing.T, params Params) *render.Result {
	t.Helper()
	ch, err := loader.Load(filepath.Join("testdata", "messages-0.1.0-startx.11.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("testdata", "release.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := release.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	app := rel.Apps[release.AppMessages]
	if ch.Metadata.Version != app.Chart.Version {
		t.Fatalf("testdata chart %s does not match the release chart %s", ch.Metadata.Version, app.Chart.Version)
	}
	operator, err := Values(params)
	if err != nil {
		t.Fatal(err)
	}
	user := map[string]any{"backend": map[string]any{"replicas": 1}, "host": "wrong.example.com"}
	kv, err := common.ParseKubeVersion("v1.33.1")
	if err != nil {
		t.Fatal(err)
	}
	versions := common.DefaultVersionSet
	if params.OpenShift {
		versions = append(append(common.VersionSet{}, versions...), "route.openshift.io/v1", "route.openshift.io/v1/Route")
	}
	res, err := render.Render(context.Background(), render.Input{
		Chart: ch, App: app, Name: params.Name, Namespace: "acme", AppLabel: "Messages.acme.messages",
		UserValues: user, OperatorValues: operator, OperatorDefaults: Defaults(),
		Capabilities: &common.Capabilities{
			KubeVersion: *kv, APIVersions: versions, HelmVersion: common.DefaultCapabilities.HelmVersion,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// golden prints a render: a header with what the render reports, then each object in
// apply order, preceded by its phase, weight and template.
func golden(t *testing.T, res *render.Result) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("# Golden render of the Messages chart with testdata/release.yaml.\n")
	b.WriteString("# Generated by go test ./internal/apps/messages -run TestGoldenMessages -update.\n")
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
