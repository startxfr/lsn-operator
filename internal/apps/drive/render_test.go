/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package drive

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
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func testParams(openshift bool) Params {
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
	return Params{
		Name:      "drive",
		Hostname:  "drive.acme.example.com",
		OpenShift: openshift,
		Connections: lasuitev1alpha1.AppConnections{
			Database:      ref("drive-db"),
			Cache:         ref("drive-cache"),
			DurableCache:  ref("drive-durable-cache"),
			ObjectStorage: ref("drive-s3"),
			OIDC:          ref("drive-oidc"),
		},
		ObjectStorage:   ObjectStorage{Endpoint: "https://s3.eu-west-3.amazonaws.com", Bucket: "acme-drive"},
		OIDC:            OIDC{Issuer: "https://sso.example.com/realms/acme", InternalIssuer: "http://kc.idp.svc:8080/realms/acme"},
		DatabaseSSLMode: "verify-full",
		DatabaseCA:      true,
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
	p.ObjectStorage.Endpoint = "s3.example.com"
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "not an http or https URL") {
		t.Errorf("Values() error = %v", err)
	}
}

// TestValuesBroker checks that Celery uses the durable cache when the Suite gives one,
// and the cache otherwise (ADR-0015).
func TestValuesBroker(t *testing.T) {
	broker := func(p Params) any {
		v, err := Values(p)
		if err != nil {
			t.Fatal(err)
		}
		return v["backend"].(map[string]any)["envVars"].(map[string]any)["DJANGO_CELERY_BROKER_URL"]
	}
	p := testParams(false)
	if got := broker(p); !reflect.DeepEqual(got, c.SecretRef("drive-durable-cache", c.KeyURL)) {
		t.Errorf("broker with a durable cache = %v", got)
	}
	p.Connections.DurableCache = nil
	if got := broker(p); !reflect.DeepEqual(got, c.SecretRef("drive-cache", c.KeyURL)) {
		t.Errorf("broker without a durable cache = %v", got)
	}
}

// TestGoldenDrive renders the Drive chart, as published on Quay, with the Drive entry of
// testdata/release.yaml and the values the operator builds, and compares it with
// testdata/golden-<platform>.yaml. Run with -update to rewrite them, then review the
// diff. It also fails when a chart Job is placed in no phase or an object would be
// refused.
func TestGoldenDrive(t *testing.T) {
	for _, platform := range []string{"kubernetes", "openshift"} {
		t.Run(platform, func(t *testing.T) {
			res := renderDrive(t, testParams(platform == "openshift"))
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
			path := filepath.Join("testdata", "golden-"+platform+".yaml")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/apps/drive -run TestGoldenDrive -update)", err)
			}
			if got != string(want) {
				t.Errorf("render differs from %s; run with -update and review the diff", path)
			}
		})
	}
}

func TestRenderIsRepeatable(t *testing.T) {
	if a, b := golden(t, renderDrive(t, testParams(false))), golden(t, renderDrive(t, testParams(false))); a != b {
		t.Error("two renders of the same input differ")
	}
}

// TestBackendPods checks every pod of the backend image (the backend, the Celery workers
// and beat, the Jobs and CronJobs): the STARTX image, the single sign-on and global logout
// settings of the keycloak preset, the database TLS with its CA mounted from the database
// Secret, and the connections hash on the long-running ones.
func TestBackendPods(t *testing.T) {
	res := renderDrive(t, testParams(true))
	pods := 0
	for _, o := range res.Objects {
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
			if !strings.Contains(fmt.Sprint(m["image"]), "drive-backend") {
				continue
			}
			pods++
			name := o.GetKind() + "/" + o.GetName()
			if m["image"] != "quay.io/startx_lsn/drive-backend:1.2.0-startx.1@sha256:df2d9ae06e82bebfaf79571d1d37180ae03855dcaa35362a25be54ff2d0308d3" {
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
				"SESSION_ENGINE":           SessionEngine,
				"OIDC_OP_URL":              "https://sso.example.com/realms/acme",
				"PGSSLMODE":                "verify-full",
				"PGSSLROOTCERT":            "/etc/lasuite/postgresql/ca.crt",
				"DB_PASSWORD":              "drive-db",
				"DJANGO_CELERY_BROKER_URL": "drive-durable-cache",
				"DJANGO_SECRET_KEY":        "drive-generated",
				"DJANGO_CONFIGURATION":     "Production",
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

func renderDrive(t *testing.T, params Params) *render.Result {
	t.Helper()
	ch, err := loader.Load(filepath.Join("testdata", "drive-1.2.0-startx.5.tgz"))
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
	app := rel.Apps[release.AppDrive]
	if ch.Metadata.Version != app.Chart.Version {
		t.Fatalf("testdata chart %s does not match the release chart %s", ch.Metadata.Version, app.Chart.Version)
	}
	operator, err := Values(params)
	if err != nil {
		t.Fatal(err)
	}
	user := map[string]any{"backend": map[string]any{"replicas": 2}, "ingress": map[string]any{"host": "wrong.example.com"}}
	kv, err := common.ParseKubeVersion("v1.33.1")
	if err != nil {
		t.Fatal(err)
	}
	versions := common.DefaultVersionSet
	if params.OpenShift {
		versions = append(append(common.VersionSet{}, versions...), "route.openshift.io/v1", "route.openshift.io/v1/Route")
	}
	res, err := render.Render(context.Background(), render.Input{
		Chart: ch, App: app, Name: params.Name, Namespace: "acme", AppLabel: "Drive.acme.drive",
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
	b.WriteString("# Golden render of the Drive chart with testdata/release.yaml.\n")
	b.WriteString("# Generated by go test ./internal/apps/drive -run TestGoldenDrive -update.\n")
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
