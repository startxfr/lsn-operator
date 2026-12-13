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
			if m["image"] != "quay.io/startx_lsn/drive-backend:1.2.0-startx.2@sha256:bf9339350f706fdd8a9918915aa292f7433ec46cd76000bd05d7c36109bd26e6" {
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
	ch, err := loader.Load(filepath.Join("testdata", "drive-1.2.0-startx.7.tgz"))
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
		Chart: ch, App: app, Name: params.Name, Namespace: "acme", AppLabel: "Drive.acme.drive", AppKind: "Drive",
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

// TestFileScanner checks the switch to the file scanner (ADR-0018): every pod of the
// backend image gets the FileScanner backend with its settings from the apps Secret, the
// webhook exempt from the https redirect, and the in-cluster names of the backend in the
// allowed hosts, which the scanner posts its verdicts to.
func TestFileScanner(t *testing.T) {
	p := testParams(true)
	p.Namespace = "acme"
	p.FileScanner = true
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "apps connection") {
		t.Errorf("Values() without the apps connection: error = %v", err)
	}
	p.Connections.Apps = &corev1.LocalObjectReference{Name: "acme-drive-apps"}
	res := renderDrive(t, p)
	pods := 0
	for _, o := range res.Objects {
		podPath := []string{"spec", "template", "spec"}
		if o.GetKind() == "CronJob" {
			podPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
		}
		containers, _, _ := unstructured.NestedSlice(o.Object, append(podPath, "containers")...)
		for _, ctr := range containers {
			m := ctr.(map[string]any)
			if !strings.Contains(fmt.Sprint(m["image"]), "drive-backend") {
				continue
			}
			pods++
			name := o.GetKind() + "/" + o.GetName()
			env := map[string]any{}
			envList, _ := m["env"].([]any)
			for _, e := range envList {
				em := e.(map[string]any)
				env[em["name"].(string)] = em["value"]
				if vf, ok := em["valueFrom"].(map[string]any); ok {
					ref := vf["secretKeyRef"].(map[string]any)
					env[em["name"].(string)] = fmt.Sprint(ref["name"], "/", ref["key"])
				}
			}
			for k, want := range map[string]any{
				"MALWARE_DETECTION_BACKEND":                 "lasuite.malware_detection.backends.filescanner.FileScannerBackend",
				"MALWARE_DETECTION_FILESCANNER_URL":         "acme-drive-apps/" + c.KeyFileScannerURL,
				"MALWARE_DETECTION_FILESCANNER_ISSUER":      "acme-drive-apps/" + c.KeyFileScannerIssuer,
				"MALWARE_DETECTION_FILESCANNER_WEBHOOK_URL": "acme-drive-apps/" + c.KeyFileScannerWebhookURL,
				"MALWARE_DETECTION_FILESCANNER_PRIVATE_KEY": "acme-drive-apps/" + c.KeyFileScannerPrivateKey,
				"SECURE_REDIRECT_EXEMPT":                    `^api/v1\.0/webhooks/malware/`,
				"DJANGO_ALLOWED_HOSTS": "drive.acme.example.com,drive-backend,drive-backend.acme.svc," +
					"drive-backend.acme.svc.cluster.local",
			} {
				if env[k] != want {
					t.Errorf("%s: %s = %v, want %v", name, k, env[k], want)
				}
			}
		}
	}
	if pods < 4 {
		t.Errorf("found %d containers of the backend image, want the backend, the workers and the Jobs", pods)
	}
	for _, o := range res.Objects {
		if o.GetKind() == "Service" && o.GetName() == "drive-backend" {
			if port, _, _ := unstructured.NestedSlice(o.Object, "spec", "ports"); len(port) == 0 ||
				fmt.Sprint(port[0].(map[string]any)["port"]) != "80" {
				t.Errorf("Service drive-backend ports = %v, want 80: the webhook URL has no port", port)
			}
			return
		}
	}
	t.Error("no Service drive-backend: the webhook URL names it")
}

// TestKeycloakOverHTTPSIsTrusted checks the values of the backend image when the oidc Secret has a CA bundle for Keycloak
// (ADR-0030): the two variables, the mount, and the CA of the database still mounted next to it.
func TestKeycloakOverHTTPSIsTrusted(t *testing.T) {
	p := testParams(false)
	p.OIDC.CA = true
	values, err := Values(p)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := values["envVars"].(map[string]any)
	backend, _ := values["backend"].(map[string]any)
	if env == nil {
		backend2, _ := backend["envVars"].(map[string]any)
		env = backend2
	}
	for _, k := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"} {
		if env[k] != "/etc/lsn/oidc-ca/ca.crt" {
			t.Errorf("%s = %v", k, env[k])
		}
	}
	mounts, _ := backend["extraVolumeMounts"].([]any)
	paths := map[string]bool{}
	for _, m := range mounts {
		paths[m.(map[string]any)["mountPath"].(string)] = true
	}
	if !paths["/etc/lsn/oidc-ca"] || !paths["/etc/lasuite/postgresql"] {
		t.Errorf("mounts %v: the CA for Keycloak and the CA of the database must both be there", paths)
	}
	volumes, _ := backend["extraVolumes"].([]any)
	found := false
	for _, v := range volumes {
		if s, ok := v.(map[string]any)["secret"].(map[string]any); ok && s["secretName"] == "drive-oidc" {
			found = true
		}
	}
	if !found {
		t.Errorf("volumes %v: the oidc Secret is not mounted", volumes)
	}
	// Without it, nothing.
	plain, err := Values(testParams(false))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprint(plain), "REQUESTS_CA_BUNDLE") || strings.Contains(fmt.Sprint(plain), "oidc-ca") {
		t.Error("the CA for Keycloak is in the values without being asked")
	}
}
