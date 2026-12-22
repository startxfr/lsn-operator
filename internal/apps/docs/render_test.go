/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package docs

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
	"github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const testRelease = "2027.1.0-alpha.9"

func testParams(openshift bool) Params {
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
	return Params{
		Name:      "docs",
		Hostname:  "docs.acme.example.com",
		OpenShift: openshift,
		Connections: lasuitev1alpha1.AppConnections{
			Database:      ref("docs-db"),
			Cache:         ref("docs-cache"),
			DurableCache:  ref("docs-yhub-cache"),
			ObjectStorage: ref("docs-s3"),
			OIDC:          ref("docs-oidc"),
		},
		ObjectStorage: ObjectStorage{Endpoint: "https://s3.eu-west-3.amazonaws.com", Bucket: "acme-docs"},
		OIDC:          OIDC{Issuer: "https://sso.example.com/realms/acme"},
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

// TestValuesLeaveTheDoorToTheChart checks that the operator never sets
// COLLABORATION_BACKEND_BASE_URL: the chart points yhub and y-provider at the in-cluster
// door of the media proxy, and an explicit value would override it.
func TestValuesLeaveTheDoorToTheChart(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		v, err := Values(testParams(openshift))
		if err != nil {
			t.Fatal(err)
		}
		data, err := yaml.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "COLLABORATION_BACKEND_BASE_URL") {
			t.Errorf("openshift=%t: the operator values set COLLABORATION_BACKEND_BASE_URL", openshift)
		}
		door := v["mediaProxy"].(map[string]any)["internal"].(map[string]any)
		if door[enabled] != true {
			t.Errorf("openshift=%t: the in-cluster door of the media proxy is not on", openshift)
		}
	}
}

func TestValuesCollaborationDatabase(t *testing.T) {
	env := func(p Params) map[string]any {
		v, err := Values(p)
		if err != nil {
			t.Fatal(err)
		}
		return v["yhub"].(map[string]any)["envVars"].(map[string]any)
	}
	p := testParams(false)
	got := env(p)
	if got["POSTGRES"] != "postgres://$(DB_USER):$(DB_PASSWORD)@$(DB_HOST):$(DB_PORT)/$(DB_NAME)_yhub" ||
		!reflect.DeepEqual(got["DB_HOST"], connection.SecretRef("docs-db", KeyHost)) {
		t.Errorf("default yhub database: %v %v", got["POSTGRES"], got["DB_HOST"])
	}
	if _, ok := got["PGDATABASE"]; ok {
		t.Errorf("default yhub database: PGDATABASE %v, while init-db must create <db>_yhub", got["PGDATABASE"])
	}
	// A given database exists: the URL names none, so that init-db does not go through the maintenance database "postgres"
	// (CloudNativePG 1.31 revokes CONNECT on it from PUBLIC), and PGDATABASE names it for postgres.js.
	p.Connections.CollaborationDatabase = &corev1.LocalObjectReference{Name: "docs-yhub-db"}
	got = env(p)
	if got["POSTGRES"] != "postgres://$(DB_USER):$(DB_PASSWORD)@$(DB_HOST):$(DB_PORT)" || got["PGDATABASE"] != "$(DB_NAME)" ||
		!reflect.DeepEqual(got["DB_PASSWORD"], connection.SecretRef("docs-yhub-db", KeyPassword)) {
		t.Errorf("dedicated yhub database: %v %v %v", got["POSTGRES"], got["PGDATABASE"], got["DB_PASSWORD"])
	}
	// With TLS the sslmode follows the port: still no path.
	p.CollaborationTLS = DatabaseTLS{Mode: "verify-full"}
	got = env(p)
	if got["POSTGRES"] != "postgres://$(DB_USER):$(DB_PASSWORD)@$(DB_HOST):$(DB_PORT)?sslmode=verify-full" {
		t.Errorf("dedicated yhub database over TLS: %v", got["POSTGRES"])
	}
}

// TestGoldenDocs renders the Docs chart of the test release, as published on Quay, with
// the values the operator builds, and compares it with testdata/golden-<platform>.yaml.
// Run with -update to rewrite them, then review the diff. It also fails when a chart Job
// is placed in no phase, when an object would be refused, or when a server-to-server URL
// uses the public hostname.
func TestGoldenDocs(t *testing.T) {
	for _, platform := range []string{"kubernetes", "openshift"} {
		t.Run(platform, func(t *testing.T) {
			res := renderDocs(t, platform == "openshift")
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
			for _, line := range strings.Split(got, "\n") {
				if strings.Contains(line, "COLLABORATION_BACKEND_BASE_URL") ||
					strings.Contains(line, "_API_BASE_URL") {
					t.Logf("%s", line)
				}
			}
			if strings.Contains(got, "value: https://docs.acme.example.com/api") {
				t.Error("a server-to-server URL uses the public hostname")
			}

			path := filepath.Join("testdata", "golden-"+platform+".yaml")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/apps/docs -run TestGoldenDocs -update)", err)
			}
			if got != string(want) {
				t.Errorf("render differs from %s; run with -update and review the diff", path)
			}
		})
	}
}

func TestRenderIsRepeatable(t *testing.T) {
	if a, b := golden(t, renderDocs(t, false)), golden(t, renderDocs(t, false)); a != b {
		t.Error("two renders of the same input differ")
	}
}

func renderDocs(t *testing.T, openshift bool) *render.Result {
	t.Helper()
	return renderDocsWith(t, testParams(openshift))
}

func renderDocsWith(t *testing.T, params Params) *render.Result {
	t.Helper()
	openshift := params.OpenShift
	c, err := loader.Load(filepath.Join("testdata", "docs-6.1.1-startx.14.tgz"))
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
	app := rel.Apps[release.AppDocs]
	if c.Metadata.Version != app.Chart.Version {
		t.Fatalf("testdata chart %s does not match the release chart %s", c.Metadata.Version, app.Chart.Version)
	}
	operator, err := Values(params)
	if err != nil {
		t.Fatal(err)
	}
	userData, err := os.ReadFile(filepath.Join("testdata", "user-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var user map[string]any
	if err := yaml.Unmarshal(userData, &user); err != nil {
		t.Fatal(err)
	}
	kv, err := common.ParseKubeVersion("v1.33.1")
	if err != nil {
		t.Fatal(err)
	}
	versions := common.DefaultVersionSet
	if openshift {
		versions = append(append(common.VersionSet{}, versions...), "route.openshift.io/v1", "route.openshift.io/v1/Route")
	}
	res, err := render.Render(context.Background(), render.Input{
		Chart:          c,
		App:            app,
		Name:           "docs",
		Namespace:      "acme",
		AppLabel:       "Docs.acme.docs",
		AppKind:        "Docs",
		UserValues:     user,
		OperatorValues: operator,
		Placements: map[string]lasuitev1alpha1.Placement{
			"backend": {
				NodeSelector: map[string]string{"node-role.kubernetes.io/lasuite-prod": ""},
				Tolerations: []corev1.Toleration{{Key: "lasuite", Operator: corev1.TolerationOpEqual,
					Value: "prod", Effect: corev1.TaintEffectNoSchedule}},
			},
		},
		Capabilities: &common.Capabilities{
			KubeVersion: *kv,
			APIVersions: versions,
			HelmVersion: common.DefaultCapabilities.HelmVersion,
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
	fmt.Fprintf(&b, "# Golden render of the Docs chart of suite release %s.\n", testRelease)
	b.WriteString("# Generated by go test ./internal/apps/docs -run TestGoldenDocs -update.\n")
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

// TestDatabaseTLSReachesThePods renders the chart with TLS keys in the database Secrets
// and checks every container that connects to a database: the libpq variables and the
// CA in the backend pods (backend, workers, Jobs), the sslmode and the CA in yhub.
func TestDatabaseTLSReachesThePods(t *testing.T) {
	p := testParams(false)
	p.Connections.CollaborationDatabase = &corev1.LocalObjectReference{Name: "docs-yhub-db"}
	p.DatabaseTLS = DatabaseTLS{Mode: "verify-full", CA: []byte("DB CA")}
	p.CollaborationTLS = DatabaseTLS{Mode: "verify-ca", CA: []byte("YHUB CA")}
	res := renderDocsWith(t, p)

	checked := map[string]bool{}
	for _, o := range res.Objects {
		podPath := []string{"spec", "template", "spec"}
		if o.GetKind() == "CronJob" {
			podPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
		}
		pod, found, _ := unstructured.NestedMap(o.Object, podPath...)
		if !found {
			continue
		}
		volumes := map[string]string{}
		vols, _ := pod["volumes"].([]any)
		for _, v := range vols {
			m := v.(map[string]any)
			if cm, ok := m["configMap"].(map[string]any); ok {
				items, _ := cm["items"].([]any)
				key := ""
				if len(items) == 1 {
					key = items[0].(map[string]any)["key"].(string)
				}
				volumes[m["name"].(string)] = cm["name"].(string) + "/" + key
			}
		}
		containers, _ := pod["containers"].([]any)
		for _, c := range containers {
			ctr := c.(map[string]any)
			env := map[string]any{}
			order := map[string]int{}
			envList, _ := ctr["env"].([]any)
			for i, e := range envList {
				m := e.(map[string]any)
				order[m["name"].(string)] = i
				env[m["name"].(string)] = m["value"]
				if vf, ok := m["valueFrom"].(map[string]any); ok {
					env[m["name"].(string)] = vf["secretKeyRef"].(map[string]any)["name"]
				}
			}
			mounts := map[string]string{}
			mountList, _ := ctr["volumeMounts"].([]any)
			for _, mt := range mountList {
				m := mt.(map[string]any)
				mounts[m["mountPath"].(string)] = volumes[m["name"].(string)]
			}
			id := fmt.Sprintf("%s %s/%s", o.GetKind(), o.GetName(), ctr["name"])
			switch {
			case env["POSTGRES"] != nil:
				checked[id] = true
				if !strings.HasSuffix(env["POSTGRES"].(string), "?sslmode=verify-ca") ||
					env["NODE_EXTRA_CA_CERTS"] != "/etc/lasuite/postgresql/ca.crt" ||
					mounts["/etc/lasuite/postgresql"] != "docs-database-ca/collaboration.crt" {
					t.Errorf("%s: POSTGRES %v, NODE_EXTRA_CA_CERTS %v, CA from %q", id,
						env["POSTGRES"], env["NODE_EXTRA_CA_CERTS"], mounts["/etc/lasuite/postgresql"])
				}
				// The given database: no path in the URL, PGDATABASE after DB_NAME so that the kubelet expands it.
				if strings.Contains(strings.TrimPrefix(env["POSTGRES"].(string), "postgres://"), "/") ||
					env["PGDATABASE"] != "$(DB_NAME)" || order["DB_NAME"] >= order["PGDATABASE"] {
					t.Errorf("%s: POSTGRES %v, PGDATABASE %v at %d, DB_NAME at %d", id, env["POSTGRES"],
						env["PGDATABASE"], order["PGDATABASE"], order["DB_NAME"])
				}
			case env["DB_PASSWORD"] == "docs-db":
				checked[id] = true
				if env["PGSSLMODE"] != "verify-full" || env["PGSSLROOTCERT"] != "/etc/lasuite/postgresql/ca.crt" ||
					mounts["/etc/lasuite/postgresql"] != "docs-database-ca/database.crt" {
					t.Errorf("%s: PGSSLMODE %v, PGSSLROOTCERT %v, CA from %q", id,
						env["PGSSLMODE"], env["PGSSLROOTCERT"], mounts["/etc/lasuite/postgresql"])
				}
			}
		}
	}
	// The containers that connect to a database in the alpha.2 render (the yhub worker
	// is off by default; it uses the same yhub values).
	for _, want := range []string{
		"Deployment docs-backend/docs", "Deployment docs-celery-worker/docs", "Job docs-backend-migrate/docs",
		"Deployment docs-yhub/docs", "Job docs-yhub-init-db/docs",
	} {
		if !checked[want] {
			t.Errorf("%s was not checked; checked: %v", want, checked)
		}
	}
}

func TestCAConfigMap(t *testing.T) {
	p := testParams(false)
	if CAConfigMap("acme", p) != nil {
		t.Error("a ConfigMap without any CA")
	}
	p.CollaborationTLS.CA = []byte("YHUB CA")
	cm := CAConfigMap("acme", p)
	if cm == nil || cm.Name != "docs-database-ca" || !reflect.DeepEqual(cm.Data, map[string]string{"collaboration.crt": "YHUB CA"}) {
		t.Errorf("got %+v", cm)
	}
}

// TestConnectionsHashAnnotation checks that the components that read the connection
// Secrets carry their hash as a pod annotation, so that a changed Secret rolls them.
func TestConnectionsHashAnnotation(t *testing.T) {
	p := testParams(false)
	v, err := Values(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"backend", "yhub"} {
		if _, ok := v[c].(map[string]any)["podAnnotations"]; ok {
			t.Errorf("%s: no hash, no annotation", c)
		}
	}
	p.ConnectionsHash = "0123abcd"
	if v, err = Values(p); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"backend", "yhub"} {
		ann, _ := v[c].(map[string]any)["podAnnotations"].(map[string]any)
		if ann[AnnotationConnectionsHash] != "0123abcd" {
			t.Errorf("%s: podAnnotations %v", c, ann)
		}
	}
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
	p.Connections.Apps = &corev1.LocalObjectReference{Name: "acme-docs-apps"}
	res := renderDocsWith(t, p)
	pods := 0
	for _, o := range res.Objects {
		podPath := []string{"spec", "template", "spec"}
		if o.GetKind() == "CronJob" {
			podPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
		}
		containers, _, _ := unstructured.NestedSlice(o.Object, append(podPath, "containers")...)
		for _, ctr := range containers {
			m := ctr.(map[string]any)
			if !strings.Contains(fmt.Sprint(m["image"]), "docs-backend") {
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
					if ref, ok := vf["secretKeyRef"].(map[string]any); ok {
						env[em["name"].(string)] = fmt.Sprint(ref["name"], "/", ref["key"])
					}
				}
			}
			for k, want := range map[string]any{
				"MALWARE_DETECTION_BACKEND":                 "lasuite.malware_detection.backends.filescanner.FileScannerBackend",
				"MALWARE_DETECTION_FILESCANNER_URL":         "acme-docs-apps/" + connection.KeyFileScannerURL,
				"MALWARE_DETECTION_FILESCANNER_ISSUER":      "acme-docs-apps/" + connection.KeyFileScannerIssuer,
				"MALWARE_DETECTION_FILESCANNER_WEBHOOK_URL": "acme-docs-apps/" + connection.KeyFileScannerWebhookURL,
				"MALWARE_DETECTION_FILESCANNER_PRIVATE_KEY": "acme-docs-apps/" + connection.KeyFileScannerPrivateKey,
				"SECURE_REDIRECT_EXEMPT":                    `^api/v1\.0/webhooks/malware/`,
				"DJANGO_ALLOWED_HOSTS": "docs.acme.example.com,docs-backend,docs-backend.acme.svc," +
					"docs-backend.acme.svc.cluster.local",
			} {
				if env[k] != want {
					t.Errorf("%s: %s = %v, want %v", name, k, env[k], want)
				}
			}
		}
	}
	if pods < 3 {
		t.Errorf("found %d containers of the backend image, want the backend, the workers and the Jobs", pods)
	}
	for _, o := range res.Objects {
		if o.GetKind() == "Service" && o.GetName() == "docs-backend" {
			if port, _, _ := unstructured.NestedSlice(o.Object, "spec", "ports"); len(port) == 0 ||
				fmt.Sprint(port[0].(map[string]any)["port"]) != "80" {
				t.Errorf("Service docs-backend ports = %v, want 80: the webhook URL has no port", port)
			}
			return
		}
	}
	t.Error("no Service docs-backend: the webhook URL names it")
}

// TestKeycloakOverHTTPSIsTrustedByTheBackendPods renders the chart with a CA bundle for Keycloak in the oidc Secret and checks that
// every container of the backend image (backend, workers, Jobs) has the two variables and the mount, next to the CA of the
// database that was there already, and that no other container points at a file that is not mounted (ADR-0030).
func TestKeycloakOverHTTPSIsTrustedByTheBackendPods(t *testing.T) {
	p := testParams(false)
	p.DatabaseTLS = DatabaseTLS{Mode: "verify-full", CA: []byte("DB CA")}
	p.OIDC.CA = true
	res := renderDocsWith(t, p)

	backends := 0
	for _, o := range res.Objects {
		podPath := []string{"spec", "template", "spec"}
		if o.GetKind() == "CronJob" {
			podPath = []string{"spec", "jobTemplate", "spec", "template", "spec"}
		}
		pod, found, _ := unstructured.NestedMap(o.Object, podPath...)
		if !found {
			continue
		}
		volumes := map[string]bool{}
		vols, _ := pod["volumes"].([]any)
		for _, v := range vols {
			if s, ok := v.(map[string]any)["secret"].(map[string]any); ok && s["secretName"] == "docs-oidc" {
				volumes[v.(map[string]any)["name"].(string)] = true
			}
		}
		containers, _ := pod["containers"].([]any)
		for _, c := range containers {
			ctr := c.(map[string]any)
			env := map[string]bool{}
			envList, _ := ctr["env"].([]any)
			for _, e := range envList {
				env[e.(map[string]any)["name"].(string)] = true
			}
			mounted := false
			dbCA := false
			mountList, _ := ctr["volumeMounts"].([]any)
			for _, mt := range mountList {
				m := mt.(map[string]any)
				mounted = mounted || m["mountPath"] == "/etc/lsn/oidc-ca" && volumes[m["name"].(string)]
				dbCA = dbCA || m["mountPath"] == "/etc/lasuite/postgresql"
			}
			id := fmt.Sprintf("%s %s/%s", o.GetKind(), o.GetName(), ctr["name"])
			trusts := env["SSL_CERT_FILE"] && env["REQUESTS_CA_BUNDLE"]
			if trusts != mounted {
				t.Errorf("%s: the variables are %v and the mount is %v", id, trusts, mounted)
			}
			if trusts {
				backends++
				if !dbCA {
					t.Errorf("%s: the CA of the database is gone: the volumes replaced each other", id)
				}
			}
		}
	}
	if backends < 3 {
		t.Errorf("%d containers trust the CA, want the backend, the worker and the Jobs", backends)
	}
	// Without the CA nothing of this is there.
	res = renderDocsWith(t, testParams(false))
	for _, o := range res.Objects {
		if strings.Contains(fmt.Sprint(o.Object), "oidc-ca") || strings.Contains(fmt.Sprint(o.Object), "REQUESTS_CA_BUNDLE") {
			t.Errorf("%s %s has the CA for Keycloak without it being asked", o.GetKind(), o.GetName())
		}
	}
}
