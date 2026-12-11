/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package filescanner

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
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
		Name:      "filescanner",
		OpenShift: openshift,
		Connections: lasuitev1alpha1.AppConnections{
			Cache:        ref("acme-filescanner-cache"),
			DurableCache: ref("acme-filescanner-durable-cache"),
			Apps:         ref("acme-filescanner-apps"),
		},
		Settings: Settings{
			IssuerKeys:       "docs:ZG9jcy1wdWJsaWMta2V5,drive:ZHJpdmUtcHVibGljLWtleQ",
			SigningKID:       "acme-1",
			AllowedURLHosts:  "s3.eu-west-3.amazonaws.com",
			SSRFAllowedHosts: "docs-backend.acme.svc,drive-backend.acme.svc,s3.eu-west-3.amazonaws.com",
		},
		ConnectionsHash: "0123abcd",
	}
}

func TestValuesNeedConnectionsAndKeys(t *testing.T) {
	p := testParams(false)
	p.Connections.Cache, p.Connections.DurableCache, p.Connections.Apps = nil, nil, nil
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "missing connections: durableCache (or cache), apps") {
		t.Errorf("Values() error = %v", err)
	}
	p = testParams(false)
	p.Settings.IssuerKeys = ""
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "no issuer keys") {
		t.Errorf("Values() without issuer keys: error = %v", err)
	}
	p = testParams(false)
	p.Settings.SigningKID = ""
	if _, err := Values(p); err == nil || !strings.Contains(err.Error(), "signing key ID") {
		t.Errorf("Values() without a key ID: error = %v", err)
	}
}

// TestGoldenFileScanner renders the file-scanner chart, as published on Quay, with the
// entry of testdata/release.yaml and the values the operator builds, and compares it with
// testdata/golden-<platform>.yaml. Run with -update to rewrite them, then review the
// diff. It also fails when an object would be refused, when the chart renders its own
// Redis or a PersistentVolumeClaim, or when a label value is not valid.
func TestGoldenFileScanner(t *testing.T) {
	for _, platform := range []string{"kubernetes", "openshift"} {
		t.Run(platform, func(t *testing.T) {
			res := renderFileScanner(t, testParams(platform == "openshift"))
			if len(res.UnlistedJobs) > 0 {
				t.Errorf("Jobs neither listed in the release nor annotated: %v", res.UnlistedJobs)
			}
			if len(res.Refused) > 0 {
				t.Errorf("refused objects: %v", res.Refused)
			}
			for _, o := range res.Objects {
				if strings.HasSuffix(o.GetName(), "-redis") {
					t.Errorf("%s %s: the chart's own Redis is rendered", o.GetKind(), o.GetName())
				}
				for k, v := range o.GetLabels() {
					if errs := validation.IsValidLabelValue(v); len(errs) > 0 {
						t.Errorf("%s %s: label %s=%q: %v", o.GetKind(), o.GetName(), k, v, errs)
					}
				}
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
				t.Fatalf("%v (run go test ./internal/apps/filescanner -run TestGoldenFileScanner -update)", err)
			}
			if got != string(want) {
				t.Errorf("render differs from %s; run with -update and review the diff", path)
			}
		})
	}
}

// TestScannerPods checks the app and the worker: the broker from the durable cache, the
// signing key from the apps Secret, the connections hash, and the settings of the
// ConfigMap. On OpenShift, no pod asks for a fixed user.
func TestScannerPods(t *testing.T) {
	res := renderFileScanner(t, testParams(true))
	found := map[string]bool{}
	for _, o := range res.Objects {
		name := o.GetKind() + "/" + o.GetName()
		switch {
		case o.GetKind() == "ConfigMap" && o.GetName() == "filescanner":
			data, _, _ := unstructured.NestedStringMap(o.Object, "data")
			p := testParams(true)
			for k, want := range map[string]string{
				"JWT_ISSUER_KEYS":    p.Settings.IssuerKeys,
				"JWT_SIGNING_KID":    p.Settings.SigningKID,
				"ALLOWED_URL_HOSTS":  p.Settings.AllowedURLHosts,
				"SSRF_ALLOWED_HOSTS": p.Settings.SSRFAllowedHosts,
				"JWT_ISSUER":         "file-scanner",
				"JWT_AUDIENCE":       "file-scanner",
			} {
				if data[k] != want {
					t.Errorf("%s: %s = %q, want %q", name, k, data[k], want)
				}
			}
			// file-scanner 0.6.0 refuses to start when MAX_URL_SIZE is above what clamd
			// can scan (2147483645 bytes): the chart default of 2147483648 made the app and
			// the worker exit at once.
			if size, err := strconv.ParseInt(data["MAX_URL_SIZE"], 10, 64); err != nil || size > 2147483645 {
				t.Errorf("%s: MAX_URL_SIZE = %q, above what clamd can scan (2147483645)", name, data["MAX_URL_SIZE"])
			}
			found["config"] = true
		case o.GetKind() == "Service" && o.GetName() == "filescanner":
			ports, _, _ := unstructured.NestedSlice(o.Object, "spec", "ports")
			if len(ports) == 0 || fmt.Sprint(ports[0].(map[string]any)["port"]) != "80" {
				t.Errorf("%s: ports = %v, want 80: the URL of the scanner has no port", name, ports)
			}
			found["service"] = true
		case o.GetKind() == "Deployment":
			sc, _, _ := unstructured.NestedMap(o.Object, "spec", "template", "spec", "securityContext")
			if _, fixed := sc["runAsUser"]; fixed {
				t.Errorf("%s: a fixed runAsUser on OpenShift: %v", name, sc)
			}
			if o.GetName() == "filescanner-clamav" {
				checkClamdLimits(t, name, o.Unstructured)
				found[o.GetName()] = true
				continue
			}
			if o.GetName() != "filescanner-app" && o.GetName() != "filescanner-worker" {
				continue
			}
			ann, _, _ := unstructured.NestedStringMap(o.Object, "spec", "template", "metadata", "annotations")
			if ann[c.AnnotationConnectionsHash] != "0123abcd" {
				t.Errorf("%s: connections hash = %q", name, ann[c.AnnotationConnectionsHash])
			}
			containers, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
			env := map[string]string{}
			for _, e := range containers[0].(map[string]any)["env"].([]any) {
				em := e.(map[string]any)
				env[em["name"].(string)] = fmt.Sprint(em["value"])
				if vf, ok := em["valueFrom"].(map[string]any); ok {
					ref := vf["secretKeyRef"].(map[string]any)
					env[em["name"].(string)] = fmt.Sprint(ref["name"], "/", ref["key"])
				}
			}
			for k, want := range map[string]string{
				"WORKER_BROKER_URL": "acme-filescanner-durable-cache/" + c.KeyURL,
				"JWT_SIGNING_KEY":   "acme-filescanner-apps/" + KeySigningKey,
				"CLAMAV_HOSTS":      "filescanner-clamav:3310",
			} {
				if env[k] != want {
					t.Errorf("%s: %s = %q, want %q", name, k, env[k], want)
				}
			}
			found[o.GetName()] = true
		}
	}
	for _, want := range []string{"config", "service", "filescanner-app", "filescanner-worker", "filescanner-clamav"} {
		if !found[want] {
			t.Errorf("%s not rendered", want)
		}
	}
}

// checkClamdLimits checks that clamd never reports a file that hits one of its limits as
// clean: with AlertExceedsMax, a file over a size cap or a scan over MaxScanTime gets a
// partial verdict, which Drive marks suspicious and Docs removes. MaxScanTime stays under
// the timeout of the scanner on clamd, so that a slow scan comes back as partial.
func checkClamdLimits(t *testing.T, name string, o *unstructured.Unstructured) {
	t.Helper()
	containers, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
	env := map[string]string{}
	for _, ct := range containers {
		for _, e := range ct.(map[string]any)["env"].([]any) {
			em := e.(map[string]any)
			env[em["name"].(string)] = fmt.Sprint(em["value"])
		}
	}
	if env["CLAMD_CONF_AlertExceedsMax"] != "yes" {
		t.Errorf("%s: CLAMD_CONF_AlertExceedsMax = %q, want yes: a file over a clamd limit would be clean",
			name, env["CLAMD_CONF_AlertExceedsMax"])
	}
	scanTime, err := strconv.ParseInt(env["CLAMD_CONF_MaxScanTime"], 10, 64)
	if err != nil || scanTime <= 0 || scanTime >= 300000 {
		t.Errorf("%s: CLAMD_CONF_MaxScanTime = %q, want under CLAMAV_TIMEOUT (300 s)", name, env["CLAMD_CONF_MaxScanTime"])
	}
	for _, k := range []string{"StreamMaxLength", "MaxFileSize", "MaxScanSize"} {
		if v := env["CLAMD_CONF_"+k]; v != "2147483645" {
			t.Errorf("%s: CLAMD_CONF_%s = %q, want 2147483645 (MAX_URL_SIZE)", name, k, v)
		}
	}
}

// TestAvailability checks the defaults of ADR-0020: two workers, one ClamAV that rolls
// instead of being recreated, and the PodDisruptionBudgets of the API and the worker,
// which the user values switch off or on whatever the default.
func TestAvailability(t *testing.T) {
	pdbs := func(res *render.Result) []string {
		var names []string
		for _, o := range res.Objects {
			if o.GetKind() == "PodDisruptionBudget" {
				names = append(names, o.GetName())
			}
		}
		return names
	}
	res := renderFileScanner(t, testParams(true))
	for _, o := range res.Objects {
		if o.GetKind() != "Deployment" {
			continue
		}
		replicas, _, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "replicas")
		strategy, _, _ := unstructured.NestedString(o.Object, "spec", "strategy", "type")
		want := map[string]int{"filescanner-app": 2, "filescanner-worker": 2, "filescanner-clamav": 1}[o.GetName()]
		if fmt.Sprint(replicas) != fmt.Sprint(want) {
			t.Errorf("%s: replicas = %v, want %d", o.GetName(), replicas, want)
		}
		if strategy == "Recreate" {
			t.Errorf("%s: strategy Recreate: every roll would stop the scanner", o.GetName())
		}
	}
	if got := pdbs(res); fmt.Sprint(got) != "[filescanner-app filescanner-worker]" {
		t.Errorf("PodDisruptionBudgets = %v, want the app and the worker", got)
	}
	if got := pdbs(renderFileScannerWith(t, testParams(true), Defaults(false), nil)); len(got) > 0 {
		t.Errorf("single node: PodDisruptionBudgets = %v, want none", got)
	}

	// The user values win in both directions.
	off := map[string]any{"app": map[string]any{"podDisruptionBudget": map[string]any{"enabled": false}},
		"worker": map[string]any{"podDisruptionBudget": map[string]any{"enabled": false}}}
	if got := pdbs(renderFileScannerWith(t, testParams(true), Defaults(true), off)); len(got) > 0 {
		t.Errorf("switched off by the user: PodDisruptionBudgets = %v", got)
	}
	on := map[string]any{"worker": map[string]any{"podDisruptionBudget": map[string]any{"enabled": true}}}
	if got := pdbs(renderFileScannerWith(t, testParams(true), Defaults(false), on)); fmt.Sprint(got) != "[filescanner-worker]" {
		t.Errorf("switched on by the user on a single node: PodDisruptionBudgets = %v", got)
	}
	two := map[string]any{"clamav": map[string]any{"replicaCount": 2}}
	for _, o := range renderFileScannerWith(t, testParams(true), Defaults(true), two).Objects {
		if o.GetKind() == "Deployment" && o.GetName() == "filescanner-clamav" {
			if r, _, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "replicas"); fmt.Sprint(r) != "2" {
				t.Errorf("clamav.replicaCount 2: replicas = %v", r)
			}
		}
	}
}

// TestBrokerFallsBackToCache checks that the worker uses the cache of the Suite when it
// has no durable one.
func TestBrokerFallsBackToCache(t *testing.T) {
	p := testParams(false)
	p.Connections.DurableCache = nil
	v, err := Values(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := v["broker"].(map[string]any)["existingSecret"]; got != "acme-filescanner-cache" {
		t.Errorf("broker = %v", got)
	}
}

func renderFileScanner(t *testing.T, params Params) *render.Result {
	t.Helper()
	return renderFileScannerWith(t, params, Defaults(true), nil)
}

// renderFileScannerWith renders with the given operator defaults and user values.
func renderFileScannerWith(t *testing.T, params Params, defaults, user map[string]any) *render.Result {
	t.Helper()
	ch, err := loader.Load(filepath.Join("testdata", "file-scanner-0.6.0-startx.4.tgz"))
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
	app := rel.Apps[release.AppFileScanner]
	if ch.Metadata.Version != app.Chart.Version {
		t.Fatalf("testdata chart %s does not match the release chart %s", ch.Metadata.Version, app.Chart.Version)
	}
	operator, err := Values(params)
	if err != nil {
		t.Fatal(err)
	}
	kv, err := common.ParseKubeVersion("v1.33.1")
	if err != nil {
		t.Fatal(err)
	}
	versions := common.DefaultVersionSet
	if params.OpenShift {
		versions = append(append(common.VersionSet{}, versions...), "route.openshift.io/v1", "route.openshift.io/v1/Route")
	}
	res, err := render.Render(context.Background(), render.Input{
		Chart: ch, App: app, Name: params.Name, Namespace: "acme", AppLabel: "FileScanner.acme.filescanner",
		UserValues: user, OperatorValues: operator, OperatorDefaults: defaults,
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
	b.WriteString("# Golden render of the file-scanner chart with testdata/release.yaml.\n")
	b.WriteString("# Generated by go test ./internal/apps/filescanner -run TestGoldenFileScanner -update.\n")
	fmt.Fprintf(&b, "# conflicts: %v\n# skipped: %v\n", res.Conflicts, res.Skipped)
	for _, o := range res.Objects {
		data, err := yaml.Marshal(o.Object)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "---\n# phase: %s, weight: %d, template: %s\n%s", o.Phase, o.Weight, o.Template, markChecksums(data))
	}
	return b.String()
}

// markChecksums marks the checksum/secret annotations of the chart for the secret scan:
// the value is the sha256 of the rendered secret template, not a secret, and the generic
// rule of gitleaks takes it for a key (lsn-startx-context ADR-0018, false positives).
func markChecksums(data []byte) []byte {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if strings.Contains(line, "checksum/secret: ") {
			lines[i] = line + " # gitleaks:allow"
		}
	}
	return []byte(strings.Join(lines, "\n"))
}
