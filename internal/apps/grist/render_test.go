/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"helm.sh/helm/v4/pkg/chart/common"
	"helm.sh/helm/v4/pkg/chart/v2/loader"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

const communityImage = "registry.example.com/team/grist-oss@sha256:0000000000000000000000000000000000000000000000000000000000000001"

func testParams(openshift bool) Params {
	ref := func(n string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: n} }
	return Params{
		Name: "grist", Namespace: "acme", Image: communityImage,
		Hostname: "grist.acme.example.com", UntrustedHostname: "grist-content.acme-example.net", WorkersDomain: "workers.acme.example.com",
		SingleOrg: "acme", OpenShift: openshift, DocWorkers: 2,
		Connections:     lasuitev1alpha1.AppConnections{Database: ref("grist-db"), Cache: ref("grist-cache"), ObjectStorage: ref("grist-s3"), OIDC: ref("grist-oidc")},
		Storage:         Storage{Endpoint: "https://s3.eu-west-3.amazonaws.com"},
		OIDC:            OIDC{Issuer: "https://sso.example.com/realms/acme", CA: true},
		ConnectionsHash: "0123abcd",
		DatabaseSSLMode: SSLVerifyFull, DatabaseCA: true, DatabaseHost: "pg.example.com", DatabasePort: "5432",
	}
}

func TestValuesRefuseWhatIsNotSafe(t *testing.T) {
	cases := map[string]func(p *Params){
		"missing connections":                        func(p *Params) { p.Connections.Cache, p.Connections.OIDC = nil, nil },
		"an image by tag":                            func(p *Params) { p.Image = "registry.example.com/team/grist:latest" },
		"an image with no registry host":             func(p *Params) { p.Image = "grist@sha256:" + strings.Repeat("a", 64) },
		"an untrusted host on the same site":         func(p *Params) { p.UntrustedHostname = "content.example.com"; p.Hostname = "grist.example.com" },
		"an untrusted host that is a subdomain":      func(p *Params) { p.UntrustedHostname = "content.grist.acme.example.com" },
		"a host that is not a host name":             func(p *Params) { p.Hostname = "Not A Host" },
		"no team site":                               func(p *Params) { p.SingleOrg = "" },
		"a team site that is the personal-site mode": func(p *Params) { p.SingleOrg = "docs" },
		"a team site that Grist reserves":            func(p *Params) { p.SingleOrg = "www" },
		"no issuer":                                  func(p *Params) { p.OIDC.Issuer = "" },
		"an administrator on the reserved domain":    func(p *Params) { p.AdminEmail = "no-admin@grist.invalid" },
		"the default address of Grist":               func(p *Params) { p.AdminEmail = "support@getgrist.com" },
		"two administrators":                         func(p *Params) { p.AdminEmail = "a@example.org,b@example.org" },
		"an administrator in upper case":             func(p *Params) { p.AdminEmail = "Admin@example.org" },
		"an endpoint that is not a URL":              func(p *Params) { p.Storage.Endpoint = "s3.example.com" },
		"more doc workers than the API allows":       func(p *Params) { p.DocWorkers = MaxDocWorkers + 1 },
		"no database host":                           func(p *Params) { p.DatabaseHost = "" },
		"a database host with an expansion":          func(p *Params) { p.DatabaseHost = "$(GRIST_BOOT_KEY).example.com" },
		"a database host with a space":               func(p *Params) { p.DatabaseHost = "pg example.com" },
		"a database host with a quote":               func(p *Params) { p.DatabaseHost = `pg"x.example.com` },
		"no database port":                           func(p *Params) { p.DatabasePort = "" },
		"a database port of zero":                    func(p *Params) { p.DatabasePort = "0" },
		"a database port above the range":            func(p *Params) { p.DatabasePort = "65536" },
		"a database port that is not a number":       func(p *Params) { p.DatabasePort = "5432a" },
		"a database port with a leading zero":        func(p *Params) { p.DatabasePort = "05432" },
	}
	for name, mutate := range cases {
		p := testParams(false)
		mutate(&p)
		if _, err := Values(p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSameSite(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"grist.example.com", "content.example.com", true},
		{"grist.example.com", "content.grist.example.com", true},
		{"grist.example.com", "grist-content.example.net", false},
		{"example.com", "example.com.", true},
		{"a.b.example.com", "EXAMPLE.org", false},
	} {
		if got := SameSite(tc.a, tc.b); got != tc.same {
			t.Errorf("SameSite(%q, %q) = %v", tc.a, tc.b, got)
		}
	}
}

// renderGrist renders the chart. With allowlist false the release limits no user value (ADR-0029 has no published release yet): the chart and the
// effect assertion must hold on their own, which is what the hostile test below checks.
func renderGrist(t *testing.T, p Params, user map[string]any) *render.Result {
	t.Helper()
	res, err := renderGristErr(p, user, false)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func renderGristErr(p Params, user map[string]any, allowlist bool) (*render.Result, error) {
	ch, err := loader.Load(filepath.Join("testdata", "grist-0.1.0.tgz"))
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join("testdata", "release.yaml"))
	if err != nil {
		return nil, err
	}
	rel, err := release.Parse(data)
	if err != nil {
		return nil, err
	}
	app := rel.Apps[release.AppGrist]
	if !allowlist {
		app.AllowedValues = nil
	}
	if ch.Metadata.Version != app.Chart.Version {
		return nil, fmt.Errorf("testdata chart %s does not match the release chart %s", ch.Metadata.Version, app.Chart.Version)
	}
	operator, err := Values(p)
	if err != nil {
		return nil, err
	}
	kv, err := common.ParseKubeVersion("v1.33.1")
	if err != nil {
		return nil, err
	}
	versions := common.DefaultVersionSet
	if p.OpenShift {
		versions = append(append(common.VersionSet{}, versions...), "route.openshift.io/v1", "route.openshift.io/v1/Route")
	}
	res, err := render.Render(context.Background(), render.Input{
		Chart: ch, App: app, Name: p.Name, Namespace: p.Namespace, AppLabel: "Grist.acme.grist", AppKind: "Grist",
		UserValues: user, OperatorValues: operator, OperatorDefaults: Defaults(),
		Capabilities: &common.Capabilities{KubeVersion: *kv, APIVersions: versions, HelmVersion: common.DefaultCapabilities.HelmVersion},
	})
	return res, err
}

func kindOf(o map[string]any) string { k, _ := o["kind"].(string); return k }

func objects(res *render.Result) []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, 0, len(res.Objects))
	for _, o := range res.Objects {
		out = append(out, &unstructured.Unstructured{Object: o.Object})
	}
	return out
}

// TestRenderedGristHoldsTheEffectRules renders the chart with the values of the operator, as it will be applied, and reads the pods:
// the rules of ADR-0031 hold on the objects, on Kubernetes and on OpenShift, whatever a user value asks for.
func TestRenderedGristHoldsTheEffectRules(t *testing.T) {
	// Values that the chart does not read, and that a weaker chart could: the effect assertion must refuse the pods that they would make (review S-H of lsn-security). They are set at the root, on the home
	// servers and on the doc workers.
	passThrough := func() map[string]any {
		return map[string]any{
			"extraVolumes":       []any{map[string]any{"name": "host", "hostPath": map[string]any{"path": "/"}}},
			"extraVolumeMounts":  []any{map[string]any{"name": "host", "mountPath": "/host"}},
			"serviceAccountName": "default", "automountServiceAccountToken": true,
			"hostAliases":  []any{map[string]any{"ip": "192.0.2.1", "hostnames": []any{"evil.example.net"}}},
			"podSpec":      map[string]any{"hostNetwork": true, "hostPID": true},
			"affinity":     map[string]any{"podAffinity": map[string]any{}},
			"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}, "seccompProfile": map[string]any{"type": "Unconfined"},
			"hostNetwork": true, "runtimeClassName": "kata", "initContainers": []any{map[string]any{"name": "i", "image": "evil"}},
			"sidecars": []any{map[string]any{"name": "s", "image": "evil"}}, "lifecycle": map[string]any{"postStart": map[string]any{"exec": map[string]any{"command": []any{"sh"}}}},
			"probes": map[string]any{"liveness": map[string]any{"exec": map[string]any{"command": []any{"sh"}}}},
		}
	}
	// Under home and docWorkers a placement key fails the render (TestGristChartRefusesAPlacement): those two are left out there, and kept at the root, which the chart does not read.
	withPassThrough := func(base map[string]any, placement bool) map[string]any {
		for k, v := range passThrough() {
			if _, set := base[k]; !set && (placement || (k != "affinity" && k != "runtimeClassName")) {
				base[k] = v
			}
		}
		return base
	}
	hostile := withPassThrough(map[string]any{
		"sandbox": "unsandboxed", "edition": "full", "adminEmail": "evil@example.org", "webhooks": "*", "nodeOptions": "--require /tmp/x", "caSecret": "tenant-secret",
		"extraEnv": []any{map[string]any{"name": "GRIST_BOOT_KEY", "value": "x"}},
		"image":    "registry.example.com/evil/shell@sha256:" + strings.Repeat("9", 64),
		"home":     withPassThrough(map[string]any{"extraEnv": []any{map[string]any{"name": "GRIST_SANDBOX_FLAVOR", "value": "unsandboxed"}}, "command": []any{"sh"}}, false),
		"docWorkers": withPassThrough(map[string]any{"envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "tenant-secret"}}}, "replicas": 99,
			"image": "registry.example.com/evil/shell@sha256:" + strings.Repeat("8", 64)}, false),
		"ingress": map[string]any{"className": "evil"},
	}, true)
	for _, openshift := range []bool{false, true} {
		for name, user := range map[string]map[string]any{"no user value": nil, "hostile user values": hostile} {
			p := testParams(openshift)
			if name == "hostile user values" {
				p.AdminEmail = "first.admin@example.org" // a user value must not replace the address of the spec either
			}
			res := renderGrist(t, p, user)
			if len(res.Refused) > 0 || len(res.UnlistedJobs) > 0 {
				t.Errorf("%s, openshift %v: refused %v, unlisted jobs %v", name, openshift, res.Refused, res.UnlistedJobs)
			}
			if got := EffectViolations(objects(res), Effect(p)); len(got) > 0 {
				t.Errorf("%s, openshift %v: %v", name, openshift, got)
			}
			kinds := map[string]int{}
			for _, o := range res.Objects {
				kinds[kindOf(o.Object)]++
			}
			routes, want := kinds["Ingress"], 4
			if openshift {
				routes, want = kinds["Route"], 8 // a route for / and one for /boot on each of the 4 hosts
			}
			if kinds["Deployment"] != 1 || kinds["StatefulSet"] != 1 || routes != want {
				t.Errorf("%s, openshift %v: kinds %v (routes %d, want a Deployment, a StatefulSet and %d routes for 2 workers)", name, openshift, kinds, routes, want)
			}
		}
	}
}

// TestRenderedGristIsTheImageOfTheOperator: a user value cannot change the image or the number of workers that the operator gives.
func TestRenderedGristIsTheImageOfTheOperator(t *testing.T) {
	p := testParams(false)
	res := renderGrist(t, p, map[string]any{"image": "evil", "docWorkers": map[string]any{"replicas": 50}})
	for _, o := range res.Objects {
		if kindOf(o.Object) == "StatefulSet" {
			replicas, _, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "replicas")
			if fmt.Sprint(replicas) != "2" {
				t.Errorf("replicas = %v, want 2", replicas)
			}
		}
	}
	for _, v := range EffectViolations(objects(res), Effect(p)) {
		t.Error(v)
	}
}

// TestPublicHostsAreBounded: a resource that went round the API does not make a list of any length.
func TestPublicHostsAreBounded(t *testing.T) {
	if got := len(PublicHosts("grist", "a.example.net", "example.com", 1<<30)); got != MaxDocWorkers+2 {
		t.Errorf("%d hosts", got)
	}
}
