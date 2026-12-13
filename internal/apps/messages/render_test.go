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
	return renderMessagesWith(t, params, nil)
}

// renderMessagesWith renders with more user values, merged over the test ones.
func renderMessagesWith(t *testing.T, params Params, more map[string]any) *render.Result {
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
	for k, v := range more {
		user[k] = v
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
		Chart: ch, App: app, Name: params.Name, Namespace: "acme", AppLabel: "Messages.acme.messages",
		UserValues: user, OperatorValues: operator, OperatorDefaults: Defaults(params.Relay),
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

// TestInboundAndRelay checks inbound mail (pymta and rspamd, on only with Inbound), the
// LoadBalancer Service with externalTrafficPolicy Local and the annotations of the
// platform on it alone, the hash of the certificate on the pymta pods, and the relay.
func TestInboundAndRelay(t *testing.T) {
	byName := func(res *render.Result) map[string]*unstructured.Unstructured {
		out := map[string]*unstructured.Unstructured{}
		for _, o := range res.Objects {
			out[o.GetKind()+"/"+o.GetName()] = o.Unstructured
		}
		return out
	}
	off := byName(renderMessages(t, testParams(true)))
	for name := range off {
		if strings.Contains(name, "pymta") || strings.Contains(name, "mpa") {
			t.Errorf("without inbound mail: %s rendered", name)
		}
	}

	p := testParams(true)
	p.Inbound = true
	p.LoadBalancerAnnotations = map[string]string{
		"service.beta.kubernetes.io/aws-load-balancer-type":            "nlb",
		"service.beta.kubernetes.io/aws-load-balancer-eip-allocations": "eipalloc-0123",
	}
	p.PymtaTLSHash = "abc123"
	p.Relay = &Relay{Host: "email-smtp.eu-north-1.amazonaws.com", Secret: "acme-relay"}
	res := renderMessages(t, p)
	if len(res.Refused) > 0 {
		t.Errorf("inbound mail renders objects that the operator refuses: %v", res.Refused)
	}
	objects := byName(res)

	svc := objects["Service/messages-pymta"]
	if svc == nil {
		t.Fatal("no Service messages-pymta")
	}
	spec := func(o *unstructured.Unstructured, path ...string) any {
		v, _, _ := unstructured.NestedFieldNoCopy(o.Object, path...)
		return v
	}
	if spec(svc, "spec", "type") != "LoadBalancer" || spec(svc, "spec", "externalTrafficPolicy") != "Local" {
		t.Errorf("Service messages-pymta: type %v, externalTrafficPolicy %v", spec(svc, "spec", "type"),
			spec(svc, "spec", "externalTrafficPolicy"))
	}
	if got := svc.GetAnnotations(); !reflect.DeepEqual(got, p.LoadBalancerAnnotations) {
		t.Errorf("Service messages-pymta annotations = %v", got)
	}
	for name, o := range objects {
		if name != "Service/messages-pymta" && len(o.GetAnnotations()) > 0 {
			for k := range o.GetAnnotations() {
				if strings.HasPrefix(k, "service.beta.kubernetes.io/") {
					t.Errorf("%s gets the LoadBalancer annotation %s", name, k)
				}
			}
		}
	}
	pymta := objects["Deployment/messages-pymta"]
	if pymta == nil {
		t.Fatal("no Deployment messages-pymta")
	}
	ann, _, _ := unstructured.NestedStringMap(pymta.Object, "spec", "template", "metadata", "annotations")
	if ann[AnnotationPymtaTLS] != "abc123" {
		t.Errorf("pymta pods: %s = %q", AnnotationPymtaTLS, ann[AnnotationPymtaTLS])
	}
	if objects["Deployment/messages-mpa"] == nil {
		t.Error("inbound mail without the spam filter (mpa)")
	}
	env := map[string]string{}
	containers, _, _ := unstructured.NestedSlice(objects["Deployment/messages-backend"].Object,
		"spec", "template", "spec", "containers")
	for _, e := range containers[0].(map[string]any)["env"].([]any) {
		em := e.(map[string]any)
		env[em["name"].(string)] = fmt.Sprint(em["value"])
		if vf, ok := em["valueFrom"].(map[string]any); ok {
			ref := vf["secretKeyRef"].(map[string]any)
			env[em["name"].(string)] = fmt.Sprint(ref["name"], "/", ref["key"])
		}
	}
	for k, want := range map[string]string{
		"MTA_OUT_MODE":           "relay",
		"MTA_OUT_RELAY_HOST":     "email-smtp.eu-north-1.amazonaws.com:587",
		"MTA_OUT_RELAY_USERNAME": "acme-relay/" + KeyRelayUsername,
		"MTA_OUT_RELAY_PASSWORD": "acme-relay/" + KeyRelayPassword,
	} {
		if env[k] != want {
			t.Errorf("backend: %s = %q, want %q", k, env[k], want)
		}
	}

	p.Relay.Host = ""
	if _, err := Values(p); err == nil {
		t.Error("a relay without a host is accepted")
	}
}

// TestSpamFilterUser checks the user of the spam filter: fixed and non-root on Kubernetes,
// where the Valkey and unbound images run as root unless a user is given and
// runAsNonRoot refuses them (found by the e2e on kind); left to OpenShift there.
func TestSpamFilterUser(t *testing.T) {
	// On Kubernetes the Valkey and unbound images run as root unless a user is given:
	// runAsNonRoot would refuse them (found by the e2e on kind).
	k8s := testParams(false)
	k8s.Inbound = true
	for _, o := range renderMessages(t, k8s).Objects {
		if o.GetKind() != "Deployment" || !strings.HasPrefix(o.GetName(), "messages-mpa") {
			continue
		}
		containers, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
		for _, ct := range containers {
			sc, _ := ct.(map[string]any)["securityContext"].(map[string]any)
			if fmt.Sprint(sc["runAsUser"]) != fmt.Sprint(MPAUser) || sc["runAsNonRoot"] != true {
				t.Errorf("Kubernetes: %s: securityContext %v, want runAsNonRoot with user %d", o.GetName(), sc, MPAUser)
			}
		}
	}
	openshift := testParams(true)
	openshift.Inbound = true
	for _, o := range renderMessages(t, openshift).Objects {
		if o.GetKind() != "Deployment" || !strings.HasPrefix(o.GetName(), "messages-mpa") {
			continue
		}
		containers, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
		for _, ct := range containers {
			if sc, _ := ct.(map[string]any)["securityContext"].(map[string]any); sc["runAsUser"] != nil {
				t.Errorf("OpenShift: %s gets a fixed user: %v", o.GetName(), sc)
			}
		}
	}

}

// TestRelayTLSLevel checks the TLS level of the outbound relay: secure when the relay has
// credentials, the chart default without, and the user value wins in both directions.
func TestRelayTLSLevel(t *testing.T) {
	level := func(p Params, user map[string]any) string {
		t.Helper()
		res := renderMessagesWith(t, p, user)
		for _, c := range res.Conflicts {
			if strings.HasPrefix(c, "smtp") {
				t.Errorf("the user value of the TLS level conflicts with the operator: %s", c)
			}
		}
		for _, o := range res.Objects {
			if o.GetKind() != "Deployment" || o.GetName() != "messages-backend" {
				continue
			}
			containers, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
			for _, e := range containers[0].(map[string]any)["env"].([]any) {
				if em := e.(map[string]any); em["name"] == "MTA_OUT_SMTP_TLS_SECURITY_LEVEL" {
					return fmt.Sprint(em["value"])
				}
			}
		}
		return ""
	}
	withSecret := testParams(true)
	withSecret.Relay = &Relay{Host: "relay.example.com", Secret: "acme-relay"}
	noSecret := testParams(true)
	noSecret.Relay = &Relay{Host: "relay.example.com"}
	may := map[string]any{"smtp": map[string]any{"tlsSecurityLevel": "may"}}
	secure := map[string]any{"smtp": map[string]any{"tlsSecurityLevel": "secure"}}

	for _, tc := range []struct {
		name string
		p    Params
		user map[string]any
		want string
	}{
		{"credentials", withSecret, nil, "secure"},
		{"no credentials: the chart default", noSecret, nil, ""},
		{"no relay: the chart default", testParams(true), nil, ""},
		{"credentials, the user accepts may", withSecret, may, "may"},
		{"no credentials, the user asks secure", noSecret, secure, "secure"},
	} {
		if got := level(tc.p, tc.user); got != tc.want {
			t.Errorf("%s: MTA_OUT_SMTP_TLS_SECURITY_LEVEL = %q, want %q", tc.name, got, tc.want)
		}
	}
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
		if s, ok := v.(map[string]any)["secret"].(map[string]any); ok && s["secretName"] == "messages-oidc" {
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
