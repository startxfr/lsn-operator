/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package release

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/ocitest"
	"github.com/startxfr/lsn-operator/internal/version"
)

const testVersion = "2027.1.0-alpha.1"

// TestPublishedReleases checks every manifest under releases/, as the publish workflow
// does before pushing it.
func TestPublishedReleases(t *testing.T) {
	files, err := filepath.Glob("../../releases/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no release under releases/: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Parse(data)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if want := strings.TrimSuffix(filepath.Base(f), ".yaml"); r.Version != want {
			t.Errorf("%s: version %s does not match the file name", f, r.Version)
		}
	}
}

func readTestRelease(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../../releases/" + testVersion + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseJobPhases(t *testing.T) {
	r, err := Parse(readTestRelease(t))
	if err != nil {
		t.Fatal(err)
	}
	docs := r.Apps[AppDocs]
	for template, want := range map[string]Phase{
		"templates/backend_job_migrate.yaml":         PhasePre,
		"templates/backend_job_createsuperuser.yaml": PhasePost,
	} {
		if got, ok := docs.JobPhase(template); !ok || got != want {
			t.Errorf("JobPhase(%s) = %q, %v; want %q", template, got, ok, want)
		}
	}
	if _, ok := docs.JobPhase("templates/backend_deployment.yaml"); ok {
		t.Error("a template that is not listed has no phase")
	}
}

func TestCapabilities(t *testing.T) {
	valid := string(readTestRelease(t))
	with := strings.Replace(valid, "  docs:\n", "  docs:\n    capabilities: [opensearch-index-prefix, from-a-later-operator]\n", 1)
	r, err := Parse([]byte(with))
	if err != nil {
		t.Fatal(err)
	}
	docs := r.Apps[AppDocs]
	if !docs.Has(CapabilityOpenSearchIndexPrefix) || docs.Has("other") {
		t.Errorf("capabilities %v", docs.Capabilities)
	}
	bad := strings.Replace(valid, "  docs:\n", "  docs:\n    capabilities: [Index_Prefix]\n", 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "lowercase name") {
		t.Errorf("Parse() error = %v", err)
	}
}

// TestAllowedValues checks that a release without the list limits nothing, and one with an empty list allows no value.
func TestAllowedValues(t *testing.T) {
	valid := string(readTestRelease(t))
	r, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	docs := r.Apps[AppDocs]
	if docs.Restricts() || docs.AllowedValues != nil {
		t.Errorf("a release without allowedValues limits nothing, got %v", docs.AllowedValues)
	}
	for name, tc := range map[string]struct {
		yaml  string
		want  []string
		empty bool
	}{
		"a list":       {"allowedValues: [backend.replicas, clamav.extraConf.AlertEncrypted]", []string{"backend.replicas", "clamav.extraConf.AlertEncrypted"}, false},
		"an empty one": {"allowedValues: []", nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			with := strings.Replace(valid, "  docs:\n", "  docs:\n    "+tc.yaml+"\n", 1)
			r, err := Parse([]byte(with))
			if err != nil {
				t.Fatal(err)
			}
			docs := r.Apps[AppDocs]
			if !docs.Restricts() || len(docs.AllowedValues) != len(tc.want) {
				t.Errorf("Restricts() = %v, AllowedValues = %v, want %v", docs.Restricts(), docs.AllowedValues, tc.want)
			}
		})
	}
	// A path that a release may never allow (internal/valuepolicy): a forbidden key wherever it stands, a path of one key,
	// a path under global, and an exception that is extended or widened.
	for _, forbidden := range []string{"backend.image.tag", "backend.extraEnv", "clamav.image", "backend.resources.limits.Command",
		"app.podAnnotations", "backend.serviceAccount.create", "worker.securityContext.runAsUser", "ingress.enabled",
		"backend.volumes", "oidc.clientSecret", "pymta.tls.enabled", "config.hostnames", "backend.nodeSelector",
		"backend.existingSecretName", "x.domainName", "y.sidecars", "a.hostPID", "b.networkPolicy.enabled",
		"backend.envVars.X", "backend.containerSecurityContext.privileged", "backend.extraInitContainers", "backend.extraArgs",
		"backend.imageTag", "smtp.tlsSecurityLevel", "backend.podLabels", "backend.nodeName", "backend.topologySpreadConstraints",
		"backend.priorityClassName", "backend.automountServiceAccountToken", "backend.hostAliases", "backend.dnsConfig",
		"backend.lifecycle", "backend.livenessProbe", "backend.capabilities", "backend.service.type", "x.extraObjects",
		"x.egress", "x.persistence.existingClaim", "backend", "global.replicas",
		// The exceptions are exact leaves: not a subtree, not another key of the same map.
		"clamav.extraConf", "clamav.extraConf.ScanArchive", "clamav.extraConf.AlertEncrypted.x", "clamav.extraConf.MaxFileSize"} {
		with := strings.Replace(valid, "  docs:\n", "  docs:\n    allowedValues: ["+forbidden+"]\n", 1)
		if _, err := Parse([]byte(with)); err == nil || !strings.Contains(err.Error(), "allowedValues[0]") {
			t.Errorf("%s: Parse() error = %v", forbidden, err)
		}
	}
	for _, fine := range []string{"backend.replicas", "app.podDisruptionBudget.enabled", "oidc.silentLogin",
		"backend.resources.limits.memory", "yProvider.replicas", "clamav.extraConf.AlertEncrypted",
		"clamav.extraConf.AlertEncryptedArchive", "clamav.extraConf.AlertEncryptedDoc"} {
		with := strings.Replace(valid, "  docs:\n", "  docs:\n    allowedValues: ["+fine+"]\n", 1)
		if _, err := Parse([]byte(with)); err != nil {
			t.Errorf("%s: Parse() error = %v", fine, err)
		}
	}
	// A bare allowedValues is null, which is neither "no limit" (absent) nor "no value" ([]): refused.
	null := strings.Replace(valid, "  docs:\n", "  docs:\n    allowedValues:\n", 1)
	if _, err := Parse([]byte(null)); err == nil || !strings.Contains(err.Error(), "allowedValues is null") {
		t.Errorf("Parse() of a null allowedValues: error = %v", err)
	}
	bad := strings.Replace(valid, "  docs:\n", "  docs:\n    allowedValues: [backend..replicas, \"*\"]\n", 1)
	if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "allowedValues[0]") ||
		!strings.Contains(err.Error(), "allowedValues[1]") {
		t.Errorf("Parse() error = %v", err)
	}
}

func TestParseRefusesInvalidReleases(t *testing.T) {
	valid := string(readTestRelease(t))
	cases := map[string]struct{ from, to, want string }{
		"unknown field": {"minOperatorVersion:", "minOperatorVersoin:", "unknown field"},
		"wrong kind":    {"kind: SuiteRelease", "kind: Release", "apiVersion/kind"},
		"version":       {"version: " + testVersion, "version: 1.0.0", "calendar version"},
		"unknown app":   {"  docs:\n", "  wiki:\n", "unknown app"},
		"tag only":      {"digest: sha256:49c3", "digest: latest49c3", "sha256 digest"},
		"https chart":   {"repository: oci://quay.io/startx_lsn/charts/docs", "repository: https://charts.example.org", "oci://"},
		"image by tag":  {"impress-backend:v6.1.1@sha256:", "impress-backend:v6.1.1#", "registry/repository"},
		"phase":         {"phase: post", "phase: later", "pre or post"},
		"template":      {"template: templates/yhub_job_init_db.yaml", "template: yhub_job_init_db.yaml", "templates/"},
		"duplicate job": {"templates/yhub_job_init_db.yaml", "templates/backend_job_migrate.yaml", "listed twice"},
		"values path":   {"path: jwtKeys.job", "path: jwtKeys..job", "dotted values path"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(valid, c.from) {
				t.Fatalf("test release no longer contains %q", c.from)
			}
			_, err := Parse([]byte(strings.Replace(valid, c.from, c.to, 1)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Parse() error = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestFetch(t *testing.T) {
	reg := ocitest.NewRegistry(t)
	data := readTestRelease(t)
	pushed := reg.Push(t, testVersion, ArtifactType, "", nil, LayerMediaType, data)
	reg.Push(t, "2027.1.0", ArtifactType, "", nil, LayerMediaType, data)
	reg.Push(t, "2027.2.0", ArtifactType, "", nil, "application/vnd.cncf.helm.chart.content.v1.tar+gzip", data)

	src := Source{Repository: "oci://" + reg.Host() + "/releases/suite", PlainHTTP: true}
	ctx := context.Background()

	got, err := Fetch(ctx, src, testVersion)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest != pushed.Digest.String() || got.Release.Version != testVersion {
		t.Errorf("Fetch() = %s %s, want %s %s", got.Digest, got.Release.Version, pushed.Digest, testVersion)
	}

	for tag, want := range map[string]string{
		"2027.1.0":    "declares version " + testVersion,
		"2027.2.0":    "expected one layer of media type",
		"2027.3.0":    "not found",
		"latest":      "not a calendar version",
		"../2027.1.0": "not a calendar version",
	} {
		if _, err := Fetch(ctx, src, tag); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Fetch(%s) error = %v, want it to contain %q", tag, err, want)
		}
	}

	if _, err := Fetch(ctx, Source{Repository: "https://" + reg.Host()}, testVersion); err == nil {
		t.Error("Fetch() accepted a repository that is not oci://")
	}
}

// TestOperatorTooOld checks the lenient pre-read: a release that needs a later operator
// says so, even when it holds a field that this operator does not know, and an operator
// that is the right one, a release candidate of it, or a dev build reads the release.
func TestOperatorTooOld(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	valid := string(readTestRelease(t))
	later := regexp.MustCompile(`minOperatorVersion: .*`).ReplaceAllString(valid, "minOperatorVersion: 9.0.0")
	unknown := later + "fieldOfALaterOperator: true\n"
	for _, tc := range []struct {
		name, have, data string
		tooOld           bool
	}{
		{"older operator", "0.9.0", later, true},
		{"older operator, a field it does not know", "0.9.0", unknown, true},
		{"older operator, release candidate", "0.9.0-rc.1", later, true},
		{"the same operator", "9.0.0", later, false},
		{"a release candidate of the operator the release needs", "9.0.0-rc.1", later, false},
		{"a later operator", "9.1.0", later, false},
		{"a dev build enforces nothing", "dev", later, false},
		{"no enforcement without a version", "", unknown, false},
	} {
		version.Version = tc.have
		_, err := Parse([]byte(tc.data))
		var tooOld *OperatorTooOldError
		if got := errors.As(err, &tooOld); got != tc.tooOld {
			t.Errorf("%s: Parse() error = %v, too old = %v, want %v", tc.name, err, got, tc.tooOld)
		}
		if tc.tooOld && !strings.Contains(err.Error(), "needs operator 9.0.0") {
			t.Errorf("%s: message %q does not name the version", tc.name, err)
		}
		if !tc.tooOld && tc.data == unknown && (err == nil || !strings.Contains(err.Error(), "unknown field")) {
			t.Errorf("%s: an unknown field must still be refused, got %v", tc.name, err)
		}
	}
}

// TestMessagesAreNotRestrictedYet records that no suite release may list the values of Messages (lsn-main B1): Parse refuses
// it, whoever serves the release, and so do the files of this repository.
func TestMessagesAreNotRestrictedYet(t *testing.T) {
	data, err := os.ReadFile("../../releases/2027.1.0-alpha.12.yaml")
	if err != nil {
		t.Fatal(err)
	}
	valid := string(data)
	with := strings.Replace(valid, "  messages:\n", "  messages:\n    allowedValues: [backend.replicas]\n", 1)
	if with == valid {
		t.Fatal("the test release has no messages app")
	}
	if _, err := Parse([]byte(with)); err == nil || !strings.Contains(err.Error(), "apps.messages.allowedValues is not supported yet") {
		t.Errorf("Parse() of a list on Messages: error = %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(valid, "  messages:\n", "  messages:\n    allowedValues: []\n", 1))); err == nil {
		t.Error("an empty list on Messages was accepted")
	}
}

// TestReleasesForV011ListTheValues requires, of every release that needs an operator from v0.11, a list of the values that a
// user may set for each app (lsn-main B1 j), Messages excepted for now (TestMessagesAreNotRestrictedYet): such a release is
// the first that can carry a list, and one without would leave the user values unlimited by mistake.
func TestReleasesForV011ListTheValues(t *testing.T) {
	files, err := filepath.Glob("../../releases/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var major, minor int
		if _, err := fmt.Sscanf(r.MinOperatorVersion, "%d.%d", &major, &minor); err != nil || major == 0 && minor < 11 {
			continue
		}
		for name, app := range r.Apps {
			if name != AppMessages && !app.Restricts() {
				t.Errorf("%s: the app %s of a release for operator %s has no allowedValues", f, name, r.MinOperatorVersion)
			}
		}
	}
}

// rawYAMLCharts are the manifest digests of the charts of alpha.12, which write some free values of the user as raw YAML, shell or
// nginx configuration (a newline in a replica count adds a field to a Deployment). The fixed charts have other digests.
var rawYAMLCharts = map[string]string{
	"sha256:ce4e4285a92f30a0b823806e7a84aac3cf40dd694ca3246d2790f31bda3560ff": "docs 6.1.1-startx.13",
	"sha256:533d94776aa90396bb545a1dddc004f550a39c4040573496b24cf9b6d80fe7ff": "drive 1.2.0-startx.7",
	"sha256:e50fa6797b2deabca13de380c42c3411c93e05217cba15dd1cd8a9387a005dc5": "messages 0.1.0-startx.11",
	"sha256:4ed2859e7a1e2ebfd5a0627aa3debe4c38b21e428b1064623bdb54b7cb04568b": "file-scanner 0.6.0-startx.4",
}

// TestReleasesForV011TakeTheFixedCharts refuses a release for operator v0.11 that still pins a chart of alpha.12: its list of values
// (ADR-0029) closes the pass-through keys, but a scalar that the chart prints raw is not one of them. It is red until the references
// of the four charts are those of the fixed charts, published by the forks.
func TestReleasesForV011TakeTheFixedCharts(t *testing.T) {
	files, err := filepath.Glob("../../releases/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var major, minor int
		if _, err := fmt.Sscanf(r.MinOperatorVersion, "%d.%d", &major, &minor); err != nil || major == 0 && minor < 11 {
			continue
		}
		for name, app := range r.Apps {
			if which, old := rawYAMLCharts[app.Chart.Digest]; old {
				t.Errorf("%s: the app %s pins %s, which writes free values as raw YAML: publish the fixed chart of the fork and pin it", f, name, which)
			}
		}
	}
}

// TestGristEntryNeedsAListOfValues (review S1 of lsn-security): a release that carries Grist must say which values a user may set, [] for none. An entry without the field would
// leave every user value free for the kind that holds the keys of the Suite, so it is refused (fail closed); the other apps keep "absent means no limit".
func TestGristEntryNeedsAListOfValues(t *testing.T) {
	data, err := os.ReadFile("../apps/grist/testdata/release.yaml")
	if err != nil {
		t.Fatal(err)
	}
	valid := string(data)
	if _, err := Parse(data); err != nil {
		t.Fatalf("the test release of Grist is refused: %v", err)
	}
	// The allowedValues block ends the Grist entry, which ends the file (the entry has no components: no placement for Grist in v0.11).
	i := strings.Index(valid, "    allowedValues:\n")
	j := len(valid)
	if i < 0 || strings.Contains(valid[i:], "\n    components:") {
		t.Fatal("the test release of Grist has no allowedValues block to cut, or the block does not end it")
	}
	without := valid[:i] + valid[j:]
	if _, err := Parse([]byte(without)); err == nil || !strings.Contains(err.Error(), "apps.grist.allowedValues is required") {
		t.Errorf("a Grist entry without allowedValues: error = %v", err)
	}
	if _, err := Parse([]byte(valid[:i] + "    allowedValues: []\n" + valid[j:])); err != nil {
		t.Errorf("an empty list (no user value) must be accepted: %v", err)
	}
	if _, err := Parse([]byte(valid[:i] + "    allowedValues:\n" + valid[j:])); err == nil {
		t.Error("a null allowedValues was accepted")
	}
}
