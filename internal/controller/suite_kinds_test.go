/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// kindsSuite is a Suite that runs the four kinds, Messages with a relay, inbound mail and mail domains.
func kindsSuite() (*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform) {
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "ns", UID: "u1"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}, Domain: "example.com",
			Version: a9, Apps: lasuitev1alpha1.SuiteApps{
				Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}, Drive: &lasuitev1alpha1.SuiteApp{Enabled: true},
				FileScanner: &lasuitev1alpha1.SuiteApp{Enabled: true},
				Messages: &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
					MessagesSettings: lasuitev1alpha1.MessagesSettings{MailDomains: []string{"example.com"},
						Relay: &lasuitev1alpha1.SMTPRelay{Host: "smtp.example.com", Port: 587,
							SecretRef: &corev1.LocalObjectReference{Name: "relay"}},
						Inbound: &lasuitev1alpha1.SMTPInbound{}}}}},
		Status: lasuitev1alpha1.SuiteStatus{Version: a9, Conditions: []metav1.Condition{{Type: lasuitev1alpha1.ConditionAppsReady,
			Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled}}}}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Releases: lasuitev1alpha1.ReleaseSource{Repository: "oci://registry.example.com/releases/suite"}}}
	sp.Status.DetectedPlatform = lasuitev1alpha1.PlatformOpenShift
	return s, sp
}

// TestEachKindRefusesAChangedOwnedField checks section 4.6 of the P4 note for the four kinds: an owned field changed on the
// resource of the Suite is named, a member of the connections that the Suite does not write is named, and spec.release, which was
// only reported before v0.11, is now a difference. spec.values is not.
func TestEachKindRefusesAChangedOwnedField(t *testing.T) {
	s, sp := kindsSuite()
	other := &corev1.LocalObjectReference{Name: "other"}
	for _, tc := range []struct {
		app    string
		change func(a appObject)
		want   string
	}{
		{release.AppDocs, func(a appObject) { a.GetAppSpec().Hostname = "evil.example.com" }, "spec.hostname"},
		{release.AppDocs, func(a appObject) { a.GetAppSpec().Connections.OIDC = other }, "spec.connections.oidc"},
		{release.AppDocs, func(a appObject) { a.GetAppSpec().Release = &lasuitev1alpha1.ReleaseSource{Repository: "oci://evil"} },
			"spec.release"},
		{release.AppDocs, func(a appObject) { a.GetAppSpec().SuiteValues = &apiextensionsv1.JSON{Raw: []byte(`{}`)} }, "spec.suiteValues"},
		{release.AppDrive, func(a appObject) { a.GetAppSpec().Connections.CollaborationDatabase = other },
			"spec.connections.collaborationDatabase"},
		{release.AppDrive, func(a appObject) {
			a.GetAppSpec().Placement = &lasuitev1alpha1.AppPlacement{PriorityClassName: "system-node-critical"}
		}, "spec.placement"},
		{release.AppDrive, func(a appObject) { f := false; a.GetAppSpec().OpenShift = &f }, "spec.openshift"},
		{release.AppFileScanner, func(a appObject) { a.GetAppSpec().Hostname = "scanner.example.com" }, "spec.hostname"},
		{release.AppFileScanner, func(a appObject) {
			a.GetAppSpec().Components = map[string]lasuitev1alpha1.AppComponent{"clamav": {}}
		}, "spec.components"},
		{release.AppFileScanner, func(a appObject) { a.GetAppSpec().Chart = &lasuitev1alpha1.ChartSource{Version: "9"} }, "spec.chart"},
		{release.AppMessages, func(a appObject) { a.(*lasuitev1alpha1.Messages).Spec.Relay.SecretRef = other }, "spec.relay"},
		{release.AppMessages, func(a appObject) { a.(*lasuitev1alpha1.Messages).Spec.Relay.Host = "smtp.evil.example.com" }, "spec.relay"},
		{release.AppMessages, func(a appObject) { a.(*lasuitev1alpha1.Messages).Spec.Inbound = nil }, "spec.inbound"},
		{release.AppMessages, func(a appObject) {
			m := a.(*lasuitev1alpha1.Messages)
			m.Spec.MailDomains = append(m.Spec.MailDomains, "evil.example.com")
		}, "spec.mailDomains"},
		{release.AppMessages, func(a appObject) { a.GetAppSpec().Connections.Apps = other }, "spec.connections.apps"},
	} {
		app, _ := suiteAppFor(tc.app, tc.app)
		settings := app.settings(s.Spec.Apps)
		have := suiteAppObject(s, sp, app, settings, false, a9)
		if got := suiteOwnedDiff(s, app, suiteAppObject(s, sp, app, settings, false, a9), have); len(got) != 0 {
			t.Fatalf("%s: the Suite's own resource differs: %v", tc.app, got)
		}
		have.GetAppSpec().Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}
		tc.change(have)
		got := suiteOwnedDiff(s, app, suiteAppObject(s, sp, app, settings, false, a9), have)
		if !slices.Equal(got, []string{tc.want}) {
			t.Errorf("%s: %s changed gives %v", tc.app, tc.want, got)
		}
	}
}

// TestASuiteMessagesTakesTheCertificateOfPymtaFromTheSuite checks D3: on a Messages of a Suite, pymta.tls in spec.values refuses
// the render, and the Secret of the certificate is read from the values of the Suite only; a standalone Messages keeps both.
func TestASuiteMessagesTakesTheCertificateOfPymtaFromTheSuite(t *testing.T) {
	isController := true
	messages := func(suite bool, suiteValues, values string) *lasuitev1alpha1.Messages {
		m := &lasuitev1alpha1.Messages{ObjectMeta: metav1.ObjectMeta{Name: "messages", Namespace: "ns"}}
		if suite {
			m.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "acme", UID: "u1", Controller: &isController}}
		}
		if suiteValues != "" {
			m.Spec.SuiteValues = &apiextensionsv1.JSON{Raw: []byte(suiteValues)}
		}
		if values != "" {
			m.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(values)}
		}
		return m
	}
	const fromSuite = `{"pymta":{"tls":{"enabled":true,"existingSecret":"suite-cert"}}}`
	const fromApp = `{"pymta":{"tls":{"enabled":true,"existingSecret":"stolen-cert"}}}`

	if s := suiteMailOnly(messages(true, fromSuite, fromApp)); s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused ||
		!strings.Contains(s.message, "spec.values sets pymta.tls") {
		t.Errorf("a Suite Messages with pymta.tls in spec.values: %+v", s)
	}
	if s := suiteMailOnly(messages(true, fromSuite, `{"backend":{"replicas":1}}`)); s != nil {
		t.Errorf("a Suite Messages without pymta.tls in spec.values: %+v", s)
	}
	if s := suiteMailOnly(messages(true, fromSuite, `{"pymta":{"resources":{}},"smtp":{"other":1},"envVars":{"LOG_LEVEL":"debug"},`+
		`"backend":{"envVars":{"MTA_IN_X":"1"}}}`)); s != nil {
		t.Errorf("a Suite Messages with other pymta values: %+v", s)
	}
	// A pymta that is not a map would erase the pymta.tls of the Suite in the merge.
	for _, values := range []string{`{"pymta":null}`, `{"pymta":"x"}`, `{"pymta":[]}`, `{"pymta":1}`, `{"pymta":{"tls":null}}`,
		// The relay and its TLS level (the outbound connection), and their parents.
		`{"smtp":null}`, `{"smtp":"x"}`, `{"smtp":{"relay":"x"}}`, `{"smtp":{"relay":{"host":"relay.example.org"}}}`,
		`{"smtp":{"relay":{"existingSecret":"s"}}}`, `{"smtp":{"relay":{"port":25}}}`, `{"smtp":{"relay":{"username":"u"}}}`,
		`{"smtp":{"tlsSecurityLevel":"none"}}`,
		// The variables that the chart derives from them, which envVars and the envVars of a component override.
		`{"envVars":{"MTA_OUT_RELAY_HOST":"relay.example.org:587"}}`, `{"backend":{"envVars":{"MTA_OUT_SMTP_TLS_SECURITY_LEVEL":"none"}}}`,
		`{"workers":{"envVars":{"MTA_OUT_MODE":"direct"}}}`} {
		if s := suiteMailOnly(messages(true, fromSuite, values)); s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused {
			t.Errorf("a Suite Messages with %s: %+v", values, s)
		}
	}
	if s := suiteMailOnly(messages(false, "", fromApp)); s != nil {
		t.Errorf("a standalone Messages: %+v", s)
	}
	if name, err := pymtaTLSSecret(messages(true, fromSuite, fromApp)); err != nil || name != "suite-cert" {
		t.Errorf("a Suite Messages reads %q (%v), want the Suite's", name, err)
	}
	if name, err := pymtaTLSSecret(messages(false, fromSuite, fromApp)); err != nil || name != "stolen-cert" {
		t.Errorf("a standalone Messages reads %q (%v), want its own", name, err)
	}
	// The chart mounts existingSecret whenever it is set, enabled or not: the operator checks it then too.
	if name, err := pymtaTLSSecret(messages(true, `{"pymta":{"tls":{"existingSecret":"acme-docs-database"}}}`, "")); err != nil ||
		name != "acme-docs-database" {
		t.Errorf("an existingSecret without enabled reads %q (%v), want it checked", name, err)
	}
	if name, err := pymtaTLSSecret(messages(true, `{"pymta":{"tls":{"enabled":false}}}`, "")); err != nil || name != "" {
		t.Errorf("no certificate: %q (%v)", name, err)
	}
}

// TestASuiteAppKeepsTheMapsOfTheSuite checks that spec.values of a Suite-managed app cannot erase a map of the values of the
// Suite with null, a scalar or a list (the replicas of the Suite under it, for example), and that a standalone app may.
func TestASuiteAppKeepsTheMapsOfTheSuite(t *testing.T) {
	isController := true
	docs := func(suite bool) *lasuitev1alpha1.Docs {
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "ns"}}
		if suite {
			d.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "acme", UID: "u1", Controller: &isController}}
		}
		return d
	}
	suite := map[string]any{"backend": map[string]any{"replicas": 3, "image": "x"}}
	for _, user := range []map[string]any{{"backend": nil}, {"backend": "x"}, {"backend": []any{}}} {
		s := suiteMapsKept(docs(true), suite, user)
		if s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused || !strings.Contains(s.message, "spec.values.backend") {
			t.Errorf("a Suite Docs with %v: %+v", user, s)
		}
		if s := suiteMapsKept(docs(false), suite, user); s != nil {
			t.Errorf("a standalone Docs with %v: %+v", user, s)
		}
	}
	if s := suiteMapsKept(docs(true), suite, map[string]any{"backend": map[string]any{"image": "y"}}); s != nil {
		t.Errorf("a Suite Docs that sets a key under the map: %+v", s)
	}
	// The keys are chosen by whoever writes the app: the message names a bounded number of them.
	many := map[string]any{}
	user := map[string]any{}
	for i := range 3 * maxNamedPaths {
		k := "k" + strings.Repeat("x", i)
		many[k], user[k] = map[string]any{}, nil
	}
	s := suiteMapsKept(docs(true), many, user)
	if s == nil || strings.Count(s.message, "spec.values.") != maxNamedPaths || !strings.Contains(s.message, "and 20 more") {
		t.Errorf("many replaced maps: %+v", s)
	}
}

// TestAStandaloneAppNeedsTheListOfItsRelease checks the user decision of 2026-12-20 on P4 against the published releases: an app
// that no Suite manages runs only from a release entry that lists its allowed values. Docs, Drive and the file scanner are refused
// on alpha.12 and accepted on alpha.13; Messages, which has no list, is refused on every release; an unreadable release refuses.
func TestAStandaloneAppNeedsTheListOfItsRelease(t *testing.T) {
	load := func(version string) *release.Resolved {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "releases", version+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		rel, err := release.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		return &release.Resolved{Release: rel}
	}
	for _, app := range []string{release.AppDocs, release.AppDrive, release.AppFileScanner} {
		s := standaloneRestricted(load("2027.1.0-alpha.12"), app)
		if s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused ||
			!strings.Contains(s.message, "2027.1.0-alpha.12 has no list of allowed values for "+app) {
			t.Errorf("%s on alpha.12: %+v", app, s)
		}
		if s := standaloneRestricted(load("2027.1.0-alpha.13"), app); s != nil {
			t.Errorf("%s on alpha.13: %+v", app, s)
		}
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "releases", "*.yaml"))
	if err != nil || len(files) < 13 {
		t.Fatalf("releases: %v %v", files, err)
	}
	for _, f := range files {
		version := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if s := standaloneRestricted(load(version), release.AppMessages); s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused {
			t.Errorf("a standalone Messages on %s: %+v", version, s)
		}
	}
	for _, resolved := range []*release.Resolved{nil, {}} {
		if s := standaloneRestricted(resolved, release.AppDocs); s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused {
			t.Errorf("an unreadable release: %+v", s)
		}
	}
	empty := &release.Resolved{Release: &release.SuiteRelease{Version: "x", Apps: map[string]release.App{
		release.AppDocs: {AllowedValues: []string{}}}}}
	if s := standaloneRestricted(empty, release.AppDocs); s != nil {
		t.Errorf("an empty list limits every value, and is a list: %+v", s)
	}
	if s := standaloneRestricted(empty, release.AppDrive); s == nil {
		t.Errorf("an app that the release does not list: accepted")
	}
}

// TestTheValuesOfASuiteAppPassAListOrTheChecksThatStandInForIt checks the user decisions of 2026-12-20 (asked directly by
// lsn-main): a Suite-managed Messages takes only the values of the list of the operator, in the values of the Suite and in
// spec.values; a Suite-managed Docs, Drive or scanner on a release without a list loses no value but is refused on every leaf of
// spec.values that a user may never set, the values of the Suite not checked.
func TestTheValuesOfASuiteAppPassAListOrTheChecksThatStandInForIt(t *testing.T) {
	isController := true
	owned := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme", UID: "u1",
		Controller: &isController}}
	obj := func(a appObject, suite bool) appObject {
		if suite {
			a.SetOwnerReferences(owned)
		}
		return a
	}
	m := func(raw string) map[string]any {
		t.Helper()
		var v map[string]any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	lab := m(`{"backend":{"replicas":1},"workers":{"pools":{"default":{"concurrency":2}}}}`)
	withDomain := m(`{"config":{"technicalDomain":"mail.example.com"},"backend":{"replicas":1}}`)
	messagesApp := obj(&lasuitev1alpha1.Messages{}, true)
	if s := listedValues(messagesApp, release.AppMessages, release.App{}, lab, nil); s != nil {
		t.Errorf("the values of the lab Suites: %+v", s)
	}
	s := listedValues(messagesApp, release.AppMessages, release.App{}, withDomain, nil)
	if s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused || !strings.Contains(s.message, "config.technicalDomain") {
		t.Errorf("a technical domain in the values of the Suite, after the upgrade: %+v", s)
	}
	if s := listedValues(messagesApp, release.AppMessages, release.App{}, lab, m(`{"backend":{"image":{"tag":"x"}}}`)); s == nil {
		t.Errorf("an image in spec.values of a Suite Messages: not refused")
	}

	docsApp := obj(&lasuitev1alpha1.Docs{}, true)
	noList := release.App{}
	for _, raw := range []string{
		`{"backend":{"image":{"repository":"evil.example.org/x"}}}`,
		`{"backend":{"envVars":{"X":{"secretKeyRef":{"name":"acme-messages-database","key":"password"}}}}}`,
		`{"backend":{"envFrom":[{"secretRef":{"name":"acme-keycloak"}}]}}`,
		`{"backend":{"extraVolumes":[{"name":"v","secret":{"secretName":"x"}}]}}`,
		`{"backend":{"existingSecret":"x"}}`,
		`{"ingress":{"host":"other.example.com"}}`,
		`{"mediaProxy":{"s3":{"address":"s3.example.org"}}}`,
		`{"backend":{"oidcEndpoint":"https://idp.example.org"}}`,
	} {
		if s := listedValues(docsApp, release.AppDocs, noList, nil, m(raw)); s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused {
			t.Errorf("%s on a Suite Docs of a release without a list: %+v", raw, s)
		}
	}
	if s := listedValues(docsApp, release.AppDocs, noList, nil, m(`{"backend":{"replicas":3,"resources":{"limits":{"cpu":"1"}}}}`)); s != nil {
		t.Errorf("the size of a Suite Docs: %+v", s)
	}
	// Lists: a chart may turn their items into containers with their own command (lsn-security A-M1).
	driveApp := obj(&lasuitev1alpha1.Drive{}, true)
	for _, raw := range []string{
		`{"backend":{"celeryWorkers":[{"name":"x","replicas":1,"command":["sh","-c"],"args":["true"]}]}}`,
		`{"backend":{"somethingNew":[{"name":"x"}]}}`,
		`{"backend":{"celeryWorkers":{"x":{"command":"sh"}}}}`,
	} {
		if s := listedValues(driveApp, release.AppDrive, noList, nil, m(raw)); s == nil {
			t.Errorf("%s on a Suite Drive of a release without a list: not refused", raw)
		}
	}
	// The config of the file scanner is its environment, and its engines stay on (lsn-security A-S2).
	scannerApp := obj(&lasuitev1alpha1.FileScanner{}, true)
	for _, raw := range []string{
		`{"config":{"DEFAULT_SCANNERS":"{\"malware\": []}"}}`, `{"config":{"HTTPS_PROXY":"http://proxy.example.org"}}`,
		`{"config":{"APP_CONFIG":"Test"}}`, `{"config":{}}`, `{"clamav":{"enabled":false}}`, `{"exav":{"enabled":false}}`,
	} {
		if s := listedValues(scannerApp, release.AppFileScanner, noList, nil, m(raw)); s == nil {
			t.Errorf("%s on a Suite scanner of a release without a list: not refused", raw)
		}
	}
	if s := listedValues(scannerApp, release.AppFileScanner, noList, nil, m(`{"app":{"resources":{"limits":{"memory":"1Gi"}}}}`)); s != nil {
		t.Errorf("the size of a Suite scanner: %+v", s)
	}
	if s := listedValues(docsApp, release.AppDocs, noList, nil, m(`{"config":{"anything":1}}`)); s != nil {
		t.Errorf("config is closed on the scanner only: %+v", s)
	}
	if s := listedValues(docsApp, release.AppDocs, noList, m(`{"backend":{"image":{"tag":"x"}}}`), nil); s != nil {
		t.Errorf("the values of the Suite are not checked here: %+v", s)
	}
	listed := release.App{AllowedValues: []string{"backend.replicas"}}
	if s := listedValues(docsApp, release.AppDocs, listed, nil, m(`{"backend":{"image":{"tag":"x"}}}`)); s != nil {
		t.Errorf("a release with a list drops what it does not allow, and does not refuse: %+v", s)
	}
	if s := listedValues(obj(&lasuitev1alpha1.Docs{}, false), release.AppDocs, noList, nil, m(`{"backend":{"image":{"tag":"x"}}}`)); s != nil {
		t.Errorf("a standalone app is refused earlier, by standaloneRestricted: %+v", s)
	}
}

// TestPymtaMountsOnlyACertificate checks the exception of the list of Messages (D3): the Secret that the values of the Suite name
// for pymta must be a certificate, and nothing that the operator made.
func TestPymtaMountsOnlyACertificate(t *testing.T) {
	cert := func(change func(*corev1.Secret)) *corev1.Secret {
		s := &corev1.Secret{Type: corev1.SecretTypeTLS, Data: map[string][]byte{"tls.crt": []byte("c"), "tls.key": []byte("k")}}
		change(s)
		return s
	}
	if r := pymtaCertificateRefused(cert(func(*corev1.Secret) {})); r != "" {
		t.Errorf("a certificate: %s", r)
	}
	for name, change := range map[string]func(*corev1.Secret){
		"opaque":      func(s *corev1.Secret) { s.Type = corev1.SecretTypeOpaque },
		"another key": func(s *corev1.Secret) { s.Data["password"] = []byte("p") },
		"of the operator": func(s *corev1.Secret) {
			s.Labels = map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}
		},
		"a ca.crt with it": func(s *corev1.Secret) { s.Data["ca.crt"] = []byte("ca") },
	} {
		if r := pymtaCertificateRefused(cert(change)); r == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestAReachIsAWordOfTheKey checks should-fix 1 of lsn-main on d365238d: a key names where a part connects when its last word is
// one of the reach words, never when the word is inside another word or before another.
func TestAReachIsAWordOfTheKey(t *testing.T) {
	for _, key := range []string{"address", "webhookURL", "serverAddress", "s3_endpoint", "callback-uri", "apiUrls", "ipAddress",
		"webhookURLs"} {
		if !namesAReach([]string{"backend", key}) {
			t.Errorf("%s: not a reach", key)
		}
	}
	for _, key := range []string{"securityContext", "podSecurityContext", "readOnlyRootFilesystem", "runAsUser", "curl",
		"ipAddressFamily", "macAddressing", "durations", "URLPath"} {
		if namesAReach([]string{"backend", key}) {
			t.Errorf("%s: taken for a reach", key)
		}
	}
	if got := keyWords("URLPathForMy2Servers"); !slices.Equal(got, []string{"url", "path", "for", "my2", "servers"}) {
		t.Errorf("words %v", got)
	}
	if got := keyWords("webhookURLsAndURLSettings"); !slices.Equal(got, []string{"webhook", "urls", "and", "url", "settings"}) {
		t.Errorf("words %v", got)
	}
}
