/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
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
		Status: lasuitev1alpha1.SuiteStatus{Version: a9}}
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

	if s := suitePymtaTLSOnly(messages(true, fromSuite, fromApp)); s == nil || s.reason != lasuitev1alpha1.ReasonPolicyRefused ||
		!strings.Contains(s.message, "spec.values sets pymta.tls") {
		t.Errorf("a Suite Messages with pymta.tls in spec.values: %+v", s)
	}
	if s := suitePymtaTLSOnly(messages(true, fromSuite, `{"backend":{"replicas":1}}`)); s != nil {
		t.Errorf("a Suite Messages without pymta.tls in spec.values: %+v", s)
	}
	if s := suitePymtaTLSOnly(messages(false, "", fromApp)); s != nil {
		t.Errorf("a standalone Messages: %+v", s)
	}
	if name, err := pymtaTLSSecret(messages(true, fromSuite, fromApp)); err != nil || name != "suite-cert" {
		t.Errorf("a Suite Messages reads %q (%v), want the Suite's", name, err)
	}
	if name, err := pymtaTLSSecret(messages(false, fromSuite, fromApp)); err != nil || name != "stolen-cert" {
		t.Errorf("a standalone Messages reads %q (%v), want its own", name, err)
	}
}
