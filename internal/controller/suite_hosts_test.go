/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
)

// suiteAppSettings is the SuiteApp of an app of a Suite in the specs below.
func suiteAppSettings(s *lasuitev1alpha1.Suite, app string) *lasuitev1alpha1.SuiteApp {
	switch app {
	case "docs":
		return s.Spec.Apps.Docs
	case "drive":
		return s.Spec.Apps.Drive
	case "messages":
		return &s.Spec.Apps.Messages.SuiteApp
	case "grist":
		return &s.Spec.Apps.Grist.SuiteApp
	}
	panic(app)
}

// TestEachAppHostnameIsChecked checks item 4 of lsn-security's R11 on 5e9b458..8df426a: the hostname of each app that has one
// (Docs, Drive, Messages, and Grist since L6) is refused by the Suite when it is no DNS name, with or without a platform, and by its apps when it is
// no DNS name or outside allowedDomains.
func TestEachAppHostnameIsChecked(t *testing.T) {
	for _, app := range []string{"docs", "drive", "messages", "grist"} {
		for _, tc := range []struct {
			name, host string
			allowed    []string
			refused    bool
		}{
			{"a DNS name", app + ".example.com", nil, false},
			{"no DNS name", "Bad." + app + ".example.com", nil, true},
			{"an address", "10.0.0.1", nil, true},
			{"inside allowedDomains", app + ".example.com", []string{"example.com", "*.example.com"}, false},
			{"outside allowedDomains", app + ".evil.test", []string{"example.com", "*.example.com"}, true},
		} {
			s, sp := kindsSuite()
			if app == "grist" {
				// The other names of Grist are inside allowedDomains in every row, so a row refuses only the hostname.
				s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
					GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "content-grist.example.com"}}
			}
			sp.Spec.AllowedDomains = tc.allowed
			suiteAppSettings(s, app).Hostname = tc.host
			refusal := suiteHostsRefusal(s, sp)
			if (refusal != nil) != tc.refused ||
				refusal != nil && (refusal.Reason != lasuitev1alpha1.ReasonDomainNotAllowed || !strings.Contains(refusal.Message, tc.host)) {
				t.Errorf("%s, %s: the apps get %+v, want refused %v", app, tc.name, refusal, tc.refused)
			}
			// The Suite: the hostname check needs no platform (here no access checker, so allowedDomains is the apps' only).
			// The namespace of the platform carries its label, as the platform pass leaves it: guardrails reads it live first (P1b).
			cl := fake.NewClientBuilder().WithScheme(recordScheme(t)).WithObjects(p1bOwnNamespace(sp)).Build()
			got, err := (&SuiteReconciler{Client: cl}).guardrails(context.Background(), s, sp)
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.refused && tc.allowed == nil; (got != nil) != want {
				t.Errorf("%s, %s: the Suite gets %+v, want refused %v", app, tc.name, got, want)
			}
		}
	}
}

// mustBeHostnames are the hostnames that suiteHostnames checks today: each must still name a field and still be checked.
var mustBeHostnames = []string{
	"Docs.Hostname", "Drive.Hostname", "Messages.Hostname", "Grist.Hostname", "Grist.UntrustedHostname", "Grist.WorkersDomain",
}

// TestSuiteHostnamesCoverEveryPublicHostname checks item 8 of lsn-security's R11 on c86b4c7..987605c, the inversion of the walk:
// every string leaf under Suite.spec.apps (a string, a *string, the items of a slice or an array, the keys and the values of a map,
// a field of an embedded struct) is either a hostname that suiteHostnames checks, or listed in notHostnames with the reason it is
// not. The walk is on the types, so a field is seen whatever its name (string_leaves_test.go). Each leaf is checked alone, with
// only the path to it set (and Enabled on that path), so that a check that needs another field set fails here, and with every
// leaf set, so that a check skipped when another field is set fails here; with three values in each slice and map on its path,
// each of which must be checked, so that a check of the first item only, or of the values of a map instead of its keys, fails
// here. The pass with every field set runs with every number at 1, 2 and 3, and once for each value of suiteEnums. A check
// skipped for one value of an enum that suiteEnums does not list, or for a number other than 0, 1, 2 and 3, is not caught here:
// suiteHostnames branches only on Enabled, on nil pointers and on DocWorkers.Replicas, and each new branch gets a named test of
// its own, like TestGristWorkerHostsFollowTheWorkersDomain (lsn-security, N2 and N3 of its R11 on 0911d612..dbc007a).
// mustBeHostnames must stay checked, and raw bytes (the free-form chart values) are allowed at suiteRawJSON only. A new string
// field of spec.apps fails here until it is checked or listed.
func TestSuiteHostnamesCoverEveryPublicHostname(t *testing.T) {
	newSuite := func() (reflect.Value, func() []string) {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Domain = "acme.example.com"
		return reflect.ValueOf(&s.Spec.Apps).Elem(), func() []string { return suiteHostnames(s) }
	}
	rules := leafRules{listed: suiteNotHostnames, raw: suiteRawJSON, must: mustBeHostnames, enums: suiteEnums}
	for _, problem := range stringLeafProblems(newSuite, rules) {
		t.Error(problem)
	}
}

// suiteNotHostnames lists the string leaves of spec.apps that are no hostname of the Suite, each with its reason. The leaves
// that every app has (its chart, its placement and its components) are listed for each app by name: a new app is not in it.
var suiteNotHostnames = func() map[string]string {
	const (
		chart = "spec.chart, not applied yet (the operator pulls the chart of the release, and says so): no Route and no " +
			"URL; applied one day, it is a supply-chain input under the release source rules"
		component = "the name of a component of the app (a key of components), no host"
		placement = "a scheduling field of the pods (node selector, toleration, priority class), no host"
	)
	shared := map[string]string{
		"Chart.Name": chart, "Chart.Repository": chart, "Chart.Version": chart,
		"Components{key}": component,
	}
	for _, at := range []string{"Placement", "Components{}.Placement"} {
		for _, leaf := range []string{"NodeSelector{key}", "NodeSelector{}", "PriorityClassName", "Tolerations[].Key",
			"Tolerations[].Operator", "Tolerations[].Value", "Tolerations[].Effect"} {
			shared[at+"."+leaf] = placement
		}
	}
	list := map[string]string{
		"FileScanner.Hostname":                   "reached inside the cluster only: suiteOwnedSpec clears it, and it names no Route",
		"Grist.AdminEmail":                       "an e-mail address of the admin of Grist, no host that Grist serves",
		"Grist.Auth.Mode":                        "an enum of the sign-in mode, no host",
		"Grist.Auth.ActivationKeySecretRef.Name": "the name of a Secret in the namespace, no host",
		"Grist.Edition":                          "an enum of the edition of Grist, no host",
		"Grist.FullEditionImage": "an image reference by digest (CRD pattern) that the platform must allow " +
			"(allowedGristFullEditionImages); the kubelet pulls it, no Route and no URL",
		"Messages.MailDomains[]":   "mail domains: no Route and no URL; only allowedDomains reads them (no CRD pattern)",
		"Messages.TechnicalDomain": "the technical mail domain: no Route and no URL; a CRD pattern, and allowedDomains, check it",
		"Messages.Relay.Host": "the SMTP relay that the MTA of Messages sends through: an egress target with no allowlist " +
			"(no pattern), but no Route and no URL of a browser or of Keycloak, so no hostname of the Suite",
		"Messages.Relay.SecretRef.Name":                  "the name of a Secret in the namespace, no host",
		"Messages.Inbound.LoadBalancerIP":                "an IP address asked of the LoadBalancer (not applied yet), no hostname",
		"Messages.Inbound.LoadBalancer.Class":            "the class of the LoadBalancer Service (not applied yet), no host",
		"Messages.Inbound.LoadBalancer.Annotations{key}": "the annotation keys of the inbound SMTP Service, no host",
		"Messages.Inbound.LoadBalancer.Annotations{}": "the annotation values of the inbound SMTP Service: free-form, no Route " +
			"and no URL that the operator writes; a DNS controller (external-dns) or a cloud controller may read a hostname or an " +
			"address here, unchecked: a security item of v0.12 (reported to lsn-security)",
	}
	for _, app := range []string{"Docs", "Drive", "FileScanner", "Grist", "Messages"} {
		for leaf, why := range shared {
			list[app+"."+leaf] = why
		}
	}
	return list
}()

// suiteEnums are the enums of spec.apps that suiteHostnames could branch on, each with its values: each value gets a pass with
// every field set.
var suiteEnums = map[string][]string{
	"Grist.Edition":   {string(lasuitev1alpha1.GristEditionCommunity), string(lasuitev1alpha1.GristEditionFull)},
	"Grist.Auth.Mode": {string(lasuitev1alpha1.GristAuthOIDC)},
}

// suiteRawJSON lists the raw bytes of spec.apps: the free-form chart values of each app. They are no field of the API that this
// walk can read: the keys that carry a host are set by the operator over the values of the user (ADR-0006), and the release may
// limit the values (its allowlist).
var suiteRawJSON = func() map[string]string {
	list := map[string]string{}
	for _, app := range []string{"Docs", "Drive", "FileScanner", "Grist", "Messages"} {
		list[app+".Values.Raw"] = "the free-form chart values of the app: the operator sets the keys that carry a host over them"
	}
	return list
}()

// TestGristWorkerHostsFollowTheWorkersDomain checks finding 2 of the independent review of 946c11d: with a workers domain of its own
// and two doc workers, every host of a worker is under that domain, never under the domain of the Suite.
func TestGristWorkerHostsFollowTheWorkersDomain(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Domain = "acme.example.com"
	s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
		GristSettings: lasuitev1alpha1.GristSettings{WorkersDomain: "workers.example.net",
			DocWorkers: &lasuitev1alpha1.GristDocWorkers{Replicas: 2}}}
	got := suiteHostnames(s)
	for _, want := range []string{"workers.example.net", "grist-doc-0.workers.example.net", "grist-doc-1.workers.example.net"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not checked: %v", want, got)
		}
	}
	for _, h := range got {
		if strings.HasPrefix(h, "grist-doc-") && !strings.HasSuffix(h, ".workers.example.net") {
			t.Errorf("the worker host %s is not under the workers domain", h)
		}
	}
}

// TestTheNamespaceComesBeforeTheHosts checks the order of guardrails (v0.11.3): a refused host lets the Suite delete the apps that
// it disables, so a namespace that the platform refuses must be reported first, with no write.
func TestTheNamespaceComesBeforeTheHosts(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	sp.Spec.AllowedNamespaces = []string{"other"}
	s.Spec.Apps.Docs.Hostname = "Docs.example.com"
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: s.Namespace}}
	// The namespace of the platform, labelled as its pass leaves it: guardrails reads it live first (P1b).
	sp.Spec.Namespace = "lasuite-fake-p"
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns, p1bOwnNamespace(sp)).Build(),
		Access: &access.Checker{}}
	refusal, err := r.guardrails(context.Background(), s, sp)
	if err != nil || refusal == nil || refusal.Reason != lasuitev1alpha1.ReasonNamespaceNotAllowed {
		t.Errorf("a refused namespace and a refused host: %+v %v, want NamespaceNotAllowed", refusal, err)
	}
	sp.Spec.AllowedNamespaces = nil
	if refusal, err := r.guardrails(context.Background(), s, sp); err != nil || refusal == nil ||
		refusal.Reason != lasuitev1alpha1.ReasonDomainNotAllowed {
		t.Errorf("an allowed namespace and a refused host: %+v %v", refusal, err)
	}
}

// TestGristOwnHostnamesAreChecked checks the Grist resource of an owner other than a Suite (no Suite, so no suiteHostnames): spec.hostname is
// refused by setURL, with the rule in the message, and the untrusted hostname and the workers domain by gristHostsRefusal, each with DomainNotAllowed
// (lsn-operator's request on the rebase of the Grist chain onto v0.11.3).
func TestGristOwnHostnamesAreChecked(t *testing.T) {
	r := &appReconciler{app: gristApp{enabled: true}}
	for _, host := range []string{"Grist.example.com", "10.0.0.1", "localhost", "grist.example.com/x"} {
		g := &lasuitev1alpha1.Grist{}
		g.Spec.Hostname = host
		stop := r.setURL(g)
		if stop == nil || stop.reason != lasuitev1alpha1.ReasonDomainNotAllowed || !strings.Contains(stop.message, "is not a valid hostname") {
			t.Errorf("spec.hostname %q: got %+v, want DomainNotAllowed", host, stop)
		}
		if stop == nil && g.Status.URL != "" {
			t.Errorf("spec.hostname %q: the URL %s was set", host, g.Status.URL)
		}
	}
	good := &lasuitev1alpha1.Grist{}
	good.Spec.Hostname = "grist.example.com"
	if stop := r.setURL(good); stop != nil || good.Status.URL != "https://grist.example.com" {
		t.Errorf("a DNS name: got %+v and URL %q", stop, good.Status.URL)
	}
	for _, tc := range []struct{ name, untrusted, workers, bad string }{
		{"the untrusted hostname", "Content.example.net", "example.com", "Content.example.net"},
		{"the untrusted hostname with a path", "content.example.net/x", "example.com", "content.example.net/x"},
		{"the workers domain", "content.example.net", "Example.com", "Example.com"},
		{"the workers domain as an address", "content.example.net", "10.0.0.1", "10.0.0.1"},
	} {
		g := &lasuitev1alpha1.Grist{}
		g.Spec.UntrustedHostname, g.Spec.WorkersDomain = tc.untrusted, tc.workers
		stop := gristHostsRefusal(g)
		if stop == nil || stop.reason != lasuitev1alpha1.ReasonDomainNotAllowed || !strings.Contains(stop.message, "is not a valid hostname") ||
			!strings.Contains(stop.message, tc.bad) {
			t.Errorf("%s: got %+v, want DomainNotAllowed naming %s", tc.name, stop, tc.bad)
		}
	}
}
