/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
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
	}
	panic(app)
}

// TestEachAppHostnameIsChecked checks item 4 of lsn-security's R11 on 5e9b458..8df426a: the hostname of each app that has one
// (Docs, Drive, Messages) is refused by the Suite when it is no DNS name, with or without a platform, and by its apps when it is
// no DNS name or outside allowedDomains.
func TestEachAppHostnameIsChecked(t *testing.T) {
	for _, app := range []string{"docs", "drive", "messages"} {
		for _, tc := range []struct {
			name, host string
			allowed    []string
			refused    bool
		}{
			{"a DNS name", app + ".example.com", nil, false},
			{"no DNS name", "Bad." + app + ".example.com", nil, true},
			{"an address", "10.0.0.1", nil, true},
			{"inside allowedDomains", app + ".example.com", []string{"example.com", "*.example.com"}, false},
			{"outside allowedDomains", app + ".evil.org", []string{"example.com", "*.example.com"}, true},
		} {
			s, sp := kindsSuite()
			sp.Spec.AllowedDomains = tc.allowed
			suiteAppSettings(s, app).Hostname = tc.host
			refusal := suiteHostsRefusal(s, sp)
			if (refusal != nil) != tc.refused ||
				refusal != nil && (refusal.Reason != lasuitev1alpha1.ReasonDomainNotAllowed || !strings.Contains(refusal.Message, tc.host)) {
				t.Errorf("%s, %s: the apps get %+v, want refused %v", app, tc.name, refusal, tc.refused)
			}
			// The Suite: the hostname check needs no platform (here no access checker, so allowedDomains is the apps' only).
			got, err := (&SuiteReconciler{}).guardrails(context.Background(), s, sp)
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.refused && tc.allowed == nil; (got != nil) != want {
				t.Errorf("%s, %s: the Suite gets %+v, want refused %v", app, tc.name, got, want)
			}
		}
	}
}

// TestSuiteHostnamesCoverEveryPublicHostname checks item 4 of lsn-security's R11 on 5e9b458..8df426a: every field of
// Suite.spec.apps whose name ends in Hostname is checked by suiteHostnames, unless the list below excludes it with a reason. A new
// app or a new hostname field fails here until it is checked or listed. The Grist merge (L6) must check the Grist hostnames
// (hostname, and its untrusted hostname) and empty its entries. It sees struct and pointer fields, not slices or maps, and
// only names that end in Hostname: the mail domains and the technical domain of Messages are guarded by their CRD pattern.
func TestSuiteHostnamesCoverEveryPublicHostname(t *testing.T) {
	excluded := map[string]string{
		"FileScanner.Hostname": "reached inside the cluster only: suiteOwnedSpec clears it, and it names no Route",
		"Grist.Hostname":       "Grist is not rendered by a Suite before L6 (gristWarning): L6 checks it and removes this entry",
	}
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Domain = "acme.example.com"
	set := map[string]string{}
	var walk func(v reflect.Value, path string, depth int)
	walk = func(v reflect.Value, path string, depth int) {
		if depth > 6 {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			f, field := v.Field(i), v.Type().Field(i)
			if !field.IsExported() {
				continue
			}
			name := path
			if !field.Anonymous {
				name = path + "." + field.Name
			}
			switch {
			case f.Kind() == reflect.Bool && field.Name == "Enabled":
				f.SetBool(true)
			case f.Kind() == reflect.String && strings.HasSuffix(field.Name, "Hostname"):
				value := fmt.Sprintf("h%d.example.com", len(set))
				f.SetString(value)
				set[name] = value
			case f.Kind() == reflect.Struct:
				walk(f, name, depth+1)
			case f.Kind() == reflect.Pointer && f.Type().Elem().Kind() == reflect.Struct:
				f.Set(reflect.New(f.Type().Elem()))
				walk(f.Elem(), name, depth+1)
			}
		}
	}
	apps := reflect.ValueOf(&s.Spec.Apps).Elem()
	for i := 0; i < apps.NumField(); i++ {
		f := apps.Field(i)
		if f.Kind() != reflect.Pointer || f.Type().Elem().Kind() != reflect.Struct {
			t.Fatalf("spec.apps.%s is not a pointer to a struct: this test needs to learn it", apps.Type().Field(i).Name)
		}
		f.Set(reflect.New(f.Type().Elem()))
		walk(f.Elem(), apps.Type().Field(i).Name, 0)
	}
	hosts := suiteHostnames(s)
	for path, value := range set {
		why, skip := excluded[path]
		switch {
		case skip && slices.Contains(hosts, value):
			t.Errorf("%s is checked now: remove it from the exclusions (%s)", path, why)
		case !skip && !slices.Contains(hosts, value):
			t.Errorf("%s is a hostname that suiteHostnames does not check (%v)", path, hosts)
		}
	}
	for path := range excluded {
		if _, ok := set[path]; !ok {
			t.Errorf("the exclusion %s names no field any more: remove it", path)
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
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns).Build(), Access: &access.Checker{}}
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
