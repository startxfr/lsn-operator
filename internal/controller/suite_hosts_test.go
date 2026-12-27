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
			{"outside allowedDomains", app + ".evil.test", []string{"example.com", "*.example.com"}, true},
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

// TestSuiteHostnamesCoverEveryPublicHostname checks item 4 of lsn-security's R11 on 5e9b458..8df426a, and item 8 of its R11 on
// de6fe46..c86b4c7: every field of Suite.spec.apps whose name or JSON name says host, domain, url or origin is either a hostname
// that suiteHostnames checks, or listed below with the reason it is not. The walk follows struct, pointer, slice and map fields,
// and fails on an unexported embedded struct, on a path seen twice, on a struct it cannot follow and past 8 levels. A new app
// or a new such field fails here until it is checked or listed. A field that holds a host under another name (a chart
// repository, an image, the free-form values of a chart) is no hostname of the Suite, and this walk does not look for it. The Grist merge (L6) must check the Grist hostnames (hostname, and the untrusted hostname that L6 adds,
// which this walk will find by its name) and remove their entries.
func TestSuiteHostnamesCoverEveryPublicHostname(t *testing.T) {
	notHostnames := map[string]string{
		"FileScanner.Hostname": "reached inside the cluster only: suiteOwnedSpec clears it, and it names no Route",
		"Grist.Hostname":       "Grist is not rendered by a Suite before L6 (gristWarning): L6 checks it and removes this entry",
		"Messages.MailDomains": "mail domains: no Route and no URL; only allowedDomains reads them (no CRD pattern)",
		"Messages.TechnicalDomain": "the technical mail domain: no Route and no URL; a CRD pattern, and allowedDomains, " +
			"check it",
		"Messages.Relay.Host": "the SMTP relay that the MTA of Messages sends through: no Route, no URL of a browser or of " +
			"Keycloak",
	}
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Domain = "acme.example.com"
	w := &hostFieldWalker{t: t, set: map[string]string{}, seen: map[string]bool{}}
	set := w.set
	apps := reflect.ValueOf(&s.Spec.Apps).Elem()
	for i := 0; i < apps.NumField(); i++ {
		f := apps.Field(i)
		if f.Kind() != reflect.Pointer || f.Type().Elem().Kind() != reflect.Struct {
			t.Fatalf("spec.apps.%s is not a pointer to a struct: this test needs to learn it", apps.Type().Field(i).Name)
		}
		f.Set(reflect.New(f.Type().Elem()))
		w.walk(f.Elem(), apps.Type().Field(i).Name, 0)
	}
	hosts := suiteHostnames(s)
	for path, v := range set {
		why, listed := notHostnames[path]
		switch {
		case listed && slices.Contains(hosts, v):
			t.Errorf("%s is checked now: remove it from the list (%s)", path, why)
		case !listed && !slices.Contains(hosts, v):
			t.Errorf("%s is a hostname that suiteHostnames does not check (%v)", path, hosts)
		}
	}
	for path := range notHostnames {
		if _, ok := set[path]; !ok {
			t.Errorf("the entry %s names no field any more: remove it", path)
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

// hostFieldWalker sets every field of an app whose name or JSON name says host, domain, url or origin to a value of its own,
// recorded by path in set, and enables every app on its way (TestSuiteHostnamesCoverEveryPublicHostname).
type hostFieldWalker struct {
	t    *testing.T
	set  map[string]string
	seen map[string]bool
}

func hostLike(f reflect.StructField) bool {
	name := strings.ToLower(f.Name + " " + strings.Split(f.Tag.Get("json"), ",")[0])
	return slices.ContainsFunc([]string{"host", "domain", "url", "origin"}, func(w string) bool {
		return strings.Contains(name, w)
	})
}

func (w *hostFieldWalker) value(path string) string {
	w.set[path] = fmt.Sprintf("h%d.example.com", len(w.set))
	return w.set[path]
}

func (w *hostFieldWalker) walk(v reflect.Value, path string, depth int) {
	if depth > 8 {
		w.t.Errorf("%s is deeper than 8 levels: this test stops there", path)
		return
	}
	for i := 0; i < v.NumField(); i++ {
		f, field := v.Field(i), v.Type().Field(i)
		if !field.IsExported() {
			if field.Anonymous {
				w.t.Errorf("%s embeds the unexported %s: this test cannot see its fields", path, field.Name)
			}
			continue
		}
		name := path
		if !field.Anonymous {
			name = path + "." + field.Name
			if w.seen[name] {
				w.t.Errorf("%s is seen twice", name)
			}
			w.seen[name] = true
		}
		if f.Kind() == reflect.Bool && field.Name == "Enabled" {
			f.SetBool(true)
			continue
		}
		if hostLike(field) {
			w.setValue(f, name)
			continue
		}
		w.walkInto(f, name, depth)
	}
}

// setValue sets a field that says host, domain, url or origin.
func (w *hostFieldWalker) setValue(f reflect.Value, name string) {
	t := f.Type()
	switch {
	case t.Kind() == reflect.String:
		f.SetString(w.value(name))
	case t.Kind() == reflect.Pointer && t.Elem().Kind() == reflect.String:
		v := reflect.New(t.Elem())
		v.Elem().SetString(w.value(name))
		f.Set(v)
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.String:
		f.Set(reflect.Append(reflect.MakeSlice(t, 0, 1), reflect.ValueOf(w.value(name)).Convert(t.Elem())))
	case t.Kind() == reflect.Map && t.Elem().Kind() == reflect.String && t.Key().Kind() == reflect.String:
		m := reflect.MakeMap(t)
		m.SetMapIndex(reflect.ValueOf("k").Convert(t.Key()), reflect.ValueOf(w.value(name)).Convert(t.Elem()))
		f.Set(m)
	default:
		w.t.Errorf("%s (%s) says host, domain, url or origin, and this test cannot set it", name, t)
	}
}

// walkInto follows a struct, a pointer to a struct, and a slice or a map of structs or of pointers to structs.
func (w *hostFieldWalker) walkInto(f reflect.Value, name string, depth int) {
	t := f.Type()
	switch t.Kind() {
	case reflect.Struct:
		w.walk(f, name, depth+1)
	case reflect.Pointer:
		if t.Elem().Kind() == reflect.Struct {
			f.Set(reflect.New(t.Elem()))
			w.walk(f.Elem(), name, depth+1)
		}
	case reflect.Slice:
		if item, ok := w.item(t.Elem(), name+"[]", depth); ok {
			f.Set(reflect.Append(reflect.MakeSlice(t, 0, 1), item))
		}
	case reflect.Map:
		item, ok := w.item(t.Elem(), name+"{}", depth)
		switch {
		case !ok:
		case t.Key().Kind() != reflect.String:
			w.t.Errorf("%s (%s) is a map of structs whose keys are no strings: this test cannot follow it", name, t)
		default:
			m := reflect.MakeMap(t)
			m.SetMapIndex(reflect.ValueOf("k").Convert(t.Key()), item)
			f.Set(m)
		}
	}
}

// item makes one walked element of a slice or a map of structs or of pointers to structs; ok is false for any other element.
func (w *hostFieldWalker) item(t reflect.Type, name string, depth int) (reflect.Value, bool) {
	switch {
	case t.Kind() == reflect.Struct:
		v := reflect.New(t).Elem()
		w.walk(v, name, depth+1)
		return v, true
	case t.Kind() == reflect.Pointer && t.Elem().Kind() == reflect.Struct:
		v := reflect.New(t.Elem())
		w.walk(v.Elem(), name, depth+1)
		return v, true
	}
	return reflect.Value{}, false
}
