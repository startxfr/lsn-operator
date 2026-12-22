/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"maps"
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

// mustBeHostnames are the hostnames that suiteHostnames checks today: each must still name a field and still be checked.
var mustBeHostnames = []string{
	"Docs.Hostname", "Drive.Hostname", "Messages.Hostname", "Grist.Hostname", "Grist.UntrustedHostname", "Grist.WorkersDomain",
}

// TestSuiteHostnamesCoverEveryPublicHostname checks item 8 of lsn-security's R11 on c86b4c7..987605c, the inversion of the walk:
// every string leaf under Suite.spec.apps (a string, a *string, the items of a slice or an array, the keys and the values of a map,
// a field of an embedded struct) is either a hostname that suiteHostnames checks, or listed in notHostnames with the reason it is
// not. The walk is on the types, so a field is seen whatever its name. Each leaf gets a fixture of its own, with only the path to
// it set (and Enabled on that path), so that a check that needs another field set fails here; and two values in each slice and
// map on its path, each of which must be checked, so that a check of the first item only, or of the values of a map instead of its
// keys, fails here. mustBeHostnames must stay checked. A new string field of spec.apps fails here until it is checked or listed.
func TestSuiteHostnamesCoverEveryPublicHostname(t *testing.T) {
	newSuite := func() (reflect.Value, func() []string) {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Domain = "acme.example.com"
		return reflect.ValueOf(&s.Spec.Apps).Elem(), func() []string { return suiteHostnames(s) }
	}
	for _, problem := range stringLeafProblems(newSuite, suiteNotHostnames, mustBeHostnames) {
		t.Error(problem)
	}
}

// TestTheStringLeafWalkCatchesPartialChecks checks the walk itself, on a type of its own and a checker with the faults that the
// walk must catch: the first item of a slice only, the values of a map instead of its keys, a host checked only when another field
// is set, a new field, an embedded struct, a listed entry that is checked, and a listed entry or a required hostname with no field.
func TestTheStringLeafWalkCatchesPartialChecks(t *testing.T) {
	type Inner struct{ Endpoint string }
	type Opt struct{ Host string }
	type Root struct {
		Inner
		Host    string
		Aliases []string
		ByHost  map[string]string
		Public  *string
		Opt     *Opt
		Other   string
		Version string
	}
	newRoot := func(check func(*Root) []string) func() (reflect.Value, func() []string) {
		return func() (reflect.Value, func() []string) {
			r := &Root{}
			return reflect.ValueOf(r).Elem(), func() []string { return check(r) }
		}
	}
	all := func(r *Root) []string {
		hosts := append([]string{r.Host, r.Endpoint, r.Other}, r.Aliases...)
		for k := range r.ByHost {
			hosts = append(hosts, k)
		}
		if r.Public != nil {
			hosts = append(hosts, *r.Public)
		}
		if r.Opt != nil {
			hosts = append(hosts, r.Opt.Host)
		}
		return hosts
	}
	listed := map[string]string{"Version": "a version", "ByHost{}": "the values of the map, not hosts"}
	if got := stringLeafProblems(newRoot(all), listed, []string{"Host"}); len(got) != 0 {
		t.Fatalf("a checker that checks every host: %v", got)
	}
	for name, tc := range map[string]struct {
		check  func(*Root) []string
		listed map[string]string
		must   []string
		want   string
	}{
		"first item only": {check: func(r *Root) []string {
			h := all(r)
			if len(r.Aliases) > 1 {
				h = slices.DeleteFunc(h, func(s string) bool { return s == r.Aliases[1] })
			}
			return h
		}, want: "Aliases[]: only 1 of its 2 values"},
		"map values instead of keys": {check: func(r *Root) []string {
			h := all(r)
			for k, v := range r.ByHost {
				h = append(slices.DeleteFunc(h, func(s string) bool { return s == k }), v)
			}
			return h
		}, want: "ByHost{key}"},
		"host only with another field set": {check: func(r *Root) []string {
			h := all(r)
			if r.Other == "" {
				h = slices.DeleteFunc(h, func(s string) bool { return r.Host != "" && s == r.Host })
			}
			return h
		}, want: "Host is a string that"},
		"a field of an embedded struct left unchecked": {check: func(r *Root) []string {
			return slices.DeleteFunc(all(r), func(s string) bool { return s == r.Endpoint && s != "" })
		}, want: "Endpoint is a string that"},
		"a listed entry that is checked": {check: all, listed: map[string]string{"Version": "x", "ByHost{}": "x", "Other": "x"},
			want: "Other is checked now"},
		"a listed entry with no field": {check: all, listed: map[string]string{"Version": "x", "ByHost{}": "x", "Gone": "x"},
			want: "Gone names no string leaf"},
		"a required hostname with no field": {check: all, must: []string{"Host", "Gone"}, want: "Gone names no string leaf"},
		"a listed entry with no reason": {check: all, listed: map[string]string{"Version": "", "ByHost{}": "x"},
			want: "Version has no reason"},
	} {
		if tc.listed == nil {
			tc.listed = listed
		}
		got := strings.Join(stringLeafProblems(newRoot(tc.check), tc.listed, tc.must), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: the walk reports %q, want %q", name, got, tc.want)
		}
	}
}

// stringLeaf is a string leaf of a type, as a path (Messages.Relay.Host, Grist.Settings{key}, X.Hosts[]) and the steps to it.
type stringLeaf struct {
	path  string
	steps []leafStep
}

// leafStep is one step to a leaf: into a field, a pointer, the items of a slice or an array, or the keys or the values of a map.
type leafStep struct {
	kind  string // field, pointer, items, key, value
	field int
}

// stringLeafProblems lists, for the struct that newRoot makes, every string leaf that is neither checked by the hosts that newRoot
// gives nor listed with a reason, every listed leaf that is checked or that names no leaf, and every hostname of must that names
// no leaf or is not checked.
func stringLeafProblems(newRoot func() (reflect.Value, func() []string), listed map[string]string, must []string) []string {
	root, _ := newRoot()
	var problems []string
	leaves := map[string]stringLeaf{}
	collectStringLeaves(root.Type(), "", nil, nil, leaves, &problems)
	for path, why := range listed {
		if _, ok := leaves[path]; !ok {
			problems = append(problems, path+" names no string leaf any more: remove it from the list")
		}
		if why == "" {
			problems = append(problems, path+" has no reason in the list")
		}
	}
	for _, path := range must {
		if _, ok := leaves[path]; !ok {
			problems = append(problems, path+" names no string leaf any more, and must be a checked hostname")
		}
	}
	paths := slices.Sorted(maps.Keys(leaves))
	for _, path := range paths {
		v, hosts := newRoot()
		n := 0
		values := fillLeaf(v, leaves[path].steps, func() string { n++; return fmt.Sprintf("h%d.example.com", n) })
		got := hosts()
		checked := 0
		for _, value := range values {
			if slices.Contains(got, value) {
				checked++
			}
		}
		_, isListed := listed[path]
		switch {
		case checked > 0 && checked < len(values):
			problems = append(problems, fmt.Sprintf("%s: only %d of its %d values are checked (%v of %v)", path, checked,
				len(values), got, values))
		case checked > 0 && isListed:
			problems = append(problems, path+" is checked now: remove it from the list")
		case checked == 0 && !isListed:
			problems = append(problems, fmt.Sprintf("%s is a string that suiteHostnames does not check (%v): check it, or list "+
				"it with the reason it is no hostname", path, got))
		case checked == 0 && slices.Contains(must, path):
			problems = append(problems, path+" must be a checked hostname, and is not")
		}
	}
	return problems
}

// collectStringLeaves records every string leaf of t under path. It fails on what it cannot see: an unexported embedded struct,
// an interface, a map whose keys are no strings but hold strings, a recursive type, and a path seen twice.
func collectStringLeaves(t reflect.Type, path string, steps []leafStep, stack []reflect.Type, leaves map[string]stringLeaf,
	problems *[]string) {
	add := func(step leafStep, suffix string, next reflect.Type) {
		collectStringLeaves(next, path+suffix, append(slices.Clone(steps), step), stack, leaves, problems)
	}
	switch t.Kind() {
	case reflect.String:
		if _, seen := leaves[path]; seen {
			*problems = append(*problems, path+" is seen twice")
		}
		leaves[path] = stringLeaf{path: path, steps: steps}
	case reflect.Struct:
		if slices.Contains(stack, t) || len(stack) > 12 {
			*problems = append(*problems, path+" is a recursive or too deep type: this test cannot follow it")
			return
		}
		stack = append(slices.Clone(stack), t)
		for i := range t.NumField() {
			f := t.Field(i)
			switch {
			case !f.IsExported() && f.Anonymous:
				*problems = append(*problems, path+" embeds the unexported "+f.Name+": this test cannot see its fields")
			case !f.IsExported():
			case f.Anonymous:
				add(leafStep{kind: "field", field: i}, "", f.Type)
			case path == "":
				add(leafStep{kind: "field", field: i}, f.Name, f.Type)
			default:
				add(leafStep{kind: "field", field: i}, "."+f.Name, f.Type)
			}
		}
	case reflect.Pointer:
		add(leafStep{kind: "pointer"}, "", t.Elem())
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() != reflect.Uint8 {
			add(leafStep{kind: "items"}, "[]", t.Elem())
		}
	case reflect.Map:
		if t.Key().Kind() == reflect.String {
			add(leafStep{kind: "key"}, "{key}", t.Key())
		} else if holdsString(t.Key()) {
			*problems = append(*problems, path+" is a map whose keys hold strings: this test cannot follow it")
		}
		add(leafStep{kind: "value"}, "{}", t.Elem())
	case reflect.Interface:
		*problems = append(*problems, path+" is an interface: this test cannot see what it holds")
	}
}

// holdsString tells whether a type has a string anywhere in it.
func holdsString(t reflect.Type) bool {
	leaves, problems := map[string]stringLeaf{}, []string{}
	collectStringLeaves(t, "x", nil, nil, leaves, &problems)
	return len(leaves) > 0
}

// fillLeaf sets the leaf at the end of steps in v, with a new value from next in each place: two items in each slice and two
// entries in each map on the way, every item of an array, Enabled true on each struct on the way, and nothing else. It returns
// the values that it set.
func fillLeaf(v reflect.Value, steps []leafStep, next func() string) []string {
	if len(steps) == 0 {
		value := next()
		v.SetString(value)
		return []string{value}
	}
	step, rest := steps[0], steps[1:]
	switch step.kind {
	case "field":
		if f, ok := v.Type().FieldByName("Enabled"); ok && f.Type.Kind() == reflect.Bool {
			if enabled, err := v.FieldByIndexErr(f.Index); err == nil && enabled.CanSet() {
				enabled.SetBool(true)
			}
		}
		return fillLeaf(v.Field(step.field), rest, next)
	case "pointer":
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		return fillLeaf(v.Elem(), rest, next)
	case "items":
		if v.Kind() == reflect.Array {
			var values []string
			for i := range v.Len() {
				values = append(values, fillLeaf(v.Index(i), rest, next)...)
			}
			return values
		}
		items := reflect.MakeSlice(v.Type(), 2, 2)
		var values []string
		for i := range 2 {
			values = append(values, fillLeaf(items.Index(i), rest, next)...)
		}
		v.Set(items)
		return values
	case "key":
		m := reflect.MakeMap(v.Type())
		var values []string
		for i := range 2 {
			key := reflect.New(v.Type().Key()).Elem()
			values = append(values, fillLeaf(key, rest, next)...)
			value := reflect.New(v.Type().Elem()).Elem()
			if value.Kind() == reflect.String {
				value.SetString(fmt.Sprintf("value-%d", i))
			}
			m.SetMapIndex(key, value)
		}
		v.Set(m)
		return values
	default: // value
		m := reflect.MakeMap(v.Type())
		var values []string
		for i := range 2 {
			value := reflect.New(v.Type().Elem()).Elem()
			values = append(values, fillLeaf(value, rest, next)...)
			key := reflect.New(v.Type().Key()).Elem()
			switch key.Kind() {
			case reflect.String:
				key.SetString(fmt.Sprintf("key-%d", i))
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				key.SetInt(int64(i))
			}
			m.SetMapIndex(key, value)
		}
		v.Set(m)
		return values
	}
}

// suiteNotHostnames lists the string leaves of spec.apps that are no hostname of the Suite, each with its reason. The leaves
// that every app has (its chart, its placement and its components) are listed for each app by name: a new app is not in it.
var suiteNotHostnames = func() map[string]string {
	const (
		chart     = "the chart source of the app: a repository that the operator pulls from (the release source rules), no Route and no URL of the app"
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
		"Grist.FullEditionImage":                 "an image reference that the kubelet pulls (the full edition stays refused), no Route and no URL",
		"Messages.MailDomains[]":                 "mail domains: no Route and no URL; only allowedDomains reads them (no CRD pattern)",
		"Messages.TechnicalDomain":               "the technical mail domain: no Route and no URL; a CRD pattern, and allowedDomains, check it",
		"Messages.Relay.Host": "the SMTP relay that the MTA of Messages sends through: no Route, no URL of a browser or of " +
			"Keycloak",
		"Messages.Relay.SecretRef.Name":                  "the name of a Secret in the namespace, no host",
		"Messages.Inbound.LoadBalancerIP":                "an IP address asked of the LoadBalancer (not applied yet), no hostname",
		"Messages.Inbound.LoadBalancer.Class":            "the class of the LoadBalancer Service (not applied yet), no host",
		"Messages.Inbound.LoadBalancer.Annotations{key}": "the annotation keys of the inbound SMTP Service, no host",
		"Messages.Inbound.LoadBalancer.Annotations{}": "the annotation values of the inbound SMTP Service: free-form, no Route " +
			"and no URL that the operator writes; a DNS controller may read a hostname annotation here (an open question, v0.12)",
	}
	for _, app := range []string{"Docs", "Drive", "FileScanner", "Grist", "Messages"} {
		for leaf, why := range shared {
			list[app+"."+leaf] = why
		}
	}
	return list
}()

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
