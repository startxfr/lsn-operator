/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// leaves walks the fields of a spec as JSON shows them: embedded structs inlined, a struct field by its fields, anything else a
// leaf. It is the test's own walk, so that a field that the diff skipped would show here.
func leaves(path string, v reflect.Value, visit func(path string, leaf reflect.Value)) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case !f.IsExported() || tag == "-":
		case f.Anonymous && tag == "":
			leaves(path, v.Field(i), visit)
		case f.Type.Kind() == reflect.Struct:
			leaves(path+"."+tag, v.Field(i), visit)
		default:
			visit(path+"."+tag, v.Field(i))
		}
	}
}

// setNonZero gives a leaf a value that differs from its zero value.
func setNonZero(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		m.SetMapIndex(reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem())
		v.Set(m)
	default:
		t.Fatalf("no non-zero value for a %s", v.Kind())
	}
}

// TestEveryFieldOfAnAppIsOwnedUnlessFree checks the rule of P4 by construction: every field of the spec of the four kinds is owned
// by the Suite, a field added to the API later included, except the free list (spec.values); a change of any owned field is named
// by the diff, and a change of a free field is not.
func TestEveryFieldOfAnAppIsOwnedUnlessFree(t *testing.T) {
	for _, app := range suiteApps {
		var paths []string
		leaves("spec", specOf(app.kind.newObject()), func(path string, _ reflect.Value) { paths = append(paths, path) })
		if len(paths) < 15 {
			t.Fatalf("%s: only %d fields walked: %v", app.name, len(paths), paths)
		}
		for _, free := range freeAppFields {
			if !slices.Contains(paths, "spec."+free) {
				t.Errorf("%s: the free field %s is not a field of the spec", app.name, free)
			}
		}
		for _, path := range paths {
			have := app.kind.newObject()
			leaves("spec", specOf(have), func(p string, leaf reflect.Value) {
				if p == path {
					setNonZero(t, leaf)
				}
			})
			diff := specDiff(app.kind.newObject(), have)
			if slices.Contains(freeAppFields, strings.TrimPrefix(path, "spec.")) {
				if len(diff) != 0 {
					t.Errorf("%s: the free field %s is reported: %v", app.name, path, diff)
				}
				continue
			}
			if !slices.Equal(diff, []string{path}) {
				t.Errorf("%s: a change of %s gives %v", app.name, path, diff)
			}
		}
	}
	messages, _ := suiteAppFor(release.AppMessages, release.AppMessages)
	var paths []string
	leaves("spec", specOf(messages.kind.newObject()), func(path string, _ reflect.Value) { paths = append(paths, path) })
	for _, want := range []string{"spec.mailDomains", "spec.relay", "spec.inbound", "spec.release", "spec.suiteValues",
		"spec.connections.apps", "spec.openshift", "spec.components", "spec.placement", "spec.chart", "spec.version"} {
		if !slices.Contains(paths, want) {
			t.Errorf("Messages: %s is not walked: %v", want, paths)
		}
	}
}

// TestTheConnectionsOfTheStateAndTheReleaseAreAligned checks the two owned inputs that are not one value: a connection that the
// Suite gives according to its state is absent or exactly the Suite's name, and the release is one that the Suite stands by.
func TestTheConnectionsOfTheStateAndTheReleaseAreAligned(t *testing.T) {
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "ns"},
		Spec:   lasuitev1alpha1.SuiteSpec{Domain: "example.com", Version: a9},
		Status: lasuitev1alpha1.SuiteStatus{Version: a9}}
	ref := func(name string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: name} }
	docs, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	msgs, _ := suiteAppFor(release.AppMessages, release.AppMessages)
	for _, tc := range []struct {
		name   string
		app    suiteApp
		change func(a *lasuitev1alpha1.AppSpec)
		want   []string
	}{
		{"Docs, no apps Secret", docs, func(*lasuitev1alpha1.AppSpec) {}, nil},
		{"Docs, the apps Secret of the Suite", docs, func(a *lasuitev1alpha1.AppSpec) { a.Connections.Apps = ref("acme-docs-apps") }, nil},
		{"Docs, another apps Secret", docs, func(a *lasuitev1alpha1.AppSpec) { a.Connections.Apps = ref("mine") },
			[]string{"spec.connections.apps"}},
		{"Messages, the search Secret of the Suite", msgs,
			func(a *lasuitev1alpha1.AppSpec) {
				a.Connections.Search = ref(infra.SecretName("acme", "messages", infra.ConnectionSearch))
			}, nil},
		{"Messages, another search Secret", msgs, func(a *lasuitev1alpha1.AppSpec) { a.Connections.Search = ref("mine") },
			[]string{"spec.connections.search"}},
		{"Docs, a release that the Suite does not stand by", docs, func(a *lasuitev1alpha1.AppSpec) { a.Version = "2099.1.0" },
			[]string{"spec.version"}},
		{"Docs, a database of its own", docs, func(a *lasuitev1alpha1.AppSpec) { a.Connections.Database = ref("mine") },
			[]string{"spec.connections.database"}},
	} {
		settings := &lasuitev1alpha1.SuiteApp{Enabled: true}
		sp := &lasuitev1alpha1.SuitePlatform{}
		s.Spec.Apps.Messages = &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: *settings}
		have := suiteAppObject(s, sp, tc.app, settings, false, a9)
		tc.change(have.GetAppSpec())
		got := suiteOwnedDiff(s, tc.app, suiteAppObject(s, sp, tc.app, settings, false, a9), have)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestTakeSuiteSpecKeepsOnlyTheFreeFields checks that a Suite-managed app renders from the Suite's spec, with its own values.
func TestTakeSuiteSpecKeepsOnlyTheFreeFields(t *testing.T) {
	mine := &lasuitev1alpha1.Messages{}
	mine.Spec.Hostname, mine.Spec.MailDomains = "mine.example.com", []string{"mine.example.com"}
	mine.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}
	suite := &lasuitev1alpha1.Messages{}
	suite.Spec.Hostname, suite.Spec.MailDomains = "messages.example.com", []string{"example.com"}
	suite.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"never":true}`)}
	takeSuiteSpec(mine, suite)
	if mine.Spec.Hostname != "messages.example.com" || !slices.Equal(mine.Spec.MailDomains, []string{"example.com"}) {
		t.Errorf("owned fields kept from the resource: %+v", mine.Spec)
	}
	if string(mine.Spec.Values.Raw) != `{"backend":{"replicas":1}}` {
		t.Errorf("values: %s", mine.Spec.Values.Raw)
	}
}

// TestMadeByTheOperator checks which Secrets are the operator's: its labels, or an owner of the operator or of an operand.
func TestMadeByTheOperator(t *testing.T) {
	for _, tc := range []struct {
		name   string
		secret corev1.Secret
		want   bool
	}{
		{"a team's", corev1.Secret{}, false},
		{"labelled by the operator", corev1.Secret{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{
			lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}}}, true},
		{"labelled with a Suite", corev1.Secret{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{infra.LabelSuite: "acme"}}}, true},
		{"owned by a Suite, labels stripped", corev1.Secret{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{
			APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme"}}}}, true},
		{"owned by a CloudNativePG cluster", corev1.Secret{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: "db"}}}}, true},
		{"an owner that cannot be read", corev1.Secret{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "a/b/c", Kind: "X", Name: "x"}}}}, true},
		{"owned by something of the team", corev1.Secret{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment", Name: "x"}}}}, false},
	} {
		if got := madeByTheOperator(&tc.secret); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestASuiteManagedAppTakesItsInputsFromItsSuite runs the app reconciler on a Docs that a Suite controls: an owned field that
// differs is refused with its name and nothing is fetched, a resource that the Suite has not recorded waits, and a recorded one
// equal to the Suite's goes on. An app that no Suite manages and that names a Secret of the operator is refused.
func TestASuiteManagedAppTakesItsInputsFromItsSuite(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
	isController := true
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", UID: "u1"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}, Domain: "example.com",
			Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}},
		Status: lasuitev1alpha1.SuiteStatus{Version: a9, ReleaseDigests: map[string]string{a9: fakeDigest(a9)}}}
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	docsOfSuite := func(uid string, change func(*lasuitev1alpha1.AppSpec)) *lasuitev1alpha1.Docs {
		d := suiteAppObject(suite, sp, app, suite.Spec.Apps.Docs, false, a9).(*lasuitev1alpha1.Docs)
		d.UID = types.UID(uid)
		d.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: "s", UID: "u1", Controller: &isController}}
		d.Spec.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":1}}`)}
		change(&d.Spec.AppSpec)
		return d
	}
	recorded := suite.DeepCopy()
	recorded.Status.CreatedApps = map[string]types.UID{"docs": "d1"}
	stop := errors.New("stop here")
	teams := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "team-db", Namespace: "alone"}}
	operators := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-database", Namespace: "alone",
		Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}}}
	standalone := func(db string) *lasuitev1alpha1.Docs {
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs-2", Namespace: "alone"}}
		d.Spec.Hostname, d.Spec.Version = "docs.example.com", a9
		d.Spec.Connections.Database = &corev1.LocalObjectReference{Name: db}
		return d
	}
	for _, tc := range []struct {
		name   string
		suite  *lasuitev1alpha1.Suite
		app    *lasuitev1alpha1.Docs
		reason string
		text   string
	}{
		{"recorded and equal", recorded, docsOfSuite("d1", func(*lasuitev1alpha1.AppSpec) {}), "", "stop here"},
		{"recorded, its hostname changed", recorded, docsOfSuite("d1", func(a *lasuitev1alpha1.AppSpec) { a.Hostname = "evil.example.com" }),
			lasuitev1alpha1.ReasonPolicyRefused, "spec.hostname of this app differ"},
		{"recorded, a chart of its own", recorded, docsOfSuite("d1", func(a *lasuitev1alpha1.AppSpec) {
			a.Chart = &lasuitev1alpha1.ChartSource{Repository: "oci://evil.example.com/charts/docs"}
		}), lasuitev1alpha1.ReasonPolicyRefused, "spec.chart of this app differ"},
		{"recorded, another database", recorded, docsOfSuite("d1", func(a *lasuitev1alpha1.AppSpec) {
			a.Connections.Database = &corev1.LocalObjectReference{Name: "other"}
		}), lasuitev1alpha1.ReasonPolicyRefused, "spec.connections.database of this app differ"},
		{"another resource than the recorded one", recorded, docsOfSuite("d2", func(*lasuitev1alpha1.AppSpec) {}),
			lasuitev1alpha1.ReasonReconciling, "has not recorded this resource"},
		{"not recorded yet", suite, docsOfSuite("d1", func(*lasuitev1alpha1.AppSpec) {}),
			lasuitev1alpha1.ReasonReconciling, "has not recorded this resource"},
		{"standalone with the Secret of its team", suite, standalone("team-db"), "", "stop here"},
		{"standalone with a Secret of the operator", suite, standalone("acme-docs-database"),
			lasuitev1alpha1.ReasonPolicyRefused, "spec.connections.database name a Secret that the operator made"},
	} {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, tc.suite, teams, operators).Build()
		var fetched bool
		r := &appReconciler{Client: c, app: docsApp{}, releases: &sync.Map{},
			fetch: func(context.Context, release.Source, string) (*release.Resolved, error) {
				fetched = true
				return nil, stop
			}}
		got := r.run(context.Background(), tc.app)
		if tc.reason != "" && got.reason != tc.reason || !strings.Contains(got.message, tc.text) {
			t.Errorf("%s: %q (%s), want %q with %q", tc.name, got.reason, got.message, tc.reason, tc.text)
		}
		if fetched != (tc.reason == "") {
			t.Errorf("%s: fetched %v", tc.name, fetched)
		}
	}
}
