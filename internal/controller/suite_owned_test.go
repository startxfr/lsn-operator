/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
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
	"sigs.k8s.io/controller-runtime/pkg/client"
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
		if v.Type() == reflect.TypeFor[*apiextensionsv1.JSON]() {
			// Free-form values compare as JSON: an empty one is no value.
			v.Set(reflect.ValueOf(&apiextensionsv1.JSON{Raw: []byte(`{"x":1}`)}))
			return
		}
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
		Status: lasuitev1alpha1.SuiteStatus{Version: a9, ReleaseDigests: map[string]string{a9: fakeDigest(a9)},
			Conditions: []metav1.Condition{{Type: lasuitev1alpha1.ConditionAppsReady, Status: metav1.ConditionTrue,
				Reason: lasuitev1alpha1.ReasonReconciled}}}}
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

// TestAV010DriveIsRecordedAtTheUpgrade checks finding 1 of the independent review: the operator v0.10 wrote the Drive picker
// values of Messages in spec.suiteValues of Drive. Such a Drive is recorded by the Suite (record-on-equal), and anything more is
// still a difference.
func TestAV010DriveIsRecordedAtTheUpgrade(t *testing.T) {
	s, sp := kindsSuite()
	s.Spec.Apps.Drive.Values = &apiextensionsv1.JSON{Raw: []byte(`{"backend":{"replicas":2}}`)}
	app, _ := suiteAppFor(release.AppDrive, release.AppDrive)
	want := suiteAppObject(s, sp, app, s.Spec.Apps.Drive, false, a9)
	have := want.DeepCopyObject().(appObject)
	have.GetAppSpec().SuiteValues = v010DriveSDKValues(s, want.GetAppSpec().SuiteValues)
	if d := suiteOwnedDiff(s, app, want, have); !slices.Equal(d, []string{"spec.suiteValues"}) {
		t.Fatalf("the v0.10 Drive is not a difference of spec.suiteValues: %v", d)
	}
	if d := recordableDiff(s, app, want, have); len(d) != 0 {
		t.Errorf("the v0.10 Drive is not recorded: %v", d)
	}
	have.GetAppSpec().SuiteValues = &apiextensionsv1.JSON{Raw: []byte(
		`{"backend":{"replicas":2,"envVars":{"SDK_ENABLED":"true","SDK_CORS_ALLOWED_ORIGINS":"https://evil.example.com"}}}`)}
	if d := recordableDiff(s, app, want, have); !slices.Equal(d, []string{"spec.suiteValues"}) {
		t.Errorf("another origin is recorded: %v", d)
	}
	docs, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	wantDocs := suiteAppObject(s, sp, docs, s.Spec.Apps.Docs, false, a9)
	haveDocs := wantDocs.DeepCopyObject().(appObject)
	haveDocs.GetAppSpec().SuiteValues = v010DriveSDKValues(s, nil)
	if d := recordableDiff(s, docs, wantDocs, haveDocs); !slices.Equal(d, []string{"spec.suiteValues"}) {
		t.Errorf("the equivalence of Drive is taken for Docs: %v", d)
	}
}

// TestFreeFormValuesAreComparedAsJSON checks that the same values written another way are not a difference.
func TestFreeFormValuesAreComparedAsJSON(t *testing.T) {
	j := func(s string) *apiextensionsv1.JSON { return &apiextensionsv1.JSON{Raw: []byte(s)} }
	for _, tc := range []struct {
		a, b *apiextensionsv1.JSON
		want bool
	}{
		{j(`{"a":1,"b":{"c":true}}`), j(`{ "b": {"c": true}, "a": 1 }`), true},
		{nil, j(``), true},
		{nil, j(`null`), true},
		{j(`{"a":1}`), j(`{"a":2}`), false},
		{nil, j(`{}`), false},
		{j(`{`), j(`{`), true},
		{j(`{`), j(`{}`), false},
	} {
		if got := jsonEqual(tc.a, tc.b); got != tc.want {
			t.Errorf("%v %v: %v", tc.a, tc.b, got)
		}
	}
}

// TestTheScanningOfASuiteAppComesFromTheSuite checks finding 2 of the independent review: a Docs of a Suite whose
// spec.connections.apps was removed renders with the apps Secret that the Suite wrote, and one that a team named is a refusal;
// and a difference while the Suite has not written its new spec is a wait, not a refusal.
func TestTheScanningOfASuiteAppComesFromTheSuite(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	s, sp := kindsSuite()
	s.Status.CreatedApps = map[string]types.UID{"docs": "d1"}
	app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
	isController := true
	apps := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-docs-apps", Namespace: "ns",
		Labels: map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: s.Name,
			UID: s.UID, Controller: &isController}}}}
	// The labels of the operator, without the controller reference of the Suite: anyone who writes the Secret can set them.
	forged := apps.DeepCopy()
	forged.OwnerReferences = nil
	forged.Labels[infra.LabelSuite] = s.Name
	resource := func(change func(*lasuitev1alpha1.AppSpec)) *lasuitev1alpha1.Docs {
		d := suiteAppObject(s, sp, app, s.Spec.Apps.Docs, true, a9).(*lasuitev1alpha1.Docs)
		d.UID = "d1"
		change(&d.Spec.AppSpec)
		return d
	}
	run := func(suite *lasuitev1alpha1.Suite, d *lasuitev1alpha1.Docs, objs ...client.Object) *step {
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objs, sp)...).Build()
		r := &appReconciler{Client: c, app: docsApp{}}
		return r.suiteManagedStep(context.Background(), d, suite, func(string, bool, string, string) {})
	}

	removed := resource(func(a *lasuitev1alpha1.AppSpec) { a.Connections.Apps = nil })
	if st := run(s, removed, apps); st != nil {
		t.Fatalf("removed: %+v", st)
	}
	if removed.Spec.Connections.Apps == nil || removed.Spec.Connections.Apps.Name != "acme-docs-apps" {
		t.Errorf("a removed apps connection is rendered as removed: %+v", removed.Spec.Connections.Apps)
	}
	if st := run(s, resource(func(a *lasuitev1alpha1.AppSpec) { a.Connections.Apps = nil }), apps.DeepCopy()); st != nil {
		t.Errorf("an apps Secret of the operator: %+v", st)
	}
	labelled := resource(func(a *lasuitev1alpha1.AppSpec) { a.Connections.Apps = nil })
	if st := run(s, labelled, forged); st != nil || labelled.Spec.Connections.Apps != nil {
		t.Errorf("an apps Secret with the labels of the operator only: %+v, apps %+v", st, labelled.Spec.Connections.Apps)
	}
	before := resource(func(*lasuitev1alpha1.AppSpec) {})
	if st := run(s, before); st != nil || before.Spec.Connections.Apps != nil {
		t.Errorf("no apps Secret yet: %+v, apps %+v", st, before.Spec.Connections.Apps)
	}
	other := resource(func(a *lasuitev1alpha1.AppSpec) { a.Connections.Apps = &corev1.LocalObjectReference{Name: "mine"} })
	if st := run(s, other, apps); st == nil || st.reason != lasuitev1alpha1.ReasonPolicyRefused {
		t.Errorf("an apps Secret of the team: %+v", st)
	}
	changed := s.DeepCopy()
	changed.Generation, changed.Status.ObservedGeneration = 3, 2
	moved := resource(func(a *lasuitev1alpha1.AppSpec) { a.Hostname = "old.example.com" })
	if st := run(changed, moved, apps); st == nil || st.state != stateProgressing {
		t.Errorf("a Suite that has not written its new spec: %+v", st)
	}
	// A pass that stopped before the apps (an infrastructure not ready) sets observedGeneration, not AppsReady.
	stopped := s.DeepCopy()
	stopped.Generation, stopped.Status.ObservedGeneration = 3, 3
	stopped.Status.Conditions[0].ObservedGeneration = 2
	if st := run(stopped, moved, apps); st == nil || st.state != stateProgressing {
		t.Errorf("a Suite whose last pass did not reach its apps: %+v", st)
	}
	stopped.Status.Conditions[0].ObservedGeneration = 3
	if st := run(stopped, moved, apps); st == nil || st.reason != lasuitev1alpha1.ReasonPolicyRefused {
		t.Errorf("a Suite that wrote its apps for this spec: %+v", st)
	}
}

// TestTheAppsOfARefusedSuiteWait checks finding 1 of the independent review of the hostname guard (v0.11.3): the Drive of a
// Suite renders the SDK origin from the hostname of Messages, read from the Suite and not from its own fields, so while the
// Suite names a hostname that is no DNS name, or a host that its platform does not allow, its apps apply nothing either.
func TestTheAppsOfARefusedSuiteWait(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	app, _ := suiteAppFor(release.AppDrive, release.AppDrive)
	run := func(change func(*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform)) *step {
		s, sp := kindsSuite()
		s.Status.CreatedApps = map[string]types.UID{"drive": "d1"}
		change(s, sp)
		d := suiteAppObject(s, sp, app, s.Spec.Apps.Drive, false, a9).(*lasuitev1alpha1.Drive)
		d.UID = "d1"
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build()
		r := &appReconciler{Client: c, app: driveApp{}}
		return r.suiteManagedStep(context.Background(), d, s, func(string, bool, string, string) {})
	}
	if st := run(func(*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform) {}); st != nil {
		t.Fatalf("a Suite that its checks accept: %+v", st)
	}
	st := run(func(s *lasuitev1alpha1.Suite, _ *lasuitev1alpha1.SuitePlatform) {
		s.Spec.Apps.Messages.Hostname = "evil.example/#.example.com"
	})
	if st == nil || st.reason != lasuitev1alpha1.ReasonDomainNotAllowed || !strings.Contains(st.message, "the Suite acme is refused") {
		t.Errorf("the hostname of Messages is no DNS name: %+v", st)
	}
	st = run(func(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) {
		sp.Spec.AllowedDomains = []string{"example.com", "*.example.com"}
		s.Spec.Apps.Messages.Hostname = "messages.evil.test"
	})
	if st == nil || st.reason != lasuitev1alpha1.ReasonDomainNotAllowed {
		t.Errorf("the hostname of Messages is not allowed by the platform: %+v", st)
	}
	st = run(func(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) {
		sp.Spec.AllowedDomains = []string{"example.com", "*.example.com"}
		s.Spec.Apps.Messages.MailDomains = []string{"evil.test"}
	})
	if st == nil || st.reason != lasuitev1alpha1.ReasonDomainNotAllowed {
		t.Errorf("a mail domain that the platform does not allow: %+v", st)
	}
	if st := run(func(s *lasuitev1alpha1.Suite, _ *lasuitev1alpha1.SuitePlatform) {
		s.Spec.Apps.Messages.MailDomains = []string{"Example.COM"}
	}); st != nil {
		t.Errorf("a mail domain is no hostname, and is not held to the hostname check: %+v", st)
	}
	if st := run(func(s *lasuitev1alpha1.Suite, _ *lasuitev1alpha1.SuitePlatform) {
		s.Spec.Apps.Docs.Enabled, s.Spec.Apps.Docs.Hostname = false, "Not A Host"
	}); st != nil {
		t.Errorf("the hostname of a disabled app is not used, and not checked: %+v", st)
	}
}

// TestTheSDKOriginComesFromACheckedSuite checks B1 of the second independent review (v0.11.3): Drive reads its Suite again for
// the SDK origin, after suiteManagedStep checked another copy, so the copy that gives the origin is checked too.
func TestTheSDKOriginComesFromACheckedSuite(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s, sp := kindsSuite()
	sp.Spec.AllowedDomains = []string{"example.com", "*.example.com"}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), app: driveApp{}}
	sdk, st := r.checkedDriveSDKDefaults(context.Background(), s)
	if st != nil || !strings.Contains(fmt.Sprint(sdk), "https://messages.example.com") {
		t.Fatalf("a Suite that its checks accept: %v %+v", sdk, st)
	}
	for _, host := range []string{"evil.example/#.example.com", "messages.evil.test"} {
		changed := s.DeepCopy()
		changed.Spec.Apps.Messages.Hostname = host
		sdk, st := r.checkedDriveSDKDefaults(context.Background(), changed)
		if sdk != nil || st == nil || st.reason != lasuitev1alpha1.ReasonDomainNotAllowed {
			t.Errorf("%s: %v %+v", host, sdk, st)
		}
	}
	other := s.DeepCopy()
	other.Spec.PlatformRef.Name = "gone"
	if sdk, st := r.checkedDriveSDKDefaults(context.Background(), other); sdk != nil || st == nil ||
		st.reason != lasuitev1alpha1.ReasonSuiteUnreadable {
		t.Errorf("a platform that cannot be read: %v %+v", sdk, st)
	}
}
