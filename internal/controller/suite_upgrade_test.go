/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/version"
)

// releases is a fake registry: version → the upgradeFrom list of the release; a version that
// is not there cannot be fetched. needs gives the operator a release asks for.
type fakeReleases struct {
	upgradeFrom map[string][]string
	needs       map[string]string
}

func (f fakeReleases) fetch(_ context.Context, _ release.Source, v string) (*release.Resolved, error) {
	from, ok := f.upgradeFrom[v]
	if !ok {
		return nil, fmt.Errorf("fetch release %s: not found", v)
	}
	if min := f.needs[v]; min != "" {
		have, okHave := version.Current()
		need, _ := version.Parse(min)
		if okHave && have.Compare(need) < 0 {
			return nil, fmt.Errorf("release %s: %w", v, &release.OperatorTooOldError{Min: need.String(), Have: have.String()})
		}
	}
	return &release.Resolved{Release: &release.SuiteRelease{Version: v, UpgradeFrom: from}}, nil
}

func TestGateVersion(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.10.0"
	reg := fakeReleases{
		upgradeFrom: map[string][]string{
			"2027.1.0-alpha.9":  {"2027.1.0-alpha.8"},
			"2027.1.0-alpha.10": {"2027.1.0-alpha.8", "2027.1.0-alpha.9"},
			"2027.1.0-alpha.11": {"2027.1.0-alpha.9", "2027.1.0-alpha.10"},
			"2027.1.0":          {"2027.1.0-alpha.11"},
			"2027.2.0":          {"2027.1.0"},
		},
		needs: map[string]string{"2027.2.0": "0.11.0"},
	}
	for _, tc := range []struct {
		name, running, want string
		wantOK              bool
		reason              string
		inUse               string
	}{
		{"a new Suite takes the release", "", "2027.1.0-alpha.10", true, lasuitev1alpha1.ReasonResolved, "2027.1.0-alpha.10"},
		{"the release it runs", "2027.1.0-alpha.10", "2027.1.0-alpha.10", true, lasuitev1alpha1.ReasonResolved, "2027.1.0-alpha.10"},
		{"an upgrade along the path", "2027.1.0-alpha.9", "2027.1.0-alpha.11", true, lasuitev1alpha1.ReasonResolved, "2027.1.0-alpha.11"},
		{"a downgrade", "2027.1.0-alpha.11", "2027.1.0-alpha.10", false, lasuitev1alpha1.ReasonDowngradeRefused, "2027.1.0-alpha.11"},
		{"a downgrade to a release that lists it", "2027.1.0", "2027.1.0-alpha.11", false, lasuitev1alpha1.ReasonDowngradeRefused, "2027.1.0"},
		{"no path", "2027.1.0-alpha.8", "2027.1.0-alpha.11", false, lasuitev1alpha1.ReasonUpgradePathMissing, "2027.1.0-alpha.8"},
		{"a release that needs a later operator", "2027.1.0", "2027.2.0", false, lasuitev1alpha1.ReasonOperatorTooOld, "2027.1.0"},
		{"an unknown release: the apps report it and keep running", "2027.1.0-alpha.9", "2027.1.0-alpha.99", false,
			lasuitev1alpha1.ReasonReleaseUnavailable, "2027.1.0-alpha.99"},
	} {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Version = tc.want
		s.Status.Version = tc.running
		r := &SuiteReconciler{Fetch: reg.fetch}
		r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})

		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
		if c == nil {
			t.Fatalf("%s: no ReleaseResolved", tc.name)
		}
		if ok := c.Status == metav1.ConditionTrue; ok != tc.wantOK || c.Reason != tc.reason {
			t.Errorf("%s: ReleaseResolved = %s %s (%s), want ok %v, reason %s", tc.name, c.Status, c.Reason, c.Message, tc.wantOK, tc.reason)
		}
		if got := versionInUse(s); got != tc.inUse {
			t.Errorf("%s: the apps get %s, want %s", tc.name, got, tc.inUse)
		}
		if !tc.wantOK && c.Message == "" {
			t.Errorf("%s: a refusal without a message", tc.name)
		}
	}
}

// TestGateMessages checks what a user reads: both versions, and what to do.
func TestGateMessages(t *testing.T) {
	reg := fakeReleases{upgradeFrom: map[string][]string{
		"2027.1.0-alpha.9": {"2027.1.0-alpha.8"}, "2027.1.0-alpha.11": {"2027.1.0-alpha.10"}}}
	for _, tc := range []struct{ running, want, reason, contains string }{
		{"2027.1.0-alpha.11", "2027.1.0-alpha.9", lasuitev1alpha1.ReasonDowngradeRefused,
			"set spec.version to 2027.1.0-alpha.11 or to a later release"},
		{"2027.1.0-alpha.9", "2027.1.0-alpha.11", lasuitev1alpha1.ReasonUpgradePathMissing,
			"does not list 2027.1.0-alpha.9, which the Suite runs, in its upgradeFrom ([2027.1.0-alpha.10])"},
	} {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Version, s.Status.Version = tc.want, tc.running
		(&SuiteReconciler{Fetch: reg.fetch}).gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})
		c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
		if c.Reason != tc.reason || !strings.Contains(c.Message, tc.contains) {
			t.Errorf("%s: %s %q does not contain %q", tc.reason, c.Reason, c.Message, tc.contains)
		}
	}
}

// TestGateNeedsAFetcher checks that the gate does nothing without a fetcher, and does not
// fetch for the release that is running.
func TestGateNeedsAFetcher(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Version, s.Status.Version = "2027.1.0-alpha.9", "2027.1.0-alpha.11"
	(&SuiteReconciler{}).gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})
	if len(s.Status.Conditions) != 0 || versionInUse(s) != "2027.1.0-alpha.9" {
		t.Errorf("a Suite reconciler without a fetcher gates: %v", s.Status.Conditions)
	}
	s.Spec.Version = "2027.1.0-alpha.11"
	fetched := false
	(&SuiteReconciler{Fetch: func(context.Context, release.Source, string) (*release.Resolved, error) {
		fetched = true
		return nil, errors.New("registry down")
	}}).gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})
	if fetched {
		t.Error("the release that the Suite runs is fetched again at every reconcile")
	}
}

// TestRecordVersion checks that status.version follows spec.version only once the apps
// are Available, and never while the gate keeps the Suite on the running release.
func TestRecordVersion(t *testing.T) {
	ready := func(ok bool) []metav1.Condition {
		st := metav1.ConditionFalse
		if ok {
			st = metav1.ConditionTrue
		}
		return []metav1.Condition{{Type: lasuitev1alpha1.ConditionAppsReady, Status: st}}
	}
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Version = "2027.1.0-alpha.11"
	s.Status.Version = "2027.1.0-alpha.9"
	s.Status.Conditions = ready(false)
	recordVersion(s)
	if s.Status.Version != "2027.1.0-alpha.9" {
		t.Errorf("status.version = %s before the apps are Available", s.Status.Version)
	}
	s.Status.Conditions = ready(true)
	recordVersion(s)
	if s.Status.Version != "2027.1.0-alpha.11" {
		t.Errorf("status.version = %s once the apps are Available", s.Status.Version)
	}

	s.Spec.Version, s.Status.Version = "2027.1.0-alpha.9", "2027.1.0-alpha.11"
	s.Status.Conditions = append(ready(true), metav1.Condition{Type: lasuitev1alpha1.ConditionReleaseResolved,
		Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonDowngradeRefused})
	recordVersion(s)
	if s.Status.Version != "2027.1.0-alpha.11" {
		t.Errorf("a refused downgrade is recorded as the running version: %s", s.Status.Version)
	}

	n := &lasuitev1alpha1.Suite{}
	n.Spec.Version = "2027.1.0-alpha.9"
	n.Status.Conditions = ready(true)
	recordVersion(n)
	if n.Status.Version != "2027.1.0-alpha.9" {
		t.Errorf("a new Suite does not record its first release: %s", n.Status.Version)
	}
}

// TestAppsGetTheRunningVersion checks that the apps of a Suite that the gate refuses stay on
// the release they run.
func TestAppsGetTheRunningVersion(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Version, s.Status.Version = "2027.1.0-alpha.9", "2027.1.0-alpha.11"
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionReleaseResolved,
		Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonDowngradeRefused}}
	app := (&SuiteReconciler{}).appSpec(s, &lasuitev1alpha1.SuitePlatform{}, "docs", &lasuitev1alpha1.SuiteApp{}, false)
	if app.Version != "2027.1.0-alpha.11" {
		t.Errorf("a refused Suite gives its apps %s", app.Version)
	}
	s.Status.Conditions = nil
	app = (&SuiteReconciler{}).appSpec(s, &lasuitev1alpha1.SuitePlatform{}, "docs", &lasuitev1alpha1.SuiteApp{}, false)
	if app.Version != "2027.1.0-alpha.9" {
		t.Errorf("an allowed Suite gives its apps %s", app.Version)
	}
}

// planFixture makes a Suite on release alpha.11 with the four apps, and the app resources
// at the given releases (empty: no resource), each with its Available state.
func planFixture(t *testing.T, apps map[string]struct {
	version   string
	available bool
}) (*SuiteReconciler, *lasuitev1alpha1.Suite) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "ns", UID: "suite-uid"}}
	s.Spec.Version = "2027.1.0-alpha.11"
	s.Spec.Apps = lasuitev1alpha1.SuiteApps{
		Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}, Drive: &lasuitev1alpha1.SuiteApp{Enabled: true},
		FileScanner: &lasuitev1alpha1.SuiteApp{Enabled: true},
		Messages:    &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}},
	}
	controller := true
	owner := []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite", Name: "acme",
		UID: "suite-uid", Controller: &controller}}
	var objs []client.Object
	for name, a := range apps {
		om := metav1.ObjectMeta{Name: name, Namespace: "ns", OwnerReferences: owner, Generation: 2}
		spec := lasuitev1alpha1.AppSpec{Version: a.version}
		status := lasuitev1alpha1.AppStatus{ObservedGeneration: 1}
		if a.available {
			status.ObservedGeneration = 2
			status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionAvailable, Status: metav1.ConditionTrue}}
		}
		switch name {
		case "docs":
			objs = append(objs, &lasuitev1alpha1.Docs{ObjectMeta: om, Spec: lasuitev1alpha1.DocsSpec{AppSpec: spec}, Status: status})
		case "drive":
			objs = append(objs, &lasuitev1alpha1.Drive{ObjectMeta: om, Spec: lasuitev1alpha1.DriveSpec{AppSpec: spec}, Status: status})
		case "messages":
			objs = append(objs, &lasuitev1alpha1.Messages{ObjectMeta: om,
				Spec: lasuitev1alpha1.MessagesSpec{AppSpec: spec}, Status: lasuitev1alpha1.MessagesStatus{AppStatus: status}})
		case "filescanner":
			objs = append(objs, &lasuitev1alpha1.FileScanner{ObjectMeta: om,
				Spec: lasuitev1alpha1.FileScannerSpec{AppSpec: spec}, Status: status})
		}
	}
	return &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()}, s
}

// TestPlanUpgrade checks the order of the apps: FileScanner, Drive, Docs, Messages, one at a
// time, the next only when the previous one is Available on the new release.
func TestPlanUpgrade(t *testing.T) {
	const old, now = "2027.1.0-alpha.9", "2027.1.0-alpha.11"
	type app = struct {
		version   string
		available bool
	}
	for _, tc := range []struct {
		name    string
		apps    map[string]app
		pending bool
		mover   string
		message string
	}{
		{"all on the release", map[string]app{"filescanner": {now, true}, "drive": {now, true}, "docs": {now, true}, "messages": {now, true}},
			false, "", ""},
		{"nothing made yet", nil, false, "", ""},
		{"the file scanner first", map[string]app{"filescanner": {old, true}, "drive": {old, true}, "docs": {old, true}, "messages": {old, true}},
			true, "filescanner", "upgrading to 2027.1.0-alpha.11: filescanner (1 of 4)"},
		{"Drive waits for the scanner to be Available", map[string]app{"filescanner": {now, false}, "drive": {old, true}, "docs": {old, true}, "messages": {old, true}},
			true, "", "upgrading to 2027.1.0-alpha.11: filescanner (1 of 4)"},
		{"Drive next", map[string]app{"filescanner": {now, true}, "drive": {old, true}, "docs": {old, true}, "messages": {old, true}},
			true, "drive", "upgrading to 2027.1.0-alpha.11: drive (2 of 4)"},
		{"Docs waits for Drive", map[string]app{"filescanner": {now, true}, "drive": {now, false}, "docs": {old, true}, "messages": {old, true}},
			true, "", "upgrading to 2027.1.0-alpha.11: drive (2 of 4)"},
		{"Messages last", map[string]app{"filescanner": {now, true}, "drive": {now, true}, "docs": {now, true}, "messages": {old, true}},
			true, "messages", "upgrading to 2027.1.0-alpha.11: messages (4 of 4)"},
		{"an app that does not exist yet does not wait", map[string]app{"filescanner": {now, true}, "drive": {old, true}},
			true, "drive", "upgrading to 2027.1.0-alpha.11: drive (2 of 4)"},
		{"an app already on the release is not moved again", map[string]app{"filescanner": {old, true}, "drive": {now, true}},
			true, "filescanner", "upgrading to 2027.1.0-alpha.11: filescanner (1 of 4)"},
	} {
		r, s := planFixture(t, tc.apps)
		got, err := r.planUpgrade(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if got.pending != tc.pending || got.mover != tc.mover || got.message != tc.message {
			t.Errorf("%s: plan = %+v, want pending %v, mover %q, message %q", tc.name, got, tc.pending, tc.mover, tc.message)
		}
	}

	// A Suite that the gate refuses has its apps on the release in use: nothing moves.
	r, s := planFixture(t, map[string]app{"filescanner": {old, true}, "drive": {old, true}})
	s.Status.Version = old
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionReleaseResolved,
		Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonDowngradeRefused}}
	if got, _ := r.planUpgrade(context.Background(), s); got.pending {
		t.Errorf("an upgrade is planned while the gate refuses: %+v", got)
	}
}
