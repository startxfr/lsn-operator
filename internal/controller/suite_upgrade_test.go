/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"oras.land/oras-go/v2/errdef"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/version"
)

// fakeReleases is a fake registry: version → the upgradeFrom list of the release; a version
// that is not there cannot be fetched. needs gives the operator a release asks for.
type fakeReleases struct {
	upgradeFrom map[string][]string
	needs       map[string]string
}

// fakeDigest is the digest that the fake registry gives to a release: the same at every fetch.
func fakeDigest(rel string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(rel)))
}

// fetch reads a version or a version@digest. A digest that is not the one of the release is not found.
func (f fakeReleases) fetch(_ context.Context, _ release.Source, reference string) (*release.Resolved, error) {
	v := release.VersionOf(reference)
	from, ok := f.upgradeFrom[v]
	if d := release.DigestOf(reference); d != "" {
		for other := range f.upgradeFrom {
			if other != v && d == fakeDigest(other) {
				// The registry holds that manifest and it is the release of another version.
				return nil, &release.MismatchError{Detail: fmt.Sprintf("release %s: manifest declares version %s", reference, other)}
			}
		}
		if ok && d != fakeDigest(v) {
			return nil, fmt.Errorf("fetch release %s: %w", reference, errdef.ErrNotFound)
		}
	}
	if !ok {
		return nil, fmt.Errorf("fetch release %s: %w", reference, errdef.ErrNotFound)
	}
	if min := f.needs[v]; min != "" {
		have, okHave := version.Current()
		need, _ := version.Parse(min)
		if okHave && have.Compare(need) < 0 {
			return nil, fmt.Errorf("release %s: %w", v, &release.OperatorTooOldError{Min: need.String(), Have: have.String()})
		}
	}
	return &release.Resolved{Release: &release.SuiteRelease{Version: v, UpgradeFrom: from}, Digest: fakeDigest(v)}, nil
}

// appVersions lists the releases of the app resources of a fixture.
func appVersions(apps map[string]appState) []string {
	out := make([]string, 0, len(apps))
	for _, a := range apps {
		out = append(out, a.version)
	}
	return out
}

// appState is an app resource of a fixture: its release, and whether it is Available.
type appState struct {
	version   string
	available bool
}

// suiteFixture makes a Suite on spec.version with the four apps enabled (the disabled ones
// are named), recorded as running running, and the app resources in the given states, owned
// by the Suite. The reconciler reads them through a fake client.
func suiteFixture(t *testing.T, specVersion, running string, apps map[string]appState, disabled ...string) (*SuiteReconciler, *lasuitev1alpha1.Suite) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "acme", Namespace: "ns", UID: "suite-uid"}}
	s.Spec.Version, s.Status.Version = specVersion, running
	// What a Suite that has reconciled before has recorded: the digest of each release it uses.
	s.Status.ReleaseDigests = map[string]string{}
	for _, v := range append([]string{running}, appVersions(apps)...) {
		if v != "" {
			s.Status.ReleaseDigests[v] = fakeDigest(v)
		}
	}
	// And what it wrote on each app resource: the apps run what the Suite gave them.
	for name, a := range apps {
		if a.version != "" {
			setAppRelease(s, name, a.version)
		}
	}
	s.Spec.Apps = lasuitev1alpha1.SuiteApps{
		Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}, Drive: &lasuitev1alpha1.SuiteApp{Enabled: true},
		FileScanner: &lasuitev1alpha1.SuiteApp{Enabled: true},
		Messages:    &lasuitev1alpha1.SuiteMessagesApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}},
	}
	for _, name := range disabled {
		switch name {
		case "docs":
			s.Spec.Apps.Docs = nil
		case "drive":
			s.Spec.Apps.Drive = nil
		case "messages":
			s.Spec.Apps.Messages = nil
		case "filescanner":
			s.Spec.Apps.FileScanner = nil
		}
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

func allAt(v string) map[string]appState {
	return map[string]appState{"filescanner": {v, true}, "drive": {v, true}, "docs": {v, true}, "messages": {v, true}}
}

const (
	a9, a10, a11 = "2027.1.0-alpha.9", "2027.1.0-alpha.10", "2027.1.0-alpha.11"
)

var testRegistry = fakeReleases{
	upgradeFrom: map[string][]string{
		a9:         {"2027.1.0-alpha.8"},
		a10:        {"2027.1.0-alpha.8", a9},
		a11:        {a9, a10},
		"2027.1.0": {a11},
		"2027.2.0": {"2027.1.0"},
		"2027.1.1": {a10, a11}, // lists X and Y, for a target that skips
	},
	needs: map[string]string{"2027.2.0": "0.11.0"},
}

func releaseResolved(t *testing.T, s *lasuitev1alpha1.Suite) *metav1.Condition {
	t.Helper()
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
	if c == nil {
		t.Fatal("no ReleaseResolved")
	}
	return c
}

func TestGateVersion(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.10.0"
	for _, tc := range []struct {
		name          string
		want, running string
		apps          map[string]appState
		wantOK        bool
		reason        string
		frozen        bool
		contains      string
	}{
		{"a new Suite takes the release", a10, "", nil, true, lasuitev1alpha1.ReasonResolved, false, ""},
		{"the release it runs", a10, a10, allAt(a10), true, lasuitev1alpha1.ReasonResolved, false, ""},
		{"an upgrade along the path", a11, a9, allAt(a9), true, lasuitev1alpha1.ReasonUpgradeWithoutBackup, false, "without a backup of the databases"},
		{"a downgrade", a10, a11, allAt(a11), false, lasuitev1alpha1.ReasonDowngradeRefused, true,
			"set spec.version to " + a11 + " or to a later release"},
		{"a downgrade to a release that lists it", "2027.1.0-alpha.9", "2027.1.0", allAt("2027.1.0"), false,
			lasuitev1alpha1.ReasonDowngradeRefused, true, ""},
		{"no path", a11, "2027.1.0-alpha.8", allAt("2027.1.0-alpha.8"), false,
			lasuitev1alpha1.ReasonUpgradePathMissing, true, "does not list 2027.1.0-alpha.8, the release of the Suite and Docs"},
		{"a release that needs a later operator", "2027.2.0", "2027.1.0", allAt("2027.1.0"), false,
			lasuitev1alpha1.ReasonOperatorTooOld, true, ""},
		{"an unreadable release holds the apps", "2027.1.0-alpha.99", a9, allAt(a9), false,
			lasuitev1alpha1.ReasonReleaseUnavailable, true, ""},
		{"an unreadable release of a new Suite does not hold anything", "2027.1.0-alpha.99", "", nil, false,
			lasuitev1alpha1.ReasonReleaseUnavailable, false, ""},
		{"a stored version that does not compare holds the apps", a11, "2027.01.0", allAt("2027.01.0"), false,
			lasuitev1alpha1.ReasonInvalidSpec, true, ""},

		// An upgrade from a9 to a10 under way: FileScanner and Drive moved, Docs and Messages not.
		{"the upgrade under way goes on", a10, a9,
			map[string]appState{"filescanner": {a10, true}, "drive": {a10, false}, "docs": {a9, true}, "messages": {a9, true}},
			true, lasuitev1alpha1.ReasonUpgradeWithoutBackup, false, ""},
		{"back to the old release in the middle", a9, a9,
			map[string]appState{"filescanner": {a10, true}, "drive": {a10, false}, "docs": {a9, true}, "messages": {a9, true}},
			false, lasuitev1alpha1.ReasonDowngradeRefused, true, "the release of Drive and FileScanner"},
		{"a new target that lists both releases in use", a11, a9,
			map[string]appState{"filescanner": {a10, true}, "drive": {a10, true}, "docs": {a9, true}, "messages": {a9, true}},
			true, lasuitev1alpha1.ReasonUpgradeWithoutBackup, false, ""},
		{"a new target that lists only one of them", "2027.1.1", a9,
			map[string]appState{"filescanner": {a10, true}, "drive": {a10, true}, "docs": {a9, true}, "messages": {a9, true}},
			false, lasuitev1alpha1.ReasonUpgradePathMissing, true, "does not list " + a9},
		{"a new target older than one in use", a10, a9,
			map[string]appState{"filescanner": {a11, true}, "drive": {a9, true}, "docs": {a9, true}, "messages": {a9, true}},
			false, lasuitev1alpha1.ReasonDowngradeRefused, true, "FileScanner"},
	} {
		r, s := suiteFixture(t, tc.want, tc.running, tc.apps)
		r.Fetch = testRegistry.fetch
		if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
			t.Fatal(err)
		}
		c := releaseResolved(t, s)
		if ok := c.Status == metav1.ConditionTrue; ok != tc.wantOK || c.Reason != tc.reason {
			t.Errorf("%s: ReleaseResolved = %s %s (%s), want ok %v, reason %s", tc.name, c.Status, c.Reason, c.Message, tc.wantOK, tc.reason)
		}
		if got := frozen(s); got != tc.frozen {
			t.Errorf("%s: frozen = %v, want %v", tc.name, got, tc.frozen)
		}
		if !strings.Contains(c.Message, tc.contains) || (!tc.wantOK && c.Message == "") {
			t.Errorf("%s: message %q does not contain %q", tc.name, c.Message, tc.contains)
		}
	}
}

// TestFrozenKeepsEveryApp checks that while the gate holds a Suite, each app resource keeps
// the release it has, and an app that does not exist gets the one the Suite runs.
func TestFrozenKeepsEveryApp(t *testing.T) {
	_, s := suiteFixture(t, a9, a10, nil)
	if appVersion(s, "filescanner", nil) != a9 || versionInUse(s) != a9 {
		t.Error("a Suite without a gate decision moves")
	}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionReleaseResolved,
		Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonReleaseUnavailable}}
	r, _ := suiteFixture(t, a9, a10, map[string]appState{"filescanner": {a11, true}})
	fs := &lasuitev1alpha1.FileScanner{}
	if err := r.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: "filescanner"}, fs); err != nil {
		t.Fatal(err)
	}
	// A Suite that has no record of what it wrote (made by an earlier operator) trusts the
	// release the app has when an earlier operator could have written it (spec.version here):
	// the app may run it, and moving it would be a downgrade over its database. Another
	// release is a user's: it goes back to the release the Suite runs.
	s.Spec.Version = a11
	if got := appVersion(s, "filescanner", fs); got != a11 {
		t.Errorf("a frozen Suite with no record moves an app that runs %s, spec.version, to %s", a11, got)
	}
	s.Spec.Version = a9
	if got := appVersion(s, "filescanner", fs); got != a10 {
		t.Errorf("a frozen Suite with no record trusts %s, a release that no earlier operator wrote: got %s", a11, got)
	}
	// With a record, a release that is none of the Suite's is put back to the one it wrote.
	s.Status.Apps = []lasuitev1alpha1.SuiteAppStatus{{Name: "filescanner", Release: a10}}
	if got := appVersion(s, "filescanner", fs); got != a10 {
		t.Errorf("a frozen Suite leaves a release that a user wrote (%s): got %s, want %s", a11, got, a10)
	}
	s.Status.Upgrade = &lasuitev1alpha1.SuiteUpgradeStatus{To: a11}
	if got := appVersion(s, "filescanner", fs); got != a11 {
		t.Errorf("a frozen Suite gives an app that runs %s, the release of its upgrade, the release %s: it moves back", a11, got)
	}
	s.Status.Upgrade = nil
	s.Status.Apps = []lasuitev1alpha1.SuiteAppStatus{{Name: "filescanner", Release: a11}}
	if got := appVersion(s, "filescanner", fs); got != a11 {
		t.Errorf("a frozen Suite moves an app away from the release it wrote last: %s", got)
	}
	if got := appVersion(s, "filescanner", nil); got != a11 {
		t.Errorf("a frozen Suite gives a missing app %s, want the one it wrote last, %s", got, a11)
	}
	if got := appVersion(s, "docs", nil); got != a10 {
		t.Errorf("a frozen Suite gives a new app %s, want the one it runs, %s", got, a10)
	}
	if versionInUse(s) != a10 {
		t.Errorf("versionInUse = %s while frozen", versionInUse(s))
	}
	s.Status.Version = ""
	if frozen(s) || appVersion(s, "docs", nil) != a9 {
		t.Error("a Suite that has run no release is frozen")
	}
}

// TestGateNeedsAFetcher checks that the gate does nothing without a fetcher, and that a registry that is
// down does not hold a Suite whose release is recorded and that every app runs.
func TestGateNeedsAFetcher(t *testing.T) {
	r, s := suiteFixture(t, a9, a11, allAt(a11))
	if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil || len(s.Status.Conditions) != 0 || frozen(s) {
		t.Errorf("a Suite reconciler without a fetcher gates: %v", s.Status.Conditions)
	}
	r, s = suiteFixture(t, a11, a11, allAt(a11))
	r.Fetch = func(context.Context, release.Source, string) (*release.Resolved, error) {
		return nil, fmt.Errorf("registry down")
	}
	if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
		t.Fatal(err)
	}
	if frozen(s) || s.Status.ReleaseDigests[a11] != fakeDigest(a11) {
		t.Errorf("a registry that is down holds a Suite whose release is recorded (frozen %v, digests %v)", frozen(s), s.Status.ReleaseDigests)
	}
}

// TestRecordVersion checks when status.version follows spec.version.
func TestRecordVersion(t *testing.T) {
	appsReady := func(generation int64, ok bool) []metav1.Condition {
		st := metav1.ConditionFalse
		if ok {
			st = metav1.ConditionTrue
		}
		return []metav1.Condition{{Type: lasuitev1alpha1.ConditionAppsReady, Status: st, ObservedGeneration: generation}}
	}
	resolved := metav1.Condition{Type: lasuitev1alpha1.ConditionReleaseResolved, Status: metav1.ConditionTrue}
	refused := metav1.Condition{Type: lasuitev1alpha1.ConditionReleaseResolved, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonDowngradeRefused}
	for _, tc := range []struct {
		name       string
		running    string
		conditions []metav1.Condition
		out        appsOutcome
		generation int64
		want       string
	}{
		{"an upgrade, every app on it and Available", a9, append(appsReady(3, true), resolved), appsOutcome{true, true}, 3, a11},
		{"an upgrade, an app not Available", a9, append(appsReady(3, true), resolved), appsOutcome{true, false}, 3, a9},
		{"an upgrade, an app not applied yet", a9, append(appsReady(3, true), resolved), appsOutcome{false, true}, 3, a9},
		{"an upgrade, AppsReady of an older generation", a9, append(appsReady(2, true), resolved), appsOutcome{true, true}, 3, a9},
		{"an upgrade, AppsReady false", a9, append(appsReady(3, false), resolved), appsOutcome{true, true}, 3, a9},
		{"a refused release is not recorded", a9, append(appsReady(3, true), refused), appsOutcome{true, true}, 3, a9},
		{"a first install is recorded once every app is applied, Available or not", "", append(appsReady(3, false), resolved),
			appsOutcome{true, false}, 3, a11},
		{"a first install waits for every app to be applied", "", append(appsReady(3, false), resolved), appsOutcome{false, false}, 3, ""},
		{"a first install on a release that does not resolve", "", []metav1.Condition{{Type: lasuitev1alpha1.ConditionReleaseResolved,
			Status: metav1.ConditionFalse, Reason: lasuitev1alpha1.ReasonReleaseUnavailable}}, appsOutcome{true, true}, 3, ""},
		{"nothing to do on the release it runs", a11, append(appsReady(3, true), resolved), appsOutcome{true, true}, 3, a11},
	} {
		s := &lasuitev1alpha1.Suite{}
		s.Spec.Version, s.Status.Version, s.Generation = a11, tc.running, tc.generation
		s.Status.Conditions = tc.conditions
		recordVersion(s, tc.out)
		if s.Status.Version != tc.want {
			t.Errorf("%s: status.version = %q, want %q", tc.name, s.Status.Version, tc.want)
		}
	}
}

// fakeRecorder counts the events of a test.
type fakeRecorder struct{ events []string }

func (f *fakeRecorder) Eventf(_ runtime.Object, _ runtime.Object, _, reason, _, note string, args ...any) {
	f.events = append(f.events, reason+": "+fmt.Sprintf(note, args...))
}

// TestAnnounceGate checks that a refusal is said once, again when its message changes, and
// not for a decision that is not a refusal.
func TestAnnounceGate(t *testing.T) {
	rec := &fakeRecorder{}
	r := &SuiteReconciler{Recorder: rec}
	s := &lasuitev1alpha1.Suite{}
	set := func(ok bool, reason, message string) {
		before := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved).DeepCopy()
		r.setRelease(s, ok, reason, message)
		r.announceGate(s, before)
	}
	set(true, lasuitev1alpha1.ReasonResolved, "suite release X")
	set(false, lasuitev1alpha1.ReasonDowngradeRefused, "older than Y")
	set(false, lasuitev1alpha1.ReasonDowngradeRefused, "older than Y")
	set(false, lasuitev1alpha1.ReasonDowngradeRefused, "older than Y")
	if len(rec.events) != 1 {
		t.Fatalf("events = %v, want one for the same refusal at every reconcile", rec.events)
	}
	set(false, lasuitev1alpha1.ReasonDowngradeRefused, "older than Z")
	set(false, lasuitev1alpha1.ReasonReleaseUnavailable, "registry down")
	set(true, lasuitev1alpha1.ReasonResolved, "suite release X")
	set(false, lasuitev1alpha1.ReasonDowngradeRefused, "older than Z")
	if len(rec.events) != 3 {
		t.Errorf("events = %v, want a new message and a new refusal said, an unreadable release not", rec.events)
	}
}

// TestPlanUpgrade checks the order of the apps: FileScanner, Drive, Docs, Messages, one at a
// time, the next only when the previous one is Available on the new release.
func TestPlanUpgrade(t *testing.T) {
	const old, now = a9, a11
	for _, tc := range []struct {
		name     string
		apps     map[string]appState
		disabled []string
		pending  bool
		mover    string
		message  string
	}{
		{"all on the release", allAt(now), nil, false, "", ""},
		{"nothing made yet", nil, nil, false, "", ""},
		{"the file scanner first", allAt(old), nil, true, "filescanner", "upgrading to " + now + ": FileScanner (1 of 4)"},
		{"Drive waits for the scanner to be Available", map[string]appState{"filescanner": {now, false}, "drive": {old, true}, "docs": {old, true}, "messages": {old, true}},
			nil, true, "", "upgrading to " + now + ": FileScanner (1 of 4)"},
		{"Drive next", map[string]appState{"filescanner": {now, true}, "drive": {old, true}, "docs": {old, true}, "messages": {old, true}},
			nil, true, "drive", "upgrading to " + now + ": Drive (2 of 4)"},
		{"Docs waits for Drive", map[string]appState{"filescanner": {now, true}, "drive": {now, false}, "docs": {old, true}, "messages": {old, true}},
			nil, true, "", "upgrading to " + now + ": Drive (2 of 4)"},
		{"Messages last", map[string]appState{"filescanner": {now, true}, "drive": {now, true}, "docs": {now, true}, "messages": {old, true}},
			nil, true, "messages", "upgrading to " + now + ": Messages (4 of 4)"},
		{"an app that does not exist yet does not wait", map[string]appState{"filescanner": {now, true}, "drive": {old, true}},
			nil, true, "drive", "upgrading to " + now + ": Drive (2 of 4)"},
		{"an app already on the release is not moved again", map[string]appState{"filescanner": {old, true}, "drive": {now, true}},
			nil, true, "filescanner", "upgrading to " + now + ": FileScanner (1 of 4)"},
		{"an app disabled in the middle is left out", map[string]appState{"filescanner": {now, true}, "drive": {now, true}, "docs": {old, true}},
			[]string{"messages"}, true, "docs", "upgrading to " + now + ": Docs (3 of 3)"},
		{"the disabled app that was next does not hold the others", map[string]appState{"filescanner": {now, true}, "drive": {old, true}, "docs": {old, true}},
			[]string{"drive"}, true, "docs", "upgrading to " + now + ": Docs (2 of 3)"},
		// A new target while the upgrade to another one is under way: the apps that moved to a10
		// and are Available move on to a11 in order, and the ones still on a9 follow.
		{"a new allowed target in the middle", map[string]appState{"filescanner": {a10, true}, "drive": {a10, true}, "docs": {a9, true}, "messages": {a9, true}},
			nil, true, "filescanner", "upgrading to " + now + ": FileScanner (1 of 4)"},
	} {
		r, s := suiteFixture(t, now, old, tc.apps, tc.disabled...)
		got, err := r.planUpgrade(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if got.pending != tc.pending || got.mover != tc.mover || got.message != tc.message {
			t.Errorf("%s: plan = %+v, want pending %v, mover %q, message %q", tc.name, got, tc.pending, tc.mover, tc.message)
		}
	}

	// While the gate holds the Suite, whatever the reason, nothing moves: no plan.
	for _, reason := range []string{lasuitev1alpha1.ReasonDowngradeRefused, lasuitev1alpha1.ReasonReleaseUnavailable,
		lasuitev1alpha1.ReasonInvalidSpec} {
		r, s := suiteFixture(t, a9, a11, map[string]appState{"filescanner": {a11, true}, "drive": {a9, true}})
		s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionReleaseResolved,
			Status: metav1.ConditionFalse, Reason: reason}}
		if got, _ := r.planUpgrade(context.Background(), s); got.pending || got.mover != "" {
			t.Errorf("%s: an upgrade is planned while the gate holds the Suite: %+v", reason, got)
		}
	}
}

// TestUpgradeRecord checks the record of an upgrade that the gate let start (lsn-security C4):
// the gate writes it, keeps it while an app runs the release, and clears it when the upgrade
// is done or never began.
func TestUpgradeRecord(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.10.0"
	gate := func(spec, running string, apps map[string]appState, record *lasuitev1alpha1.SuiteUpgradeStatus) *lasuitev1alpha1.Suite {
		t.Helper()
		r, s := suiteFixture(t, spec, running, apps)
		r.Fetch = testRegistry.fetch
		s.Status.Upgrade = record
		if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if u := gate(a10, a9, allAt(a9), nil).Status.Upgrade; u == nil || u.To != a10 {
		t.Errorf("an upgrade that starts is not recorded: %+v", u)
	}
	half := map[string]appState{"filescanner": {a10, true}, "drive": {a10, true}, "docs": {a9, true}, "messages": {a9, true}}
	if u := gate(a10, a9, half, &lasuitev1alpha1.SuiteUpgradeStatus{To: a10, Backup: "b"}).Status.Upgrade; u == nil || u.Backup != "b" {
		t.Errorf("an upgrade under way lost its record: %+v", u)
	}
	if u := gate(a10, a10, allAt(a10), &lasuitev1alpha1.SuiteUpgradeStatus{To: a10, Backup: "b"}).Status.Upgrade; u != nil {
		t.Errorf("a finished upgrade keeps its record: %+v", u)
	}
	if u := gate(a9, a9, allAt(a9), &lasuitev1alpha1.SuiteUpgradeStatus{To: a10, Backup: "b"}).Status.Upgrade; u != nil {
		t.Errorf("an upgrade that never began keeps its record when another release is asked for: %+v", u)
	}
}

// TestGatePinsReleases checks that the Suite resolves a release named by a tag once, records its
// digest, and afterwards fetches only that digest (ADR-0027).
func TestGatePinsReleases(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	var asked []string
	fetch := func(ctx context.Context, src release.Source, reference string) (*release.Resolved, error) {
		asked = append(asked, reference)
		return testRegistry.fetch(ctx, src, reference)
	}
	gate := func(r *SuiteReconciler, s *lasuitev1alpha1.Suite) {
		t.Helper()
		r.Fetch = fetch
		if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
			t.Fatal(err)
		}
	}

	// A Suite that runs a release and has recorded no digest (made by v0.10): the tag is resolved
	// once, the digest recorded for the release it runs.
	r, s := suiteFixture(t, a10, a10, allAt(a10))
	s.Status.ReleaseDigests = nil
	gate(r, s)
	if got := s.Status.ReleaseDigests[a10]; got != fakeDigest(a10) {
		t.Fatalf("digest recorded for %s: %q, want %s", a10, got, fakeDigest(a10))
	}
	if !slices.Equal(asked, []string{a10}) {
		t.Errorf("fetches %v: the tag must be resolved once", asked)
	}
	asked = nil
	gate(r, s)
	gate(r, s)
	if len(asked) != 0 {
		t.Errorf("a release that is recorded is fetched again: %v", asked)
	}

	// An upgrade: the release it asks for is resolved by tag once, then fetched by digest.
	r, s = suiteFixture(t, a11, a10, allAt(a10))
	asked = nil
	gate(r, s)
	// The digest recorded for the release it runs is read once, then the target is resolved as a tag.
	if !slices.Equal(asked, []string{a10 + "@" + fakeDigest(a10), a11}) || s.Status.ReleaseDigests[a11] != fakeDigest(a11) {
		t.Errorf("the target is resolved once as a tag: fetches %v, digests %v", asked, s.Status.ReleaseDigests)
	}
	asked = nil
	gate(r, s)
	if len(asked) != 0 {
		t.Errorf("the second pass reads the release by its digest from memory: fetches %v", asked)
	}
	// After a restart nothing is in memory: the release is fetched by digest, never by tag.
	r.releases = sync.Map{}
	gate(r, s)
	if !slices.Equal(asked, []string{a10 + "@" + fakeDigest(a10), a11 + "@" + fakeDigest(a11)}) {
		t.Errorf("after a restart the recorded digests are fetched, never the tags: %v", asked)
	}

	// spec.version pins the digest of its release.
	r, s = suiteFixture(t, a11+"@"+fakeDigest(a11), a10, allAt(a10))
	asked = nil
	gate(r, s)
	if c := releaseResolved(t, s); c.Status != metav1.ConditionTrue && c.Reason != lasuitev1alpha1.ReasonUpgradeWithoutBackup {
		t.Errorf("a pinned release: %s %s (%s)", c.Status, c.Reason, c.Message)
	}
	if !slices.Equal(asked, []string{a10 + "@" + fakeDigest(a10), a11 + "@" + fakeDigest(a11)}) || s.Status.ReleaseDigests[a11] != fakeDigest(a11) {
		t.Errorf("a pinned release is fetched by its digest and never by tag: %v", asked)
	}

	// A pinned digest that the registry does not hold is not applied: the Suite stays where it is.
	r, s = suiteFixture(t, a11+"@sha256:"+strings.Repeat("c", 64), a10, allAt(a10))
	gate(r, s)
	if c := releaseResolved(t, s); c.Status != metav1.ConditionFalse || c.Reason != lasuitev1alpha1.ReasonReleaseUnavailable || !frozen(s) {
		t.Errorf("a pin that the registry does not hold: %s %s frozen=%v", c.Status, c.Reason, frozen(s))
	}

	// A pin that differs from the digest recorded for the same version is refused: a release never changes.
	r, s = suiteFixture(t, a11+"@sha256:"+strings.Repeat("d", 64), a10, allAt(a10))
	s.Status.ReleaseDigests[a11] = fakeDigest(a11)
	gate(r, s)
	if c := releaseResolved(t, s); c.Reason != lasuitev1alpha1.ReasonDigestMismatch || !frozen(s) || !strings.Contains(c.Message, "publish a new version") {
		t.Errorf("a pin that differs from the record: %s %s %q frozen=%v", c.Status, c.Reason, c.Message, frozen(s))
	}
}

// TestPruneDigests checks that the digests of releases that nothing names any more are dropped.
func TestPruneDigests(t *testing.T) {
	_, s := suiteFixture(t, a11, a10, allAt(a10))
	s.Status.ReleaseDigests = map[string]string{a9: "x", a10: "x", a11: "x"}
	s.Status.Apps = []lasuitev1alpha1.SuiteAppStatus{{Name: "docs", Release: a10}}
	pruneDigests(s)
	if _, ok := s.Status.ReleaseDigests[a9]; ok || len(s.Status.ReleaseDigests) != 2 {
		t.Errorf("digests after prune: %v", s.Status.ReleaseDigests)
	}
	s.Status.Upgrade = &lasuitev1alpha1.SuiteUpgradeStatus{To: a9}
	s.Status.ReleaseDigests[a9] = "x"
	pruneDigests(s)
	if _, ok := s.Status.ReleaseDigests[a9]; !ok {
		t.Error("the release of the upgrade under way lost its digest")
	}
}

// TestAppAdminCannotHoldTheSuite checks that a release written on an app resource by its admin (who may
// edit it, ADR-0022) is not looked at by the gate: nothing is fetched for it, the Suite is not held, and
// the upgrade of the Suite admin goes through (lsn-security F-C5-1).
func TestAppAdminCannotHoldTheSuite(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	unknown := "2099.1.0"
	pinned := a9 + "@sha256:" + strings.Repeat("f", 64)
	for _, written := range []string{unknown, pinned, a9, "not a version"} {
		for _, target := range []string{a10, a11} {
			apps := allAt(a10)
			apps["docs"] = appState{written, true}
			r, s := suiteFixture(t, target, a10, apps)
			// The Suite wrote a10 on every app and recorded it; the digest of what the admin wrote is not recorded.
			for _, app := range []string{"filescanner", "drive", "docs", "messages"} {
				setAppRelease(s, app, a10)
			}
			delete(s.Status.ReleaseDigests, written)
			var asked []string
			r.Fetch = func(ctx context.Context, src release.Source, ref string) (*release.Resolved, error) {
				asked = append(asked, ref)
				return testRegistry.fetch(ctx, src, ref)
			}
			if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
				t.Fatal(err)
			}
			c := releaseResolved(t, s)
			if c.Status != metav1.ConditionTrue && c.Reason != lasuitev1alpha1.ReasonUpgradeWithoutBackup {
				t.Errorf("docs written %q, target %s: ReleaseResolved = %s %s (%s)", written, target, c.Status, c.Reason, c.Message)
			}
			if frozen(s) {
				t.Errorf("docs written %q, target %s: the Suite is frozen by an app admin", written, target)
			}
			for _, ref := range asked {
				// What the admin wrote is never fetched, the old release (a9) included: the Suite runs a10.
				if release.VersionOf(ref) == unknown || strings.Contains(ref, strings.Repeat("f", 64)) || ref == "not a version" ||
					release.VersionOf(ref) == written {
					t.Errorf("docs written %q: the Suite fetched %q", written, ref)
				}
			}
			if _, recorded := s.Status.ReleaseDigests[written]; recorded && written != a9 {
				t.Errorf("docs written %q: a digest was recorded for it", written)
			}
		}
	}
}

// TestGateRetries checks that a Suite held because its release cannot be read tries again by itself,
// and that a refusal that only the user can fix does not.
func TestGateRetries(t *testing.T) {
	gate := func(target string, record map[string]string) time.Duration {
		t.Helper()
		r, s := suiteFixture(t, target, a10, allAt(a10))
		maps.Copy(s.Status.ReleaseDigests, record)
		r.Fetch = testRegistry.fetch
		retry, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})
		if err != nil {
			t.Fatal(err)
		}
		return retry
	}
	if retry := gate("2027.1.0-alpha.99", nil); retry != retryDelay {
		t.Errorf("a release that cannot be read: retry %v, want %v", retry, retryDelay)
	}
	if retry := gate(a11+"@sha256:"+strings.Repeat("c", 64), map[string]string{a11: fakeDigest(a11)}); retry != 0 {
		t.Errorf("a pin that differs from the record: retry %v, want none", retry)
	}
}

// TestCacheDoesNotLendADigestToAnotherVersion checks that a pin that names a version with the digest of
// another release is refused, even when that release is in memory: a hit must not skip the check, made
// at the fetch, that the release declares the version that was asked (review of 809e0c2).
func TestCacheDoesNotLendADigestToAnotherVersion(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	r, s := suiteFixture(t, a10, a10, allAt(a10))
	r.Fetch = testRegistry.fetch
	sp := &lasuitev1alpha1.SuitePlatform{}
	if _, err := r.gateVersion(context.Background(), s, sp); err != nil {
		t.Fatal(err)
	}
	// a10 is now in memory under its digest. A pin of a11 to that digest must not find it.
	s.Spec.Version = a11 + "@" + fakeDigest(a10)
	if _, err := r.gateVersion(context.Background(), s, sp); err != nil {
		t.Fatal(err)
	}
	if c := releaseResolved(t, s); c.Status != metav1.ConditionFalse || c.Reason != lasuitev1alpha1.ReasonReleaseUnavailable {
		t.Errorf("a11 pinned to the digest of a10: %s %s (%s)", c.Status, c.Reason, c.Message)
	}
	if d, ok := s.Status.ReleaseDigests[a11]; ok {
		t.Errorf("a digest was recorded for %s: %s", a11, d)
	}
	// The keys of the cache differ by version.
	src := release.Source{Repository: "oci://r"}
	k1, _ := releaseKey(src, a10+"@"+fakeDigest(a10))
	k2, _ := releaseKey(src, a11+"@"+fakeDigest(a10))
	if k1 == k2 {
		t.Error("the same cache key for two versions")
	}
}

// TestOnlyTheTargetHoldsTheGate checks that a release in use that cannot be read does not hold the Suite when the
// release it asks for can be read: its apps wait for a digest, the Suite moves.
func TestOnlyTheTargetHoldsTheGate(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	gone := "2027.1.0-alpha.8" // not in the registry of the test
	r, s := suiteFixture(t, a10, gone, allAt(gone))
	s.Status.ReleaseDigests = nil // the first start after the upgrade: nothing is recorded
	r.Fetch = testRegistry.fetch
	if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
		t.Fatal(err)
	}
	if c := releaseResolved(t, s); c.Status != metav1.ConditionTrue && c.Reason != lasuitev1alpha1.ReasonUpgradeWithoutBackup {
		t.Errorf("a release in use that left the registry holds the Suite: %s %s (%s)", c.Status, c.Reason, c.Message)
	}
	if frozen(s) {
		t.Error("the Suite is frozen by a release it is leaving")
	}
	if _, ok := s.Status.ReleaseDigests[gone]; ok || s.Status.ReleaseDigests[a10] != fakeDigest(a10) {
		t.Errorf("digests %v: the release that is gone has none, the target has", s.Status.ReleaseDigests)
	}
}

// TestDigestMismatchHoldsAndClears checks that a pin that differs from the record holds a Suite that has
// run no release too, and that it stops holding once the pin is right.
func TestDigestMismatchHoldsAndClears(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	r, s := suiteFixture(t, a10+"@sha256:"+strings.Repeat("d", 64), "", nil)
	s.Status.ReleaseDigests = map[string]string{a10: fakeDigest(a10)}
	r.Fetch = testRegistry.fetch
	sp := &lasuitev1alpha1.SuitePlatform{}
	if _, err := r.gateVersion(context.Background(), s, sp); err != nil {
		t.Fatal(err)
	}
	if c := releaseResolved(t, s); c.Reason != lasuitev1alpha1.ReasonDigestMismatch {
		t.Fatalf("ReleaseResolved = %s %s", c.Status, c.Reason)
	}
	if !frozen(s) {
		t.Fatal("a Suite that has run no release is not held by a digest mismatch")
	}
	// The held Suite has no release to give a new app: it waits, it does not write the version of the pin.
	var docs suiteApp
	for _, a := range suiteApps {
		if a.name == "docs" {
			docs = a
		}
	}
	if given, wait, err := r.decideRelease(context.Background(), s, docs, nil, upgradeTurn{}); err != nil || !wait || given != "" {
		t.Errorf("decideRelease = %q, wait %v, %v: a held Suite gave a release", given, wait, err)
	}
	if versionInUse(s) != a10 {
		t.Errorf("versionInUse = %q", versionInUse(s))
	}
	// The pin is put right: the hold ends.
	s.Spec.Version = a10 + "@" + fakeDigest(a10)
	if _, err := r.gateVersion(context.Background(), s, sp); err != nil {
		t.Fatal(err)
	}
	if c := releaseResolved(t, s); c.Status != metav1.ConditionTrue || frozen(s) {
		t.Errorf("after the pin is fixed: %s %s frozen=%v", c.Status, c.Reason, frozen(s))
	}
}

// TestRecordedDigestIsChecked checks that a digest in status.releaseDigests is not trusted because it is there:
// the release is fetched by it and must be the release of that version. An entry whose content declares
// another version (written by hand), or that the registry no longer holds, is kept, the tag is not read, and
// the Suite is held: whoever can write to the registry may have removed the manifest and moved the tag, and
// only the cluster admin, by removing the entry, accepts what the tag gives. A registry that cannot be
// reached leaves the entry as it is.
func TestRecordedDigestIsChecked(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	gate := func(s *lasuitev1alpha1.Suite, r *SuiteReconciler, asked *[]string) {
		t.Helper()
		r.Fetch = func(ctx context.Context, src release.Source, ref string) (*release.Resolved, error) {
			*asked = append(*asked, ref)
			return testRegistry.fetch(ctx, src, ref)
		}
		if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
			t.Fatal(err)
		}
	}
	apps := allAt(a10)
	apps["docs"] = appState{a9, true}

	// The digest of the release of another version: the entry stays, the tag is not read, the Suite is held.
	for name, tc := range map[string]struct{ version, digest string }{
		"the target": {a10, fakeDigest(a9)},
	} {
		r, s := suiteFixture(t, a10, a10, apps)
		s.Status.ReleaseDigests[tc.version] = tc.digest
		var asked []string
		gate(s, r, &asked)
		c := releaseResolved(t, s)
		if c.Status != metav1.ConditionFalse || c.Reason != lasuitev1alpha1.ReasonRecordedDigestInvalid || !frozen(s) ||
			!strings.Contains(c.Message, "removes the entry") {
			t.Errorf("%s: %s %s frozen=%v (%s)", name, c.Status, c.Reason, frozen(s), c.Message)
		}
		if got := s.Status.ReleaseDigests[tc.version]; got != tc.digest {
			t.Errorf("%s: the entry became %q", name, got)
		}
		if slices.Contains(asked, tc.version) {
			t.Errorf("%s: the tag was read although a digest was recorded: %v", name, asked)
		}
		// The cluster admin removes the entry: the release is resolved and the hold ends.
		delete(s.Status.ReleaseDigests, tc.version)
		asked = nil
		gate(s, r, &asked)
		if got := s.Status.ReleaseDigests[tc.version]; got != fakeDigest(tc.version) || frozen(s) {
			t.Errorf("%s: after the entry is removed: digest %q frozen=%v", name, got, frozen(s))
		}
	}
	// The same entry for a release that only an app runs: kept, and the Suite is not held.
	r, s := suiteFixture(t, a10, a10, apps)
	s.Status.ReleaseDigests[a9] = fakeDigest(a10)
	var asked []string
	gate(s, r, &asked)
	if frozen(s) || s.Status.ReleaseDigests[a9] != fakeDigest(a10) {
		t.Errorf("an entry of a release the Suite is leaving: frozen=%v, entry %q", frozen(s), s.Status.ReleaseDigests[a9])
	}

	// A digest that the registry does not hold, whose tag now points elsewhere (a manifest removed, a tag moved).
	gone := "sha256:" + strings.Repeat("e", 64)
	r, s = suiteFixture(t, a10, a10, apps)
	s.Status.ReleaseDigests[a10] = gone
	asked = nil
	gate(s, r, &asked)
	c := releaseResolved(t, s)
	if c.Status != metav1.ConditionFalse || c.Reason != lasuitev1alpha1.ReasonReleaseDigestGone || !frozen(s) ||
		!strings.Contains(c.Message, "removes the entry") {
		t.Errorf("the registry lost the recorded manifest: %s %s frozen=%v (%s)", c.Status, c.Reason, frozen(s), c.Message)
	}
	if s.Status.ReleaseDigests[a10] != gone {
		t.Errorf("the entry was replaced by %q", s.Status.ReleaseDigests[a10])
	}
	for _, ref := range asked {
		if ref == a10 {
			t.Errorf("the tag %s was read although a digest was recorded: %v", a10, asked)
		}
	}
	// The cluster admin removes the entry: what the tag gives is recorded, and the hold ends.
	delete(s.Status.ReleaseDigests, a10)
	asked = nil
	gate(s, r, &asked)
	if got := s.Status.ReleaseDigests[a10]; got != fakeDigest(a10) || frozen(s) {
		t.Errorf("after the entry is removed: digest %q frozen=%v", got, frozen(s))
	}

	// The same for a release that only an app runs: the Suite is not held, the entry is kept.
	r, s = suiteFixture(t, a10, a10, apps)
	s.Status.ReleaseDigests[a9] = gone
	asked = nil
	gate(s, r, &asked)
	if c := releaseResolved(t, s); frozen(s) || c.Reason == lasuitev1alpha1.ReasonReleaseDigestGone {
		t.Errorf("a release the Suite is leaving, gone from the registry, holds it: %s %s", c.Status, c.Reason)
	}
	if s.Status.ReleaseDigests[a9] != gone {
		t.Errorf("the entry of the release an app runs was replaced by %q", s.Status.ReleaseDigests[a9])
	}

	// A registry that cannot be reached is not a reason to drop an entry.
	r, s = suiteFixture(t, a10, a10, allAt(a10))
	r.Fetch = func(context.Context, release.Source, string) (*release.Resolved, error) {
		return nil, errors.New("registry down")
	}
	if _, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{}); err != nil {
		t.Fatal(err)
	}
	if s.Status.ReleaseDigests[a10] != fakeDigest(a10) || frozen(s) {
		t.Errorf("an entry dropped, or the Suite held, because the registry is down: %v frozen=%v", s.Status.ReleaseDigests, frozen(s))
	}
}

// TestUnverifiedReleaseHoldsTheApps checks what a release that is refused for its signature does to a Suite:
// it is held on what it runs (nothing rolls), the reason says why, the gate gives back a retry and no error
// (so the rest of the reconcile, the network policies and the Pod Security labels among them, goes on), and
// the refusal is logged once.
func TestUnverifiedReleaseHoldsTheApps(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	for name, tc := range map[string]struct {
		err    error
		reason string
	}{
		"no signature":       {&release.SignatureError{Release: a11, Missing: true, Detail: "none"}, lasuitev1alpha1.ReasonSignatureMissing},
		"another signer":     {&release.SignatureError{Release: a11, Detail: "wrong identity"}, lasuitev1alpha1.ReasonSignatureInvalid},
		"wrapped by a fetch": {fmt.Errorf("fetch: %w", &release.SignatureError{Release: a11, Detail: "x"}), lasuitev1alpha1.ReasonSignatureInvalid},
	} {
		r, s := suiteFixture(t, a11, a10, allAt(a10))
		r.Fetch = func(context.Context, release.Source, string) (*release.Resolved, error) { return nil, tc.err }
		retry, err := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})
		if err != nil {
			t.Fatalf("%s: the gate returned an error, which would stop the rest of the reconcile: %v", name, err)
		}
		c := releaseResolved(t, s)
		if c.Status != metav1.ConditionFalse || c.Reason != tc.reason || !frozen(s) {
			t.Errorf("%s: %s %s frozen=%v (%s), want %s and frozen", name, c.Status, c.Reason, frozen(s), c.Message, tc.reason)
		}
		if retry != retryDelay {
			t.Errorf("%s: retry %v, want %v", name, retry, retryDelay)
		}
		if appVersion(s, "docs", nil) != a10 {
			t.Errorf("%s: a held Suite gives a new app %s", name, appVersion(s, "docs", nil))
		}
	}
}

// TestSteadyStateUnverifiedReleaseHolds checks that a Suite which runs the release it asks for, with its digest
// recorded, is held when that release no longer verifies (the operator was upgraded to a version that
// enforces the signature): ReleaseResolved says so, the Suite is frozen, and a Warning event can speak. The
// apps would fail on their own, but the guide promises the condition.
func TestSteadyStateUnverifiedReleaseHolds(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "0.11.0"
	for name, err := range map[string]error{
		"nothing attached": &release.SignatureError{Release: a11, Missing: true, Detail: "none"},
		"another signer":   &release.SignatureError{Release: a11, Detail: "wrong identity"},
	} {
		r, s := suiteFixture(t, a11, a11, allAt(a11))
		r.Fetch = func(context.Context, release.Source, string) (*release.Resolved, error) { return nil, err }
		retry, gateErr := r.gateVersion(context.Background(), s, &lasuitev1alpha1.SuitePlatform{})
		if gateErr != nil {
			t.Fatal(gateErr)
		}
		c := releaseResolved(t, s)
		want := lasuitev1alpha1.ReasonSignatureInvalid
		if name == "nothing attached" {
			want = lasuitev1alpha1.ReasonSignatureMissing
		}
		if c.Status != metav1.ConditionFalse || c.Reason != want || !frozen(s) || retry != retryDelay {
			t.Errorf("%s: %s %s frozen=%v retry=%v, want False %s, frozen, retry %v", name, c.Status, c.Reason, frozen(s), retry, want, retryDelay)
		}
		// The digest that was recorded stays: nothing is dropped for a signature that does not verify.
		if s.Status.ReleaseDigests[a11] != fakeDigest(a11) {
			t.Errorf("%s: the recorded digest became %q", name, s.Status.ReleaseDigests[a11])
		}
	}
}
