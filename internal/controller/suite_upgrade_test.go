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
