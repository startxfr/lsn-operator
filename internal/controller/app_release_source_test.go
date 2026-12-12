/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// TestReleaseSource checks that a user cannot move the release source of an app that a Suite
// owns (lsn-security C3): the source is the one of the platform, whatever spec.release says.
func TestReleaseSource(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	platformRepo := "oci://registry.example.com/releases/suite"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Releases: lasuitev1alpha1.ReleaseSource{Repository: platformRepo}}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", UID: "u1"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"},
			Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite).Build(), app: docsApp{}}

	evil := &lasuitev1alpha1.ReleaseSource{Repository: "oci://evil.example.com/suite", PlainHTTP: true}
	owned := func(rel *lasuitev1alpha1.ReleaseSource, suiteName string) *lasuitev1alpha1.Docs {
		isController := true
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: suiteName, UID: "u1", Controller: &isController}}}}
		d.Spec.Release = rel
		return d
	}
	// In a namespace where no Suite enables Docs, the creator of the app owns it.
	standalone := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "other"}}
	standalone.Spec.Release = evil
	// In the namespace of the Suite, the same app whose owner reference was removed.
	orphan := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme"}}
	orphan.Spec.Release = evil
	forged := owned(evil, "s")
	forged.OwnerReferences[0].UID = "someone-elses"

	tests := []struct {
		name        string
		app         appObject
		repo        string
		plain       bool
		ignored     bool
		errContains string
	}{
		{name: "owned, as the Suite wrote it", app: owned(&lasuitev1alpha1.ReleaseSource{Repository: platformRepo}, "s"),
			repo: platformRepo},
		{name: "owned, a user changed it", app: owned(evil, "s"), repo: platformRepo, ignored: true},
		{name: "owned, not written by the Suite yet", app: owned(nil, "s"), repo: platformRepo},
		{name: "owned by a Suite that is gone", app: owned(nil, "gone"), errContains: "Suite gone"},
		{name: "standalone keeps its own", app: standalone, repo: evil.Repository, plain: true},
		// lsn-security F1: removing the owner reference in the patch that sets spec.release
		// must not make the app the user's: nothing is fetched from the source of the user.
		{name: "the Suite enables it and the owner reference was removed", app: orphan, errContains: "does not own this resource"},
		{name: "an owner reference with another UID", app: forged, errContains: "does not exist"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src, ignored, _, err := r.releaseSource(context.Background(), tc.app)
			if tc.errContains != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("error = %v, want %q", err, tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if src.Repository != tc.repo || src.PlainHTTP != tc.plain || ignored != tc.ignored {
				t.Errorf("source %+v ignored %v, want %s plain %v ignored %v", src, ignored, tc.repo, tc.plain, tc.ignored)
			}
		})
	}
}

// TestAppFetchesOnlyNamedReleases checks the app side of the gate (lsn-security C4): an app that
// a Suite owns fetches and applies only a release that the status of its Suite names, so a
// release that a user wrote on the resource is never fetched, whatever the Suite does about it.
func TestAppFetchesOnlyNamedReleases(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
	for _, tc := range []struct {
		name    string
		status  lasuitev1alpha1.SuiteStatus
		version string
		fetched int
	}{
		{"a release that the Suite runs", lasuitev1alpha1.SuiteStatus{Version: a9}, a9, 1},
		{"the release of the upgrade it let start",
			lasuitev1alpha1.SuiteStatus{Version: a9, Upgrade: &lasuitev1alpha1.SuiteUpgradeStatus{To: a10}}, a10, 1},
		{"the release it wrote on this app", lasuitev1alpha1.SuiteStatus{Version: a9,
			Apps: []lasuitev1alpha1.SuiteAppStatus{{Name: "docs", Release: a10}}}, a10, 1},
		{"a release that a user wrote while the backup is not done", lasuitev1alpha1.SuiteStatus{Version: a9,
			Apps: []lasuitev1alpha1.SuiteAppStatus{{Name: "docs", Release: a9}}}, a10, 0},
		{"the release another app of the Suite was given", lasuitev1alpha1.SuiteStatus{Version: a9,
			Apps: []lasuitev1alpha1.SuiteAppStatus{{Name: "drive", Release: a10}}}, a10, 0},
		{"a Suite that recorded nothing yet", lasuitev1alpha1.SuiteStatus{}, a10, 0},
	} {
		isController := true
		suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", UID: "u1"},
			Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"},
				Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}, Status: tc.status}
		docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "s", UID: "u1", Controller: &isController}}}}
		docs.Spec.Hostname, docs.Spec.Version = "docs.example.com", tc.version
		fetched := 0
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite, docs).Build(),
			app: docsApp{}, releases: &sync.Map{},
			fetch: func(context.Context, release.Source, string) (*release.Resolved, error) {
				fetched++
				return nil, errors.New("stop here")
			}}
		got := r.run(context.Background(), docs)
		if fetched != tc.fetched {
			t.Errorf("%s: %d fetches, want %d (step %+v)", tc.name, fetched, tc.fetched, got)
		}
		if tc.fetched == 0 && (got.state != stateDegraded || !strings.Contains(got.message, "not one that the Suite")) {
			t.Errorf("%s: step %+v does not say the release is not the Suite's", tc.name, got)
		}
	}
}
