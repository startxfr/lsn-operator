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
	digests := map[string]string{a9: fakeDigest(a9), a10: fakeDigest(a10)}
	for _, tc := range []struct {
		name    string
		status  lasuitev1alpha1.SuiteStatus
		version string
		fetched int
		// message is what the step says when nothing is fetched.
		message string
		// noDigests leaves the digests out of the status of the Suite.
		noDigests bool
	}{
		{name: "a release that the Suite runs", status: lasuitev1alpha1.SuiteStatus{Version: a9}, version: a9, fetched: 1},
		{name: "the release of the upgrade it let start",
			status: lasuitev1alpha1.SuiteStatus{Version: a9, Upgrade: &lasuitev1alpha1.SuiteUpgradeStatus{To: a10}}, version: a10, fetched: 1},
		{name: "the release it wrote on this app", status: lasuitev1alpha1.SuiteStatus{Version: a9,
			Apps: []lasuitev1alpha1.SuiteAppStatus{{Name: "docs", Release: a10}}}, version: a10, fetched: 1},
		{name: "a release that a user wrote while the backup is not done", status: lasuitev1alpha1.SuiteStatus{Version: a9,
			Apps: []lasuitev1alpha1.SuiteAppStatus{{Name: "docs", Release: a9}}}, version: a10, message: "not one that the Suite"},
		{name: "the release another app of the Suite was given", status: lasuitev1alpha1.SuiteStatus{Version: a9,
			Apps: []lasuitev1alpha1.SuiteAppStatus{{Name: "drive", Release: a10}}}, version: a10, message: "not one that the Suite"},
		{name: "a Suite that recorded nothing yet", status: lasuitev1alpha1.SuiteStatus{}, version: a10, message: "not one that the Suite"},
		// An app admin may edit the app resource (ADR-0022): the digest that they write is not one that
		// the Suite recorded, and the release they name is not fetched.
		{name: "an app admin pins another digest on the release the Suite runs", status: lasuitev1alpha1.SuiteStatus{Version: a9},
			version: a9 + "@sha256:" + strings.Repeat("e", 64), message: "not one that the Suite"},
		{name: "an app admin pins the recorded digest", status: lasuitev1alpha1.SuiteStatus{Version: a9},
			version: a9 + "@" + fakeDigest(a9), message: "not one that the Suite"},
		{name: "the Suite has not recorded the digest of the release it runs", status: lasuitev1alpha1.SuiteStatus{Version: a9},
			version: a9, noDigests: true, message: "has not recorded the digest"},
	} {
		isController := true
		suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", UID: "u1"},
			Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"},
				Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}, Status: tc.status}
		if !tc.noDigests {
			suite.Status.ReleaseDigests = digests
		}
		docs := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "s", UID: "u1", Controller: &isController}}}}
		docs.Spec.Hostname, docs.Spec.Version = "docs.example.com", tc.version
		fetched, asked := 0, ""
		r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite, docs).Build(),
			app: docsApp{}, releases: &sync.Map{},
			fetch: func(_ context.Context, _ release.Source, reference string) (*release.Resolved, error) {
				fetched++
				asked = reference
				return nil, errors.New("stop here")
			}}
		got := r.run(context.Background(), docs)
		if fetched != tc.fetched {
			t.Errorf("%s: %d fetches, want %d (step %+v)", tc.name, fetched, tc.fetched, got)
		}
		if tc.fetched == 0 && (got.state != stateDegraded || !strings.Contains(got.message, tc.message)) {
			t.Errorf("%s: step %+v does not say %q", tc.name, got, tc.message)
		}
		// The app of a Suite fetches the digest that its Suite recorded, never the tag.
		if tc.fetched == 1 && asked != tc.version+"@"+fakeDigest(tc.version) {
			t.Errorf("%s: fetched %q, want %q", tc.name, asked, tc.version+"@"+fakeDigest(tc.version))
		}
	}
}

// TestStandaloneReleaseReference checks what an app that no Suite owns fetches: a version alone is
// resolved as a tag until the app has recorded the digest it resolved, then that digest is fetched
// until spec.version changes; a pin in spec.version is taken as it is (ADR-0027).
func TestStandaloneReleaseReference(t *testing.T) {
	r := &appReconciler{}
	d9, d10 := fakeDigest(a9), fakeDigest(a10)
	docs := func(version, recVersion, recDigest string) *lasuitev1alpha1.Docs {
		d := &lasuitev1alpha1.Docs{}
		d.Spec.Version = version
		d.Status.ReleaseVersion, d.Status.ReleaseDigest = recVersion, recDigest
		return d
	}
	for _, tc := range []struct {
		name string
		app  *lasuitev1alpha1.Docs
		want string
	}{
		{"a version alone, nothing recorded: resolved as a tag", docs(a9, "", ""), a9},
		{"a version alone, its digest recorded: fetched by digest", docs(a9, a9, d9), a9 + "@" + d9},
		{"the version changed: resolved as a tag again", docs(a10, a9, d9), a10},
		{"a pin in spec.version wins over the record", docs(a9+"@"+d10, a9, d9), a9 + "@" + d10},
	} {
		got, wait := r.releaseReference(tc.app, nil)
		if got != tc.want || wait != "" {
			t.Errorf("%s: reference %q (wait %q), want %q", tc.name, got, wait, tc.want)
		}
	}
	// A digest that comes from a pin is not kept: when the pin is removed, the version is resolved as a tag again.
	pinned := docs(a9+"@"+d10, "", "")
	r.recordApplied(pinned, &release.Resolved{Release: &release.SuiteRelease{Version: a9}, Digest: d10})
	pinned.Spec.Version = a9
	if got, _ := r.releaseReference(pinned, nil); got != a9 {
		t.Errorf("a pin that was removed still fetches %q, want the tag %q", got, a9)
	}
	// recordApplied keeps what was resolved.
	d := docs(a9, "", "")
	r.recordApplied(d, &release.Resolved{Release: &release.SuiteRelease{Version: a9}, Digest: d9})
	if d.Status.ReleaseVersion != a9 || d.Status.ReleaseDigest != d9 {
		t.Errorf("recorded %q %q", d.Status.ReleaseVersion, d.Status.ReleaseDigest)
	}
}
