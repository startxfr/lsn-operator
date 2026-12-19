/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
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
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite).Build(), app: docsApp{},
		allowedRepositories: []string{"oci://evil.example.com/suite"}}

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
		{name: "standalone keeps its own when the operator allows it", app: standalone, repo: evil.Repository, plain: true},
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

// TestStandaloneReleaseRepository checks that an app that no Suite owns names only the default release
// repository or one that the cluster admin lists for the operator (ADR-0028, B6).
func TestStandaloneReleaseRepository(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	listed := "oci://registry.example.com/releases/suite"
	r := &appReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).Build(), app: docsApp{},
		allowedRepositories: []string{listed}}
	for _, tc := range []struct {
		name, repo, want string
		refused          bool
	}{
		{"no repository: the default one", "", lasuitev1alpha1.DefaultReleaseRepository, false},
		{"the default one, named", lasuitev1alpha1.DefaultReleaseRepository, lasuitev1alpha1.DefaultReleaseRepository, false},
		{"one that the cluster admin lists", listed, listed, false},
		{"one that nobody listed", "oci://evil.example.com/suite", "", true},
		{"the listed one with another tag-like suffix", listed + "-copy", "", true},
	} {
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "other"}}
		d.Spec.Release = &lasuitev1alpha1.ReleaseSource{Repository: tc.repo}
		src, _, _, err := r.releaseSource(context.Background(), d)
		var refused *repositoryRefusedError
		if got := errors.As(err, &refused); got != tc.refused || (err != nil && !got) {
			t.Errorf("%s: error %v, refused %v, want refused %v", tc.name, err, got, tc.refused)
			continue
		}
		if !tc.refused && src.Repository != tc.want {
			t.Errorf("%s: repository %q, want %q", tc.name, src.Repository, tc.want)
		}
		if tc.refused && !strings.Contains(err.Error(), "--allowed-release-repositories") {
			t.Errorf("%s: message %q does not tell what the cluster admin can do", tc.name, err)
		}
	}
	// The step says why: a refusal is not a registry that is down.
	d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "other"}}
	d.Spec.Hostname = "docs.example.com"
	d.Spec.Release = &lasuitev1alpha1.ReleaseSource{Repository: "oci://evil.example.com/suite"}
	r.Client = fake.NewClientBuilder().WithScheme(scheme).WithObjects(d).Build()
	r.releases = &sync.Map{}
	r.fetch = func(context.Context, release.Source, string) (*release.Resolved, error) {
		t.Error("a refused repository was fetched")
		return nil, errors.New("stop")
	}
	if got := r.run(context.Background(), d); got.state != stateDegraded ||
		got.reason != lasuitev1alpha1.ReasonReleaseRepositoryRefused {
		t.Errorf("step %+v, want Degraded %s", got, lasuitev1alpha1.ReasonReleaseRepositoryRefused)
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
			Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}, Domain: "acme.example.com",
				Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}, Status: tc.status}
		if !tc.noDigests {
			suite.Status.ReleaseDigests = digests
		}
		// The app of the Suite as the Suite writes it, and recorded by it (user decision P4).
		app, _ := suiteAppFor(release.AppDocs, release.AppDocs)
		docs := suiteAppObject(suite, sp, app, suite.Spec.Apps.Docs, false, tc.version).(*lasuitev1alpha1.Docs)
		docs.UID = "d1"
		docs.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: "s", UID: "u1", Controller: &isController}}
		suite.Status.CreatedApps = map[string]types.UID{"docs": "d1"}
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

// TestAnOwnedAppStopsWithItsSuite checks that the app of a Suite is checked as the Suite is (lsn-security F6): when the
// cluster admin takes the label of enrolment away from the namespace, the apps stop with the Suite, and an app that no
// Suite owns, which names no platform, needs the right alone.
func TestAnOwnedAppStopsWithItsSuite(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
	isController := true
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", UID: "u1"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"},
			Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}},
		Status: lasuitev1alpha1.SuiteStatus{Version: a9, ReleaseDigests: map[string]string{a9: fakeDigest(a9)}}}
	owned := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "acme",
		OwnerReferences: []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
			Name: "s", UID: "u1", Controller: &isController}}}}
	standalone := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: "alone"}}
	for _, d := range []*lasuitev1alpha1.Docs{owned, standalone} {
		d.Spec.Hostname, d.Spec.Version = "docs.example.com", a9
	}
	for _, tc := range []struct {
		name   string
		labels map[string]string
		app    *lasuitev1alpha1.Docs
		want   string
	}{
		{"owned, enrolled for its platform", map[string]string{access.LabelTenantOf: "p"}, owned, ""},
		{"owned, the label was taken away", nil, owned, lasuitev1alpha1.ReasonNamespaceNotEnrolled},
		{"owned, the label names another platform", map[string]string{access.LabelTenantOf: "x"}, owned,
			lasuitev1alpha1.ReasonNamespaceNotEnrolled},
		{"standalone, no label needed", nil, standalone, ""},
	} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tc.app.Namespace, Labels: tc.labels}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite, ns).Build()
		r := &appReconciler{Client: c, app: docsApp{}, releases: &sync.Map{},
			access: &access.Checker{Reader: c, OperatorNamespace: "ops", ServiceAccount: "sa", TTL: time.Minute,
				Review: func(context.Context, string) (bool, error) { return true, nil }},
			fetch: func(context.Context, release.Source, string) (*release.Resolved, error) {
				return nil, errors.New("stop here")
			}}
		got := r.run(context.Background(), tc.app)
		if tc.want == "" && got.reason == lasuitev1alpha1.ReasonNamespaceNotEnrolled ||
			tc.want != "" && got.reason != tc.want {
			t.Errorf("%s: reason %q (%s), want %q", tc.name, got.reason, got.message, tc.want)
		}
	}
}

// TestAppsFollowTheDomainsOfTheirPlatform checks that the hostname of an app is checked against the allowedDomains of its
// platform (lsn-main M2, lsn-security S4): the platform of its Suite, or the one that the label of its namespace names. A
// namespace without a label has no platform, and the app says that its hostname is not guarded.
func TestAppsFollowTheDomainsOfTheirPlatform(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{AllowedDomains: []string{"*.example.com"}}}
	isController := true
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme", UID: "u1"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "p"}, Domain: "acme.example.com",
			Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}},
		Status: lasuitev1alpha1.SuiteStatus{Version: a9, ReleaseDigests: map[string]string{a9: fakeDigest(a9)}}}
	app := func(namespace, hostname string, owned bool) *lasuitev1alpha1.Docs {
		d := &lasuitev1alpha1.Docs{ObjectMeta: metav1.ObjectMeta{Name: "docs", Namespace: namespace}}
		d.Spec.Hostname, d.Spec.Version = hostname, a9
		if owned {
			d.OwnerReferences = []metav1.OwnerReference{{APIVersion: lasuitev1alpha1.GroupVersion.String(), Kind: "Suite",
				Name: "s", UID: "u1", Controller: &isController}}
		}
		return d
	}
	for _, tc := range []struct {
		name       string
		labels     map[string]string
		app        *lasuitev1alpha1.Docs
		wantReason string
		notGuarded bool
	}{
		{"owned, a host that the platform allows", map[string]string{access.LabelTenantOf: "p"},
			app("acme", "docs.example.com", true), "", false},
		{"owned, a host outside the allowed domains", map[string]string{access.LabelTenantOf: "p"},
			app("acme", "docs.evil.test", true), lasuitev1alpha1.ReasonDomainNotAllowed, false},
		{"standalone, enrolled, a host outside", map[string]string{access.LabelTenantOf: "p"},
			app("alone", "docs.evil.test", false), lasuitev1alpha1.ReasonDomainNotAllowed, false},
		{"standalone, enrolled, an allowed host", map[string]string{access.LabelTenantOf: "p"},
			app("alone", "docs.example.com", false), "", false},
		{"standalone, bind only: no platform, not guarded", nil, app("alone", "docs.evil.test", false), "", true},
		{"standalone, the label names a platform that does not exist", map[string]string{access.LabelTenantOf: "gone"},
			app("alone", "docs.evil.test", false), "", true},
	} {
		d := tc.app
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: d.Namespace, Labels: tc.labels}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite, ns).Build()
		r := &appReconciler{Client: c, app: docsApp{}, releases: &sync.Map{},
			access: &access.Checker{Reader: c, OperatorNamespace: "ops", ServiceAccount: "sa", TTL: time.Minute,
				Review: func(context.Context, string) (bool, error) { return true, nil }},
			fetch: func(context.Context, release.Source, string) (*release.Resolved, error) {
				return nil, errors.New("stop here")
			}}
		got := r.run(context.Background(), d)
		if tc.wantReason != "" && got.reason != tc.wantReason || tc.wantReason == "" &&
			(got.reason == lasuitev1alpha1.ReasonDomainNotAllowed || got.reason == lasuitev1alpha1.ReasonNamespaceNotEnrolled) {
			t.Errorf("%s: reason %q (%s), want %q", tc.name, got.reason, got.message, tc.wantReason)
		}
		cond := meta.FindStatusCondition(d.Status.Conditions, lasuitev1alpha1.ConditionDomainGuarded)
		if tc.notGuarded != (cond != nil && cond.Status == metav1.ConditionFalse && cond.Reason == lasuitev1alpha1.ReasonDomainNotGuarded) {
			t.Errorf("%s: condition %+v, want not guarded = %v", tc.name, cond, tc.notGuarded)
		}
	}
}

// TestSuiteHosts checks every host that a Suite names (lsn-main R4, R5): its domain, the hostname that each enabled app has or
// gets by default, and the mail domains and the technical domain of Messages; the file scanner has none.
func TestSuiteHosts(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Domain = "acme.example.com"
	s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true}
	s.Spec.Apps.Drive = &lasuitev1alpha1.SuiteApp{Enabled: true, AppSettings: lasuitev1alpha1.AppSettings{Hostname: "files.other.org"}}
	s.Spec.Apps.FileScanner = &lasuitev1alpha1.SuiteApp{Enabled: true}
	s.Spec.Apps.Messages = &lasuitev1alpha1.SuiteMessagesApp{}
	s.Spec.Apps.Messages.Enabled = true
	s.Spec.Apps.Messages.MailDomains = []string{"mail.acme.example.com"}
	s.Spec.Apps.Messages.TechnicalDomain = "tech.acme.example.com"
	want := []string{"acme.example.com", "docs.acme.example.com", "files.other.org", "messages.acme.example.com",
		"mail.acme.example.com", "tech.acme.example.com"}
	if got := suiteHosts(s); !reflect.DeepEqual(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
	s.Spec.Apps.Docs.Enabled, s.Spec.Apps.Messages.Enabled = false, false
	if got := suiteHosts(s); !reflect.DeepEqual(got, []string{"acme.example.com", "files.other.org"}) {
		t.Errorf("a disabled app names no host: %v", got)
	}
}

// TestSuiteHostsNameEveryHostOfGrist (review S-F of lsn-security): Grist serves the untrusted content, the domain of the doc workers, and one host for each doc worker, which the guardrails of the platform
// must check too. The domain of the workers is the one of the Suite when it is not set, and a Suite that does not enable Grist names none of them.
func TestSuiteHostsNameEveryHostOfGrist(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Spec.Domain = "acme.example.com"
	s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true},
		GristSettings: lasuitev1alpha1.GristSettings{UntrustedHostname: "grist-content.example.net", DocWorkers: &lasuitev1alpha1.GristDocWorkers{Replicas: 2}}}
	want := []string{"acme.example.com", "grist.acme.example.com", "grist-content.example.net", "acme.example.com", "grist-doc-0.acme.example.com", "grist-doc-1.acme.example.com"}
	if got := suiteHosts(s); !reflect.DeepEqual(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
	s.Spec.Apps.Grist.WorkersDomain, s.Spec.Apps.Grist.DocWorkers = "workers.example.net", nil
	want = []string{"acme.example.com", "grist.acme.example.com", "grist-content.example.net", "workers.example.net", "grist-doc-0.workers.example.net"}
	if got := suiteHosts(s); !reflect.DeepEqual(got, want) {
		t.Errorf("hosts with a workers domain and one worker = %v, want %v", got, want)
	}
	s.Spec.Apps.Grist.Enabled = false
	if got := suiteHosts(s); !reflect.DeepEqual(got, []string{"acme.example.com"}) {
		t.Errorf("a Suite that does not enable Grist names hosts of it: %v", got)
	}
}

// TestASuiteInThePlatformNamespaceIsRefused checks S8 with the namespace that carries no label: the namespace is the
// spec.namespace of a SuitePlatform, and that is enough (lsn-security).
func TestASuiteInThePlatformNamespaceIsRefused(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-prod"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build()
	r := &SuiteReconciler{Client: c}
	for namespace, refused := range map[string]bool{"lasuite-prod": true, "acme": false} {
		s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: namespace}}
		got, err := r.platformNamespaceRefusal(context.Background(), s)
		if err != nil || (got != nil) != refused {
			t.Errorf("%s: refusal %+v, error %v, want refused %v", namespace, got, err, refused)
		}
		if got != nil && got.Reason != lasuitev1alpha1.ReasonNamespaceRefused {
			t.Errorf("%s: reason %s", namespace, got.Reason)
		}
	}
}
