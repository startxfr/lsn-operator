/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"oras.land/oras-go/v2/errdef"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// platformReleaseSource is where the suite releases of a platform are read: the apps of its
// Suites read them from the same place.
func platformReleaseSource(sp *lasuitev1alpha1.SuitePlatform) release.Source {
	src := release.Source{Repository: lasuitev1alpha1.DefaultReleaseRepository, PlainHTTP: sp.Spec.Releases.PlainHTTP}
	if sp.Spec.Releases.Repository != "" {
		src.Repository = sp.Spec.Releases.Repository
	}
	return src
}

// suiteVersion is the suite release that spec.version asks for, without the digest that it may pin.
func suiteVersion(s *lasuitev1alpha1.Suite) string { return release.VersionOf(s.Spec.Version) }

// releaseKey is the key of a release in a cache: a digest, and the version it was read for. A release is
// content addressed and never changes, so it may be kept; a tag moves and is never kept (ADR-0027). The
// version is part of the key because a digest read for one version is not a release of another: a hit
// must not skip the check, made at the fetch, that the release declares the version that was asked.
func releaseKey(src release.Source, reference string) (string, bool) {
	digest := release.DigestOf(reference)
	if digest == "" {
		return "", false
	}
	return fmt.Sprintf("%s|%t|%s|%s", src.Repository, src.PlainHTTP, release.VersionOf(reference), digest), true
}

// suiteRelease reads a suite release of the platform of a Suite. The reference is a version, which is
// resolved as a tag and never kept, or a version with a digest, which is kept: a published release
// never changes. It is nil without a fetcher.
func (r *SuiteReconciler) suiteRelease(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	reference string) (*release.Resolved, error) {
	if r.Fetch == nil {
		return nil, nil
	}
	src := platformReleaseSource(sp)
	key, cached := releaseKey(src, reference)
	if cached {
		if v, ok := r.releases.Load(key); ok {
			return v.(*release.Resolved), nil
		}
	}
	resolved, err := r.Fetch(ctx, src, reference)
	if err != nil {
		r.reportUnverifiable(ctx, reference, err)
		return nil, err
	}
	if resolved.Unverified != "" {
		log.FromContext(ctx).Info("suite release used without a verified signature", "release", reference,
			"why", resolved.Unverified)
	}
	// What a tag resolved to is content addressed once it is read: keep it under its digest.
	if key, ok := releaseKey(src, release.Ref{Version: resolved.Release.Version, Digest: resolved.Digest}.String()); ok {
		r.releases.Store(key, resolved)
	}
	return resolved, nil
}

// pinRelease gives the digest of a suite release that the Suite uses, and records it in the status:
// the digest recorded before, or the one that spec.version pins for its own version, or, for a
// version that is only a tag, the digest that the tag resolves to now, once. The apps of the Suite
// fetch that digest and never the tag, so that what the gate looked at is what they apply. A
// digest in spec.version that differs from the one recorded for the same version is refused:
// a release never changes.
func (r *SuiteReconciler) pinRelease(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, version string) (*release.Resolved, error) {
	have := s.Status.ReleaseDigests[version]
	if have != "" {
		// A digest in the status is not trusted because it is there: it is fetched, and the release that
		// comes back must declare this version, once for each start of the operator (the release is then
		// in memory). When it does not, or when the registry no longer holds the digest, the Suite is
		// held and the entry stays: a manifest removed and a tag moved is what a swap looks like, and
		// reading the tag instead would accept it without anyone noticing. The cluster admin decides, by
		// removing the entry. A registry that cannot be reached leaves the entry as it is.
		_, err := r.suiteRelease(ctx, sp, release.Ref{Version: version, Digest: have}.String())
		var mismatch *release.MismatchError
		switch {
		case err == nil:
		case errors.As(err, &mismatch):
			return nil, &recordedDigestError{version: version, digest: have, detail: mismatch.Detail}
		case errors.Is(err, errdef.ErrNotFound):
			return nil, &digestGoneError{version: version, digest: have}
		default:
			return nil, err
		}
	}
	want := ""
	if version == suiteVersion(s) {
		want = release.DigestOf(s.Spec.Version)
	}
	if want != "" && have != "" && want != have {
		return nil, &digestMismatchError{version: version, pinned: want, recorded: have}
	}
	digest := cmpOr(want, have)
	resolved, err := r.suiteRelease(ctx, sp, release.Ref{Version: version, Digest: digest}.String())
	if err != nil || resolved == nil {
		return resolved, err
	}
	if s.Status.ReleaseDigests == nil {
		s.Status.ReleaseDigests = map[string]string{}
	}
	s.Status.ReleaseDigests[version] = resolved.Digest
	return resolved, nil
}

// digestGoneError says that the registry no longer holds the digest recorded for a release.
type digestGoneError struct{ version, digest string }

func (e *digestGoneError) Error() string {
	return fmt.Sprintf("suite release %s was recorded as %s and the registry no longer holds it: the Suite keeps "+
		"what it runs and does not take what the tag gives now; if this is expected, the cluster admin removes "+
		"the entry %s from status.releaseDigests to accept it", e.version, e.digest, e.version)
}

// recordedDigestError says that the digest recorded for a release is the manifest of another release.
type recordedDigestError struct{ version, digest, detail string }

func (e *recordedDigestError) Error() string {
	return fmt.Sprintf("the digest %s recorded for suite release %s is not that release (%s): the Suite keeps what it "+
		"runs; if the entry was written by hand or is wrong, the cluster admin removes the entry %s from "+
		"status.releaseDigests", e.digest, e.version, e.detail, e.version)
}

// digestMismatchError says that spec.version pins another digest than the one recorded for its version.
type digestMismatchError struct{ version, pinned, recorded string }

func (e *digestMismatchError) Error() string {
	return fmt.Sprintf("spec.version pins %s for release %s, which the Suite recorded as %s: a published "+
		"release never changes, publish a new version", e.pinned, e.version, e.recorded)
}

// pruneDigests keeps the digests of the releases that the status and the spec name.
func pruneDigests(s *lasuitev1alpha1.Suite, keep ...string) {
	if len(s.Status.ReleaseDigests) == 0 {
		return
	}
	named := map[string]bool{s.Status.Version: true, suiteVersion(s): true}
	if s.Status.Upgrade != nil {
		named[s.Status.Upgrade.To] = true
	}
	for _, a := range s.Status.Apps {
		named[a.Release] = true
	}
	for _, v := range keep {
		named[v] = true
	}
	maps.DeleteFunc(s.Status.ReleaseDigests, func(v, _ string) bool { return !named[v] })
	if len(s.Status.ReleaseDigests) == 0 {
		s.Status.ReleaseDigests = nil
	}
}

// heldWithoutRelease are the refusals that hold a Suite even when it has run no release: the digest of a
// release is in question, and no app may take what the Suite recorded or what the user pinned.
var heldWithoutRelease = []string{lasuitev1alpha1.ReasonDigestMismatch, lasuitev1alpha1.ReasonReleaseDigestGone,
	lasuitev1alpha1.ReasonRecordedDigestInvalid}

// frozen tells whether the upgrade gate holds the apps of a Suite where they are (ADR-0021).
// It does whenever the Suite has run a release (status.version) and ReleaseResolved is not
// True for spec.version: a refusal, a release that cannot be read, a backup that is not done.
// Then every app keeps the release its resource has now, and none moves, forward or back.
func frozen(s *lasuitev1alpha1.Suite) bool {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
	if c == nil || c.Status == metav1.ConditionTrue {
		return false
	}
	// A Suite that has run no release is not held by the gate, so that its apps are made and say what is
	// wrong; but a digest that spec.version pins against the one recorded is a refusal to apply what the
	// Suite recorded, and the apps do not move for it, whatever the status says.
	return s.Status.Version != "" || slices.Contains(heldWithoutRelease, c.Reason)
}

// versionInUse is the suite release that a Suite is judged by: the one it asks for, and, while
// the gate holds it, the one it runs.
func versionInUse(s *lasuitev1alpha1.Suite) string {
	if frozen(s) && s.Status.Version != "" {
		return s.Status.Version
	}
	return suiteVersion(s)
}

// appRelease is the suite release that the Suite last wrote on an app resource (status.apps).
func appRelease(s *lasuitev1alpha1.Suite, app string) string {
	for _, a := range s.Status.Apps {
		if a.Name == app {
			return a.Release
		}
	}
	return ""
}

// setAppRelease records the release that the Suite writes on an app resource.
func setAppRelease(s *lasuitev1alpha1.Suite, app, rel string) {
	for i := range s.Status.Apps {
		if s.Status.Apps[i].Name == app {
			s.Status.Apps[i].Release = rel
			return
		}
	}
	s.Status.Apps = append(s.Status.Apps, lasuitev1alpha1.SuiteAppStatus{Name: app, Release: rel})
}

// acceptedRelease tells whether the status of a Suite names a release for an app: the release
// the Suite runs, the one of the upgrade it let start, or the one it last wrote on the app. An app
// applies no other (lsn-security C4): a release written by a user is never fetched or applied.
func acceptedRelease(s *lasuitev1alpha1.Suite, app, rel string) bool {
	if rel == "" {
		return false
	}
	return rel == s.Status.Version || (s.Status.Upgrade != nil && rel == s.Status.Upgrade.To) ||
		rel == appRelease(s, app)
}

// trustedRelease tells whether the Suite stands by the release an app resource has: the status
// names it, or the Suite has no record of what it wrote on the app (made by an earlier operator)
// and it is a release that such an operator could have written, status.version or spec.version.
// Anything else, with no record, is a user's.
func trustedRelease(s *lasuitev1alpha1.Suite, app, have string) bool {
	if acceptedRelease(s, app, have) {
		return true
	}
	return have != "" && appRelease(s, app) == "" && have == suiteVersion(s)
}

// appVersion is the suite release that an app resource gets: the one the Suite asks for, and,
// while the gate holds the Suite, no move at all: the release the resource has now, as long as
// the status of the Suite names it. A release that a user wrote on the resource is put back to
// the one the Suite last wrote, which the app has never applied. A Suite that has no record of
// what it wrote on an app (made by an earlier operator) trusts the release the resource has when it
// is status.version or spec.version, and records it, rather than move an app that may run it. An app that does not exist yet gets
// the release the Suite runs.
func appVersion(s *lasuitev1alpha1.Suite, app string, current appObject) string {
	if !frozen(s) {
		return suiteVersion(s)
	}
	if current != nil {
		have := current.GetAppSpec().Version
		if trustedRelease(s, app, have) {
			return have
		}
	}
	if recorded := appRelease(s, app); recorded != "" {
		return recorded
	}
	return s.Status.Version
}

// releasesInUse lists the suite releases that a Suite runs, with who runs them: the release it
// recorded (status.version) and the release of each app resource that it owns and still wants.
// Apps move one at a time, so an upgrade under way runs two.
func (r *SuiteReconciler) releasesInUse(ctx context.Context, s *lasuitev1alpha1.Suite) (map[string][]string, error) {
	in := map[string][]string{}
	if s.Status.Version != "" {
		in[s.Status.Version] = append(in[s.Status.Version], "the Suite")
	}
	for _, app := range suiteApps {
		if app.settings(s.Spec.Apps) == nil {
			continue
		}
		current := app.kind.newObject()
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current)
		switch {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, err
		case !metav1.IsControlledBy(current, s):
			continue
		}
		// What runs is what the Suite gave the app: the release on the resource when the Suite stands by
		// it (trustedRelease), otherwise what the Suite last wrote. The admin of an app may edit the
		// resource (ADR-0022), and a release or a digest that they write is not looked at by the gate, so
		// that it can neither be fetched by the Suite nor hold the Suite (lsn-security F-C5-1).
		v := current.GetAppSpec().Version
		if !trustedRelease(s, app.name, v) {
			v = appRelease(s, app.name)
		}
		if v != "" {
			in[v] = append(in[v], app.kind.kind())
		}
	}
	return in, nil
}

// gateVersion is the upgrade gate (ADR-0021): a Suite moves to another suite release only
// along a path that the release declares, and sets ReleaseResolved. It looks at every release
// that the Suite runs, the one it recorded and the one of each app, so that an upgrade under
// way, or a request to go back in the middle of it, is judged against what is really there.
// The release it asks for is refused when:
//   - it needs a later operator (OperatorTooOld);
//   - it is older than a release in use (DowngradeRefused);
//   - it does not list a release in use in its upgradeFrom (UpgradePathMissing);
//   - a release has no valid calendar version (InvalidSpec);
//   - the databases are being backed up before the upgrade (UpgradeBackupPending), or the
//     backup failed (UpgradeBackupFailed).
//
// Whenever it does not say True and the Suite has run a release, the apps do not move (see
// frozen). A Suite that has run none yet (status.version empty: a new Suite, or one made
// before v0.10) is not gated; where the release cannot be read, the apps report it.
func (r *SuiteReconciler) gateVersion(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	if r.Fetch == nil {
		return 0, nil
	}
	in, err := r.releasesInUse(ctx, s)
	if err != nil {
		r.setRelease(s, false, lasuitev1alpha1.ReasonReconciling, "cannot read the apps of the Suite: "+err.Error())
		return 0, err
	}
	target := suiteVersion(s)
	others := slices.DeleteFunc(slices.Sorted(maps.Keys(in)), func(v string) bool { return v == target })
	if err := r.pinInUse(ctx, s, sp, in); err != nil {
		reason, retry := releaseFailure(err)
		r.setRelease(s, false, reason, err.Error())
		return retry, nil
	}
	if u := s.Status.Upgrade; u != nil && (len(others) == 0 || len(in[u.To]) == 0) {
		// The upgrade is done, or no app runs its release: it never began, or the record is old,
		// and the backup is looked at again (a backup protects an upgrade that has not started
		// for 24 hours). The record stays while an app runs its release, so that an upgrade that
		// is held half way keeps the apps where they are.
		s.Status.Upgrade = nil
	}
	if s.Status.Version != "" && len(others) == 0 {
		r.setRelease(s, true, lasuitev1alpha1.ReasonResolved, "suite release "+target)
		return 0, nil
	}
	resolved, err := r.pinRelease(ctx, s, sp, target)
	if err != nil {
		reason, retry := releaseFailure(err)
		r.setRelease(s, false, reason, err.Error())
		return retry, nil
	}
	if s.Status.Version == "" {
		r.setRelease(s, true, lasuitev1alpha1.ReasonResolved, "suite release "+target)
		return 0, nil
	}

	newest := ""
	for _, v := range others {
		order, err := release.Compare(target, v)
		if err != nil {
			r.setRelease(s, false, lasuitev1alpha1.ReasonInvalidSpec, err.Error())
			return 0, nil
		}
		if order < 0 && (newest == "" || compareOrZero(v, newest) > 0) {
			newest = v
		}
	}
	if newest != "" {
		r.setRelease(s, false, lasuitev1alpha1.ReasonDowngradeRefused, fmt.Sprintf(
			"suite release %s is older than %s, the release of %s: a downgrade is refused; "+
				"set spec.version to %s or to a later release", target, newest, strings.Join(in[newest], " and "), newest))
		return 0, nil
	}
	for _, v := range others {
		if !slices.Contains(resolved.Release.UpgradeFrom, v) {
			r.setRelease(s, false, lasuitev1alpha1.ReasonUpgradePathMissing, fmt.Sprintf(
				"suite release %s does not list %s, the release of %s, in its upgradeFrom (%v): "+
					"upgrade to a release that does first, or set spec.version to %s",
				target, v, strings.Join(in[v], " and "), resolved.Release.UpgradeFrom, s.Status.Version))
			return 0, nil
		}
	}
	return r.backupBeforeUpgrade(ctx, s, sp, others), nil
}

// pinInUse records the digest of every suite release that the Suite uses and has no digest for yet:
// the release it runs and the one of each app, which are resolved once as tags, and the one it
// asks for, whose digest may be pinned in spec.version. A release already recorded is not fetched. Only
// a failure on the release it asks for is returned.
func (r *SuiteReconciler) pinInUse(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	in map[string][]string) error {
	versions := map[string]bool{suiteVersion(s): true}
	if s.Status.Version != "" {
		versions[s.Status.Version] = true
	}
	for v := range in {
		versions[v] = true
	}
	for _, v := range slices.Sorted(maps.Keys(versions)) {
		// A recorded digest is checked too, by reading the release (from memory after the first time).
		had := s.Status.ReleaseDigests[v] != ""
		_, err := r.pinRelease(ctx, s, sp, v)
		if err == nil || v != suiteVersion(s) {
			// Only a failure on the release the Suite asks for holds the gate. A release that is in use and
			// cannot be read (it left the registry, the repository moved) records nothing, and the apps that
			// run it wait for a digest; the Suite can still move to a release that can be read.
			continue
		}
		var mismatch *digestMismatchError
		var gone *digestGoneError
		var invalid *recordedDigestError
		var signature *release.SignatureError
		if had && s.Status.ReleaseDigests[v] != "" && !errors.As(err, &mismatch) && !errors.As(err, &gone) &&
			!errors.As(err, &invalid) && !errors.As(err, &signature) {
			// A registry that cannot be reached does not hold a Suite whose release is recorded: the record
			// is kept, and checked when the registry answers.
			continue
		}
		return err
	}
	return nil
}

// compareOrZero is release.Compare for versions that were already compared once.
func compareOrZero(a, b string) int {
	c, _ := release.Compare(a, b)
	return c
}

// setRelease sets the ReleaseResolved condition of a Suite.
func (r *SuiteReconciler) setRelease(s *lasuitev1alpha1.Suite, ok bool, reason, message string) {
	status := metav1.ConditionFalse
	if ok {
		status = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionReleaseResolved,
		Status: status, ObservedGeneration: s.Generation, Reason: reason, Message: message})
}

// warnReasons are the reasons of ReleaseResolved that a Warning event says.
var warnReasons = []string{lasuitev1alpha1.ReasonSignatureMissing, lasuitev1alpha1.ReasonSignatureInvalid,
	lasuitev1alpha1.ReasonDigestMismatch, lasuitev1alpha1.ReasonReleaseDigestGone,
	lasuitev1alpha1.ReasonRecordedDigestInvalid, lasuitev1alpha1.ReasonDowngradeRefused, lasuitev1alpha1.ReasonUpgradePathMissing,
	lasuitev1alpha1.ReasonOperatorTooOld, lasuitev1alpha1.ReasonInvalidSpec, lasuitev1alpha1.ReasonUpgradeBackupFailed,
	lasuitev1alpha1.ReasonUpgradeWithoutBackup}

// announceGate says in a Warning event that the gate refuses, once the status that says so is
// written. It speaks when the reason or the message changes, not at every reconcile.
func (r *SuiteReconciler) announceGate(s *lasuitev1alpha1.Suite, before *metav1.Condition) {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
	if r.Recorder == nil || c == nil || !slices.Contains(warnReasons, c.Reason) {
		return
	}
	if before != nil && before.Reason == c.Reason && before.Message == c.Message {
		return
	}
	r.Recorder.Eventf(s, nil, corev1.EventTypeWarning, c.Reason, "Upgrade", "%s", c.Message)
}

// appsOutcome is what reconcileApps tells the Suite about its apps.
type appsOutcome struct {
	// applied is true when every enabled app has been applied with spec.version in this
	// reconcile: none is held back, waiting for its turn, in conflict or not made yet.
	applied bool
	// available is true when every enabled app is Available with its generation observed.
	available bool
}

// recordVersion sets status.version, the suite release that the Suite runs, so that the gate
// protects it afterwards. A first install records it as soon as every app has been applied
// with it, available or not: a Suite that never becomes Available is still on that release. An
// upgrade records it only when every app runs the new release, is Available with its
// generation observed, and AppsReady says so for this generation. Nothing is recorded while
// the gate holds the Suite or does not resolve its release.
func recordVersion(s *lasuitev1alpha1.Suite, out appsOutcome) {
	if frozen(s) || !out.applied || s.Status.Version == suiteVersion(s) {
		return
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved); c != nil &&
		c.Status != metav1.ConditionTrue {
		return
	}
	if s.Status.Version == "" {
		s.Status.Version = suiteVersion(s)
		return
	}
	ready := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
	if out.available && ready != nil && ready.Status == metav1.ConditionTrue && ready.ObservedGeneration == s.Generation {
		s.Status.Version = suiteVersion(s)
		if u := s.Status.Upgrade; u != nil && u.To == s.Status.Version {
			s.Status.Upgrade = nil
		}
	}
}

// upgradeOrder is the order in which the apps of a Suite move to a new release: the file
// scanner that the others call, then Drive, Docs and Messages (ADR-0006), then Grist, which calls none of them.
var upgradeOrder = []string{release.AppFileScanner, release.AppDrive, release.AppDocs, release.AppMessages, release.AppGrist}

// upgradeTurn says which app of a Suite may change release now.
type upgradeTurn struct {
	// pending is true while an app resource runs another release than the one asked for.
	pending bool
	// mover is the app that changes release in this reconcile, empty when the upgrade waits.
	mover string
	// message says where the upgrade is, such as "upgrading to 2027.1.0: Drive (2 of 4)".
	message string
}

// planUpgrade orders the move of the apps to spec.version (ADR-0021): one at a time, and the
// next one only when the previous one is Available on the new release with its generation
// observed. It looks only at the app resources that the Suite owns and that it still wants;
// an app that does not exist yet is created at once. Nothing is planned while the gate holds
// the Suite.
func (r *SuiteReconciler) planUpgrade(ctx context.Context, s *lasuitev1alpha1.Suite) (upgradeTurn, error) {
	if frozen(s) {
		return upgradeTurn{}, nil
	}
	target := suiteVersion(s)
	var enabled []suiteApp
	for _, name := range upgradeOrder {
		for _, app := range suiteApps {
			if app.name == name && app.settings(s.Spec.Apps) != nil {
				enabled = append(enabled, app)
			}
		}
	}
	var turn upgradeTurn
	first := -1
	for i, app := range enabled {
		current := app.kind.newObject()
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current)
		switch {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return upgradeTurn{}, err
		case !metav1.IsControlledBy(current, s):
			continue
		}
		old := current.GetAppSpec().Version != target
		st := current.GetAppStatus()
		available := meta.IsStatusConditionTrue(st.Conditions, lasuitev1alpha1.ConditionAvailable) &&
			st.ObservedGeneration == current.GetGeneration()
		turn.pending = turn.pending || old
		if first < 0 && (old || !available) {
			first = i
			if old {
				turn.mover = app.name
			}
		}
	}
	if turn.pending && first >= 0 {
		turn.message = fmt.Sprintf("upgrading to %s: %s (%d of %d)", target, enabled[first].kind.kind(), first+1, len(enabled))
	}
	return turn, nil
}

// reportUnverifiable logs, once for each release and each reason, a release that the operator refuses for its
// signature, so that a cluster that upgraded the operator (on automatic approval, for instance) finds in the
// log which Suites froze and why, without waiting for each of them to be looked at.
func (r *SuiteReconciler) reportUnverifiable(ctx context.Context, reference string, err error) {
	var signature *release.SignatureError
	if !errors.As(err, &signature) {
		return
	}
	if _, seen := r.reported.LoadOrStore(reference+"|"+err.Error(), true); seen {
		return
	}
	log.FromContext(ctx).Error(err, "a suite release cannot be verified: the Suites that run it are held and "+
		"keep what they run, move them to a release signed from main (see the upgrade guide)", "release", reference)
}
