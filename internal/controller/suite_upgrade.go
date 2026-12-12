/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"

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

// suiteRelease reads a suite release of the platform of a Suite, from the cache when it was
// read before: a published release never changes. It is nil without a fetcher.
func (r *SuiteReconciler) suiteRelease(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	version string) (*release.Resolved, error) {
	if r.Fetch == nil {
		return nil, nil
	}
	src := platformReleaseSource(sp)
	key := fmt.Sprintf("%s|%t|%s", src.Repository, src.PlainHTTP, version)
	if v, ok := r.releases.Load(key); ok {
		return v.(*release.Resolved), nil
	}
	resolved, err := r.Fetch(ctx, src, version)
	if err != nil {
		return nil, err
	}
	r.releases.Store(key, resolved)
	return resolved, nil
}

// frozen tells whether the upgrade gate holds the apps of a Suite where they are (ADR-0021).
// It does whenever the Suite has run a release (status.version) and ReleaseResolved is not
// True for spec.version: a refusal, a release that cannot be read, a backup that is not done.
// Then every app keeps the release its resource has now, and none moves, forward or back.
func frozen(s *lasuitev1alpha1.Suite) bool {
	if s.Status.Version == "" {
		return false
	}
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
	return c != nil && c.Status != metav1.ConditionTrue
}

// versionInUse is the suite release that a Suite is judged by: the one it asks for, and, while
// the gate holds it, the one it runs.
func versionInUse(s *lasuitev1alpha1.Suite) string {
	if frozen(s) {
		return s.Status.Version
	}
	return s.Spec.Version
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
	return have != "" && appRelease(s, app) == "" && have == s.Spec.Version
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
		return s.Spec.Version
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
		if v := current.GetAppSpec().Version; v != "" {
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
	target := s.Spec.Version
	others := slices.DeleteFunc(slices.Sorted(maps.Keys(in)), func(v string) bool { return v == target })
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
	resolved, err := r.suiteRelease(ctx, sp, target)
	if err != nil {
		reason, _ := releaseFailure(err)
		r.setRelease(s, false, reason, err.Error())
		return 0, nil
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
var warnReasons = []string{lasuitev1alpha1.ReasonDowngradeRefused, lasuitev1alpha1.ReasonUpgradePathMissing,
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
	if frozen(s) || !out.applied || s.Status.Version == s.Spec.Version {
		return
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved); c != nil &&
		c.Status != metav1.ConditionTrue {
		return
	}
	if s.Status.Version == "" {
		s.Status.Version = s.Spec.Version
		return
	}
	ready := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
	if out.available && ready != nil && ready.Status == metav1.ConditionTrue && ready.ObservedGeneration == s.Generation {
		s.Status.Version = s.Spec.Version
		if u := s.Status.Upgrade; u != nil && u.To == s.Status.Version {
			s.Status.Upgrade = nil
		}
	}
}

// upgradeOrder is the order in which the apps of a Suite move to a new release: the file
// scanner that the others call, then Drive, Docs and Messages (ADR-0006).
var upgradeOrder = []string{release.AppFileScanner, release.AppDrive, release.AppDocs, release.AppMessages}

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
	target := s.Spec.Version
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
