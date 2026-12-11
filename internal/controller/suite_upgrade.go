/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// suiteRelease reads a suite release of the platform of a Suite, from the cache when it was
// read before: a published release never changes. It is nil without a fetcher.
func (r *SuiteReconciler) suiteRelease(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	version string) (*release.Resolved, error) {
	if r.Fetch == nil {
		return nil, nil
	}
	src := release.Source{Repository: lasuitev1alpha1.DefaultReleaseRepository, PlainHTTP: sp.Spec.Releases.PlainHTTP}
	if sp.Spec.Releases.Repository != "" {
		src.Repository = sp.Spec.Releases.Repository
	}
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

// refusals are the reasons of ReleaseResolved that keep a Suite on the release it runs.
var refusals = []string{lasuitev1alpha1.ReasonDowngradeRefused, lasuitev1alpha1.ReasonUpgradePathMissing,
	lasuitev1alpha1.ReasonOperatorTooOld}

// versionInUse is the suite release that the apps of a Suite get: the one it asks for, unless
// the upgrade gate refused it, and then the one it runs.
func versionInUse(s *lasuitev1alpha1.Suite) string {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
	if c != nil && c.Status == metav1.ConditionFalse && slices.Contains(refusals, c.Reason) && s.Status.Version != "" {
		return s.Status.Version
	}
	return s.Spec.Version
}

// gateVersion is the upgrade gate (ADR-0021): a Suite moves to another suite release only
// along a path that the release declares. It sets ReleaseResolved, and the Suite keeps the
// release it runs while the gate refuses:
//   - the release needs a later operator (OperatorTooOld);
//   - the release is older than the one in use (DowngradeRefused);
//   - the release does not list the one in use in upgradeFrom (UpgradePathMissing).
//
// A Suite that has run no release yet (status.version empty: a new Suite, or one made before
// v0.10), or that asks for the one it runs, is not gated. Where the release cannot be read,
// nothing moves either, and the gate says so: the apps report the same on their own.
func (r *SuiteReconciler) gateVersion(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) {
	if r.Fetch == nil {
		return
	}
	if s.Status.Version == s.Spec.Version {
		r.setRelease(s, true, lasuitev1alpha1.ReasonResolved, "suite release "+s.Spec.Version)
		return
	}
	resolved, err := r.suiteRelease(ctx, sp, s.Spec.Version)
	if err != nil {
		reason, _ := releaseFailure(err)
		r.setRelease(s, false, reason, err.Error())
		return
	}
	if s.Status.Version == "" {
		r.setRelease(s, true, lasuitev1alpha1.ReasonResolved, "suite release "+s.Spec.Version)
		return
	}
	running := s.Status.Version
	order, err := release.Compare(s.Spec.Version, running)
	switch {
	case err != nil:
		r.setRelease(s, false, lasuitev1alpha1.ReasonInvalidSpec, err.Error())
	case order < 0:
		r.setRelease(s, false, lasuitev1alpha1.ReasonDowngradeRefused, fmt.Sprintf(
			"suite release %s is older than %s, which the Suite runs: a downgrade is refused; "+
				"set spec.version to %s or to a later release", s.Spec.Version, running, running))
	case !slices.Contains(resolved.Release.UpgradeFrom, running):
		r.setRelease(s, false, lasuitev1alpha1.ReasonUpgradePathMissing, fmt.Sprintf(
			"suite release %s does not list %s, which the Suite runs, in its upgradeFrom (%v): "+
				"upgrade to a release that does first, or set spec.version to %s",
			s.Spec.Version, running, resolved.Release.UpgradeFrom, running))
	default:
		r.setRelease(s, true, lasuitev1alpha1.ReasonResolved, fmt.Sprintf("suite release %s, upgrading from %s",
			s.Spec.Version, running))
	}
}

// setRelease sets the ReleaseResolved condition of a Suite, and says so in an event when it
// changes from resolved to refused or the other way.
func (r *SuiteReconciler) setRelease(s *lasuitev1alpha1.Suite, ok bool, reason, message string) {
	status := metav1.ConditionFalse
	if ok {
		status = metav1.ConditionTrue
	}
	before := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved)
	changed := before == nil || before.Status != status || before.Reason != reason
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionReleaseResolved,
		Status: status, ObservedGeneration: s.Generation, Reason: reason, Message: message})
	if changed && !ok && r.Recorder != nil {
		r.Recorder.Eventf(s, nil, corev1.EventTypeWarning, reason, "Upgrade", "%s", message)
	}
}

// recordVersion sets status.version, the suite release that the Suite runs, once its apps
// are all Available on spec.version.
func recordVersion(s *lasuitev1alpha1.Suite) {
	if versionInUse(s) == s.Spec.Version &&
		meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady) {
		s.Status.Version = s.Spec.Version
	}
}

// upgradeOrder is the order in which the apps of a Suite move to a new release: the file
// scanner that the others call, then Drive, Docs and Messages (ADR-0006).
var upgradeOrder = []string{release.AppFileScanner, release.AppDrive, release.AppDocs, release.AppMessages}

// upgradeTurn says which app of a Suite may change release now.
type upgradeTurn struct {
	// pending is true while an app resource runs another release than the one in use.
	pending bool
	// mover is the app that changes release in this reconcile, empty when the upgrade waits.
	mover string
	// message says where the upgrade is, such as "upgrading to 2027.1.0: Drive (2 of 4)".
	message string
}

// planUpgrade orders the move of the apps to the release in use (ADR-0021): one at a time,
// and the next one only when the previous one is Available on the new release with its
// generation observed. It looks only at the app resources that the Suite owns and that it
// still wants; an app that does not exist yet is created at once. A Suite whose apps all run
// the release in use has no upgrade pending.
func (r *SuiteReconciler) planUpgrade(ctx context.Context, s *lasuitev1alpha1.Suite) (upgradeTurn, error) {
	target := versionInUse(s)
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
		turn.message = fmt.Sprintf("upgrading to %s: %s (%d of %d)", target, enabled[first].name, first+1, len(enabled))
	}
	return turn, nil
}
