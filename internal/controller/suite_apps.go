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
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	conn "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/messages"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// suiteFieldOwner is the server-side apply field manager of the fields that a Suite owns
// on its app resources (ADR-0017). It never sends spec.values, which belongs to the user.
const suiteFieldOwner = "suite"

// appsRecheck is how often a Suite whose apps are not all Available looks at them again,
// besides the watch on the app resources.
const appsRecheck = 30 * time.Second

// suiteApp describes one app kind that a Suite composes.
type suiteApp struct {
	// name is the key of the app in a suite release, and the name of its resource.
	name string
	kind appKind
	// settings returns the settings of the app in the Suite, or nil when it is disabled.
	settings func(apps lasuitev1alpha1.SuiteApps) *lasuitev1alpha1.SuiteApp
	// build sets the spec of the app resource from the fields the Suite owns.
	build func(obj appObject, s *lasuitev1alpha1.Suite, spec lasuitev1alpha1.AppSpec)
}

// suiteApps are the apps of wave 1 that a Suite creates: Docs, Drive and Messages from
// v0.7, the file scanner from v0.8 (ADR-0018).
var suiteApps = []suiteApp{
	{name: release.AppDocs, kind: docsApp{},
		settings: func(a lasuitev1alpha1.SuiteApps) *lasuitev1alpha1.SuiteApp { return enabledApp(a.Docs) },
		build: func(obj appObject, _ *lasuitev1alpha1.Suite, spec lasuitev1alpha1.AppSpec) {
			obj.(*lasuitev1alpha1.Docs).Spec.AppSpec = spec
		}},
	{name: release.AppDrive, kind: driveApp{},
		settings: func(a lasuitev1alpha1.SuiteApps) *lasuitev1alpha1.SuiteApp { return enabledApp(a.Drive) },
		build: func(obj appObject, _ *lasuitev1alpha1.Suite, spec lasuitev1alpha1.AppSpec) {
			obj.(*lasuitev1alpha1.Drive).Spec.AppSpec = spec
		}},
	{name: release.AppMessages, kind: messagesApp{},
		settings: func(a lasuitev1alpha1.SuiteApps) *lasuitev1alpha1.SuiteApp {
			if a.Messages == nil {
				return nil
			}
			return enabledApp(&a.Messages.SuiteApp)
		},
		build: func(obj appObject, s *lasuitev1alpha1.Suite, spec lasuitev1alpha1.AppSpec) {
			m := obj.(*lasuitev1alpha1.Messages)
			m.Spec.AppSpec = spec
			m.Spec.MessagesSettings = s.Spec.Apps.Messages.MessagesSettings
		}},
	{name: release.AppGrist, kind: gristApp{},
		settings: func(a lasuitev1alpha1.SuiteApps) *lasuitev1alpha1.SuiteApp {
			if a.Grist == nil {
				return nil
			}
			return enabledApp(&a.Grist.SuiteApp)
		},
		build: func(obj appObject, s *lasuitev1alpha1.Suite, spec lasuitev1alpha1.AppSpec) {
			g := obj.(*lasuitev1alpha1.Grist)
			g.Spec.AppSpec = spec
			// The placement of the platform and of the Suite is not given to Grist (no placement in this version); one asked on the Grist entry is
			// passed on, so that the Grist refuses it and says why.
			g.Spec.Placement = s.Spec.Apps.Grist.Placement.DeepCopy()
			g.Spec.GristSettings = s.Spec.Apps.Grist.GristSettings
			if g.Spec.WorkersDomain == "" {
				// Each doc worker has a host of its own, by default under the domain of the Suite.
				g.Spec.WorkersDomain = s.Spec.Domain
			}
		}},
	{name: release.AppFileScanner, kind: fileScannerApp{},
		settings: func(a lasuitev1alpha1.SuiteApps) *lasuitev1alpha1.SuiteApp { return enabledApp(a.FileScanner) },
		build: func(obj appObject, _ *lasuitev1alpha1.Suite, spec lasuitev1alpha1.AppSpec) {
			obj.(*lasuitev1alpha1.FileScanner).Spec.AppSpec = spec
		}},
}

// gristInfrastructureReady tells whether the Valkey and the bucket of Grist are ready: Grist is not created before.
// creationWaitsFor says what the creation of the resource of an app waits for, or "" when it does not wait: the infrastructure and the
// identity of the Suite, and for Grist alone its own Valkey and documents bucket (the other apps are created and kept as they are).
func creationWaitsFor(app string, ready bool, s *lasuitev1alpha1.Suite) string {
	switch {
	case !ready:
		return "the infrastructure and the identity of the Suite"
	case app == release.AppGrist && !gristInfrastructureReady(s):
		return "its Valkey and its documents bucket: see GristInfrastructureReady"
	}
	return ""
}

func gristInfrastructureReady(s *lasuitev1alpha1.Suite) bool {
	return meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionGristInfrastructureReady)
}

func enabledApp(a *lasuitev1alpha1.SuiteApp) *lasuitev1alpha1.SuiteApp {
	if a == nil || !a.Enabled {
		return nil
	}
	return a
}

// reconcileApps creates, updates and deletes the app resources of a Suite, and reports
// them in status.apps and the AppsReady condition (ADR-0017). An app resource is created
// once the infrastructure and the identity of the Suite are ready, so that its connection
// Secrets exist; an existing one is kept in step whatever their state. A Suite whose apps
// sign in nobody (identity.SignsIn: a file scanner alone, for instance) has no identity to
// wait for: reconcileIdentity removes IdentityReady, and the infrastructure is enough.
func (r *SuiteReconciler) reconcileApps(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, appsOutcome, error) {
	ready := meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady) &&
		(!identity.SignsIn(s) || meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady))
	// The apps that the Suite no longer enables go first: a Secret that the Suite cannot write must not keep them running.
	if err := r.deleteDisabledApps(ctx, s); err != nil {
		return 0, appsOutcome{}, err
	}
	if err := r.writeAppsSecrets(ctx, s); err != nil {
		return 0, appsOutcome{}, fmt.Errorf("write the apps Secret: %w", err)
	}
	scanning, err := r.writeFileScannerSecrets(ctx, s)
	if err != nil {
		return 0, appsOutcome{}, fmt.Errorf("write the Secrets of the file scanner: %w", err)
	}
	turn, err := r.planUpgrade(ctx, s)
	if err != nil {
		return 0, appsOutcome{}, err
	}
	var statuses []lasuitev1alpha1.SuiteAppStatus
	var conflicts, waiting []string
	var refused []appRefusal
	status := func(app, url, chartVersion string, ready bool) lasuitev1alpha1.SuiteAppStatus {
		return lasuitev1alpha1.SuiteAppStatus{Name: app, URL: url, ChartVersion: chartVersion,
			Release: appRelease(s, app), Ready: ready}
	}
	// applied: every enabled app got spec.version in this pass; available: every one is Available.
	out := appsOutcome{applied: true, available: true}
	for _, app := range suiteApps {
		settings := app.settings(s.Spec.Apps)
		if r.gristIsOff(app, settings) {
			// The kind is off in this operator: a Suite that enables it creates nothing for it and says why. A Suite that does not enable it goes on below: a Grist that it made is
			// deleted, whatever the flag says, so that nothing stays deployed (review S-F).
			waiting = append(waiting, app.name+" ("+gristDisabled+")")
			out.applied, out.available = false, false
			continue
		}
		current := app.kind.newObject()
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current)
		switch {
		case err != nil && !apierrors.IsNotFound(err):
			return 0, appsOutcome{}, err
		case settings == nil:
			// Deleted by deleteDisabledApps.
			continue
		case err == nil && !metav1.IsControlledBy(current, s):
			conflicts = append(conflicts, fmt.Sprintf("%s %s exists and was not created by the Suite", app.kind.kind(), app.name))
			out.applied, out.available = false, false
			continue
		case err != nil && creationWaitsFor(app.name, ready, s) != "":
			waiting = append(waiting, app.name+" (waiting for "+creationWaitsFor(app.name, ready, s)+")")
			out.applied, out.available = false, false
			continue
		}

		var existing appObject
		if err == nil {
			existing = current
		}
		version, wait, err := r.decideRelease(ctx, s, app, existing, turn)
		if err != nil {
			return 0, appsOutcome{}, err
		}
		if wait {
			// Not its turn: the apps move to the new release one at a time, in order. A resource that the Suite has not recorded
			// is recorded now if it is equal, so that its reconciler goes on (drift, rolls) while it waits.
			conflict, err := r.recordWhileWaiting(ctx, s, sp, app, settings, scanning[app.name], existing)
			if err != nil {
				return 0, appsOutcome{}, err
			}
			if conflict != "" {
				conflicts = append(conflicts, conflict)
			}
			st := current.GetAppStatus()
			statuses = append(statuses, status(app.name, st.URL, st.ChartVersion, false))
			waiting = append(waiting, app.name)
			out.applied, out.available = false, false
			continue
		}
		out.applied = out.applied && version == suiteVersion(s)
		desired := suiteAppObject(s, sp, app, settings, scanning[app.name], version)
		conflict, err := r.putApp(ctx, s, app, desired, existing, current)
		if err != nil {
			return 0, appsOutcome{}, err
		}
		if conflict != "" {
			conflicts = append(conflicts, conflict)
			out.applied, out.available = false, false
			continue
		}

		if err := r.clearStaleAdmin(ctx, s, current); err != nil {
			return 0, appsOutcome{}, err
		}
		st := current.GetAppStatus()
		available := meta.IsStatusConditionTrue(st.Conditions, lasuitev1alpha1.ConditionAvailable) &&
			st.ObservedGeneration == current.GetGeneration()
		statuses = append(statuses, status(app.name, st.URL, st.ChartVersion, available))
		if !available {
			out.available = false
			if reason := refusalOf(current); reason != "" {
				refused = append(refused, appRefusal{app.name, reason})
				continue
			}
			waiting = append(waiting, app.name)
		}
	}
	s.Status.Apps = statuses

	cond := appsReadyCondition(s, conflicts, refused, waiting, len(statuses), turn)
	meta.SetStatusCondition(&s.Status.Conditions, cond)
	if cond.Status != metav1.ConditionTrue {
		return appsRecheck, out, nil
	}
	return 0, out, nil
}

// recordWhileWaiting records an app that is waiting for its turn and that the Suite has not recorded, when it is equal, so that its reconciler goes on
// (drift, rolls) while it waits; it returns the conflict that stops that, or "".
func (r *SuiteReconciler) recordWhileWaiting(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, app suiteApp,
	settings *lasuitev1alpha1.SuiteApp, scanning bool, existing appObject) (string, error) {
	if existing == nil || recordedBy(s, existing) {
		return "", nil
	}
	return r.recordWaiting(ctx, s, app, suiteAppObject(s, sp, app, settings, scanning, existing.GetAppSpec().Version), existing)
}

// decideRelease says which suite release the Suite writes on an app resource, or that the app
// waits for its turn. It writes the release down in the status before the app can see it: the app
// applies only a release that the status of its Suite names.
//
// An app that runs a release which the Suite wrote (or one that an earlier operator could have
// written, when the Suite has no record of what it wrote) is not moved before its turn. A release that no status names, written
// by a user on an app that is not at its turn, is put back to the one the Suite wrote.
func (r *SuiteReconciler) decideRelease(ctx context.Context, s *lasuitev1alpha1.Suite, app suiteApp,
	existing appObject, turn upgradeTurn) (version string, wait bool, err error) {
	have := ""
	if existing != nil {
		have = existing.GetAppSpec().Version
	}
	trusted := existing != nil && trustedRelease(s, app.name, have)
	if turn.pending && trusted && have != suiteVersion(s) && app.name != turn.mover {
		if appRelease(s, app.name) == "" && have == s.Status.Version {
			// An app made by an earlier operator that waits for its turn is recorded at once: until
			// it is, spec.version would pass for a release that operator wrote.
			setAppRelease(s, app.name, have)
			if err := r.persistStatus(ctx, s); err != nil {
				return "", false, fmt.Errorf("record the release of %s: %w", app.name, err)
			}
		}
		return "", true, nil
	}
	version = appVersion(s, app.name, existing)
	if turn.pending && existing != nil && !trusted && app.name != turn.mover {
		version = cmpOr(appRelease(s, app.name), s.Status.Version)
	}
	if version == "" {
		// A Suite that has run no release and is held (a pin that differs from the record) has none to give.
		return "", true, nil
	}
	if appRelease(s, app.name) != version {
		setAppRelease(s, app.name, version)
		if err := r.persistStatus(ctx, s); err != nil {
			return "", false, fmt.Errorf("record the release of %s: %w", app.name, err)
		}
	}
	return version, false, nil
}

// persistStatus writes now the records that the apps read from the status of a Suite (the release it runs, the digests it
// resolved, the upgrade, the release written on each app), on top of the status that is stored: the conditions of the pass
// are not written, since they are only half settled in the middle of it and a watcher would see an Available that the end of
// the pass takes back. The object keeps its in-memory status but for the resource version, so that the write at the end of
// the reconcile still goes through.
func (r *SuiteReconciler) persistStatus(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	written := &lasuitev1alpha1.Suite{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(s), written); err != nil {
		return err
	}
	// The write is conditional on the version that this pass read: a pass that began from a stale cache must not put an older
	// record over a newer one (status.version rolling back would make the gate accept a release the Suite no longer names).
	// The conflict requeues the pass.
	written.ResourceVersion = s.ResourceVersion
	stored := written.Status.DeepCopy()
	written.Status.Version = s.Status.Version
	written.Status.ReleaseDigests = maps.Clone(s.Status.ReleaseDigests)
	written.Status.Upgrade = s.Status.Upgrade.DeepCopy()
	written.Status.Realm = s.Status.Realm
	written.Status.Apps = slices.Clone(s.Status.Apps)
	written.Status.CreatedApps = maps.Clone(s.Status.CreatedApps)
	// The record that this pass wrote (persistRecordLive) is in s: a cache that has not seen that write yet must not take it back
	// (S-j of lsn-main's review of 72625407).
	written.Status.ManagedIdentity = s.Status.ManagedIdentity.DeepCopy()
	if equality.Semantic.DeepEqual(stored, &written.Status) {
		return nil
	}
	if err := r.Status().Update(ctx, written, strictFields); err != nil {
		return crdsTooOld(err, "the status of Suite "+identity.Owner(s))
	}
	s.ResourceVersion = written.ResourceVersion
	return nil
}

// refusalReasons are the reasons of an app that refuses to apply what it was given: the Suite reports them as they are, with the
// name of the app, so that the refusal shows where the platform looks.
var refusalReasons = []string{lasuitev1alpha1.ReasonPolicyRefused, lasuitev1alpha1.ReasonAppConflict}

// genericConflictExit is the exit of a conflict of an app that the Suite can take back.
const genericConflictExit = ": the Suite does not manage it. Put the fields back, or delete the resource with --cascade=orphan (never the " +
	"default cascade for Messages, whose Secret of generated keys holds the salt key of its database), and the Suite creates its own; the " +
	"new app takes the Secret <name>-generated left behind only once a namespace admin sets lasuite.startx.fr/generated-for on it to the " +
	"UID of the new app (user guide)"

// conflictMessage joins the conflicts of the apps; the generic exit is added to those that do not carry their own (the conflicts of
// Grist, whose exit is not that one: review A-1 of lsn-security).
func conflictMessage(conflicts []string) string {
	var generic, own []string
	for _, c := range conflicts {
		if strings.HasPrefix(c, gristKind+" ") && (strings.Contains(c, " is not the one that the Suite created") ||
			strings.Contains(c, " is not created: the claims ")) {
			own = append(own, c)
		} else {
			generic = append(generic, c)
		}
	}
	var parts []string
	if len(generic) > 0 {
		parts = append(parts, strings.Join(generic, "; ")+genericConflictExit)
	}
	return strings.Join(append(parts, own...), "; ")
}

// appRefusal is an app of a Suite that refuses to apply, and its reason.
type appRefusal struct{ app, reason string }

// appsReadyCondition says whether the app resources of a Suite are all there and Available,
// and where an upgrade is.
func appsReadyCondition(s *lasuitev1alpha1.Suite, conflicts []string, refused []appRefusal, waiting []string, count int,
	turn upgradeTurn) metav1.Condition {
	cond := metav1.Condition{Type: lasuitev1alpha1.ConditionAppsReady, ObservedGeneration: s.Generation}
	switch {
	case len(conflicts) > 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, lasuitev1alpha1.ReasonAppConflict
		cond.Message = conflictMessage(conflicts)
	case len(refused) > 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, refused[0].reason
		names := make([]string, 0, len(refused))
		for _, r := range refused {
			names = append(names, r.app+" ("+r.reason+")")
		}
		cond.Message = "refused by the app, nothing applied: " + strings.Join(names, ", ") + "; see the conditions of the app"
	case len(waiting) > 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, lasuitev1alpha1.ReasonAppsNotReady
		cond.Message = "not Available yet: " + strings.Join(waiting, ", ")
		if turn.message != "" {
			cond.Message = turn.message + "; not Available yet: " + strings.Join(waiting, ", ")
		}
	default:
		cond.Status, cond.Reason = metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled
		cond.Message = fmt.Sprintf("%d app(s) Available", count)
	}
	return cond
}

// appsStep reconciles the app resources of a Suite, reports them in its conditions, and
// records the release that the Suite runs once they run it (recordVersion).
func (r *SuiteReconciler) appsStep(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	after, out, err := r.reconcileApps(ctx, s, sp)
	followApps(s)
	if err == nil {
		recordVersion(s, out)
	}
	return after, err
}

// suiteAppObject is the app resource that a Suite computes for one of its apps: every field that the Suite owns (ADR-0017), and
// no spec.values. The Suite writes it, and the app reconciler renders a Suite-managed app from it, never from the owned fields of
// the resource. scanning tells that the apps Secret of Docs or Drive points to the file scanner, and version is the suite release
// that the app resource gets (see appVersion).
func suiteAppObject(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, app suiteApp,
	settings *lasuitev1alpha1.SuiteApp, scanning bool, version string) appObject {
	obj := app.kind.newObject()
	obj.SetName(app.name)
	obj.SetNamespace(s.Namespace)
	app.build(obj, s, suiteOwnedSpec(s, sp, app.name, settings, scanning, version))
	if m, ok := obj.(*lasuitev1alpha1.Messages); ok {
		inboundLoadBalancer(m, sp)
	}
	// build copies pointers, maps and slices of the Suite and of its platform: the copy shares nothing with them, so that what
	// is done to the app resource never reaches the Suite.
	return obj.DeepCopyObject().(appObject)
}

// suiteOwnedSpec is the part of an app resource that the Suite owns (ADR-0017).
//
// scanning tells that the apps Secret of Docs or Drive points to the file scanner, and version
// is the suite release that the app resource gets (see appVersion).
func suiteOwnedSpec(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, app string,
	settings *lasuitev1alpha1.SuiteApp, scanning bool, version string) lasuitev1alpha1.AppSpec {
	openshift := sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift
	spec := lasuitev1alpha1.AppSpec{
		AppSettings: lasuitev1alpha1.AppSettings{
			Hostname:   settings.Hostname,
			Chart:      settings.Chart,
			Placement:  appPlacement(sp, s, settings.Placement),
			Components: settings.Components,
		},
		Version:     version,
		Connections: appConnections(s, app, scanning),
		OpenShift:   &openshift,
		SuiteValues: settings.Values,
	}
	switch {
	case app == release.AppFileScanner:
		// The file scanner is reached inside the cluster only (ADR-0018).
		spec.Hostname = ""
	case spec.Hostname == "":
		spec.Hostname = app + "." + s.Spec.Domain
	}
	spec.Release = suiteAppRelease(sp)
	return spec
}

// putApp applies the owned fields of an app resource of the Suite, and records it. A resource that the Suite controls and did not
// record (made before v0.11, a crash after the create, a restore) becomes the Suite's only if every owned field is what the Suite
// computes (record-on-equal); otherwise nothing is applied or recorded, and the conflict names the fields. A resource created in
// this pass is the Suite's once the status that records its UID is written. current holds the resource as read after the apply.
func (r *SuiteReconciler) putApp(ctx context.Context, s *lasuitev1alpha1.Suite, app suiteApp, desired, existing,
	current appObject) (string, error) {
	if existing != nil {
		// The record and the apply go by name: the object read from the cache must still be the one there, or a team app made
		// again under that name since would be recorded or taken over. A difference stops the pass, and the next one reads again.
		live := app.kind.newObject()
		if err := r.reader().Get(ctx, client.ObjectKeyFromObject(existing), live); err != nil {
			return "", fmt.Errorf("read %s %s before the apply: %w", app.kind.kind(), app.name, err)
		}
		if live.GetUID() != existing.GetUID() {
			return "", fmt.Errorf("%s %s was replaced since it was read: the pass reads it again", app.kind.kind(), app.name)
		}
	}
	if existing != nil && !recordedBy(s, existing) {
		if app.recordsOnlyWhatItCreates() {
			return notCreatedBySuite(app), nil
		}
		if diff := recordableDiff(s, app, desired, existing); len(diff) > 0 {
			return appDiffers(app, diff), nil
		}
		if err := r.recordApp(ctx, s, app.name, existing.GetUID()); err != nil {
			return "", err
		}
	}
	if existing == nil && app.name == release.AppGrist {
		// A new Grist would mount the claims of that name that are there before it (made by hand, restored, or left by a chart
		// that kept them): any of them is not its own. Nothing is created, and nothing is deleted (decision of the user on residual
		// 19 of ADR-0031).
		claims, err := staleGristClaims(ctx, r.reader(), s.Namespace, app.name, time.Time{})
		if err != nil {
			return "", fmt.Errorf("read the claims of %s %s: %w", app.kind.kind(), app.name, err)
		}
		if len(claims) > 0 {
			return fmt.Sprintf("%s %s is not created: the claims %s exist, which its doc workers would mount and which it did not "+
				"make; they belong to no Grist resource: delete these claims (user guide, troubleshooting), and the Suite creates its "+
				"Grist", app.kind.kind(), app.name, claimsNamed(claims)), nil
		}
	}
	if existing == nil {
		// Create, never apply: an apply would take over a resource of that name that the cache has not seen yet (a standalone
		// app of a team) and the record would call it the Suite's. AlreadyExists stops the pass, and the next one reads it,
		// unless the resource is the one that this Suite created and recorded, which the cache has not seen yet.
		err := r.createApp(ctx, s, app, desired)
		if apierrors.IsAlreadyExists(err) {
			live := app.kind.newObject()
			if r.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, live) == nil &&
				metav1.IsControlledBy(live, s) && recordedBy(s, live) {
				err = r.applyApp(ctx, s, desired)
			}
		}
		if err != nil {
			return "", err
		}
	} else if err := r.applyApp(ctx, s, desired); err != nil {
		return "", fmt.Errorf("apply %s %s: %w", app.kind.kind(), app.name, err)
	}
	// Read it back, without the cache: an apply that changed the spec makes the status of the app stale, and the record and the
	// write back need the resource as it is now.
	reader := client.Reader(r.Client)
	if r.APIReader != nil {
		reader = r.APIReader
	}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current); err != nil {
		// Not found just after the apply: look again, never go on as if it were there.
		return "", fmt.Errorf("read %s %s after the apply: %w", app.kind.kind(), app.name, err)
	}
	if err := r.writeBackOwned(ctx, s, app, desired, current); err != nil {
		return "", fmt.Errorf("write back %s %s: %w", app.kind.kind(), app.name, err)
	}
	return "", nil
}

// appDiffers is the AppConflict entry of a resource that the Suite controls and does not record: the fields only, never a value.
func appDiffers(app suiteApp, diff []string) string {
	return fmt.Sprintf("%s %s differs from what the Suite writes in %s", app.kind.kind(), app.name, strings.Join(diff, ", "))
}

// refusalOf is the reason of an app that refuses to apply what it was given, for its current generation, or "".
func refusalOf(a appObject) string {
	c := meta.FindStatusCondition(a.GetAppStatus().Conditions, lasuitev1alpha1.ConditionDegraded)
	if c != nil && c.Status == metav1.ConditionTrue && slices.Contains(refusalReasons, c.Reason) &&
		c.ObservedGeneration == a.GetGeneration() {
		return c.Reason
	}
	return ""
}

// recordApp records the UID of an app resource as the one that the Suite manages, and writes the status at once: the app counts
// as the Suite's only once the record is stored.
func (r *SuiteReconciler) recordApp(ctx context.Context, s *lasuitev1alpha1.Suite, name string, uid types.UID) error {
	if !recordApp(s, name, uid) {
		return nil
	}
	if err := r.persistStatus(ctx, s); err != nil {
		return fmt.Errorf("record the app %s: %w", name, err)
	}
	return nil
}

// writeBackOwned puts back the owned fields of a Suite-managed app that the apply of the Suite leaves as they are: a field that
// the Suite does not set (spec.release with no release source on the platform, a connection that it does not give, a chart, a
// placement) and that someone else wrote. The server-side apply of the Suite only takes the fields that it sends. The spec is
// replaced with the Suite's, spec.values kept, and the write is conditional on the version read.
func (r *SuiteReconciler) writeBackOwned(ctx context.Context, s *lasuitev1alpha1.Suite, app suiteApp, desired, current appObject) error {
	want := desired.DeepCopyObject().(appObject)
	if len(suiteOwnedDiff(s, app, want, current)) == 0 {
		return nil
	}
	takeSuiteSpec(current, want)
	return r.Update(ctx, current, client.FieldOwner(suiteFieldOwner))
}

// deleteDisabledApps deletes the resources of the apps that the Suite does not enable (deleteDisabledApp), and the Grist that the Suite made while this operator does not run Grist (the flag
// --enable-grist is off): D4 of the user (2026-12-22), the flag is a kill switch for what the Suite made, exactly as a disable of Grist in the Suite is. Only the Grist resource goes, and
// with it the workloads of its release; the database, the bucket, the Valkey and its volume, the claims and the Secrets stay (deleteDisabledApp).
func (r *SuiteReconciler) deleteDisabledApps(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	for _, app := range suiteApps {
		if settings := app.settings(s.Spec.Apps); settings != nil && !r.gristIsOff(app, settings) {
			continue
		}
		current := app.kind.newObject()
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current)
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		// A disabled app: the resource that the Suite controls by UID goes, whoever created it, and with it the objects of its
		// chart; its record goes too.
		if err := r.deleteDisabledApp(ctx, s, app, current, err == nil); err != nil {
			return err
		}
	}
	return nil
}

// deleteDisabledApp deletes the resource of an app that the Suite no longer enables, when the Suite controls it by UID, and
// removes its record. A Messages takes its Secret of generated keys with it, the salt key of its database included: the event
// names the backup of the user guide.
func (r *SuiteReconciler) deleteDisabledApp(ctx context.Context, s *lasuitev1alpha1.Suite, app suiteApp, current appObject,
	exists bool) error {
	if exists && metav1.IsControlledBy(current, s) && !current.GetDeletionTimestamp().IsZero() {
		// Already being deleted (a finalizer of someone else holds it): no second delete, and no second event. The workloads of a Grist are another matter: while a finalizer of someone else holds the
		// resource the garbage collector does not remove them (the default propagation deletes the dependents after the owner), and they keep running. The delete is issued again, once, in the
		// foreground, which the API server turns into the finalizer foregroundDeletion on a resource that is already being deleted, so that the dependents go first; the Suite says when something
		// else still holds it.
		if app.name == release.AppGrist {
			if err := r.deleteGristInTheForeground(ctx, s, current); err != nil {
				return err
			}
		}
		return r.forgetApp(ctx, s, app.name)
	}
	if exists && metav1.IsControlledBy(current, s) {
		// The read may be stale: the delete holds only for the very object that was read, by UID and resource version. Another
		// object of that name (a standalone Messages made since, with its salt key) is a Conflict, and the pass reads again.
		uid, version := current.GetUID(), current.GetResourceVersion()
		opts := []client.DeleteOption{client.Preconditions{UID: &uid, ResourceVersion: &version}}
		if app.name == release.AppGrist {
			// The workloads go before the resource, whatever other finalizer holds it: a kill switch that leaves the pods running behind a finalizer is no stop.
			opts = append(opts, client.PropagationPolicy(metav1.DeletePropagationForeground))
		}
		err := r.Delete(ctx, current, opts...)
		switch {
		case apierrors.IsNotFound(err):
			return r.forgetApp(ctx, s, app.name)
		case err != nil:
			return err
		}
		if app.name == release.AppGrist {
			r.warn(s, "GristDeleted", "Grist %s is deleted, with its workloads: the Suite disables it, or this operator runs without --enable-grist. Its database, its bucket, its Valkey with "+
				"its volume, the claims of its doc workers and the Secrets of its database, its cache and its storage stay until you remove them; its Keycloak client and its oidc Secret go with the Grist (user guide, infrastructure)", app.name)
		}
		if app.name == release.AppMessages {
			r.warn(s, "MessagesDeleted", "Messages %s is disabled in the Suite and is deleted, with its Secret %s: the salt key of "+
				"its database goes with it. Restore that Secret from its backup before Messages is enabled again (user guide, "+
				"upgrading, Backups of the databases)", app.name, messages.GeneratedSecretName(app.name))
		}
	}
	return r.forgetApp(ctx, s, app.name)
}

// deleteGristInTheForeground asks again, for a Grist of the Suite that is already being deleted, that its dependents go first (foreground deletion), unless the finalizer foregroundDeletion is there
// already. The Suite says in an event, with no name, when a finalizer that is not one of the deletion holds the Grist: whoever wrote it removes it, or the workloads stay until then.
func (r *SuiteReconciler) deleteGristInTheForeground(ctx context.Context, s *lasuitev1alpha1.Suite, current appObject) error {
	foreign := 0
	foreground := false
	for _, f := range current.GetFinalizers() {
		switch f {
		case metav1.FinalizerDeleteDependents:
			foreground = true
		case metav1.FinalizerOrphanDependents:
		default:
			foreign++
		}
	}
	if !foreground {
		uid := current.GetUID()
		err := r.Delete(ctx, current, client.Preconditions{UID: &uid}, client.PropagationPolicy(metav1.DeletePropagationForeground))
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	if foreign > 0 {
		r.warn(s, "GristDeleteHeld", "Grist %s is being deleted and %d finalizer(s) that are not the operator's hold it: its workloads are deleted first, and the Grist resource itself stays until "+
			"the holder of the finalizer lets it go (check that its pods are gone)", current.GetName(), foreign)
	}
	return nil
}

// killSwitchGrist is the first thing that a pass of a Suite does with the flag off (D4, and the review of lsn-security: an emergency stop must not wait for the rest of the pass): the Grist that the
// Suite controls is deleted whatever state the platform, the release, the infrastructure and the identity are in. It needs the Suite and the object, nothing else. Nothing is done when the flag
// is on, or when the Suite does not enable Grist (the pass of the apps deletes a disabled app, and finds nothing here).
func (r *SuiteReconciler) killSwitchGrist(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	app, ok := suiteAppFor(release.AppGrist, release.AppGrist)
	if !ok || !r.gristIsOff(app, app.settings(s.Spec.Apps)) {
		return nil
	}
	current := app.kind.newObject()
	err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current)
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return r.deleteDisabledApp(ctx, s, app, current, err == nil)
}

// tryKillSwitchGrist runs the kill switch at the start of the pass and tells which errors stop the pass. A conflict is read again on the next pass. A Forbidden is the case of a namespace that was
// un-enrolled after its Grist was made: the operator has the right to delete Grists only through the role of the tenant, so it cannot delete this one, and an error returned on every retry would
// keep the Suite from ever writing the refusal that says why (namespaceRefusal comes next). The Suite says it in an event, and the pass goes on. Any other error is returned.
func (r *SuiteReconciler) tryKillSwitchGrist(ctx context.Context, s *lasuitev1alpha1.Suite) (forbidden bool, err error) {
	err = r.killSwitchGrist(ctx, s)
	switch {
	case err == nil, apierrors.IsConflict(err):
		return false, nil
	case apierrors.IsForbidden(err):
		r.warn(s, "GristKillSwitchForbidden", "this operator may not delete Grist in this namespace (it is no longer enrolled for the platform, its right was withdrawn, or an admission policy refused the delete): "+
			"enrol the namespace again, or delete the Grist by hand; the Grist keeps running until then")
		return true, nil
	}
	return false, err
}

// forgetApp removes the record of an app that the Suite no longer enables.
func (r *SuiteReconciler) forgetApp(ctx context.Context, s *lasuitev1alpha1.Suite, name string) error {
	if _, ok := s.Status.CreatedApps[name]; ok {
		delete(s.Status.CreatedApps, name)
		return r.persistStatus(ctx, s)
	}
	return nil
}

// suiteAppRelease is the spec.release that a Suite writes on its apps: the release source of
// its platform, or none when the platform has no setting.
func suiteAppRelease(sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.ReleaseSource {
	if rel := sp.Spec.Releases; rel.Repository != "" || rel.PlainHTTP {
		return &lasuitev1alpha1.ReleaseSource{Repository: rel.Repository, PlainHTTP: rel.PlainHTTP}
	}
	return nil
}

// appConnections names the connection Secrets that the Suite writes for an app. Search
// is given once the Suite has written it (SearchReady), and the apps Secret of Docs and
// Drive once it points to the file scanner (scanning).
func appConnections(s *lasuitev1alpha1.Suite, app string, scanning bool) lasuitev1alpha1.AppConnections {
	ref := func(connection string) *corev1.LocalObjectReference {
		return &corev1.LocalObjectReference{Name: infra.SecretName(s.Name, app, connection)}
	}
	if app == release.AppFileScanner {
		// Its queue in the durable Valkey, and its keys and hosts (ADR-0018).
		return lasuitev1alpha1.AppConnections{DurableCache: ref(infra.ConnectionDurableCache),
			Apps: ref(connectionApps)}
	}
	if app == release.AppGrist {
		// Grist keeps its documents in one bucket, its sessions and the routing of its workers in a Valkey of its own (ADR-0031).
		return lasuitev1alpha1.AppConnections{
			Database:      ref(infra.ConnectionDatabase),
			Cache:         ref(infra.ConnectionCache),
			ObjectStorage: ref(infra.ConnectionObjectStorage),
			OIDC:          ref(identity.ConnectionOIDC),
		}
	}
	c := lasuitev1alpha1.AppConnections{
		Database:      ref(infra.ConnectionDatabase),
		Cache:         ref(infra.ConnectionCache),
		DurableCache:  ref(infra.ConnectionDurableCache),
		ObjectStorage: ref(infra.ConnectionObjectStorage),
		OIDC:          ref(identity.ConnectionOIDC),
	}
	if clients := s.Spec.Identity.Clients; clients != nil {
		// Connection-only identity: the Suite gives the client Secrets of the user.
		var given *corev1.LocalObjectReference
		switch app {
		case release.AppDocs:
			given = clients.Docs
		case release.AppDrive:
			given = clients.Drive
		case release.AppMessages:
			given = clients.Messages
		}
		if given != nil {
			c.OIDC = given
		}
	}
	if scanning {
		c.Apps = ref(connectionApps)
	}
	switch app {
	case release.AppDocs:
		c.CollaborationDatabase = ref(infra.ConnectionCollaborationDatabase)
	case release.AppMessages:
		if meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionSearchReady) {
			c.Search = ref(infra.ConnectionSearch)
		}
		if enabledApp(s.Spec.Apps.Drive) != nil {
			c.Apps = ref(connectionApps)
		}
	}
	return c
}

// connectionApps is the connection to the other apps of the Suite: for Messages, the URL
// of Drive; for Docs and Drive, the file scanner; for the file scanner, its keys and
// hosts.
const connectionApps = "apps"

// writeAppsSecrets writes the apps Secret of Messages when the Suite also runs Drive, with
// the public URL of Drive, and deletes it otherwise.
func (r *SuiteReconciler) writeAppsSecrets(ctx context.Context, s *lasuitev1alpha1.Suite) error {
	name := infra.SecretName(s.Name, release.AppMessages, connectionApps)
	drive := enabledApp(s.Spec.Apps.Drive)
	if s.Spec.Apps.Messages == nil || !s.Spec.Apps.Messages.Enabled || drive == nil {
		return r.deleteOwnSecret(ctx, s, name)
	}
	host := drive.Hostname
	if host == "" {
		host = release.AppDrive + "." + s.Spec.Domain
	}
	secret := &corev1.Secret{
		TypeMeta:   secretTypeMeta,
		ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: name, Labels: infra.Labels(s.Name)},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{conn.KeyDriveURL: []byte("https://" + host)},
	}
	return r.applyOwned(ctx, s, secret)
}

// driveSDKDefaults are the values that let Messages open the Drive picker, when the Suite runs both apps: Messages opens
// the picker of Drive (/sdk) in a popup and polls the relay API of Drive from its own origin. Drive serves both only with
// SDK_ENABLED, and answers the relay cross-origin only to SDK_CORS_ALLOWED_ORIGINS. They are defaults of the operator, not
// values of the user: a release that lists the values a user may set does not take them away, and does not let a user
// choose the origin. nil when the Suite does not run Messages.
func driveSDKDefaults(s *lasuitev1alpha1.Suite) map[string]any {
	m := s.Spec.Apps.Messages
	if m == nil || !m.Enabled {
		return nil
	}
	host := m.Hostname
	if host == "" {
		host = release.AppMessages + "." + s.Spec.Domain
	}
	return map[string]any{"backend": map[string]any{"envVars": map[string]any{
		"SDK_ENABLED": "true", "SDK_CORS_ALLOWED_ORIGINS": "https://" + host}}}
}

// appPlacement is the placement of an app: the platform, then the Suite, then the app,
// each field replacing the one above, in the lighter form of the app resources
// (ADR-0010, ADR-0012).
func appPlacement(sp *lasuitev1alpha1.SuitePlatform, s *lasuitev1alpha1.Suite,
	app *lasuitev1alpha1.AppPlacement) *lasuitev1alpha1.AppPlacement {
	var out lasuitev1alpha1.AppPlacement
	if p := infra.MergePlacement(sp.Spec.Placement, s.Spec.Placement); p != nil {
		out = lasuitev1alpha1.AppPlacement{NodeSelector: p.NodeSelector, Tolerations: p.Tolerations,
			PriorityClassName: p.PriorityClassName}
	}
	if app != nil {
		if len(app.NodeSelector) > 0 {
			out.NodeSelector = app.NodeSelector
		}
		if len(app.Tolerations) > 0 {
			out.Tolerations = app.Tolerations
		}
		if app.PriorityClassName != "" {
			out.PriorityClassName = app.PriorityClassName
		}
	}
	if len(out.NodeSelector) == 0 && len(out.Tolerations) == 0 && out.PriorityClassName == "" {
		return nil
	}
	return &out
}

// createApp creates an app resource of the Suite and records its UID. The UID is the one that this create returned, so the record
// holds whatever the Suite spec has become since: it is written with retries, over a fresh read of the Suite, and touches only the
// entry of this app. Without them, a Conflict on the status would leave a resource that the Suite controls and did not record, and
// a change of the Suite before the next pass would make it an AppConflict for good.
func (r *SuiteReconciler) createApp(ctx context.Context, s *lasuitev1alpha1.Suite, app suiteApp, obj appObject) error {
	if err := controllerutil.SetControllerReference(s, obj, r.Scheme); err != nil {
		return err
	}
	obj.SetLabels(map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue})
	if err := r.Create(ctx, obj, client.FieldOwner(suiteFieldOwner)); err != nil {
		return fmt.Errorf("create %s %s: %w", app.kind.kind(), app.name, err)
	}
	uid := obj.GetUID()
	reader := client.Reader(r.Client)
	if r.APIReader != nil {
		reader = r.APIReader
	}
	read := s.ResourceVersion
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &lasuitev1alpha1.Suite{}
		if err := reader.Get(ctx, client.ObjectKeyFromObject(s), fresh); err != nil {
			return err
		}
		if fresh.UID != s.UID {
			return fmt.Errorf("the Suite %s was replaced while it created %s %s", s.Name, app.kind.kind(), app.name)
		}
		unchanged := fresh.ResourceVersion == read
		if !recordApp(fresh, app.name, uid) {
			return nil
		}
		if err := r.Status().Update(ctx, fresh, strictFields); err != nil {
			return crdsTooOld(err, "the status of Suite "+identity.Owner(s))
		}
		// The pass goes on from its own read: it takes the new version only when nobody wrote the Suite in between, so that its
		// final write still fails on a Suite that changed under it.
		if unchanged {
			s.ResourceVersion = fresh.ResourceVersion
		}
		return nil
	})
	if err != nil {
		// Not recorded, the resource would be the Suite's in nothing but its controller reference, and an AppConflict once the
		// Suite changes. It goes, by UID: the next pass creates it again.
		if derr := r.Delete(ctx, obj, client.Preconditions{UID: &uid}); client.IgnoreNotFound(derr) != nil {
			return fmt.Errorf("record the app %s: %w; and delete it: %w", app.name, err, derr)
		}
		return fmt.Errorf("record the app %s: %w", app.name, err)
	}
	recordApp(s, app.name, uid)
	return nil
}

// applyApp server-side applies the fields of an app resource that the Suite owns, with
// the field manager suite and a controller reference to the Suite. spec.values is never
// sent, so the user keeps it.
func (r *SuiteReconciler) applyApp(ctx context.Context, s *lasuitev1alpha1.Suite, obj appObject) error {
	if err := controllerutil.SetControllerReference(s, obj, r.Scheme); err != nil {
		return err
	}
	obj.SetLabels(map[string]string{lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue})
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{Object: m}
	gvk, err := r.GroupVersionKindFor(obj)
	if err != nil {
		return err
	}
	u.SetGroupVersionKind(gvk)
	delete(u.Object, "status")
	unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	unstructured.RemoveNestedField(u.Object, "spec", "values")
	return r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(suiteFieldOwner), client.ForceOwnership)
}

// recordWaiting records an app that waits for its turn and that the Suite has not recorded, when it is equal to what the Suite
// writes, so that its reconciler goes on (drift, rolls) while it waits; or gives the conflict that stops it.
func (r *SuiteReconciler) recordWaiting(ctx context.Context, s *lasuitev1alpha1.Suite, app suiteApp, waitingAt, existing appObject) (string, error) {
	if app.recordsOnlyWhatItCreates() {
		return notCreatedBySuite(app), nil
	}
	if diff := recordableDiff(s, app, waitingAt, existing); len(diff) > 0 {
		return appDiffers(app, diff), nil
	}
	return "", r.recordApp(ctx, s, app.name, existing.GetUID())
}

// recordsOnlyWhatItCreates: the Suite records an app of this kind only when it created it itself, in the pass that creates it
// (createApp), never one that it finds equal (record-on-equal). Grist (decision of lsn-main on the review of lsn-security,
// 2026-12-20): no Grist of an earlier operator exists to take over, and a Grist that a team ran before (its generated Secret, the
// claims of its doc workers, the last check of its pods) must not become the Suite's.
func (a suiteApp) recordsOnlyWhatItCreates() bool {
	return a.name == release.AppGrist
}

// notCreatedBySuite is the conflict of an app that the Suite controls and did not record, of a kind that it records only when it
// creates it: the exit is to delete it, and the Suite creates its own.
func notCreatedBySuite(app suiteApp) string {
	return fmt.Sprintf("%s %s is not the one that the Suite created (it is not recorded in status.createdApps): delete it with the "+
		"default cascade (not --cascade=orphan, which would leave its StatefulSet and its claims), then the claims of its doc workers "+
		"that are left, and the Suite creates its own; the data in its bucket and its database stays", app.kind.kind(), app.name)
}

// gristIsOff: the Suite enables Grist while the kind is off in this operator (--enable-grist).
func (r *SuiteReconciler) gristIsOff(app suiteApp, settings *lasuitev1alpha1.SuiteApp) bool {
	return app.name == release.AppGrist && !r.EnableGrist && settings != nil
}

// clearStaleAdmin makes the leaf adminEmail of a Grist that the Suite made what the Suite says: the pods read the Suite's value whatever the leaf holds (effectiveAdminEmail), but a leaf that someone else wrote,
// or that the Suite no longer sets, would show an administrator that is none. Server-side apply cannot remove a field that another manager wrote, nor write an empty one (the schema refuses it): a patch does.
func (r *SuiteReconciler) clearStaleAdmin(ctx context.Context, s *lasuitev1alpha1.Suite, current appObject) error {
	g, ok := current.(*lasuitev1alpha1.Grist)
	if !ok || s.Spec.Apps.Grist == nil || g.Spec.AdminEmail == s.Spec.Apps.Grist.AdminEmail {
		return nil
	}
	patch := client.MergeFrom(g.DeepCopy())
	g.Spec.AdminEmail = s.Spec.Apps.Grist.AdminEmail
	return r.Patch(ctx, g, patch, client.FieldOwner(suiteFieldOwner))
}

// followApps makes a Suite that is otherwise Available wait for its apps: Progressing
// while one is not Available, Degraded when one has a name conflict or refuses to apply.
func followApps(s *lasuitev1alpha1.Suite) {
	if !meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
		return
	}
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
	if c == nil || c.Status == metav1.ConditionTrue {
		return
	}
	state := stateProgressing
	if slices.Contains(refusalReasons, c.Reason) {
		state = stateDegraded
	}
	setState(&s.Status.Conditions, s.Generation, state, c.Reason, c.Message)
}

// inboundLoadBalancer gives the inbound SMTP Service of Messages the LoadBalancer settings
// of the platform, unless the Suite sets its own.
func inboundLoadBalancer(m *lasuitev1alpha1.Messages, sp *lasuitev1alpha1.SuitePlatform) {
	in := m.Spec.Inbound
	if in == nil || in.LoadBalancer != nil || sp.Spec.Network.LoadBalancer == nil {
		return
	}
	in = in.DeepCopy()
	in.LoadBalancer = sp.Spec.Network.LoadBalancer.DeepCopy()
	m.Spec.Inbound = in
}
