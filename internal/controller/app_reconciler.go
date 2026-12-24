/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"helm.sh/helm/v4/pkg/chart/common"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/apply"
	conn "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/grist"
	"github.com/startxfr/lsn-operator/internal/apps/messages"
	"github.com/startxfr/lsn-operator/internal/apps/rescan"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

const (
	// connectionsIndex indexes app resources by the Secrets their connections name.
	connectionsIndex = ".spec.connections"
	// waitDelay is how often an app resource is checked while its apply waits.
	waitDelay = 15 * time.Second
	// resyncDelay corrects drift on the kinds that are not watched, such as Routes.
	resyncDelay = 10 * time.Minute
	// retryDelay is how long to wait after a failure that a watch cannot end.
	retryDelay = time.Minute
)

// ReleaseFetcher fetches a suite release. release.Fetch in production.
type ReleaseFetcher func(ctx context.Context, src release.Source, version string) (*release.Resolved, error)

// appObject is an app resource: Docs, Drive, Messages or FileScanner.
type appObject interface {
	client.Object
	GetAppSpec() *lasuitev1alpha1.AppSpec
	GetAppStatus() *lasuitev1alpha1.AppStatus
}

// appValues are what an app kind gives the render: the values the operator owns, its
// defaults, and the objects to write before the apply.
type appValues struct {
	operator map[string]any
	defaults map[string]any
	// prepare writes the objects that the chart needs and does not render, such as the
	// ConfigMap of the database CAs. Nil when there are none.
	prepare func(ctx context.Context) error
	// fileScanner is true when the app sends its files to the file scanner of its Suite:
	// the re-scan CronJob is rendered then, if the release declares it (ADR-0020).
	fileScanner bool
	// notApplied lists the fields of the spec that the operator does not apply yet: they
	// make Supported False with the reason NotApplied.
	notApplied []string
	// check reads the pods of the objects, the rendered ones before the apply and the ones in the cluster after it (the effect, not only
	// the intent), and lists what breaks the rules of the app. It never returns a value, only the name of what is wrong. Nil: no check.
	check func(objs []*unstructured.Unstructured) []string
	// liveCheck is check for the objects read from the cluster, with what the operator learned from the controllers of the Pods. It sorts the violations: those on the Pods that a
	// workload of the app controls, by that workload, may be a rollout that the operator started; the others are a refusal. Nil: check is used, and every violation is a refusal.
	liveCheck func(objs []*unstructured.Unstructured, facts podFacts) liveFindings
	// withRender makes liveCheck for one render: the check then compares what the render decides (the replicas, the resources, the probes, the labels, the claims) with the render itself (review C-3
	// of lsn-security). The reconciler calls it with the Deployments and StatefulSets of the render, before the record of the render change. Nil: liveCheck is used as it is.
	withRender func(workloads []*unstructured.Unstructured) func(objs []*unstructured.Unstructured, facts podFacts) liveFindings
}

// liveFindings is what a check of the objects read from the cluster found: objects holds, by object (Kind/name), the violations of each Pod and ReplicaSet that a workload of the app controls, with that
// workload; other holds every other violation.
type liveFindings struct {
	objects map[string]objectFindings
	other   []string
}

type objectFindings struct {
	workload   string
	violations []string
}

// all lists every violation: the refusals whatever the rollout first, then those of the controlled objects, each part sorted. The cut to the first few shown keeps the refusals in view: a writer who
// chooses names that sort first cannot push them into "and N more" (review of lsn-security, nit of C).
func (f liveFindings) all() []string {
	out := slices.Sorted(slices.Values(f.other))
	var objs []string
	for _, o := range f.objects {
		objs = append(objs, o.violations...)
	}
	slices.Sort(objs)
	return append(out, objs...)
}

// podFacts is what the operator learned about the Pods and the ReplicaSets of an app from its workloads. See revisions.controller for what is matched by UID and what is the Pod's own claim.
type podFacts struct {
	// workloads names, for each Pod and ReplicaSet (Kind/name) that a workload of the app controls, that workload as Kind/name.
	workloads map[string]string
	// rolling holds the workloads (Kind/name) that have not finished applying their pod template: the generation not observed yet (review Q10), Pods of another revision, or updated replicas below the
	// desired ones.
	rolling map[string]bool
	// anomalies is what the ReplicaSets of the Deployments say that no ReplicaSet controller makes.
	anomalies anomalies
}

// anomalies are two ReplicaSets with the current template of their Deployment, or one that is not the revision that the Deployment names: other once the Deployment observed its generation (a refusal),
// transient by Deployment before (a state of the rollout, allowed only inside its window).
type anomalies struct {
	transient map[string][]string
	other     []string
}

// checked is the violations that the check of the app finds on the objects, none when the app has no check.
func (v appValues) checked(objs []*unstructured.Unstructured) []string {
	if v.check == nil {
		return nil
	}
	return v.check(objs)
}

// podSelector is an app kind whose pods are read too, as the cluster holds them: the labels that its pods carry. A pod is what an admission webhook or a person may have changed after the
// workload said what it wanted (a container injected, a volume added), which the Deployment does not show.
type podSelector interface {
	podLabels(a appObject) map[string]string
}

// gater is an app kind that refuses a spec before the release is read, such as a kind that this operator does not run yet.
type gater interface {
	gate(ctx context.Context, r *appReconciler, a appObject) *step
}

// releaseValuer is an app kind whose operator values need the entry of the suite release, such as the community image of Grist.
type releaseValuer interface {
	valuesWithRelease(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte,
		app release.App) (appValues, *step)
}

// secretWatcher is an app kind that reads Secrets beyond its connections, such as the
// relay Secret of Messages: a change of one of them reconciles the app.
type secretWatcher interface {
	watchedSecrets(a appObject) []string
}

// afterApplier is an app kind that checks more than the applied objects before the app
// is Available, such as the LoadBalancer address of Messages. A non-nil step replaces
// Available.
type afterApplier interface {
	afterApply(ctx context.Context, r *appReconciler, a appObject) *step
}

// appKind is what differs between the app kinds.
type appKind interface {
	// kind is the kind in the app label of the rendered objects, such as Docs.
	kind() string
	// releaseApp is the key of the app in a suite release.
	releaseApp() string
	newObject() appObject
	newList() client.ObjectList
	listItems(list client.ObjectList) []client.Object
	// generatedSecret names the Secret of the keys generated once for an app resource,
	// and lists them; hashKey is the key of the connections hash.
	generatedSecret(name string) (secret string, keys []string, hashKey string)
	// values reads the connection Secrets and builds the values of the app. A non-nil
	// step stops the reconcile.
	values(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte) (appValues, *step)
}

// internalApp is an appKind without a public host, such as the file scanner: it needs no
// spec.hostname, and its URL is that of its Service inside the cluster.
type internalApp interface {
	serviceURL(a appObject) string
}

// appReconciler deploys an app from the chart of its suite release (ADR-0006, ADR-0013).
// Each app controller builds one around its appKind.
type appReconciler struct {
	client.Client
	// apiReader reads the generated Secret without cache, so that no key is generated
	// twice.
	apiReader client.Reader
	scheme    *runtime.Scheme
	discovery discovery.DiscoveryInterface
	detector  platform.Detector
	fetch     ReleaseFetcher
	charts    *chart.Puller
	recorder  events.EventRecorder
	// access checks that the operator may write in the namespace of the app; nil checks nothing.
	access *access.Checker
	// allowedRepositories are the release repositories, besides the default one, that an app without a Suite may name.
	allowedRepositories []string
	// releases caches fetched releases: a published release never changes.
	releases *sync.Map
	app      appKind
	// clock is the time of the reconciler; nil is time.Now. A test sets it to move a rollout past its bound.
	clock func() time.Time
	// formerChecks keeps the live check of the last Equal render of each app; nil keeps none (every Pod of an older revision is then refused).
	formerChecks *formerChecks
}

// step is the outcome of one part of a reconcile: the condition to write when it stops
// the reconcile, and when to look again.
type step struct {
	state   state
	reason  string
	message string
	requeue time.Duration
}

func (r *appReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	a := r.app.newObject()
	reader := client.Reader(r.Client)
	if r.apiReader != nil {
		// Every kind starts its pass from the object as stored, never from a cache that has not seen its last status write (reviews R8-4 and B9-1 of lsn-security): the status writes carry
		// no lock and are a difference with the stored status, so a pass from an older object would write back the fields that it did not compute again (the inventory, the release pin,
		// the records, the verdict).
		reader = r.apiReader
	}
	if err := reader.Get(ctx, req.NamespacedName, a); err != nil {
		if apierrors.IsNotFound(err) {
			r.formerChecks.forget(req.Namespace, req.Name) // a deleted app keeps no place in the cache (review B3)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !a.GetDeletionTimestamp().IsZero() {
		// The rendered objects and the generated Secret are owned: the garbage collector
		// deletes them.
		r.formerChecks.forget(req.Namespace, req.Name)
		return ctrl.Result{}, r.withdrawOnDeletion(ctx, a)
	}
	// A pass that panics withdraws the stored verdict before the panic goes on (review A-4 of lsn-security): no pass checks the pods until the cause is fixed.
	defer func() {
		if p := recover(); p != nil {
			r.withdrawAfterPanic(ctx, a)
			panic(p)
		}
	}()

	st := a.GetAppStatus()
	ctx = context.WithValue(ctx, claimedAtStartKey{}, claimsTheRender(st))
	beforeConditions := slices.Clone(st.Conditions)
	s := r.run(ctx, a)
	st.ObservedGeneration = a.GetGeneration()
	setState(&st.Conditions, a.GetGeneration(), s.state, s.reason, s.message)
	st.Conditions = settleConditions(beforeConditions, st.Conditions)
	if err := r.storeStatus(ctx, a); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: s.requeue}, nil
}

// storeStatus is the final status write of a pass. When it fails, the stored status may still say that the pods are the render (Equal, RollingOut or Available) while this pass found otherwise
// or could not look: a team can make the write fail by padding its object up to the size limit of the API server (reviews SZ, A1 to A3 and C-F1 of lsn-security). The stored verdict is then
// withdrawn by a write that only removes (withdrawVerdict), so that it cannot be refused for size while the stored object fits; a Warning event VerdictNotStored says that the verdict of
// the pass is not stored (also when the write failed for another reason), and whether the stored one could be withdrawn.
func (r *appReconciler) storeStatus(ctx context.Context, a appObject) error {
	err := r.patchStatus(ctx, a)
	if err == nil {
		return nil
	}
	logf.FromContext(ctx).Error(err, "the status of the app could not be written")
	stored := r.app.newObject()
	gerr := r.statusReader().Get(ctx, client.ObjectKeyFromObject(a), stored)
	if apierrors.IsNotFound(gerr) || (gerr == nil && stored.GetUID() != a.GetUID()) {
		return nil // the app was deleted during the pass: no status to write, no event on a deleted object (review L3)
	}
	if gerr != nil {
		// Nothing was withdrawn: the stored status may still say that the pods are the render, if it said so when the pass began (no event otherwise: review B-L3, the outages of the API).
		if claimedAtStart(ctx) {
			r.event(a, corev1.EventTypeWarning, "StaleVerdictKept", "the status could not be written nor read again: the status that is stored may still say that the pods are the render")
		}
		return err
	}
	if !staleVerdict(stored, a) {
		if passRefuses(a) {
			r.event(a, corev1.EventTypeWarning, "VerdictNotStored", "the status of the pass could not be written; the status that is stored does not say that the pods are the render")
		}
		return err
	}
	if serr := r.patchStatus(ctx, withdrawVerdict(stored)); serr != nil {
		// A reason of its own (review L2): the events of one reason fold into one series, and this case must not hide in the series of the others.
		r.event(a, corev1.EventTypeWarning, "StaleVerdictKept", "the status could not be written, and the status that is stored still says that the pods are the render")
		logf.FromContext(ctx).Error(serr, "the stored verdict could not be withdrawn")
		return err
	}
	r.event(a, corev1.EventTypeWarning, "VerdictNotStored", "the status could not be written; the stored status no longer says that the pods are the render")
	return err
}

// claimedAtStartKey keys, in the context of a pass, whether the status read at its start said that the pods are the render.
type claimedAtStartKey struct{}

// claimedAtStart: what the status said when the pass began; true when unknown (an event too many rather than one too few).
func claimedAtStart(ctx context.Context) bool {
	claimed, ok := ctx.Value(claimedAtStartKey{}).(bool)
	return claimed || !ok
}

// withdrawOnDeletion: no pass runs while the app is being deleted, which a finalizer of another writer can make last (review F2 of lsn-security): a verdict that says that the pods are the
// render would stay with nobody checking them. It is withdrawn once, by removals only. The event is Normal when the only finalizers are those of a foreground or orphan deletion, which end by
// themselves (review B-L1), and a Warning when another writer holds the app; when the withdrawal cannot be written, StaleVerdictKept says so (review C-L3).
func (r *appReconciler) withdrawOnDeletion(ctx context.Context, a appObject) error {
	if !claimsTheRender(a.GetAppStatus()) {
		return nil
	}
	if err := r.patchStatus(ctx, withdrawVerdict(a)); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		r.event(a, corev1.EventTypeWarning, "StaleVerdictKept", "the app is being deleted and its status could not be written: the status that is stored still says that the pods are the render")
		return err
	}
	kind := corev1.EventTypeNormal
	for _, f := range a.GetFinalizers() {
		if f != metav1.FinalizerDeleteDependents && f != metav1.FinalizerOrphanDependents {
			kind = corev1.EventTypeWarning
		}
	}
	r.event(a, kind, "VerdictWithdrawn", "the app is being deleted: its pods are no longer checked")
	return nil
}

// withdrawAfterPanic withdraws the stored verdict of an app whose pass panicked, best effort: the pods are not checked until the cause is fixed. It writes nothing but that removal (no
// event, no other status), and a panic of its own is dropped, so that the panic of the pass is the one that goes on (review of lsn-security on 419b1db).
func (r *appReconciler) withdrawAfterPanic(ctx context.Context, a appObject) {
	defer func() { _ = recover() }()
	stored := r.app.newObject()
	if err := r.statusReader().Get(ctx, client.ObjectKeyFromObject(a), stored); err != nil || stored.GetUID() != a.GetUID() || !claimsTheRender(stored.GetAppStatus()) {
		return
	}
	_ = r.patchStatus(ctx, withdrawVerdict(stored))
}

// staleVerdict: the stored status says that the pods are the render (Equal or RollingOut, or Available), and the pass does not say the same.
func staleVerdict(stored, pass appObject) bool {
	s, p := stored.GetAppStatus(), pass.GetAppStatus()
	good := s.LiveState == lasuitev1alpha1.LiveEqual || s.LiveState == lasuitev1alpha1.LiveRollingOut
	return (good && p.LiveState != s.LiveState) || (available(s) && !available(p))
}

// claimsTheRender: the status says that the pods are the render (Equal or RollingOut), or that the app is Available.
func claimsTheRender(st *lasuitev1alpha1.AppStatus) bool {
	return st.LiveState == lasuitev1alpha1.LiveEqual || st.LiveState == lasuitev1alpha1.LiveRollingOut || available(st)
}

func available(st *lasuitev1alpha1.AppStatus) bool {
	return meta.IsStatusConditionTrue(st.Conditions, lasuitev1alpha1.ConditionAvailable)
}

// passRefuses tells whether the pass refuses: the pods are refused, or the pass refused before the apply (a record that could not be written, review B9-3).
func passRefuses(a appObject) bool {
	st := a.GetAppStatus()
	if st.LiveState == lasuitev1alpha1.LiveRefused {
		return true
	}
	c := meta.FindStatusCondition(st.Conditions, lasuitev1alpha1.ConditionDegraded)
	return c != nil && c.Status == metav1.ConditionTrue && c.Reason == lasuitev1alpha1.ReasonPolicyRefused
}

// withdrawVerdict is the stored status with its verdict withdrawn by removals only (reviews A3 and F1 of lsn-security): the live state and the three state conditions (Available, Progressing,
// Degraded) are removed, and no value is changed or added. A removal adds no entry to the managedFields of the object, which a team can rewrite so that a change of a value would add one and grow
// the object past the size limit; and it is never longer than the stored status. Every reader of Available takes an absent condition as not available (meta.IsStatusConditionTrue). The
// conditions of every app CRD are a list of type map keyed by type (TestAppCRDConditionsAreAMapList, review A-2): with an atomic list, the field manager would add an entry for the whole
// list on a removal (the object would still shrink).
func withdrawVerdict(stored appObject) appObject {
	c := stored.DeepCopyObject().(appObject)
	st := c.GetAppStatus()
	st.LiveState = ""
	for _, t := range []string{lasuitev1alpha1.ConditionAvailable, lasuitev1alpha1.ConditionProgressing, lasuitev1alpha1.ConditionDegraded} {
		meta.RemoveStatusCondition(&st.Conditions, t)
	}
	return c
}

// statusReader reads the status as stored: the API reader, else the client.
func (r *appReconciler) statusReader() client.Reader {
	if r.apiReader != nil {
		return r.apiReader
	}
	return r.Client
}

// patchStatus stores the status of the app as a merge patch from base, with no optimistic lock (review M-A1 of lsn-security), so that a write of the object by another writer (an annotation, ten times
// a second) does not drop the verdict of the pass, a refusal included, or the start of a window. This is acceptable only because the operator alone writes the status of its apps: no delegated or
// tenant role holds a verb on a status (config/rbac/delegation_roles.yaml, no aggregation), and a pass of an app runs one at a time: one worker per key in a
// process, and one process at a time by leader election (the shipped manifest runs one replica with --leader-elect; two replicas without it overwrite each other's records and verdicts, ADR-0031
// residual 5). A cluster that grants a status verb to a tenant role breaks it, as it breaks the record of a Suite-managed app (ADR-0031, amendment of 2026-12-20, second).
//
// The patch is the difference between the status of the pass, in memory, and the status as stored, read without a cache just before (review R8-1 and R8-3): a field that the pass cleared after an
// earlier write of the same pass is sent as a null. The patch is sent from a copy: the answer of the server never replaces what the pass holds in memory (the inventory of the apply, the URL, the
// conditions, the generation); only the resource version is taken back. Nothing is written when the status is already the stored one.
func (r *appReconciler) patchStatus(ctx context.Context, a appObject) error {
	stored := r.app.newObject()
	if err := r.statusReader().Get(ctx, client.ObjectKeyFromObject(a), stored); err != nil {
		return err
	}
	if stored.GetUID() != a.GetUID() {
		return fmt.Errorf("%s was deleted and made again during the pass", a.GetName())
	}
	want, err := statusJSON(a)
	if err != nil {
		return err
	}
	have, err := statusJSON(stored)
	if err != nil {
		return err
	}
	if want == have {
		return nil
	}
	obj := a.DeepCopyObject().(appObject)
	base, err := r.withStatusOf(obj, stored)
	if err != nil {
		return err
	}
	// The UID of the app is in the body (review A5), for whoever reads the patch; a real API server ignores it on a status write (no precondition on a PATCH, and the status strategy of a
	// custom resource keeps the stored metadata: reviews I1 and F3). The only protection against an app deleted and made again during the pass is the check of the UID on the read just
	// above, which leaves a window of a few milliseconds; a status written then on the new object is the status of the old one, and the former checks are kept by UID, so the new object has none
	// and its Pods of an older revision are refused (it fails closed); its next pass writes its own status.
	base.SetUID("")
	if err := r.Status().Patch(ctx, obj, client.MergeFrom(base)); err != nil {
		return err
	}
	a.SetResourceVersion(obj.GetResourceVersion())
	return nil
}

// withStatusOf is obj with the status of from: the base of a patch that changes the status only.
func (r *appReconciler) withStatusOf(obj, from appObject) (appObject, error) {
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return nil, err
	}
	f, err := runtime.DefaultUnstructuredConverter.ToUnstructured(from)
	if err != nil {
		return nil, err
	}
	if status, ok := f["status"]; ok {
		u["status"] = status
	} else {
		delete(u, "status")
	}
	out := r.app.newObject()
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u, out); err != nil {
		return nil, err
	}
	return out, nil
}

// run does the reconcile and returns the state to report. It also writes the
// ReleaseResolved and Supported conditions, the URL, the chart version and the inventory.
func (r *appReconciler) run(ctx context.Context, a appObject) step {
	spec, st, gen := a.GetAppSpec(), a.GetAppStatus(), a.GetGeneration()
	setCond := func(t string, ok bool, reason, message string) {
		status := metav1.ConditionFalse
		if ok {
			status = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{
			Type: t, Status: status, ObservedGeneration: gen, Reason: reason, Message: message})
	}

	// The live state is the verdict of this pass only (review B5): a pass that stops before the live check, or whose read of the pods fails, leaves it unknown, so that a later change opens no window
	// from an old Equal. Whether the last pass was Equal is kept for the record of this pass.
	wasEqual := st.LiveState == lasuitev1alpha1.LiveEqual
	st.LiveState = ""

	// A refusal that needs nothing of the release stops here: nothing is fetched or applied for it.
	if refused := r.refusal(ctx, a); refused != nil {
		setCond(lasuitev1alpha1.ConditionSupported, false, refused.reason, refused.message)
		return *refused
	}
	// The right to write in the namespace (ADR-0028), then the suite release and its source. A Suite-managed app takes its owned
	// fields from its Suite there, so the URL comes after.
	resolved, src, ignored, stop := r.releaseStep(ctx, a, setCond)
	if stop != nil {
		return *stop
	}
	if stop := r.setURL(a); stop != nil {
		return *stop
	}
	app, ok := resolved.Release.Apps[r.app.releaseApp()]
	if !ok {
		msg := fmt.Sprintf("suite release %s does not list %s", spec.Version, r.app.releaseApp())
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, msg)
		return step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, msg, 0}
	}
	ch, err := r.charts.Pull(chart.Ref{Repository: app.Chart.Repository, Version: app.Chart.Version,
		Digest: app.Chart.Digest, PlainHTTP: src.PlainHTTP})
	if err != nil {
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, err.Error())
		return step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, err.Error(), retryDelay}
	}
	message := fmt.Sprintf("suite release %s (%s), chart %s %s", spec.Version, resolved.Digest, ch.Name(), app.Chart.Version)
	if resolved.Unverified != "" {
		message += "; its signature is not verified (--release-signature=warn): " + resolved.Unverified
	}
	setCond(lasuitev1alpha1.ConditionReleaseResolved, true, lasuitev1alpha1.ReasonResolved, message)
	st.ChartVersion = app.Chart.Version

	// Operator-owned values. The generated Secret holds the key of the connections hash.
	generated, stop := r.generatedStep(ctx, a)
	if stop != nil {
		return *stop
	}
	vals, s := r.values(ctx, a, generated, app)
	if s != nil {
		return *s
	}
	suite, user, droppedReplicas, s := userValues(a, r.app.releaseApp(), replacedValues(ch.Values, app))
	if s != nil {
		return *s
	}
	caps, s := capabilitiesStep(ctx, r.discovery)
	if s != nil {
		return *s
	}

	app, refuse, s := builtinList(a, r.app.releaseApp(), app)
	if s != nil {
		return *s
	}
	appLabel := apply.AppLabelValue(r.app.kind(), a.GetNamespace(), a.GetName())
	res, err := render.Render(ctx, render.Input{
		Chart: ch, App: app, Name: a.GetName(), Namespace: a.GetNamespace(), AppLabel: appLabel, AppKind: r.app.kind(),
		SuiteValues: suite, SuiteValuesField: suiteValuesField(r.app.releaseApp()), UserValues: user,
		OperatorValues: vals.operator, OperatorDefaults: vals.defaults,
		Placements:   placements(app, spec.AppSettings),
		Capabilities: caps, RefuseNotAllowed: refuse,
	})
	var notAllowed *render.NotAllowedError
	switch {
	case errors.As(err, &notAllowed):
		return step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, fmt.Sprintf("values that the list of %s (held by "+
			"the operator for a release without one) does not allow: %s; nothing is applied", release.BuiltinReleaseVersion,
			strings.Join(namedFirst(notAllowed.Paths), ", ")), 0}
	case err != nil:
		return step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}

	// Supported: what the operator cannot vouch for.
	reason, unsupported := unsupportedSpec(spec, res, notAppliedOf(vals.notApplied, droppedReplicas, ignored))
	r.announceNotAllowed(a, res)
	r.valuesRestricted(a, app, refuse, suite, user, setCond)
	if stop := refusedStep(res, setCond); stop != nil {
		return *stop
	}
	if stop := effectStep(vals.checked(renderedObjects(res)), "the rendered pods", setCond); stop != nil {
		return *stop
	}
	if err := addRescan(res, a, appLabel, r.app.releaseApp(), app, vals.fileScanner); err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	setCond(lasuitev1alpha1.ConditionSupported, len(unsupported) == 0, reason, strings.Join(unsupported, "; "))
	for _, j := range res.UnlistedJobs {
		r.event(a, corev1.EventTypeWarning, "UnlistedJob", "Job from %s is in no phase of the suite release; it runs with the main phase", j)
	}

	// The effective values, for the user to read (ADR-0017).
	changed, err := r.writeValuesSecret(ctx, a, res.Values)
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	st.ValuesSecret = valuesSecretName(a.GetName())
	if changed {
		r.announceValues(a, res)
	}

	// Apply.
	if vals.prepare != nil {
		if err := vals.prepare(ctx); err != nil {
			return step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
		}
	}
	// The change of a pod template is recorded before it is applied: Pods of the revision before are then a rollout that the operator started (design note v2, S1).
	rendered := renderedObjects(res)
	if vals.withRender != nil {
		vals.liveCheck = vals.withRender(renderedWorkloads(rendered))
	}
	if stop := r.recordRenderChange(ctx, a, vals, rendered, wasEqual, setCond); stop != nil {
		return *stop
	}
	out, stop := r.applyAndCheck(ctx, a, appLabel, res, vals, rendered, setCond)
	if stop != nil {
		return *stop
	}
	switch {
	case out.Failed != "":
		return step{stateDegraded, lasuitev1alpha1.ReasonJobFailed, out.Failed, retryDelay}
	case !out.Done:
		return step{stateProgressing, lasuitev1alpha1.ReasonReconciling,
			fmt.Sprintf("%s phase: waiting for %s", out.Phase, out.Waiting), waitDelay}
	}
	if after, ok := r.app.(afterApplier); ok {
		if s := after.afterApply(ctx, r, a); s != nil {
			return *s
		}
	}
	return step{stateAvailable, lasuitev1alpha1.ReasonReconciled, "", resyncDelay}
}

// releaseSource tells where the suite release of an app comes from. An app that a Suite
// owns gets the source of the SuitePlatform of that Suite and nothing else: a user of the
// namespace who writes spec.release on it, to have the operator apply the charts of another
// registry, is ignored (ignored is true when the field is set and differs). A standalone app,
// whose creator owns it, reads spec.release.
//
// Whether an app is the Suite's is decided from the Suites of the namespace, not from the owner
// reference of the app, which its user can remove in the same patch that sets spec.release
// (lsn-security F1): when a Suite enables this app, the app is the Suite's. If it is not
// controlled by that Suite, nothing is fetched until it is: the Suite never adopts a resource that it
// did not create, so the user has to delete or rename it.
func (r *appReconciler) releaseSource(ctx context.Context, a appObject) (src release.Source, ignored bool,
	owner *lasuitev1alpha1.Suite, err error) {
	spec := a.GetAppSpec()
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites, client.InNamespace(a.GetNamespace())); err != nil {
		return src, false, nil, fmt.Errorf("list the Suites of the namespace: %w", err)
	}
	var enabling []*lasuitev1alpha1.Suite
	for i := range suites.Items {
		if s := &suites.Items[i]; s.DeletionTimestamp.IsZero() && r.enables(s, a) {
			enabling = append(enabling, s)
		}
	}
	if c := metav1.GetControllerOf(a); c != nil && c.Kind == kindSuite && c.APIVersion == lasuitev1alpha1.GroupVersion.String() {
		for i := range suites.Items {
			if suites.Items[i].Name == c.Name && suites.Items[i].UID == c.UID {
				owner = &suites.Items[i]
			}
		}
		if owner == nil {
			// Owned by a Suite that is gone or that is not the one named: not owned.
			return src, false, nil, fmt.Errorf("the Suite %s that owns this app does not exist", c.Name)
		}
	}
	switch {
	case owner != nil:
		// The Suite that owns it, whether it still enables the app or not.
	case len(enabling) > 0:
		return src, false, nil, fmt.Errorf("the Suite %s of this namespace enables %s and does not own this resource: "+
			"delete or rename it, and the Suite makes its own", enabling[0].Name, a.GetName())
	default:
		src = release.Source{Repository: lasuitev1alpha1.DefaultReleaseRepository}
		if rel := spec.Release; rel != nil {
			if rel.Repository != "" {
				// An app that no Suite owns has no platform to say where its release may come from (ADR-0028): the
				// default repository, and those that the cluster admin lists for the operator.
				if rel.Repository != src.Repository && !slices.Contains(r.allowedRepositories, rel.Repository) {
					return src, false, nil, &repositoryRefusedError{repository: rel.Repository}
				}
				src.Repository = rel.Repository
			}
			src.PlainHTTP = rel.PlainHTTP
		}
		return src, false, nil, nil
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: owner.Spec.PlatformRef.Name}, sp); err != nil {
		return src, false, nil, fmt.Errorf("the SuitePlatform %s of the Suite: %w", owner.Spec.PlatformRef.Name, err)
	}
	return platformReleaseSource(sp), spec.Release != nil && !reflect.DeepEqual(spec.Release, suiteAppRelease(sp)), owner, nil
}

// releaseNames is the part of the status of a Suite that tells which releases its apps may run.
func releaseNames(s *lasuitev1alpha1.Suite) string {
	names := []string{s.Status.Version}
	if s.Status.Upgrade != nil {
		names = append(names, s.Status.Upgrade.To)
	}
	for _, v := range slices.Sorted(maps.Keys(s.Status.ReleaseDigests)) {
		names = append(names, v+"@"+s.Status.ReleaseDigests[v])
	}
	for _, a := range s.Status.Apps {
		names = append(names, a.Name+"="+a.Release)
	}
	return strings.Join(names, "|")
}

// refusedStep is the step that stops the reconcile when the render holds an object that the operator
// will not apply: a kind it does not support (UnsupportedKind), or a workload that breaks its policy
// (PolicyRefused, ADR-0023). Nothing is applied then.
func refusedStep(res *render.Result, setCond func(t string, ok bool, reason, message string)) *step {
	if len(res.Refused) == 0 {
		return nil
	}
	refused, reason := make([]string, 0, len(res.Refused)), lasuitev1alpha1.ReasonUnsupportedKind
	for _, rf := range res.Refused {
		refused = append(refused, rf.String())
		if rf.Policy {
			reason = lasuitev1alpha1.ReasonPolicyRefused
		}
	}
	msg := "the chart renders objects the operator does not apply: " + strings.Join(refused, "; ")
	if reason == lasuitev1alpha1.ReasonPolicyRefused {
		msg = "the rendered objects break the policy of the operator for workloads (ADR-0023), and nothing is " +
			"applied: " + strings.Join(refused, "; ")
	}
	setCond(lasuitev1alpha1.ConditionSupported, false, reason, msg)
	return &step{stateDegraded, reason, msg, 0}
}

// sourceStep finds where the release of an app comes from, or the step that stops the reconcile:
// no source, or a release that the Suite of the app never gave it (lsn-security C4). Such a release
// was written by a user: nothing is fetched or applied, the app keeps running what it runs, and the
// Suite puts the release back.
func (r *appReconciler) sourceStep(ctx context.Context, a appObject,
	setCond func(t string, ok bool, reason, message string)) (release.Source, bool, *lasuitev1alpha1.Suite, *step) {
	src, ignored, owner, err := r.releaseSource(ctx, a)
	if err != nil {
		reason := lasuitev1alpha1.ReasonReleaseUnavailable
		var refused *repositoryRefusedError
		if errors.As(err, &refused) {
			reason = lasuitev1alpha1.ReasonReleaseRepositoryRefused
		}
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, reason, err.Error())
		return src, false, nil, &step{stateDegraded, reason, err.Error(), retryDelay}
	}
	if version := a.GetAppSpec().Version; owner != nil && !acceptedRelease(owner, a.GetName(), version) {
		msg := fmt.Sprintf("suite release %s is not one that the Suite %s gave this app (it runs %s, and wrote %s "+
			"here last): nothing is fetched or applied until the Suite sets it", version, owner.Name,
			cmpOr(owner.Status.Version, "none"), cmpOr(appRelease(owner, a.GetName()), "none"))
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, msg)
		return src, false, owner, &step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, msg, retryDelay}
	}
	return src, ignored, owner, nil
}

// ownSecretsOnly refuses an app that no Suite manages and that names a Secret that the operator, or an operand of the operator,
// made (madeByTheOperator): the connections of a Suite, its client Secrets, its keys. Such an app would give the Secrets of a
// Suite to pods whose chart values its team chooses. A Secret that cannot be found stops the reconcile (ConnectionMissing): it
// is read again later by another step, and must not appear in between without this check.
func (r *appReconciler) ownSecretsOnly(ctx context.Context, a appObject,
	setCond func(t string, ok bool, reason, message string)) *step {
	refs := connectionFields(a.GetAppSpec().Connections)
	if w, ok := r.app.(secretWatcher); ok {
		for _, name := range w.watchedSecrets(a) {
			refs = append(refs, secretField{"the Secrets of its settings", name})
		}
	}
	var made, missing []string
	for _, ref := range refs {
		secret := &corev1.Secret{}
		err := r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: ref.name}, secret)
		switch {
		case apierrors.IsNotFound(err):
			missing = append(missing, fmt.Sprintf("Secret %s (%s)", ref.name, ref.field))
		case err != nil:
			return &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
				fmt.Sprintf("%s: a Secret cannot be read", ref.field), retryDelay}
		case madeByTheOperator(secret) && !slices.Contains(made, ref.field):
			made = append(made, ref.field)
		}
	}
	if len(made) == 0 {
		if len(missing) > 0 {
			return &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, "missing: " + strings.Join(missing, ", "),
				retryDelay}
		}
		return nil
	}
	msg := strings.Join(made, ", ") + " name a Secret that the operator made for a Suite: an app that no Suite manages takes " +
		"the Secrets that its team wrote, and nothing is applied"
	setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonPolicyRefused, msg)
	return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, msg, retryDelay}
}

// secretField is a Secret that an app names, and the field that names it.
type secretField struct{ field, name string }

// connectionFields are the connection Secrets of an app, each with its field (spec.connections.<name>).
func connectionFields(c lasuitev1alpha1.AppConnections) []secretField {
	var out []secretField
	v := reflect.ValueOf(c)
	for i := range v.NumField() {
		ref, ok := v.Field(i).Interface().(*corev1.LocalObjectReference)
		name, _ := jsonField(v.Type().Field(i))
		if ok && ref != nil && ref.Name != "" {
			out = append(out, secretField{"spec.connections." + name, ref.Name})
		}
	}
	return out
}

// suiteScanning tells whether the Suite points Docs or Drive to its file scanner: the Suite enables the scanner and its apps Secret
// for the app, which the Suite writes once the scanner is Available and deletes when it is disabled, exists.
func (r *appReconciler) suiteScanning(ctx context.Context, a appObject, owner *lasuitev1alpha1.Suite, app suiteApp) (bool, *step) {
	if app.name != release.AppDocs && app.name != release.AppDrive || enabledApp(owner.Spec.Apps.FileScanner) == nil {
		return false, nil
	}
	key := client.ObjectKey{Namespace: a.GetNamespace(), Name: infra.SecretName(owner.Name, app.name, connectionApps)}
	secret := &corev1.Secret{}
	err := r.Get(ctx, key, secret)
	if apierrors.IsNotFound(err) && r.apiReader != nil {
		// The cache may not have seen it yet: without the scanner the app would be rendered unscanned until it does.
		err = r.apiReader.Get(ctx, key, secret)
	}
	switch {
	case apierrors.IsNotFound(err):
		return false, nil
	case err != nil:
		return false, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, "the apps Secret of the Suite cannot be read",
			retryDelay}
	}
	// Only the Secret that this Suite controls, by UID: a label can be written by whoever writes the Secret, and is not the
	// Suite's word.
	return metav1.IsControlledBy(secret, owner), nil
}

// maxNamedPaths is the number of value paths that a condition names: the keys are chosen by whoever writes the app, and a
// condition message is bounded.
const maxNamedPaths = 10

// maxNamedLength bounds each path that a condition names: a key is chosen by whoever writes the app.
const maxNamedLength = 200

// namedFirst keeps the first maxNamedPaths items, each cut at maxNamedLength, and says how many more there are.
func namedFirst(items []string) []string {
	out := make([]string, 0, min(len(items), maxNamedPaths)+1)
	for i, it := range items {
		if i == maxNamedPaths {
			return append(out, fmt.Sprintf("and %d more", len(items)-maxNamedPaths))
		}
		if r := []rune(it); len(r) > maxNamedLength {
			it = string(r[:maxNamedLength]) + "..."
		}
		out = append(out, it)
	}
	return out
}

// prefixed puts prefix before each item.
func prefixed(prefix string, items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = prefix + it
	}
	return out
}

// userValues reads the values of the Suite and of the app resource. On a Suite-managed app, the replicas of spec.values are
// dropped and returned (they come from the Suite only: its components or its values, user decision P4), spec.values may not
// erase a map of the values of the Suite (suiteMapsKept), and the values must pass the checks that stand in for a list where
// the release has none (listedValues). existing are the values of the chart and of the release, that the user values replace.
func userValues(a appObject, releaseApp string, existing map[string]any) (suite, user map[string]any, droppedReplicas []string,
	stop *step) {
	spec := a.GetAppSpec()
	user, err := objectValues("spec.values", spec.Values)
	if err != nil {
		return nil, nil, nil, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	if suiteControlled(a) {
		droppedReplicas = render.DropReplicaCounts(user)
	}
	suite, err = objectValues("spec.suiteValues", spec.SuiteValues)
	if err != nil {
		return nil, nil, nil, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	if stop := suiteMapsKept(a, suite, user); stop != nil {
		return nil, nil, nil, stop
	}
	if stop := listedValues(a, releaseApp, suite, user, existing); stop != nil {
		return nil, nil, nil, stop
	}
	if releaseApp == release.AppMessages {
		// Its chart prints some numbers with toString: a whole number must not reach it as a float64.
		messages.WholeNumbers(suite)
		messages.WholeNumbers(user)
	}
	return suite, user, droppedReplicas, nil
}

// replacedValues are the values that a user value of an app replaces, for the lists that read them before the render (the
// list of Messages): the defaults of its chart with the values of its release entry over them (render.ExistingValues).
func replacedValues(chartValues map[string]any, app release.App) map[string]any {
	return render.ExistingValues(chartValues, app.Values)
}

// listedValues refuses, on a Suite-managed Messages, the values that the list of the operator does not allow, on the values of the
// Suite and on spec.values (messages.RefusedValues; user decision of 2026-12-20, asked directly by lsn-main). Docs, Drive and the
// file scanner on a release without a list take the list that the operator holds, in the render (builtinList). An empty map
// over a map of existing (the values of the chart and of the release) sets nothing and is removed first, as for every list
// (render.DropEmptyMaps); so is an empty map of spec.values over a map of the values of the Suite, which the render merges
// below spec.values.
func listedValues(a appObject, releaseApp string, suite, user, existing map[string]any) *step {
	if !suiteControlled(a) {
		return nil
	}
	var refused []string
	if releaseApp == release.AppMessages {
		render.DropEmptyMaps(suite, existing)
		render.DropEmptyMaps(user, render.ExistingValues(existing, suite))
		refused = append(prefixed(suiteValuesField(releaseApp)+" of the Suite: ", messages.RefusedValues(suite, true)),
			prefixed("spec.values.", messages.RefusedValues(user, false))...)
	}
	if len(refused) == 0 {
		return nil
	}
	return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "values that no list allows: " +
		strings.Join(namedFirst(refused), ", ") + "; nothing is applied", 0}
}

// suiteValuesField names the field of a Suite that holds the values of one of its apps, such as spec.apps.drive.values.
func suiteValuesField(releaseApp string) string {
	key := releaseApp
	if releaseApp == release.AppFileScanner {
		key = "fileScanner"
	}
	return "spec.apps." + key + ".values"
}

// builtinList gives a Suite-managed Docs, Drive or file scanner whose release has no list of allowed values the list that the
// operator holds (release.BuiltinAllowedValues, those of 2027.1.0-alpha.13), on the values of the Suite and on spec.values, and
// asks the render to refuse a value off it rather than drop it (user decision of 2026-12-20, asked directly by lsn-main). A release
// that has its own list keeps it, Messages has its own (listedValues), and an app that no Suite manages is refused earlier without
// a list (standaloneRestricted). A kind that the operator holds no list for is refused.
func builtinList(a appObject, releaseApp string, app release.App) (release.App, bool, *step) {
	if !suiteControlled(a) || app.Restricts() || releaseApp == release.AppMessages {
		return app, false, nil
	}
	if !builtinListServes(releaseApp, app.Chart.Digest) {
		return app, false, &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "the suite release has no list of " +
			"allowed values for " + releaseApp + ", and the lists that the operator holds serve the charts of 2027.1.0-alpha.1 " +
			"to alpha.12 only: nothing is applied", 0}
	}
	list, ok := release.BuiltinAllowedValues(releaseApp)
	if !ok {
		return app, false, &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "the suite release has no list of " +
			"allowed values for " + releaseApp + ", and the operator holds none: nothing is applied", 0}
	}
	app.AllowedValues = list
	return app, true, nil
}

// suiteMapsKept refuses a Suite-managed app whose spec.values sets null, a scalar or a list where the values of the Suite hold
// a map: merged over them, it would erase every value of the Suite under that key, the replicas or the certificate of pymta
// that the app must take from the Suite included (user decision P4).
func suiteMapsKept(a appObject, suite, user map[string]any) *step {
	if !suiteControlled(a) {
		return nil
	}
	replaced := render.ReplacedMaps(suite, user)
	if len(replaced) == 0 {
		return nil
	}
	return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "spec.values replaces a map of the values of the Suite " +
		"with null, a scalar or a list: " + strings.Join(namedFirst(prefixed("spec.values.", replaced)), ", ") +
		"; set the keys under it instead (spec.apps.<app>.values of the Suite for what the Suite owns), and nothing is applied", 0}
}

// suiteControlled tells whether the controller of an app is a Suite. Past suiteManagedStep, such an app is Suite-managed: one that
// its Suite did not record, or whose owned fields differ, stops there.
func suiteControlled(a appObject) bool {
	c := metav1.GetControllerOf(a)
	return c != nil && c.Kind == kindSuite && c.APIVersion == lasuitev1alpha1.GroupVersion.String()
}

// suiteManagedStep makes an app that a Suite controls take every owned field from that Suite (user decision P4): the fields of the
// resource that differ from what the Suite computes are refused, field names only, and nothing is applied until the Suite puts
// them back; a resource that the Suite has not recorded as the one it manages waits for the record; then the spec that the Suite
// computes replaces the owned fields in memory, so that the render never reads an owned field of the resource.
func (r *appReconciler) suiteManagedStep(ctx context.Context, a appObject, owner *lasuitev1alpha1.Suite,
	setCond func(t string, ok bool, reason, message string)) *step {
	app, ok := suiteAppFor(a.GetName(), r.app.releaseApp())
	var settings *lasuitev1alpha1.SuiteApp
	if ok {
		settings = app.settings(owner.Spec.Apps)
	}
	if settings == nil {
		return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, fmt.Sprintf("the Suite %s controls this resource "+
			"and does not enable it: it deletes it, and nothing is applied", owner.Name), waitDelay}
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: owner.Spec.PlatformRef.Name}, sp); err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable,
			fmt.Sprintf("the SuitePlatform %s of the Suite cannot be read", owner.Spec.PlatformRef.Name), retryDelay}
	}
	// Some values of the app come from the Suite and not from its own fields (the SDK origin of Drive is the hostname of
	// Messages): while the Suite names a host that it refuses, the app applies nothing either (lsn-security, v0.11.3).
	if refusal := suiteHostsRefusal(owner, sp); refusal != nil {
		return &step{stateDegraded, refusal.Reason, fmt.Sprintf("the Suite %s is refused, and nothing is applied until it is "+
			"not: %s", owner.Name, refusal.Message), retryDelay}
	}
	// The connections that follow the state of the Suite come from that state, never from the resource: the apps Secret of Docs
	// and Drive exists once the Suite points them to its file scanner, and search follows SearchReady of the Suite.
	scanning, stop := r.suiteScanning(ctx, a, owner, app)
	if stop != nil {
		return stop
	}
	// want takes the spec.version of the resource: the version is not compared here. The Suite moves its apps one at a time, and
	// sourceStep has already accepted that version only if the Suite stands by it (acceptedRelease): that is the check.
	want := suiteAppObject(owner, sp, app, settings, scanning, a.GetAppSpec().Version)
	if diff := suiteOwnedDiff(owner, app, want, a); len(diff) > 0 {
		if !suiteWroteItsApps(owner) {
			// The Suite changed and has not written its apps yet: nothing is applied, and it is not a refusal.
			return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, fmt.Sprintf("waiting for the Suite %s to write "+
				"the fields of its new spec", owner.Name), waitDelay}
		}
		if len(recordableDiff(owner, app, want, a)) == 0 {
			// What an earlier operator wrote (the Drive of v0.10), recorded at the upgrade: the Suite writes its own spec when the
			// turn of the app comes. Nothing is applied until then, and it is not a refusal.
			return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, fmt.Sprintf("waiting for the Suite %s to write "+
				"the fields that an earlier operator wrote", owner.Name), waitDelay}
		}
		msg := fmt.Sprintf("%s of this app differ from what the Suite %s writes: nothing is applied until the Suite puts "+
			"them back", strings.Join(diff, ", "), owner.Name)
		setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonPolicyRefused, msg)
		return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, msg, retryDelay}
	}
	if !recordedBy(owner, a) {
		return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, fmt.Sprintf("the Suite %s has not recorded this "+
			"resource as the app that it manages yet (status.createdApps): nothing is applied until it does", owner.Name), waitDelay}
	}
	takeSuiteSpec(a, want)
	return nil
}

// publicURL sets the URL of an app that is reached from outside the cluster, or gives the step that stops it: the hostname is
// required, and must be a lowercase DNS name, since it reaches the Route, the URLs of the app and its values as written
// (lsn-security, v0.11.3).
func publicURL(spec *lasuitev1alpha1.AppSpec, st *lasuitev1alpha1.AppStatus) *step {
	if spec.Hostname == "" {
		return &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, "spec.hostname is required", 0}
	}
	if refusal := access.HostnameRefusal(spec.Hostname); refusal != nil {
		return &step{stateDegraded, refusal.Reason, refusal.Message, 0}
	}
	st.URL = "https://" + spec.Hostname
	return nil
}

// suiteWroteItsApps tells whether the Suite has reached its apps for its current spec: status.observedGeneration is set by every
// pass, also one that stops before the apps (an infrastructure that is not ready), so the AppsReady condition, which only the step
// of the apps writes, must carry that generation too.
func suiteWroteItsApps(s *lasuitev1alpha1.Suite) bool {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionAppsReady)
	return s.Status.ObservedGeneration >= s.Generation && c != nil && c.ObservedGeneration >= s.Generation
}

// releaseStep checks that the operator may write in the namespace of the app, and fetches the suite release of the app
// with the source it comes from, or gives the step that stops the reconcile.
func (r *appReconciler) releaseStep(ctx context.Context, a appObject,
	setCond func(t string, ok bool, reason, message string)) (*release.Resolved, release.Source, bool, *step) {
	src, ignored, owner, stop := r.sourceStep(ctx, a, setCond)
	if stop != nil {
		return nil, src, ignored, stop
	}
	// The source only reads. Nothing is fetched or applied before the namespace is checked.
	if stop := r.accessStep(ctx, a, owner, setCond); stop != nil {
		return nil, src, ignored, stop
	}
	// Then the inputs: a Suite-managed app takes its owned fields from its Suite, and an app that no Suite manages names no
	// Secret that the operator made (user decision P4).
	if owner != nil {
		if stop := r.suiteManagedStep(ctx, a, owner, setCond); stop != nil {
			return nil, src, false, stop
		}
	} else {
		if stop := r.nameOfASuiteApp(ctx, a); stop != nil {
			return nil, src, ignored, stop
		}
		if stop := r.ownSecretsOnly(ctx, a, setCond); stop != nil {
			return nil, src, ignored, stop
		}
	}
	resolved, stop := r.resolveStep(ctx, a, src, owner, setCond)
	if stop == nil && owner == nil {
		stop = standaloneRestricted(resolved, r.app.releaseApp())
	}
	return resolved, src, ignored, stop
}

// nameOfASuiteApp refuses an app that no Suite manages and that has the name of an app that a Suite of its namespace enables,
// whatever its kind: the Secrets of an app are named after it (<name>-generated, <name>-values), so a standalone Drive named
// docs would stand where the Docs of the Suite keeps its keys. A Suite that cannot be listed refuses as well.
func (r *appReconciler) nameOfASuiteApp(ctx context.Context, a appObject) *step {
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites, client.InNamespace(a.GetNamespace())); err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "the Suites of the namespace cannot be listed, and an app " +
			"that no Suite manages must not take the name of one of their apps: " + err.Error(), retryDelay}
	}
	for i := range suites.Items {
		s := &suites.Items[i]
		for _, app := range suiteApps {
			if app.name == a.GetName() && app.settings(s.Spec.Apps) != nil {
				return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, fmt.Sprintf("the Suite %s of the namespace "+
					"runs an app named %s: an app that no Suite manages cannot take that name, and nothing is applied",
					s.Name, a.GetName()), retryDelay}
			}
		}
	}
	return nil
}

// builtinListServes is release.BuiltinListServes; the specs that push a chart of their own to a test registry stand in for it.
var builtinListServes = release.BuiltinListServes

// standaloneRestricted refuses an app that no Suite manages when its release entry has no list of allowed values: without it, its
// spec.values could mount or name any Secret of the namespace, those of a Suite included, whatever ownSecretsOnly checks (user
// decision of 2026-12-20, P4 M1, asked directly by lsn-main). Docs, Drive and the file scanner need a release from alpha.13 on.
// Messages has no list in its release; the operator's fixed list serves Suite-managed Messages only (user decision 2026-12-20,
// asked directly by lsn-main); reopened in v0.12. An unreadable release or a missing entry refuses as well.
func standaloneRestricted(resolved *release.Resolved, app string) *step {
	if resolved == nil || resolved.Release == nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "the suite release of the app cannot be read, and an " +
			"app that no Suite manages needs the list of allowed values of its release: nothing is applied", 0}
	}
	entry, ok := resolved.Release.Apps[app]
	if ok && entry.Restricts() {
		return nil
	}
	return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, fmt.Sprintf("suite release %s has no list of allowed "+
		"values for %s: an app that no Suite manages runs only from a release that has one (Docs, Drive and the file scanner "+
		"from 2027.1.0-alpha.13; Messages has none yet), and nothing is applied", resolved.Release.Version, app), 0}
}

// accessStep stops the reconcile of an app in a namespace where the operator may not write, or that its platform does not
// allow (ADR-0028). An app that a Suite owns is checked as the Suite is: the enrolment for the platform of the Suite, then
// the guardrails of that platform for its namespace and its hostname, so the apps stop with the Suite when the cluster
// admin takes the label away. An app that no Suite owns is checked for the right to write, then, when its namespace is
// enrolled for a platform, for the guardrails of that platform; in a namespace that has the RoleBinding and no label there
// is no platform to ask, and the condition DomainGuarded says that the hostname is not checked.
func (r *appReconciler) accessStep(ctx context.Context, a appObject, owner *lasuitev1alpha1.Suite,
	setCond func(t string, ok bool, reason, message string)) *step {
	if r.access == nil {
		return nil
	}
	var refusal *access.Refusal
	var err error
	if owner != nil {
		refusal, err = r.access.Tenant(ctx, a.GetNamespace(), owner.Spec.PlatformRef.Name)
	} else {
		refusal, err = r.access.Managed(ctx, a.GetNamespace())
	}
	if err == nil && refusal == nil {
		refusal, err = r.guardApp(ctx, a, owner, setCond)
	}
	switch {
	case err != nil:
		return &step{stateDegraded, lasuitev1alpha1.ReasonNamespaceNotManaged, err.Error(), retryDelay}
	case refusal != nil:
		return &step{stateDegraded, refusal.Reason, refusal.Message, retryDelay}
	}
	return nil
}

// guardApp checks the namespace and the hostname of an app against the guardrails of its platform: the platform of its Suite,
// or the one that the label of enrolment of its namespace names.
func (r *appReconciler) guardApp(ctx context.Context, a appObject, owner *lasuitev1alpha1.Suite,
	setCond func(t string, ok bool, reason, message string)) (*access.Refusal, error) {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: a.GetNamespace()}, ns); err != nil {
		return nil, err
	}
	owning := ns.Labels[access.LabelTenantOf]
	if owner != nil {
		owning = owner.Spec.PlatformRef.Name
	}
	st := a.GetAppStatus()
	if owning == "" {
		setCond(lasuitev1alpha1.ConditionDomainGuarded, false, lasuitev1alpha1.ReasonDomainNotGuarded,
			"the namespace is not enrolled for a SuitePlatform, so the hostname is not checked against any allowedDomains")
		return nil, nil
	}
	meta.RemoveStatusCondition(&st.Conditions, lasuitev1alpha1.ConditionDomainGuarded)
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: owning}, sp); err != nil {
		if apierrors.IsNotFound(err) {
			// A label that names a platform that does not exist guards nothing.
			setCond(lasuitev1alpha1.ConditionDomainGuarded, false, lasuitev1alpha1.ReasonDomainNotGuarded,
				"the SuitePlatform "+owning+" that "+whose(owner)+" does not exist, so the hostname is not checked")
			return nil, nil
		}
		return nil, err
	}
	hosts := []string{a.GetAppSpec().Hostname}
	if m, ok := a.(*lasuitev1alpha1.Messages); ok {
		hosts = append(hosts, m.Spec.MailDomains...)
		if m.Spec.TechnicalDomain != "" {
			hosts = append(hosts, m.Spec.TechnicalDomain)
		}
	}
	if g, ok := a.(*lasuitev1alpha1.Grist); ok {
		// Every name that Grist serves: the untrusted content, the domain of the workers and the host of each worker (review M5).
		workers := int32(1)
		if g.Spec.DocWorkers != nil && g.Spec.DocWorkers.Replicas > 0 {
			workers = g.Spec.DocWorkers.Replicas
		}
		hosts = append(hosts, grist.PublicHosts(g.Name, g.Spec.UntrustedHostname, g.Spec.WorkersDomain, workers)...)
	}
	return access.Guardrails(sp, a.GetNamespace(), ns.Labels, hosts...), nil
}

// resolveStep fetches the suite release of an app by its digest, and records it, or gives the step
// that stops the reconcile: the Suite has not recorded the digest yet, or the release cannot be read.
func (r *appReconciler) resolveStep(ctx context.Context, a appObject, src release.Source, owner *lasuitev1alpha1.Suite,
	setCond func(t string, ok bool, reason, message string)) (*release.Resolved, *step) {
	reference, wait := r.releaseReference(a, owner)
	if wait != "" {
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, wait)
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, wait, retryDelay}
	}
	resolved, err := r.release(ctx, src, reference)
	if err != nil {
		reason, requeue := releaseFailure(err)
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, reason, err.Error())
		return nil, &step{stateDegraded, reason, err.Error(), requeue}
	}
	r.recordApplied(a, resolved)
	return resolved, nil
}

// releaseReference is what an app fetches: its release by digest, never by tag. The app of a Suite
// takes the digest that its Suite recorded for the release (the Suite resolved the tag once, at the
// gate), so that an app admin who edits the app cannot change the content, and a tag that moves
// changes nothing. It waits while the Suite has not recorded one. An app that no Suite owns takes the
// digest that spec.version pins, or the one it recorded when it resolved the same version before,
// and a version alone is resolved as a tag until it has one.
func (r *appReconciler) releaseReference(a appObject, owner *lasuitev1alpha1.Suite) (string, string) {
	spec, st := a.GetAppSpec(), a.GetAppStatus()
	if owner != nil {
		digest := owner.Status.ReleaseDigests[spec.Version]
		if digest == "" {
			return "", fmt.Sprintf("the Suite %s has not recorded the digest of suite release %s yet", owner.Name, spec.Version)
		}
		return release.Ref{Version: spec.Version, Digest: digest}.String(), ""
	}
	if release.DigestOf(spec.Version) == "" && st.ReleaseVersion == spec.Version && st.ReleaseDigest != "" {
		return release.Ref{Version: spec.Version, Digest: st.ReleaseDigest}.String(), ""
	}
	return spec.Version, ""
}

// recordApplied keeps the version and the digest of the release that an app resolved, so that it
// fetches that digest again, not the tag.
func (r *appReconciler) recordApplied(a appObject, resolved *release.Resolved) {
	st := a.GetAppStatus()
	if release.DigestOf(a.GetAppSpec().Version) != "" {
		// The digest comes from the pin in spec.version, which says it. Nothing is kept: when the pin is
		// removed, the version is resolved as a tag again, as the user asks.
		st.ReleaseVersion, st.ReleaseDigest = "", ""
		return
	}
	st.ReleaseVersion = resolved.Release.Version
	st.ReleaseDigest = resolved.Digest
}

// cmpOr is v, or or when v is empty.
func cmpOr(v, or string) string {
	if v == "" {
		return or
	}
	return v
}

// enables tells whether a Suite enables the app that a resource is: the same name and kind.
func (r *appReconciler) enables(s *lasuitev1alpha1.Suite, a appObject) bool {
	for _, app := range suiteApps {
		if app.name == a.GetName() && app.kind.releaseApp() == r.app.releaseApp() && app.settings(s.Spec.Apps) != nil {
			return true
		}
	}
	return false
}

// release fetches a suite release. A release named with a digest is kept, since a release never
// changes; a tag is never kept, it moves (ADR-0027).
func (r *appReconciler) release(ctx context.Context, src release.Source, reference string) (*release.Resolved, error) {
	key, cached := releaseKey(src, reference)
	if cached {
		if v, ok := r.releases.Load(key); ok {
			return v.(*release.Resolved), nil
		}
	}
	resolved, err := r.fetch(ctx, src, reference)
	if err != nil {
		return nil, err
	}
	if key, ok := releaseKey(src, release.Ref{Version: resolved.Release.Version, Digest: resolved.Digest}.String()); ok {
		r.releases.Store(key, resolved)
	}
	return resolved, nil
}

// readKeys reads keys of a connection Secret of an app resource into the given strings.
// A missing key stops the reconcile unless it is optional.
func (r *appReconciler) readKeys(ctx context.Context, a appObject, ref *corev1.LocalObjectReference,
	keys map[string]*string, optional ...string) *step {
	_, s := r.readKeysOf(ctx, a, ref, keys, optional...)
	return s
}

// readKeysOf is readKeys that gives the Secret that it read too, for what depends on who wrote it.
func (r *appReconciler) readKeysOf(ctx context.Context, a appObject, ref *corev1.LocalObjectReference,
	keys map[string]*string, optional ...string) (*corev1.Secret, *step) {
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: ref.Name}, secret); err != nil {
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			fmt.Sprintf("Secret %s: %v", ref.Name, err), retryDelay}
	}
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		v, ok := secret.Data[k]
		if !ok && !slices.Contains(optional, k) {
			return nil, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
				fmt.Sprintf("Secret %s has no key %s", ref.Name, k), 0}
		}
		*keys[k] = string(v)
	}
	return secret, nil
}

// trustsItsOwnCA tells whether an app uses the ca.crt of its oidc connection Secret as the CA that it trusts: only when the Secret is the
// one that the operator writes for that app of its Suite. A Secret that a person wrote, for an external Keycloak or for a Suite that gives
// its own clients, may carry a ca.crt that the apps ignored before ADR-0030, and that is not the whole trust store of a pod: it is not
// mounted. The labels of the operator are no proof (a team can copy them), so it also holds only when:
//   - the app has a Suite (suite, from owningSuite: the controller of the app, of its UID), and that Suite gives no clients of its own
//     (spec.identity.clients): with its own clients, the operator writes no oidc Secret for its apps;
//   - the Secret has the name that the operator gives to the oidc Secret of that app of that Suite, the labels of that Suite, and that
//     Suite as its controller (applyOwned).
//
// These metadata are no proof of who wrote the ca.crt (a team can add one, plant the Secret first, or make it immutable):
// oidcCATrusted also requires the ca.crt to be the bundle of the platform.
func trustsItsOwnCA(secret *corev1.Secret, suite *lasuitev1alpha1.Suite, app string) bool {
	return secret != nil && suite != nil && len(secret.Data[infra.KeyCACert]) > 0 && suite.Spec.Identity.Clients == nil &&
		secret.Name == infra.SecretName(suite.Name, app, identity.ConnectionOIDC) &&
		secret.Labels[lasuitev1alpha1.LabelManagedBy] == lasuitev1alpha1.ManagedByValue && secret.Labels[infra.LabelSuite] == suite.Name &&
		metav1.IsControlledBy(secret, suite)
}

// oidcCATrusted tells whether an app uses the ca.crt of its oidc connection Secret, with the Suite that owns it, and checks what the
// platform decides in that Secret. The Secret only carries what the platform decides (R11 of lsn-security on 7a0343e..e64a7db):
//   - for a Suite whose identity the operator manages, its issuer and internalIssuer must be those of the platform and the realm
//     (identity.Issuer, identity.InternalIssuer): an internalIssuer edited to another host would send the tokens there, whatever the
//     CA. While they differ, the app waits (the Suite writes them at its next pass, or is holding its Secrets as they are);
//   - the ca.crt is used only when the Secret is the one that the operator writes for that app (trustsItsOwnCA) and its ca.crt is,
//     byte for byte, the bundle that the platform gives now (oidcTrustBundle, read from the namespace of the platform and the status
//     of the SuitePlatform, which no team writes). Over HTTP the platform gives no bundle, and no ca.crt is used. While the bundle is
//     not there yet, or the Suite holds its HTTPS Secrets because the platform does not say that HTTPS is recorded (holdsHTTPS), the
//     app waits rather than run without its CA. A ca.crt that differs from the bundle makes the app wait too.
//
// A waiting app is Progressing and applies nothing: its running pods keep what they have. A ca.crt that is present and not used gives
// the warning event CANotTrusted. A Suite, a platform or a bundle that cannot be read is a step to retry: nothing is trusted on a
// guess. The pods mount the Secret itself, so a writer of Secrets of the namespace can still change what running pods trust until the
// Suite writes it back (connections.md).
func (r *appReconciler) oidcCATrusted(ctx context.Context, a appObject, secret *corev1.Secret) (bool, *step) {
	if secret == nil {
		return false, nil
	}
	suite, err := r.owningSuite(ctx, a)
	if err != nil {
		return false, &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, err.Error(), retryDelay}
	}
	ca := secret.Data[infra.KeyCACert]
	if suite == nil {
		if len(ca) > 0 {
			r.event(a, corev1.EventTypeWarning, "CANotTrusted", "the ca.crt of the Secret %s is not mounted: the operator did not "+
				"write that Secret for this app", secret.Name)
		}
		return false, nil
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: suite.Spec.PlatformRef.Name}, sp); err != nil {
		return false, &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable,
			fmt.Sprintf("the SuitePlatform %s of the Suite cannot be read", suite.Spec.PlatformRef.Name), retryDelay}
	}
	waitFor := func(format string, args ...any) (bool, *step) {
		msg := fmt.Sprintf(format, args...)
		r.event(a, corev1.EventTypeWarning, "OIDCSecretWaiting", "%s", msg)
		return false, &step{stateWaiting, lasuitev1alpha1.ReasonComponentNotReady, msg, trustWait}
	}
	// A platform that manages the realms refuses the client Secrets of a team (reconcileIdentity, ClientsNotAllowed), yet the Suite
	// keeps its existing apps in step and names those Secrets in their connections. The app does not render them: it waits as it
	// is, on the same test as the Suite (identity.ClientsRefused; L2 of lsn-security's R11 on 958a33f..4991d04). This is
	// consistency with the refusal, not a boundary: a Suite may still give clients with spec.identity.external (identity.md), and
	// an app already rendered on those Secrets keeps them until clients is removed, since a waiting app applies nothing.
	if identity.ClientsRefused(suite, sp) {
		return waitFor("the Suite %s gives spec.identity.clients while SuitePlatform %s manages the realms: waiting until the "+
			"Suite drops them", suite.Name, sp.Name)
	}
	// Once the Suite no longer manages the identity (connection-only, an external provider, a platform that stops managing the realms, a
	// Suite made again after Retain), an oidc Secret that the operator made still holds the issuer and the client of the old realm: the
	// name that appConnections falls back to when spec.identity.clients names no Secret for the app, or a Secret of the operator that a
	// team names. The app does not render it, whatever its kind (F24; Grist did so from v0.11.3): it waits, and IdentityReady of the
	// Suite says what is missing (connectionOnly).
	if !identity.UsesManagedIdentity(suite, sp) && leftoverOIDC(secret) {
		return waitFor("%s", leftoverWaitMessage(secret.Name, suite.Name))
	}
	if identity.UsesManagedIdentity(suite, sp) {
		realm := identity.RealmName(suite)
		if string(secret.Data["issuer"]) != identity.Issuer(sp, realm) ||
			string(secret.Data["internalIssuer"]) != identity.InternalIssuer(sp, realm) {
			return waitFor("the issuers of the Secret %s are not those of the platform: waiting for the Suite to write them",
				secret.Name)
		}
	}
	// Over HTTPS, an app whose identity the operator manages needs the CA: a Secret without it, or that is not the operator's, makes the
	// app wait rather than render without a CA (a sign-in outage that only a writer of Secrets could cause).
	// Only for the Keycloak that the operator runs: after a switch to an external Keycloak (realmManagement Managed, the default), the
	// status still records https, and the platform gives no bundle (F1 of lsn-main's review of 7a0343e..04ef54c).
	needsCA := identity.UsesManagedIdentity(suite, sp) && sp.Spec.Identity.Keycloak.Managed && identity.HTTPSRecorded(sp)
	switch {
	case len(ca) == 0 && needsCA:
		return waitFor("the Secret %s has no ca.crt while the platform reaches Keycloak over HTTPS: waiting for the Suite to write it",
			secret.Name)
	case len(ca) == 0 && !holdsHTTPS(suite, sp):
		return false, nil
	case len(ca) > 0 && !trustsItsOwnCA(secret, suite, r.app.releaseApp()):
		r.event(a, corev1.EventTypeWarning, "CANotTrusted", "the ca.crt of the Secret %s is not mounted: the operator did not write "+
			"that Secret for this app", secret.Name)
		if needsCA {
			return waitFor("the Secret %s is not the one that the operator writes for this app: waiting for the Suite to write it",
				secret.Name)
		}
		return false, nil
	}
	reader := client.Reader(r.Client)
	if r.apiReader != nil {
		reader = r.apiReader
	}
	want, wait, err := oidcTrustBundle(ctx, reader, sp)
	switch {
	case err != nil:
		return false, &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable,
			"the CA bundle of the platform cannot be read: " + err.Error(), retryDelay}
	case len(want) == 0 && (wait != "" || holdsHTTPS(suite, sp)):
		// Over HTTPS with no bundle for now: the CA is not dropped from the pods of the app.
		return waitFor("the CA bundle of the platform is not there for the Secret %s: waiting (%s)", secret.Name,
			cmp.Or(wait, "the platform does not say that HTTPS is recorded"))
	case len(want) == 0:
		r.event(a, corev1.EventTypeWarning, "CANotTrusted", "the ca.crt of the Secret %s is not mounted: the platform reaches "+
			"Keycloak over HTTP and gives no CA bundle", secret.Name)
		return false, nil
	case !bytes.Equal(ca, want):
		r.event(a, corev1.EventTypeWarning, "CANotTrusted", "the ca.crt of the Secret %s is not the CA bundle of the platform: it is "+
			"not mounted, and the app waits for the Suite to write it", secret.Name)
		return waitFor("the ca.crt of the Secret %s is not the CA bundle of the platform: waiting for the Suite to write it",
			secret.Name)
	}
	return true, nil
}

// fileScanner tells whether the apps Secret of the app points to a file scanner
// (ADR-0018): the Suite writes the key only once its FileScanner is Available.
func (r *appReconciler) fileScanner(ctx context.Context, a appObject) (bool, *step) {
	ref := a.GetAppSpec().Connections.Apps
	if ref == nil {
		return false, nil
	}
	var url, issuer, key, webhook string
	if s := r.readKeys(ctx, a, ref, map[string]*string{conn.KeyFileScannerURL: &url}, conn.KeyFileScannerURL); s != nil {
		return false, s
	}
	if url == "" {
		return false, nil
	}
	// The chart reads the other keys as secretKeyRef: a missing one would only show as a
	// pod that does not start.
	if s := r.readKeys(ctx, a, ref, map[string]*string{conn.KeyFileScannerIssuer: &issuer,
		conn.KeyFileScannerPrivateKey: &key, conn.KeyFileScannerWebhookURL: &webhook}); s != nil {
		return false, s
	}
	return true, nil
}

// capabilitiesText is the fixed text of the condition when the capabilities of the cluster cannot be read.
const capabilitiesText = "the operator cannot read the version and the API of the cluster (the operator log has the error)"

// capabilitiesStep reads the version and the API of the cluster for the render. Its error names the API server and the address that
// it dials: a fixed text in the condition, the error in the log, and the step asks again after retryDelay (F5 of lsn-main's verdict
// on f8cb1241).
func capabilitiesStep(ctx context.Context, dc discovery.DiscoveryInterface) (*common.Capabilities, *step) {
	caps, err := render.Capabilities(dc)
	if err != nil {
		logf.FromContext(ctx).Error(err, "cannot read the capabilities of the cluster")
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, capabilitiesText, retryDelay}
	}
	return caps, nil
}

// openShift tells whether the app renders for OpenShift: spec.openshift, or the platform
// detection when it is not set.
func (r *appReconciler) openShift(ctx context.Context, a appObject) (bool, *step) {
	if o := a.GetAppSpec().OpenShift; o != nil {
		return *o, nil
	}
	t, err := r.detector.Detect(ctx)
	if err != nil {
		// A fixed text, the error in the log; the step asks again after retryDelay (F5 of lsn-main's list on 2fbec518).
		logf.FromContext(ctx).Error(err, "cannot detect the platform")
		return false, &step{stateDegraded, lasuitev1alpha1.ReasonDetectionFailed,
			"the operator cannot detect the platform of the cluster (the operator log has the error)", retryDelay}
	}
	return t == lasuitev1alpha1.PlatformOpenShift, nil
}

// connectionsHash is a keyed hash of the names and the data of the connection Secrets of
// an app resource, in a fixed order: a changed value changes it. The key, in the
// generated Secret, keeps a weak credential from being guessed offline from the hash that
// the pod templates publish.
func (r *appReconciler) connectionsHash(ctx context.Context, a appObject, key []byte, extra ...string) (string, error) {
	c := a.GetAppSpec().Connections
	var parts [][]byte
	a.GetAppStatus().OIDCSecretVersion = ""
	for _, ref := range []*corev1.LocalObjectReference{c.Database, c.CollaborationDatabase, c.Cache,
		c.DurableCache, c.ObjectStorage, c.Search, c.OIDC} {
		if ref == nil {
			parts = append(parts, nil)
			continue
		}
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: ref.Name}, secret); err != nil {
			return "", fmt.Errorf("read connection Secret %s: %w", ref.Name, err)
		}
		parts = append(parts, []byte(ref.Name))
		if ref == c.OIDC {
			// The version of the sign-in Secret that this render holds: the Suite reads it to know that the pods use its URL and CA.
			a.GetAppStatus().OIDCSecretVersion = secret.ResourceVersion
			// Its UID too: a Secret made again with the same data (the Suite deletes one that someone made immutable) rolls the pods,
			// which may hold the copy of the old one that the kubelet cached (C1 of lsn-security's R11 on 958a33f..4991d04).
			parts = append(parts, []byte(secret.UID))
		}
		for _, k := range slices.Sorted(maps.Keys(secret.Data)) {
			parts = append(parts, []byte(k), secret.Data[k])
		}
	}
	// The apps Secret and the extra Secrets, such as the relay of Messages, count only
	// when there are some, so that the hash of an app without them, and the pods that
	// carry it, do not change.
	var optional []string
	if ref := c.Apps; ref != nil {
		optional = append(optional, ref.Name)
	}
	for _, name := range append(optional, extra...) {
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: name}, secret); err != nil {
			return "", fmt.Errorf("read connection Secret %s: %w", name, err)
		}
		parts = append(parts, []byte(name))
		for _, k := range slices.Sorted(maps.Keys(secret.Data)) {
			parts = append(parts, []byte(k), secret.Data[k])
		}
	}
	return infra.KeyedHash(key, parts...), nil
}

// generatedStep reads, or makes, the Secret of the generated keys of an app, or gives the step that stops the reconcile.
func (r *appReconciler) generatedStep(ctx context.Context, a appObject) (map[string][]byte, *step) {
	generated, err := r.ensureGeneratedSecret(ctx, a)
	switch {
	case errors.Is(err, errGeneratedNotOwned):
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, err.Error(), retryDelay}
	case err != nil:
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	return generated, nil
}

// errGeneratedNotOwned: the Secret of generated keys of an app exists and the app does not control it.
var errGeneratedNotOwned = errors.New("the Secret of the generated keys is not this app's")

// takeGenerated decides on an existing Secret of generated keys that the app a does not control. Such a Secret holds keys that
// someone else chose or knows (the Secret of the app of a Suite, read by a standalone app of the same name; one planted by
// whoever may create Secrets). Docs, Drive and the file scanner never take it: their keys sign sessions and tokens, and new
// ones only log the users out. A Messages takes it only on the two halves of a restore, which one role alone cannot write: the
// Secret names the UID of the Messages (AnnotationGeneratedFor), the Messages names the UID of the Secret
// (AnnotationAdoptGenerated), and no other object controls the Secret. Both annotations are removed once it is taken.
func (r *appReconciler) takeGenerated(ctx context.Context, a appObject, secret *corev1.Secret) error {
	if c := metav1.GetControllerOf(secret); c != nil {
		// Another object controls it (an app of another kind with this name, kept by a Suite or a team): no annotation helps.
		return fmt.Errorf("%w: Secret %s is controlled by %s %s, not by %s %s: delete that %s, or give this app another name",
			errGeneratedNotOwned, secret.Name, c.Kind, c.Name, r.app.kind(), a.GetName(), c.Kind)
	}
	if r.app.releaseApp() != release.AppMessages {
		return fmt.Errorf("%w: Secret %s exists and %s %s does not control it: delete it, and new keys are generated",
			errGeneratedNotOwned, secret.Name, r.app.kind(), a.GetName())
	}
	if a.GetUID() == "" || secret.UID == "" ||
		secret.Annotations[lasuitev1alpha1.AnnotationGeneratedFor] != string(a.GetUID()) ||
		a.GetAnnotations()[lasuitev1alpha1.AnnotationAdoptGenerated] != string(secret.UID) {
		return fmt.Errorf("%w: Secret %s exists and %s %s does not control it; to restore it, set %s on the Secret to the UID "+
			"of the app and %s on the app to the UID of the Secret (a Secret that no other object controls), or delete it",
			errGeneratedNotOwned, secret.Name, r.app.kind(), a.GetName(), lasuitev1alpha1.AnnotationGeneratedFor,
			lasuitev1alpha1.AnnotationAdoptGenerated)
	}
	if err := controllerutil.SetControllerReference(a, secret, r.scheme); err != nil {
		return fmt.Errorf("%w: Secret %s: %w", errGeneratedNotOwned, secret.Name, err)
	}
	// The half on the app goes first: if the take of the Secret fails after it, nothing is taken and a namespace admin must
	// name both halves again. The other order could leave a taken Secret with the half on the app, which a Secret writer alone
	// could then complete again.
	if err := r.dropAdoptGenerated(ctx, a); err != nil {
		return err
	}
	delete(secret.Annotations, lasuitev1alpha1.AnnotationGeneratedFor)
	return r.Update(ctx, secret)
}

// dropAdoptGenerated removes AnnotationAdoptGenerated from an app, on the version of the app that the pass read (an optimistic
// lock: an admin who removed it meanwhile is not overruled, the pass reads again). A separate object: the patch reads the object
// back from the server, and a would lose the spec that the Suite gives it in this pass (takeSuiteSpec) and its status so far; a
// takes its new resource version only, so that the status of the pass is still written.
func (r *appReconciler) dropAdoptGenerated(ctx context.Context, a appObject) error {
	original := a.DeepCopyObject().(appObject)
	target := a.DeepCopyObject().(appObject)
	annotations := maps.Clone(target.GetAnnotations())
	delete(annotations, lasuitev1alpha1.AnnotationAdoptGenerated)
	target.SetAnnotations(annotations)
	if err := r.Patch(ctx, target, client.MergeFromWithOptions(original, client.MergeFromWithOptimisticLock{})); err != nil {
		return err
	}
	a.SetResourceVersion(target.GetResourceVersion())
	return nil
}

// ensureGeneratedSecret creates the Secret of generated keys once, and adds a key that a
// newer operator needs to an existing Secret. A key is never rotated. It returns the
// keys, read without cache so that none is generated twice. An existing Secret that the app
// does not control is refused (errGeneratedNotOwned), unless takeGenerated takes it.
func (r *appReconciler) ensureGeneratedSecret(ctx context.Context, a appObject) (map[string][]byte, error) {
	name, keys, _ := r.app.generatedSecret(a.GetName())
	key := client.ObjectKey{Namespace: a.GetNamespace(), Name: name}
	reader := client.Reader(r.Client)
	if r.apiReader != nil {
		reader = r.apiReader
	}
	secret := &corev1.Secret{}
	err := reader.Get(ctx, key, secret)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	exists := err == nil
	switch {
	case exists && !metav1.IsControlledBy(secret, a):
		if err := r.takeGenerated(ctx, a, secret); err != nil {
			return nil, err
		}
	case exists && a.GetAnnotations()[lasuitev1alpha1.AnnotationAdoptGenerated] != "":
		// A half of a restore left on an app whose Secret is already its own: it would let a Secret writer alone complete a
		// restore later.
		if err := r.dropAdoptGenerated(ctx, a); err != nil {
			return nil, err
		}
	}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	added := false
	for _, k := range keys {
		if len(secret.Data[k]) > 0 {
			continue
		}
		b := make([]byte, 48)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		secret.Data[k] = []byte(base64.RawURLEncoding.EncodeToString(b))
		added = true
	}
	switch {
	case exists && added:
		return secret.Data, r.Update(ctx, secret)
	case exists:
		return secret.Data, nil
	}
	secret.ObjectMeta = metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, Labels: map[string]string{
		lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}}
	if err := controllerutil.SetControllerReference(a, secret, r.scheme); err != nil {
		return nil, err
	}
	return secret.Data, r.Create(ctx, secret)
}

func (r *appReconciler) event(a appObject, eventType, reason, format string, args ...any) {
	if r.recorder != nil {
		r.recorder.Eventf(a, nil, eventType, reason, "Reconcile", format, args...)
	}
}

// setup sets up the controller of the app kind with the Manager. The owned kinds are
// watched so that a change by hand is corrected; the connection Secrets so that a change
// renders again.
func (r *appReconciler) setup(mgr ctrl.Manager, name string) error {
	if r.apiReader == nil {
		// The gate of the apps reads the state of their rollouts without cache: with no reader the manager would not start, and the
		// operator would not run on a cache that lags.
		return fmt.Errorf("the controller of %s has no API reader: set APIReader (mgr.GetAPIReader())", name)
	}
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), r.app.newObject(), connectionsIndex,
		func(obj client.Object) []string {
			names := connectionSecrets(obj.(appObject).GetAppSpec().Connections)
			if w, ok := r.app.(secretWatcher); ok {
				for _, n := range w.watchedSecrets(obj.(appObject)) {
					if !slices.Contains(names, n) {
						names = append(names, n)
					}
				}
			}
			return names
		}); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(r.app.newObject()).
		Owns(&appsv1.Deployment{}).
		Owns(&appsv1.StatefulSet{}).
		Owns(&batchv1.Job{}).
		Owns(&batchv1.CronJob{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Owns(&corev1.Secret{}).
		Owns(&corev1.ServiceAccount{}).
		Owns(&networkingv1.Ingress{}).
		Owns(&policyv1.PodDisruptionBudget{}).
		Owns(&rbacv1.Role{}).
		Owns(&rbacv1.RoleBinding{}).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []reconcile.Request {
				list := r.app.newList()
				if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace()),
					client.MatchingFields{connectionsIndex: obj.GetName()}); err != nil {
					logf.FromContext(ctx).Error(err, "cannot list the apps of a connection Secret",
						"kind", r.app.kind(), "secret", obj.GetName())
					return nil
				}
				items := r.app.listItems(list)
				requests := make([]reconcile.Request, 0, len(items))
				for _, item := range items {
					requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(item)})
				}
				return requests
			})).
		// The status of the Suite names the releases that its apps may run: an app that waited
		// for it looks again as soon as it changes.
		Watches(&lasuitev1alpha1.Suite{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []reconcile.Request {
				list := r.app.newList()
				if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace())); err != nil {
					logf.FromContext(ctx).Error(err, "cannot list the apps of a Suite", "kind", r.app.kind())
					return nil
				}
				var requests []reconcile.Request
				for _, item := range r.app.listItems(list) {
					requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(item)})
				}
				return requests
			}), builder.WithPredicates(predicate.Funcs{
			UpdateFunc: func(e event.UpdateEvent) bool {
				before, okBefore := e.ObjectOld.(*lasuitev1alpha1.Suite)
				after, okAfter := e.ObjectNew.(*lasuitev1alpha1.Suite)
				return !okBefore || !okAfter || suiteChangeMatters(before, after)
			},
			CreateFunc: func(event.CreateEvent) bool { return true },
		})).
		Named(name).
		Complete(reconcile.Func(func(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
			return retryOnConflict(r.reconcile(ctx, req))
		}))
}

// placements gives each component of the release the placement of the app, with the
// fields of the component placement replacing those of the app (ADR-0010).
func placements(app release.App, s lasuitev1alpha1.AppSettings) map[string]lasuitev1alpha1.Placement {
	out := map[string]lasuitev1alpha1.Placement{}
	for name := range app.Components {
		var p lasuitev1alpha1.Placement
		for _, level := range []*lasuitev1alpha1.AppPlacement{s.Placement, componentPlacement(s, name)} {
			if level == nil {
				continue
			}
			if len(level.NodeSelector) > 0 {
				p.NodeSelector = level.NodeSelector
			}
			if len(level.Tolerations) > 0 {
				p.Tolerations = level.Tolerations
			}
			if level.PriorityClassName != "" {
				p.PriorityClassName = level.PriorityClassName
			}
		}
		if len(p.NodeSelector) > 0 || len(p.Tolerations) > 0 {
			out[name] = p
		}
	}
	return out
}

func componentPlacement(s lasuitev1alpha1.AppSettings, name string) *lasuitev1alpha1.AppPlacement {
	if c, ok := s.Components[name]; ok {
		return c.Placement
	}
	return nil
}

// objectValues decodes a values field of the spec, which must be an object.
func objectValues(field string, v *apiextensionsv1.JSON) (map[string]any, error) {
	if v == nil || len(v.Raw) == 0 {
		return nil, nil
	}
	var out map[string]any
	if err := json.Unmarshal(v.Raw, &out); err != nil {
		return nil, errors.New(field + " must be an object")
	}
	return out, nil
}

// secretTypeMeta is the type of a Secret that is server-side applied.
var secretTypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}

// valuesSecretKey is the key of the effective values in the values Secret.
const valuesSecretKey = "values.yaml"

// valuesSecretName is the Secret with the effective values of an app resource.
func valuesSecretName(app string) string { return app + "-values" }

// writeValuesSecret writes the effective values of the last render in the values Secret,
// owned by the app resource: a Secret, because the values of the user may hold
// credentials. It tells whether they changed.
func (r *appReconciler) writeValuesSecret(ctx context.Context, a appObject, values map[string]any) (bool, error) {
	data, err := yaml.Marshal(values)
	if err != nil {
		return false, err
	}
	name := valuesSecretName(a.GetName())
	current := &corev1.Secret{}
	err = r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: name}, current)
	switch {
	case err == nil && string(current.Data[valuesSecretKey]) == string(data):
		return false, nil
	case err != nil && !apierrors.IsNotFound(err):
		return false, err
	}
	secret := &corev1.Secret{
		TypeMeta: secretTypeMeta,
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: a.GetNamespace(), Labels: map[string]string{
			lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{valuesSecretKey: data},
	}
	if err := controllerutil.SetControllerReference(a, secret, r.scheme); err != nil {
		return false, err
	}
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(secret)
	if err != nil {
		return false, err
	}
	u := &unstructured.Unstructured{Object: m}
	unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	return true, r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}

// statusJSON is the whole status of an app resource, the fields of its kind included,
// such as status.inbound of Messages.
func statusJSON(a appObject) (string, error) {
	u, err := runtime.DefaultUnstructuredConverter.ToUnstructured(a)
	if err != nil {
		return "", fmt.Errorf("read the status of %s: %w", a.GetName(), err)
	}
	out, err := json.Marshal(u["status"])
	if err != nil {
		return "", fmt.Errorf("read the status of %s: %w", a.GetName(), err)
	}
	return string(out), nil
}

func connectionSecrets(c lasuitev1alpha1.AppConnections) []string {
	var names []string
	for _, ref := range []*corev1.LocalObjectReference{c.Database, c.CollaborationDatabase, c.Cache,
		c.DurableCache, c.ObjectStorage, c.Search, c.OIDC, c.Apps} {
		if ref != nil && !slices.Contains(names, ref.Name) {
			names = append(names, ref.Name)
		}
	}
	return names
}

// notAppliedOf is what the operator does not apply of the spec: the fields of the app kind, the replicas that a Suite app takes from its Suite, and
// spec.release on an app of a Suite.
func notAppliedOf(kindFields, droppedReplicas []string, ignored bool) []string {
	notApplied := kindFields
	if len(droppedReplicas) > 0 {
		notApplied = append(slices.Clone(notApplied), strings.Join(namedFirst(prefixed("spec.values.", droppedReplicas)), ", ")+
			" (the replicas of an app of a Suite come from the Suite)")
	}
	if ignored {
		notApplied = append(slices.Clone(notApplied), "spec.release (the Suite sets the release source of its apps)")
	}
	return notApplied
}

// unsupportedSpec lists what the operator cannot vouch for in an app spec and its render,
// with the reason of the Supported condition.
func unsupportedSpec(spec *lasuitev1alpha1.AppSpec, res *render.Result, notApplied []string) (string, []string) {
	var unsupported []string
	reason := lasuitev1alpha1.ReasonSupported
	if len(notApplied) > 0 {
		reason = lasuitev1alpha1.ReasonNotApplied
		unsupported = append(unsupported, "not applied: "+strings.Join(notApplied, ", "))
	}
	if spec.Chart != nil {
		reason = lasuitev1alpha1.ReasonChartOverride
		unsupported = append(unsupported, "spec.chart is not applied yet; the chart of the suite release is used")
	}
	if len(res.Conflicts) > 0 {
		reason = lasuitev1alpha1.ReasonValuesConflict
		unsupported = append(unsupported, "keys owned by the operator, whose values are ignored wherever they are set (spec.values "+
			"and the values of the Suite): "+strings.Join(namedFirst(res.Conflicts), ", "))
	}
	if len(res.NotAllowed) > 0 {
		reason = lasuitev1alpha1.ReasonValueNotAllowed
		unsupported = append(unsupported, notAllowedPrefix+strings.Join(namedFirst(res.NotAllowed), ", "))
	}
	return reason, unsupported
}

// addRescan adds to the render the CronJob that analyses again the files that the scanner
// left without a verdict (ADR-0020), made from the rendered backend Deployment, when the
// app uses the file scanner and its release declares the capability. An app without a
// known command gets none: the capability may come from a later operator.
func addRescan(res *render.Result, a appObject, appLabel, releaseApp string, app release.App, fileScanner bool) error {
	command, ok := rescan.Commands[releaseApp]
	if !ok || !fileScanner || !app.Has(rescan.Capability) {
		return nil
	}
	name := rescan.BackendDeployment(a.GetName())
	for _, o := range res.Objects {
		if o.GetKind() != "Deployment" || o.GetName() != name {
			continue
		}
		cj, err := rescan.CronJob(o.Unstructured, a.GetName(), command)
		if err != nil {
			return fmt.Errorf("re-scan CronJob: %w", err)
		}
		labels := cj.GetLabels()
		labels[lasuitev1alpha1.LabelApp] = appLabel
		labels[lasuitev1alpha1.LabelManagedBy] = lasuitev1alpha1.ManagedByValue
		cj.SetLabels(labels)
		res.Objects = append(res.Objects, render.Object{Unstructured: cj, Template: "lsn-operator/" + rescan.Component,
			Phase: render.PhaseMain})
		return nil
	}
	return fmt.Errorf("re-scan CronJob: the chart renders no Deployment %s", name)
}

// releaseFailure gives the reason of a suite release that cannot be used, and when to try
// again. A release that needs a later operator is not tried again: the operator restarts
// when it is upgraded.
func releaseFailure(err error) (string, time.Duration) {
	var tooOld *release.OperatorTooOldError
	if errors.As(err, &tooOld) {
		return lasuitev1alpha1.ReasonOperatorTooOld, 0
	}
	var mismatch *digestMismatchError
	if errors.As(err, &mismatch) {
		return lasuitev1alpha1.ReasonDigestMismatch, 0
	}
	var gone *digestGoneError
	if errors.As(err, &gone) {
		return lasuitev1alpha1.ReasonReleaseDigestGone, retryDelay
	}
	var signature *release.SignatureError
	if errors.As(err, &signature) {
		if signature.Missing {
			return lasuitev1alpha1.ReasonSignatureMissing, retryDelay
		}
		return lasuitev1alpha1.ReasonSignatureInvalid, retryDelay
	}
	var invalid *recordedDigestError
	if errors.As(err, &invalid) {
		return lasuitev1alpha1.ReasonRecordedDigestInvalid, retryDelay
	}
	return lasuitev1alpha1.ReasonReleaseUnavailable, retryDelay
}

// repositoryRefusedError says that an app that no Suite owns names a release repository that the operator does not allow.
type repositoryRefusedError struct{ repository string }

func (e *repositoryRefusedError) Error() string {
	return fmt.Sprintf("the release repository %s is not allowed for an app without a Suite: the cluster admin lists it in the "+
		"operator argument --allowed-release-repositories (or the variable LSN_ALLOWED_RELEASE_REPOSITORIES); the default "+
		"repository %s is always allowed", e.repository, lasuitev1alpha1.DefaultReleaseRepository)
}

// whose says where the platform of an app comes from, for a message: the Suite that owns it, or the label of the namespace.
func whose(owner *lasuitev1alpha1.Suite) string {
	if owner != nil {
		return "the Suite " + owner.Name + " names"
	}
	return "the namespace is enrolled for"
}

// setURL writes the URL of the app in its status: the Service of an internal app, else its host, which is required and must be a lowercase DNS name (publicURL).
func (r *appReconciler) setURL(a appObject) *step {
	st := a.GetAppStatus()
	if internal, ok := r.app.(internalApp); ok {
		st.URL = internal.serviceURL(a)
		return nil
	}
	return publicURL(a.GetAppSpec(), st)
}

// valuesRestricted sets the condition that says whether the suite release limits the values of the user (ADR-0029).
// It is absent while the user sets no value, so that an app without values shows nothing.
func (r *appReconciler) valuesRestricted(a appObject, app release.App, builtin bool, suite, user map[string]any,
	setCond func(t string, ok bool, reason, message string)) {
	st := a.GetAppStatus()
	if len(render.UserValuePaths(suite))+len(render.UserValuePaths(user)) == 0 {
		meta.RemoveStatusCondition(&st.Conditions, lasuitev1alpha1.ConditionValuesRestricted)
		return
	}
	switch {
	case builtin:
		setCond(lasuitev1alpha1.ConditionValuesRestricted, true, lasuitev1alpha1.ReasonValueAllowlist,
			"the user values were checked against the list of "+release.BuiltinReleaseVersion+", which the operator holds for a "+
				"release without one")
		return
	case app.Restricts():
		setCond(lasuitev1alpha1.ConditionValuesRestricted, true, lasuitev1alpha1.ReasonValueAllowlist,
			"the user values were checked against the list of the suite release")
		return
	case suiteControlled(a) && r.app.releaseApp() == release.AppMessages:
		setCond(lasuitev1alpha1.ConditionValuesRestricted, true, lasuitev1alpha1.ReasonValueAllowlist,
			"the user values were checked against the list of the operator for Messages")
		return
	}
	setCond(lasuitev1alpha1.ConditionValuesRestricted, false, lasuitev1alpha1.ReasonNoValueAllowlist,
		"this suite release does not limit the values that a user may set: all of them are accepted; a later "+
			"release carries the list")
}

// announceValues says in an event the values of the Suite that the app overrides, when the values changed.
func (r *appReconciler) announceValues(a appObject, res *render.Result) {
	if len(res.Overridden) > 0 {
		r.event(a, corev1.EventTypeNormal, "ValuesOverridden",
			"spec.values overrides the values of the Suite at %s", strings.Join(res.Overridden, ", "))
	}
}

// owningSuite is the Suite that owns an app: the controller of the app, when it exists. nil, nil when the app has no Suite,
// when it is gone, or when it is another Suite than the one named (the UID differs); any other error is the caller's.
func (r *appReconciler) owningSuite(ctx context.Context, a appObject) (*lasuitev1alpha1.Suite, error) {
	c := metav1.GetControllerOf(a)
	if c == nil || c.Kind != kindSuite || c.APIVersion != lasuitev1alpha1.GroupVersion.String() {
		return nil, nil
	}
	suite := &lasuitev1alpha1.Suite{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: c.Name}, suite); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if suite.UID != c.UID {
		return nil, nil
	}
	return suite, nil
}

// values builds the values of the app (appKind.values), after clientsRefused: a refused Suite says why before the
// connection Secrets are read, not that a Secret of the team is missing. A kind that needs the entry of the suite release
// gets it.
func (r *appReconciler) values(ctx context.Context, a appObject, generated map[string][]byte, app release.App) (appValues, *step) {
	if s := r.clientsRefused(ctx, a); s != nil {
		return appValues{}, s
	}
	if rv, ok := r.app.(releaseValuer); ok {
		return rv.valuesWithRelease(ctx, r, a, generated, app)
	}
	return r.app.values(ctx, r, a, generated)
}

// clientsRefused makes an app that signs users in wait while its Suite gives spec.identity.clients to a platform that
// manages the realms (identity.ClientsRefused, the test of reconcileIdentity: ClientsNotAllowed). It runs before the
// connection Secrets are read, so that a refused Suite whose Secret of the team is missing or incomplete says why
// rather than ConnectionMissing (lsn-security's R11 on 1ac1b77). oidcCATrusted checks the same, for a Secret already
// read. A standalone app, or an app without an oidc connection (the file scanner), is not concerned. A Suite or a
// platform that cannot be read is a step to retry.
func (r *appReconciler) clientsRefused(ctx context.Context, a appObject) *step {
	if a.GetAppSpec().Connections.OIDC == nil {
		return nil
	}
	suite, err := r.owningSuite(ctx, a)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, err.Error(), retryDelay}
	}
	if suite == nil || suite.Spec.Identity.Clients == nil {
		return nil
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: suite.Spec.PlatformRef.Name}, sp); err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable,
			fmt.Sprintf("the SuitePlatform %s of the Suite cannot be read", suite.Spec.PlatformRef.Name), retryDelay}
	}
	if !identity.ClientsRefused(suite, sp) {
		return nil
	}
	msg := fmt.Sprintf("the Suite %s gives spec.identity.clients while SuitePlatform %s manages the realms: waiting until "+
		"the Suite drops them", suite.Name, sp.Name)
	r.event(a, corev1.EventTypeWarning, "OIDCSecretWaiting", "%s", msg)
	return &step{stateWaiting, lasuitev1alpha1.ReasonComponentNotReady, msg, trustWait}
}

// mergeDefaults merges extra into base, key by key, and returns base; a nil base is made.
func mergeDefaults(base, extra map[string]any) map[string]any {
	if base == nil {
		base = map[string]any{}
	}
	for k, v := range extra {
		if sub, ok := v.(map[string]any); ok {
			into, _ := base[k].(map[string]any)
			base[k] = mergeDefaults(into, sub)
			continue
		}
		base[k] = v
	}
	return base
}

// announceNotAllowed says in a Warning event that the render ignores values that the suite release does not allow, when
// the set of ignored paths is not the one that the Supported condition already reports: a user who only adds a forbidden
// key changes no Secret, and must still be told.
func (r *appReconciler) announceNotAllowed(a appObject, res *render.Result) {
	if len(res.NotAllowed) == 0 {
		return
	}
	now := strings.Join(namedFirst(res.NotAllowed), ", ")
	if prev := meta.FindStatusCondition(a.GetAppStatus().Conditions, lasuitev1alpha1.ConditionSupported); prev != nil &&
		prev.Reason == lasuitev1alpha1.ReasonValueNotAllowed && slices.Contains(strings.Split(prev.Message, "; "), notAllowedPrefix+now) {
		return
	}
	r.event(a, corev1.EventTypeWarning, "ValueNotAllowed",
		"the suite release does not allow these values, they are ignored: %s", now)
}

// kindSuite is the kind of the owner of the apps that a Suite makes.
const kindSuite = "Suite"

// suiteChangeMatters tells whether a change of a Suite is one that its apps must see: the releases that its status names, and
// the defaults that it gives Drive (the origin of Messages, which a change of spec.apps.messages.hostname alone moves).
func suiteChangeMatters(before, after *lasuitev1alpha1.Suite) bool {
	return releaseNames(before) != releaseNames(after) || !reflect.DeepEqual(driveSDKDefaults(before), driveSDKDefaults(after)) ||
		before.Generation != after.Generation || !maps.Equal(before.Status.CreatedApps, after.Status.CreatedApps) ||
		meta.IsStatusConditionTrue(before.Status.Conditions, lasuitev1alpha1.ConditionSearchReady) !=
			meta.IsStatusConditionTrue(after.Status.Conditions, lasuitev1alpha1.ConditionSearchReady)
}

// notAllowedPrefix starts the part of the message of Supported that lists the paths that the suite release does not allow.
const notAllowedPrefix = "values that the suite release does not allow are ignored: "

// renderedObjects are the rendered objects, as unstructured objects, for a check of their pods.
func renderedObjects(res *render.Result) []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, 0, len(res.Objects))
	for _, o := range res.Objects {
		out = append(out, &unstructured.Unstructured{Object: o.Object})
	}
	return out
}

// effectStep turns the violations of a check into the step that stops the reconcile: the condition Supported is False with the reason
// PolicyRefused. The message names what is wrong and never a value: tenants read it.
// maxViolationText bounds one violation as it is shown: a name that a writer made 20 000 characters long must not make an event note (limit 1024 bytes) or a condition message (limit 32 768) that the API
// refuses, which would keep the old condition and silence the verdict (review R1 of lsn-security). n violations are shown, the others are counted.
// A violation over the limit keeps its head (the object) and its tail (the reason), so that three violations of one object with a long name stay three different texts (review C5 of lsn-security).
const (
	maxViolationText = 200
	violationHead    = 80
	violationTail    = 110
)

// boundedViolation cuts one violation as boundedViolations shows it. A cut in the middle of a character drops its bytes; a violation within the limit is shown as it is.
func boundedViolation(v string) string {
	if len(v) <= maxViolationText {
		return v
	}
	return strings.ToValidUTF8(v[:violationHead], "") + "..." + strings.ToValidUTF8(v[len(v)-violationTail:], "")
}

func boundedViolations(violations []string, n int) []string {
	shown := make([]string, 0, n+1)
	for _, v := range violations[:min(len(violations), n)] {
		shown = append(shown, boundedViolation(v))
	}
	if len(violations) > n {
		shown = append(shown, fmt.Sprintf("and %d more", len(violations)-n))
	}
	return shown
}

func effectStep(violations []string, where string, setCond func(t string, ok bool, reason, message string)) *step {
	if len(violations) == 0 {
		return nil
	}
	shown := boundedViolations(violations, 5)
	msg := "the pods of the app break the rules of the operator in " + where + ", and nothing more is applied: " + strings.Join(shown, "; ")
	setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonPolicyRefused, msg)
	return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, msg, retryDelay}
}

// refusal asks an app kind that refuses a spec before the release is read, if it does.
func (r *appReconciler) refusal(ctx context.Context, a appObject) *step {
	if g, ok := r.app.(gater); ok {
		return g.gate(ctx, r, a)
	}
	return nil
}

// announcePruned sends an event for each object that the apply deleted because the render no longer has it.
func (r *appReconciler) announcePruned(a appObject, pruned []lasuitev1alpha1.InventoryEntry) {
	for _, e := range pruned {
		r.event(a, corev1.EventTypeNormal, "Pruned", "%s %s is no longer rendered; deleted", e.Kind, e.Name)
	}
}

// rolloutBound is how long after the apply of its own change of a pod template the operator takes Pods of the render before for a rollout (design note v2, S1). After it, the same Pods are a refusal.
// clockSkew is how far in the future a recorded window start may be before it is no window at all (review M3).
const (
	rolloutBound   = 15 * time.Minute
	clockSkew      = time.Minute
	rollingRequeue = 30 * time.Second
	// applyAllowance bounds how long after the record of a change its window may start (review B1): a window starts at the successful apply, never later than this after the record, even when the
	// status write that stores the start is lost and a later pass starts it again.
	applyAllowance = 2 * time.Minute
)

// now is the clock of the reconciler; a test sets it.
func (r *appReconciler) now() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

// workloadKeys names the Deployments, StatefulSets, Ingresses and Routes of a render as Kind/name: the objects that the live check reads back.
func workloadKeys(objs []*unstructured.Unstructured) map[string]bool {
	out := map[string]bool{}
	for _, u := range objs {
		if k := u.GetKind(); k == kindDeployment || k == kindStatefulSet || k == kindIngress || k == kindRoute {
			out[k+"/"+u.GetName()] = true
		}
	}
	return out
}

// renderedKinds says whether the render holds an object of the kind.
func renderedKind(rendered map[string]bool, kind string) bool {
	for key := range rendered {
		if strings.HasPrefix(key, kind+"/") {
			return true
		}
	}
	return false
}

// renderedWorkloads are copies of the Deployments, StatefulSets, Ingresses and Routes of a render: what a live check compares with, kept with it as long as the check is kept (formerChecks).
func renderedWorkloads(objs []*unstructured.Unstructured) []*unstructured.Unstructured {
	var out []*unstructured.Unstructured
	for _, u := range objs {
		if k := u.GetKind(); k == kindDeployment || k == kindStatefulSet || k == kindIngress || k == kindRoute {
			out = append(out, u.DeepCopy())
		}
	}
	return out
}

// podTemplateHashes is the hash of the pod template of each Deployment and StatefulSet of the operator's own render (never read back from the cluster): the JSON of the template, whose keys encoding/json
// sorts, in SHA-256.
func podTemplateHashes(objs []*unstructured.Unstructured) (map[string]string, error) {
	out := map[string]string{}
	for _, u := range objs {
		k := u.GetKind()
		if k != kindDeployment && k != kindStatefulSet {
			continue
		}
		tmpl, _, err := unstructured.NestedFieldNoCopy(u.Object, "spec", "template")
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(tmpl)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out[k+"/"+u.GetName()] = hex.EncodeToString(sum[:])
	}
	return out, nil
}

// recordRenderChange writes in the status of the app, before the apply, the hash of the pod template of each workload of this render, when one changed (design note v2, S1; reviews M1, M2, M4 and S4):
//   - the first record of an app (no record yet: a new app, the upgrade that brings this check, a restore, a resource deleted and made again) holds the hashes and opens no window;
//   - a workload whose template changed while the app was Equal at the pass before gets a pending window, which starts when the apply succeeds and at the latest applyAllowance after the record (the
//     record time is kept in WindowStart while the window is pending); when the app was not Equal (or its state is unknown) it gets none;
//   - a window already open or pending is kept as it is: a change during a rollout gives no longer bound;
//   - each workload has its own record, so that a change of one opens no window for the other.
//
// When the status cannot be written nothing is applied, and the pass is a refusal (the write carries no lock: there is no conflict to retry).
func (r *appReconciler) recordRenderChange(ctx context.Context, a appObject, vals appValues, rendered []*unstructured.Unstructured, wasEqual bool,
	setCond func(t string, ok bool, reason, message string)) *step {
	if vals.liveCheck == nil {
		return nil
	}
	hashes, err := podTemplateHashes(rendered)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	st := a.GetAppStatus()
	first := len(st.RenderRecords) == 0
	next := make(map[string]lasuitev1alpha1.RenderRecord, len(hashes))
	changed := len(hashes) != len(st.RenderRecords)
	for w, h := range hashes {
		rec, had := st.RenderRecords[w]
		switch {
		case had && rec.Hash == h:
			next[w] = rec
			continue
		case first:
			next[w] = lasuitev1alpha1.RenderRecord{Hash: h}
		case rec.WindowPending || rec.WindowStart != nil:
			next[w] = lasuitev1alpha1.RenderRecord{Hash: h, WindowPending: rec.WindowPending, WindowStart: rec.WindowStart}
		case wasEqual:
			at := metav1.NewTime(r.now())
			next[w] = lasuitev1alpha1.RenderRecord{Hash: h, WindowPending: true, WindowStart: &at}
		default:
			next[w] = lasuitev1alpha1.RenderRecord{Hash: h}
		}
		changed = true
	}
	if !changed {
		return nil
	}
	st.RenderRecords = next
	if err := r.patchStatus(ctx, a); err != nil {
		msg := "the change of the pod template could not be recorded before the apply, and nothing is applied: " + err.Error()
		setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonPolicyRefused, msg)
		return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, msg, retryDelay}
	}
	return nil
}

// startWindows starts the pending windows after a successful apply, and stores the start at once with a write of its own (review M-A1): a window that is not stored is not open. When the write fails
// the records stay pending, so that this pass takes no Pod for a rollout, and the next pass starts them again, within applyAllowance of the record.
func (r *appReconciler) startWindows(ctx context.Context, a appObject) {
	st := a.GetAppStatus()
	pending := maps.Clone(st.RenderRecords)
	if !r.openWindows(st) {
		return
	}
	if err := r.patchStatus(ctx, a); err != nil {
		st.RenderRecords = pending
		logf.FromContext(ctx).Error(err, "the start of a rollout window could not be stored; no window is open in this pass")
	}
}

// openWindows starts the pending windows: the apply of the changed templates succeeded (review S4: the bound counts from the apply, not from the record). The start is never later than applyAllowance
// after the record (review B1): when the status write that stores it is lost, the next pass starts the window again from the record, not from its own apply. A pending window with no record time is
// dropped (it fails closed).
func (r *appReconciler) openWindows(st *lasuitev1alpha1.AppStatus) bool {
	opened := false
	for w, rec := range st.RenderRecords {
		if !rec.WindowPending {
			continue
		}
		opened = true
		rec.WindowPending = false
		if rec.WindowStart != nil {
			at := r.now()
			if latest := rec.WindowStart.Add(applyAllowance); at.After(latest) {
				at = latest
			}
			rec.WindowStart = &metav1.Time{Time: at}
		}
		st.RenderRecords[w] = rec
	}
	return opened
}

// applyAndCheck applies the render and checks the pods as the cluster holds them. When the apply fails the pods are checked too (review S1): a refusal wins over the failure, and no window is started or
// cleared on that path.
func (r *appReconciler) applyAndCheck(ctx context.Context, a appObject, appLabel string, res *render.Result, vals appValues, rendered []*unstructured.Unstructured,
	setCond func(t string, ok bool, reason, message string)) (apply.Outcome, *step) {
	st := a.GetAppStatus()
	applier := &apply.Applier{Client: r.Client, Reader: r.apiReader}
	out, err := applier.Apply(ctx, a, appLabel, res, st.Inventory)
	st.Inventory = out.Inventory
	if err != nil {
		failed := &step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
		if stop := r.liveEffect(ctx, a, appLabel, vals, workloadKeys(rendered), false, setCond); stop != nil && stop.reason == lasuitev1alpha1.ReasonPolicyRefused {
			return out, stop
		}
		return out, failed
	}
	r.startWindows(ctx, a)
	r.announcePruned(a, out.Pruned)
	// What runs, not only what was sent: the objects as the cluster holds them, read before the wait, so that a rollout that waits does not
	// hide a pod that another writer changed.
	return out, r.liveEffect(ctx, a, appLabel, vals, workloadKeys(rendered), true, setCond)
}

// liveEffect runs the check of the app on the Deployments and StatefulSets of the app as the cluster holds them, and on the Pods and the ReplicaSets of a kind that reads them. Three outcomes:
//   - Equal: no violation. The windows are closed, and the check of this render is kept as the former check of the app (formerChecks).
//   - RollingOut: every violating object is a Pod or a ReplicaSet that a workload of the app controls, that equals in full the render of the last Equal pass (the former check), and whose workload has an
//     open window and has not finished applying its template. The app is Progressing, not Available, and no PodsDrifted event is sent.
//   - Refused: anything else; the condition says PolicyRefused and a PodsDrifted event is sent.
//
// applied is false on the path of a failed apply: a cluster that still holds the render of the last Equal pass is no refusal (the apply failed, the pods are as they were); anything else is checked as
// on the other path. No window is closed, no state is written but Refused, and no former check is kept (review condition 8 on D1).
func (r *appReconciler) liveEffect(ctx context.Context, a appObject, appLabel string, vals appValues, rendered map[string]bool, applied bool,
	setCond func(t string, ok bool, reason, message string)) *step {
	if vals.check == nil {
		return nil
	}
	st := a.GetAppStatus()
	live, facts, err := r.liveWorkloads(ctx, a, appLabel, rendered)
	if err != nil {
		if errors.Is(err, errTooManyPods) {
			msg := "the pods of the app cannot be checked, and nothing more is applied: " + err.Error()
			st.LiveState = lasuitev1alpha1.LiveRefused
			setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonPolicyRefused, msg)
			r.event(a, corev1.EventTypeWarning, "PodsDrifted", "%s", msg)
			return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, msg, retryDelay}
		}
		return &step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	found := liveFindings{objects: map[string]objectFindings{}}
	if vals.liveCheck != nil {
		found = vals.liveCheck(live, facts)
	} else {
		found.other = vals.check(live)
	}
	found.other = append(found.other, facts.anomalies.other...)
	violations := found.all()
	for _, w := range slices.Sorted(maps.Keys(facts.anomalies.transient)) {
		violations = append(violations, facts.anomalies.transient[w]...)
	}
	if len(violations) == 0 {
		if applied {
			st.LiveState = lasuitev1alpha1.LiveEqual
			for w, rec := range st.RenderRecords {
				rec.WindowPending, rec.WindowStart = false, nil
				st.RenderRecords[w] = rec
			}
			if vals.liveCheck != nil {
				r.formerChecks.keep(a, st.RenderRecords, vals.liveCheck)
			}
		}
		return nil
	}
	if !applied && r.equalsTheFormerRender(a, st, live, facts) {
		// The apply failed, and the cluster still holds the render of the last Equal pass: the failure is the state, not the pods.
		return nil
	}
	s, note := r.rollingOut(a, st, found, facts, live)
	if s != nil {
		if applied {
			st.LiveState = lasuitev1alpha1.LiveRollingOut
		}
		return s
	}
	st.LiveState = lasuitev1alpha1.LiveRefused
	// The condition says it; an event too, so that the change is seen where the events are read (never a value: the violations name the variable or the field).
	r.event(a, corev1.EventTypeWarning, "PodsDrifted", "%s", strings.Join(boundedViolations(violations, 3), "; "))
	stop := effectStep(violations, "the pods in the cluster", setCond)
	if note != "" {
		stop.message = note + " " + stop.message
		setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonPolicyRefused, stop.message)
	}
	return stop
}

// equalsTheFormerRender: every object of the app as the cluster holds it is the render of the last Equal pass, in full, and the ReplicaSets say nothing odd.
func (r *appReconciler) equalsTheFormerRender(a appObject, st *lasuitev1alpha1.AppStatus, live []*unstructured.Unstructured, facts podFacts) bool {
	former := r.formerChecks.lookup(a, st.RenderRecords)
	if former == nil || len(facts.anomalies.other) > 0 || len(facts.anomalies.transient) > 0 {
		return false
	}
	return len(former(live, facts).all()) == 0
}

// rollingOut is the step of a rollout that the operator started and that is still inside its bound, or nil and a note that says why it is not one, when the note helps a person act.
func (r *appReconciler) rollingOut(a appObject, st *lasuitev1alpha1.AppStatus, found liveFindings, facts podFacts, live []*unstructured.Unstructured) (*step, string) {
	if len(found.other) > 0 || (len(found.objects) == 0 && len(facts.anomalies.transient) == 0) {
		return nil, ""
	}
	workloads := map[string]bool{}
	for w := range facts.anomalies.transient {
		workloads[w] = true
	}
	if len(found.objects) > 0 {
		former := r.formerChecks.lookup(a, st.RenderRecords)
		if former == nil {
			if !windowFor(st, found) {
				return nil, "" // no window: a drift, not a rollout that the operator forgot (review B2)
			}
			return nil, "The operator has no record of the render before this change (it restarted, or forgot this app, during the rollout): Pods of the revision before are refused, and the state clears when the rollout ends."
		}
		// The former check judges only the objects that differ from the render: the Pods and the older ReplicaSets that a workload of the app controls, each in full (review B0). Its other findings are
		// about the workloads and the routes as the cluster holds them, which carry the render of this pass and were checked against it (found.other is empty here).
		before := former(live, facts)
		for key, f := range found.objects {
			if _, differs := before.objects[key]; differs {
				return nil, "" // equal to neither the render nor the render before, in full (review condition 1 on D1)
			}
			workloads[f.workload] = true
		}
	}
	now := r.now()
	var until time.Time
	for _, w := range slices.Sorted(maps.Keys(workloads)) {
		rec, ok := st.RenderRecords[w]
		if !ok || rec.WindowPending || rec.WindowStart == nil || !facts.rolling[w] {
			return nil, ""
		}
		start := rec.WindowStart.Time
		if start.After(now.Add(clockSkew)) || !now.Before(start.Add(rolloutBound)) {
			return nil, ""
		}
		if end := start.Add(rolloutBound); until.IsZero() || end.Before(until) {
			until = end
		}
	}
	msg := fmt.Sprintf("the operator changed the pods of %s; Pods of the render before still run, and they are refused if they still run at %s",
		strings.Join(slices.Sorted(maps.Keys(workloads)), ", "), until.UTC().Format(time.RFC3339))
	return &step{stateProgressing, lasuitev1alpha1.ReasonRollingOut, msg, rollingRequeue}, ""
}

// windowFor tells whether a workload of a differing object has a window open or pending.
func windowFor(st *lasuitev1alpha1.AppStatus, found liveFindings) bool {
	for _, f := range found.objects {
		if rec, ok := st.RenderRecords[f.workload]; ok && (rec.WindowPending || rec.WindowStart != nil) {
			return true
		}
	}
	return false
}

// formerCheckLimit bounds the apps whose former check the operator keeps in memory, and formerChecksPerNamespace the ones of one namespace among them (review B3): the apps of one team cannot evict
// the former checks of the others.
const (
	formerCheckLimit         = 256
	formerChecksPerNamespace = 8
)

// formerChecks keeps, in memory, the live check of the render of each app at its last Equal pass: during a rollout, a Pod of the revision before passes only when it equals that render in full (review D1
// of lsn-security). The key holds every input of the verdict: the UID of the app, its namespace and name, and the hashes of the render that the check was built from. Bounded in count; an app evicted,
// or an operator that restarted, has no former check, and its Pods of the revision before are refused until the rollout ends (it fails closed). Nothing of it is written anywhere.
type formerChecks struct {
	mu      sync.Mutex
	entries map[types.UID]formerCheck
	order   []types.UID
}

type formerCheck struct {
	name      string
	namespace string
	hashes    map[string]string
	check     func(objs []*unstructured.Unstructured, facts podFacts) liveFindings
}

func recordHashes(records map[string]lasuitev1alpha1.RenderRecord) map[string]string {
	out := make(map[string]string, len(records))
	for w, rec := range records {
		out[w] = rec.Hash
	}
	return out
}

// keep records the check of the render that is Equal now.
func (f *formerChecks) keep(a appObject, records map[string]lasuitev1alpha1.RenderRecord, check func([]*unstructured.Unstructured, podFacts) liveFindings) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.entries == nil {
		f.entries = map[types.UID]formerCheck{}
	}
	uid, ns := a.GetUID(), a.GetNamespace()
	if _, seen := f.entries[uid]; seen {
		f.drop(uid) // kept again: it moves to the end, the most recently used (review B3)
	} else {
		inNamespace := 0
		for _, u := range f.order {
			if f.entries[u].namespace == ns {
				inNamespace++
			}
		}
		if inNamespace >= formerChecksPerNamespace {
			for _, u := range f.order {
				if f.entries[u].namespace == ns {
					f.drop(u) // the least recently used of the same namespace
					break
				}
			}
		} else if len(f.order) >= formerCheckLimit {
			f.drop(f.order[0])
		}
	}
	f.order = append(f.order, uid)
	f.entries[uid] = formerCheck{name: ns + "/" + a.GetName(), namespace: ns, hashes: recordHashes(records), check: check}
}

// drop removes an entry; the lock is held.
func (f *formerChecks) drop(uid types.UID) {
	delete(f.entries, uid)
	f.order = slices.DeleteFunc(f.order, func(u types.UID) bool { return u == uid })
}

// forget removes the entries of an app that is deleted or being deleted, by its namespace and name.
func (f *formerChecks) forget(namespace, name string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range slices.Clone(f.order) {
		if f.entries[u].name == namespace+"/"+name {
			f.drop(u)
		}
	}
}

// lookup gives the former check of the app: kept for this UID and this name, built from a render other than the one recorded now. Nil when there is none.
func (f *formerChecks) lookup(a appObject, records map[string]lasuitev1alpha1.RenderRecord) func([]*unstructured.Unstructured, podFacts) liveFindings {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.entries[a.GetUID()]
	if !ok || e.name != a.GetNamespace()+"/"+a.GetName() || maps.Equal(e.hashes, recordHashes(records)) {
		return nil
	}
	return e.check
}

// maxLivePods bounds the workloads, the Pods and the ReplicaSets that one pass reads (with the limit of the API, so that a list is never held whole): an app that has more is refused, not read in part.
const maxLivePods = 200

var errTooManyPods = errors.New("the app has too many workloads, pods or replica sets to be checked")

// liveWorkloads reads the workloads of an app as the cluster holds them: what runs is what counts, whatever layer wrote it. It also says what the controllers of the Pods tell about them (podFacts).
// rendered names the workloads of the render (Kind/name): only their ReplicaSets are read. A ReplicaSet of a rendered Deployment whose template is not the Deployment's and that still has replicas is
// returned with the workloads, to be checked as a template (review condition 5 on D1).
//
// The objects are read as unstructured, never decoded into the Go types first: a decode drops every field that the vendored API does not know, and the check of a key that no rule lists would never see
// it (review C-1 of lsn-security). The Go types are made from them only for what the controllers say (revisions).
func (r *appReconciler) liveWorkloads(ctx context.Context, a appObject, appLabel string, rendered map[string]bool) ([]*unstructured.Unstructured, podFacts, error) {
	facts := podFacts{workloads: map[string]string{}, rolling: map[string]bool{}, anomalies: anomalies{transient: map[string][]string{}}}
	ps, readsPods := r.app.(podSelector)
	reader := client.Reader(r.Client)
	if r.apiReader != nil {
		reader = r.apiReader // the object that was just applied, not the cache that may not have seen it
	} else if readsPods {
		// The Pods and the ReplicaSets are read with no cache: a cache would watch them, and the role of the operator has list on both and no watch (review S-G).
		return nil, facts, errors.New("the pods cannot be read: the operator has no reader without a cache")
	}
	list := func(kind string, opts ...client.ListOption) ([]unstructured.Unstructured, error) {
		gv := appsv1.SchemeGroupVersion
		switch kind {
		case "Pod":
			gv = corev1.SchemeGroupVersion
		case kindIngress:
			gv = networkingv1.SchemeGroupVersion
		case kindRoute:
			gv = schema.GroupVersion{Group: "route.openshift.io", Version: "v1"}
		}
		l := &unstructured.UnstructuredList{}
		l.SetGroupVersionKind(gv.WithKind(kind + "List"))
		if err := reader.List(ctx, l, append(opts, client.Limit(maxLivePods))...); err != nil {
			return nil, err
		}
		if l.GetContinue() != "" {
			return nil, errTooManyPods
		}
		for i := range l.Items {
			l.Items[i].SetGroupVersionKind(gv.WithKind(kind))
		}
		return l.Items, nil
	}
	ns := client.InNamespace(a.GetNamespace())
	byApp := client.MatchingLabels{lasuitev1alpha1.LabelApp: appLabel}
	var out []*unstructured.Unstructured
	var deployments []appsv1.Deployment
	var sets []appsv1.StatefulSet
	for _, kind := range []string{kindDeployment, kindStatefulSet} {
		items, err := list(kind, ns, byApp)
		if err != nil {
			return nil, facts, err
		}
		for i := range items {
			u := &items[i]
			out = append(out, u)
			var err error
			if kind == kindDeployment {
				d := appsv1.Deployment{}
				err = runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &d)
				deployments = append(deployments, d)
			} else {
				st := appsv1.StatefulSet{}
				err = runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &st)
				sets = append(sets, st)
			}
			if err != nil {
				return nil, facts, err
			}
		}
	}
	if !readsPods {
		return out, facts, nil
	}
	// The exposure as the cluster holds it: an annotation or a path that another writer added to a live Ingress or Route is not undone by the apply until the next pass (review C3 of lsn-security).
	// A kind is read only when the render has it: a cluster with no Route API has no Route to read.
	for _, kind := range []string{kindIngress, kindRoute} {
		if !renderedKind(rendered, kind) {
			continue
		}
		items, err := list(kind, ns, byApp)
		if err != nil {
			return nil, facts, err
		}
		for i := range items {
			out = append(out, &items[i])
		}
	}
	pods, err := list("Pod", ns, client.MatchingLabels(ps.podLabels(a)))
	if err != nil {
		return nil, facts, err
	}
	revs, older, err := r.currentRevisions(list, deployments, sets, rendered, &facts)
	if err != nil {
		return nil, facts, err
	}
	for _, rs := range older {
		facts.workloads["ReplicaSet/"+rs.GetName()] = revs.replicaSets[rs.GetUID()].deployment
		out = append(out, rs)
	}
	for i := range pods {
		u := &pods[i]
		pod := corev1.Pod{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &pod); err != nil {
			return nil, facts, err
		}
		if w := revs.controller(&pod); w != "" {
			facts.workloads["Pod/"+pod.Name] = w
			markTerminating(&facts, &pod, w)
		}
		out = append(out, u)
	}
	return out, facts, nil
}

// markTerminating: a terminating Pod is still listed after the Deployment counts it out of its replicas (review B4), so its workload has not finished rolling out. The Pod is still checked in full, and
// passes only as a Pod of the render before, inside an open window.
func markTerminating(facts *podFacts, pod *corev1.Pod, workload string) {
	if pod.DeletionTimestamp != nil {
		facts.rolling[workload] = true
	}
}

// revisions is what the controllers of the Pods of an app say, read from the objects themselves: for a Deployment, the ReplicaSets that it controls (by UID, listed by its selector) with their hash; for a
// StatefulSet, its name and its replicas.
type revisions struct {
	replicaSets map[types.UID]replicaSetRevision
	sets        map[types.UID]setRevision
}

type replicaSetRevision struct {
	hash string
	// deployment is the Deployment that controls the ReplicaSet, as Kind/name.
	deployment string
}

type setRevision struct {
	name     string
	replicas int32
}

const (
	kindDeployment     = "Deployment"
	kindStatefulSet    = "StatefulSet"
	kindIngress        = "Ingress"
	kindRoute          = "Route"
	revisionAnnotation = "deployment.kubernetes.io/revision"
	labelPodHash       = "pod-template-hash"
)

// currentRevisions reads the ReplicaSets of the rendered Deployments of the app: those that the Deployment controls by UID, found by its selector. It records in facts which workloads have not finished
// applying their template, and returns the ReplicaSets with another template than their Deployment's that still have replicas: they are checked as templates (review condition 5 on D1). Two ReplicaSets
// with the current template, or one with the current template that is not the revision that the Deployment names, are no state that the Deployment controller makes once it has observed its generation:
// a refusal then (review S4 on the design note), and a state of the rollout before.
func (r *appReconciler) currentRevisions(list func(kind string, opts ...client.ListOption) ([]unstructured.Unstructured, error),
	deployments []appsv1.Deployment, sets []appsv1.StatefulSet, rendered map[string]bool, facts *podFacts) (revisions, []*unstructured.Unstructured, error) {
	revs := revisions{replicaSets: map[types.UID]replicaSetRevision{}, sets: map[types.UID]setRevision{}}
	var older []*unstructured.Unstructured
	for i := range sets {
		st := &sets[i]
		key := kindStatefulSet + "/" + st.Name
		if !rendered[key] {
			continue
		}
		replicas := int32(1)
		if st.Spec.Replicas != nil {
			replicas = *st.Spec.Replicas
		}
		revs.sets[st.UID] = setRevision{name: st.Name, replicas: replicas}
		facts.rolling[key] = st.Status.ObservedGeneration < st.Generation || st.Status.CurrentRevision != st.Status.UpdateRevision || st.Status.UpdatedReplicas < replicas
	}
	for i := range deployments {
		d := &deployments[i]
		key := kindDeployment + "/" + d.Name
		if !rendered[key] {
			continue
		}
		want := int32(1)
		if d.Spec.Replicas != nil {
			want = *d.Spec.Replicas
		}
		observed := d.Status.ObservedGeneration >= d.Generation
		facts.rolling[key] = !observed || d.Status.UpdatedReplicas < want || d.Status.Replicas > d.Status.UpdatedReplicas
		if d.Spec.Selector == nil || len(d.Spec.Selector.MatchLabels) == 0 {
			continue
		}
		items, err := list("ReplicaSet", client.InNamespace(d.Namespace), client.MatchingLabels(d.Spec.Selector.MatchLabels))
		if err != nil {
			return revs, nil, err
		}
		revision := d.Annotations[revisionAnnotation]
		var current []*appsv1.ReplicaSet
		for j := range items {
			rs := &appsv1.ReplicaSet{}
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(items[j].Object, rs); err != nil {
				return revs, nil, err
			}
			if ctl := metav1.GetControllerOf(rs); ctl == nil || ctl.UID != d.UID || rs.Labels[labelPodHash] == "" {
				continue
			}
			revs.replicaSets[rs.UID] = replicaSetRevision{hash: rs.Labels[labelPodHash], deployment: key}
			switch {
			case sameTemplate(&rs.Spec.Template, &d.Spec.Template):
				current = append(current, rs)
			case rsReplicas(rs) > 0:
				older = append(older, &items[j])
			}
		}
		var odd []string
		switch {
		case len(current) > 1:
			odd = append(odd, key+": two ReplicaSets hold its current pod template")
		case len(current) == 1 && current[0].Annotations[revisionAnnotation] != revision:
			odd = append(odd, "ReplicaSet/"+current[0].Name+": it holds the current pod template of "+key+" and is not the revision that the Deployment names")
		}
		if observed {
			facts.anomalies.other = append(facts.anomalies.other, odd...)
		} else if len(odd) > 0 {
			// The Deployment controller has not seen the last change yet: what its ReplicaSets say is not settled (review Q10). Not Equal, and a rollout only inside a window.
			facts.anomalies.transient[key] = append(facts.anomalies.transient[key], odd...)
		}
	}
	return revs, older, nil
}

// sameTemplate: the pod template of a ReplicaSet is the one of its Deployment, but for the label pod-template-hash that the Deployment controller adds (what the controller itself compares).
func sameTemplate(rs, d *corev1.PodTemplateSpec) bool {
	t := rs.DeepCopy()
	delete(t.Labels, labelPodHash)
	if len(t.Labels) == 0 {
		t.Labels = nil
	}
	dt := d.DeepCopy()
	if len(dt.Labels) == 0 {
		dt.Labels = nil
	}
	return apiequality.Semantic.DeepEqual(t, dt)
}

// rsReplicas is the larger of the replicas that a ReplicaSet wants and the ones it has.
func rsReplicas(rs *appsv1.ReplicaSet) int32 {
	n := rs.Status.Replicas
	if rs.Spec.Replicas != nil && *rs.Spec.Replicas > n {
		n = *rs.Spec.Replicas
	}
	return n
}

// controller names the workload of the app that a Pod claims, as Kind/name, or "": its controller reference names a ReplicaSet of a rendered Deployment of the app (listed, by UID) whose hash is the Pod's
// label, or the rendered StatefulSet (by UID) under a name <set>-<ordinal>, with the ordinal below its replicas. The reference and the label are the Pod's own: the Pod is then checked in full as a Pod of
// that workload, never trusted. A terminating Pod of the StatefulSet (a scale down: its ordinal is no longer below the replicas) is still its Pod (review S5) and still checked in full.
func (v revisions) controller(pod *corev1.Pod) string {
	ctl := metav1.GetControllerOf(pod)
	if ctl == nil {
		return ""
	}
	switch ctl.Kind {
	case "ReplicaSet":
		rs, ok := v.replicaSets[ctl.UID]
		if !ok || pod.Labels[labelPodHash] != rs.hash {
			return ""
		}
		return rs.deployment
	case kindStatefulSet:
		st, ok := v.sets[ctl.UID]
		if !ok || !strings.HasPrefix(pod.Name, st.name+"-") {
			return ""
		}
		suffix := strings.TrimPrefix(pod.Name, st.name+"-")
		ordinal, err := strconv.Atoi(suffix)
		if err != nil || ordinal < 0 || strconv.Itoa(ordinal) != suffix {
			return ""
		}
		if int32(ordinal) >= st.replicas && pod.DeletionTimestamp == nil {
			return ""
		}
		return kindStatefulSet + "/" + st.name
	}
	return ""
}
