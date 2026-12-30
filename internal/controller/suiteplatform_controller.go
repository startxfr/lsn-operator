/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// namespaceRetryDelay is how long to wait before checking a terminating namespace again.
const namespaceRetryDelay = 10 * time.Second

// SuitePlatformReconciler reconciles a SuitePlatform object.
type SuitePlatformReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Detector tells OpenShift from Kubernetes when spec.platform is auto.
	Detector platform.Detector
	// Providers checks the providers of the default components.
	Providers platform.ProviderChecker
	// Identity, when set, checks that a Keycloak operator can manage the Keycloak of a
	// platform whose Keycloak is managed.
	Identity platform.KeycloakChecker
	// APIReader reads the Secrets that hold generated credentials without cache, so that
	// they are never generated twice.
	APIReader client.Reader
	// Access checks that the platform namespace is the one of the cluster admin (ADR-0028); nil allows every namespace
	// that is not a system one, for the tests.
	Access *access.Checker
	// NewKeycloakAdmin makes the Admin API clients; keycloak.New when nil.
	NewKeycloakAdmin NewKeycloakAdmin
	// S3Inspect opens the bucket of the backups of the Keycloak database; infra.S3Inspect when nil.
	S3Inspect infra.S3InspectFunc
	// PostgreSQLLogin tests the connection to an external Keycloak database;
	// infra.PostgreSQLLogin when nil.
	PostgreSQLLogin infra.PostgreSQLLoginFunc
	// RouteProbe asks the public URL of the managed Keycloak through the router, before the apps move to HTTPS; the HTTPS probe of
	// the operator when nil.
	RouteProbe RouteProbe

	// Recorder says in an event that the egress policy of the platform namespace is not in force.
	Recorder events.EventRecorder

	// roleReadds records when the Keycloak role was last put back in an existing
	// CloudNativePG cluster, by platform UID.
	roleReadds sync.Map
	// stampPasses records the last marking pass that read the realms of a platform, by platform UID (stampMemo): at most one pass
	// per stampingRetry while the marking is incomplete (S2 of the reviews of decision I, round 1). An entry goes once the marking
	// is complete, on a change of Keycloak or of the first start, and when the platform is deleted.
	stampPasses sync.Map
}

// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms/finalizers,verbs=update
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=operators.coreos.com,resources=clusterserviceversions;subscriptions;operatorgroups,verbs=get;list
// +kubebuilder:rbac:groups=operators.coreos.com,resources=olmconfigs,verbs=get

// Reconcile detects the platform and ensures the platform namespace (WP-0001, v0.2), and applies
// the egress NetworkPolicy of that namespace (N2-min of WP-0013).
//
// The namespace is the cluster admin's: the operator does not create it (ADR-0028). It must exist, be enrolled (the
// RoleBinding of the tenant role) and not be a namespace of the cluster. A namespace that exists, for example one created by
// the OpenShift baseline with an OperatorGroup in it, gets only the lasuite.startx.fr/platform label. The operator never sets
// an ownerReference on it, never deletes it and never touches the objects in it, but for the NetworkPolicy that it owns. A
// finalizer keeps the SuitePlatform while Suites reference it.
func (r *SuitePlatformReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.reconcile(keycloak.WithProbeMemo(ctx), req))
}

func (r *SuitePlatformReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, req.NamespacedName, sp); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !sp.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, sp)
	}
	statusBefore := sp.Status.DeepCopy()

	if !controllerutil.ContainsFinalizer(sp, lasuitev1alpha1.Finalizer) {
		if err := patchFinalizer(ctx, r.Client, sp, true); err != nil {
			return ctrl.Result{}, err
		}
	}
	// The first start of decision I, before anything that may stop the pass (a platform that waits at the upgrade, a namespace
	// refused, a Keycloak not ready), whatever the platform does with the realms: it calls no Keycloak, and never fails the pass.
	firstRetry := r.ensureFirstStart(ctx, sp)

	detected, err := platform.Resolve(ctx, r.Detector, sp.Spec.Platform)
	if err != nil {
		// The error of discovery names the API server and the address that it dials, which every Suite copies: a fixed text, the
		// error in the log and as the error of the pass (F5 of lsn-main's list on 2fbec518).
		logf.FromContext(ctx).Error(err, "cannot detect the platform")
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonDetectionFailed,
			"the operator cannot detect the platform of the cluster (the operator log has the error)")
		return ctrl.Result{}, r.updateStatus(ctx, sp, statusBefore, err)
	}
	sp.Status.DetectedPlatform = detected

	r.reconcilePolicyConditions(sp)
	setPlatformOpen(sp)
	// The warning is advisory: a list of the Suites that fails is logged and asked again, and the namespace is checked all the same.
	var s3Retry time.Duration
	if err := r.setS3EndpointsOpen(ctx, sp); err != nil {
		logf.FromContext(ctx).Error(err, "cannot list the Suites to say whether the S3 services are open")
		s3Retry = s3OpenRetry
	}
	if err := r.setIdentityLeftovers(ctx, sp); err != nil {
		logf.FromContext(ctx).Error(err, "cannot list the Suites to say which ones left clients in Keycloak")
		s3Retry = s3OpenRetry
	}
	result, refused, err := r.ensureNamespace(ctx, sp)
	result.RequeueAfter = sooner(sooner(result.RequeueAfter, s3Retry), firstRetry)
	if refused {
		return result, r.updateStatus(ctx, sp, statusBefore, err)
	}
	if err == nil {
		if meta.IsStatusConditionTrue(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
			if r.reconcileEgress(ctx, sp) {
				result.RequeueAfter = sooner(result.RequeueAfter, egressRetry)
			}
		} else {
			r.forgetEgressConditions(sp)
		}
		var identity string
		var retry, identityRetry time.Duration
		identity, identityRetry, err = r.checkIdentity(ctx, sp)
		if err == nil {
			// The marking of the realms of decision I: it never fails the pass.
			identityRetry = sooner(identityRetry, r.reconcileStamping(ctx, sp))
		}
		var search, tls string
		var searchRetry time.Duration
		if err == nil {
			search, searchRetry, err = r.reconcileSharedOpenSearch(ctx, sp)
		}
		if err == nil {
			tls, err = r.tlsMissing(ctx, sp)
			if tls != "" {
				searchRetry = sooner(searchRetry, keycloakPoll)
			}
		}
		if err == nil {
			_, retry, err = setProviders(ctx, r.Providers, &sp.Status.Conditions, sp.Generation,
				infra.Effective(sp.Spec.Components, nil), infra.Kinds, identity, search, tls)
		}
		result.RequeueAfter = sooner(sooner(sooner(result.RequeueAfter, retry), identityRetry), searchRetry)
	}
	return result, r.updateStatus(ctx, sp, statusBefore, err)
}

// checkIdentity checks the provider of a managed Keycloak, and sets IdentityReady to
// ProviderMissing while it is missing; once it is there, it reconciles the Keycloak
// resource. It returns the problem, for ProviderAvailable, and when to check again.
func (r *SuitePlatformReconciler) checkIdentity(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	if !sp.Spec.Identity.Keycloak.Managed {
		// The transport of a managed Keycloak is not said about one that the customer runs, nor left from a platform that was managed.
		removeTransportConditions(sp)
	}
	if kc := sp.Spec.Identity.Keycloak; !kc.Managed && kc.External != nil {
		retry, err := r.reconcileExternalKeycloak(ctx, sp)
		return "", retry, err
	}
	if r.Identity == nil || !sp.Spec.Identity.Keycloak.Managed {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		removeBackupConditions(&sp.Status.Conditions)
		sp.Status.KeycloakBackup = nil
		return "", 0, nil
	}
	missing, retry, err := r.Identity.KeycloakMissing(ctx, sp.Spec.Namespace)
	switch {
	case err != nil:
		// The error of discovery or of a list names the API server and the address that it dials, which every Suite copies: a
		// fixed text, the error in the log (S4 of lsn-main's verdict on 13e82922, S1 of lsn-security's R11).
		logf.FromContext(ctx).Error(err, "cannot detect the Keycloak operator")
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
			Status: metav1.ConditionUnknown, ObservedGeneration: sp.Generation, Reason: lasuitev1alpha1.ReasonDetectionFailed,
			Message: "the operator cannot read the Keycloak operator that the cluster serves (the operator log has the error)"})
	case missing != "":
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
			Status: metav1.ConditionFalse, ObservedGeneration: sp.Generation,
			Reason: lasuitev1alpha1.ReasonProviderMissing, Message: missing})
	default:
		missing, retry, err = r.reconcileIdentity(ctx, sp)
	}
	return missing, retry, err
}

// removeTransportConditions removes the two warnings of the transport of a managed Keycloak.
func removeTransportConditions(sp *lasuitev1alpha1.SuitePlatform) {
	meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionKeycloakOverHTTP)
	meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)
}

// setPlatformOpen says, in a Warning condition that does not change Available, that the platform sets no allowed domain, so
// that its Suites may use any: an installation that follows SecNumCloud sees it (ADR-0028). A platform that sets
// them has no such condition.
func setPlatformOpen(sp *lasuitev1alpha1.SuitePlatform) {
	if len(sp.Spec.AllowedDomains) > 0 {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionPlatformOpen)
		return
	}
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionPlatformOpen,
		Status: metav1.ConditionTrue, ObservedGeneration: sp.Generation, Reason: "NoAllowedDomains",
		Message: "spec.allowedDomains is empty: the Suites of this platform may use any domain; set it to the domains of the " +
			"team (example.com, *.example.com)"})
}

// s3OpenRetry is when the Suites are listed again after a list that failed.
const s3OpenRetry = time.Minute

// setS3EndpointsOpen says, in a Warning condition that does not change Available, that the platform lists no S3 service while a Suite
// of it uses an external one: the operator calls that service, which a team named, to check its buckets. Set spec.allowedS3Endpoints.
func (r *SuitePlatformReconciler) setS3EndpointsOpen(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) error {
	if len(sp.Spec.AllowedS3Endpoints) > 0 {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionS3EndpointsOpen)
		return nil
	}
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return err
	}
	for i := range suites.Items {
		s := &suites.Items[i]
		if s.Spec.PlatformRef.Name != sp.Name {
			continue
		}
		for _, c := range infra.Effective(sp.Spec.Components, s.Spec.Components) {
			if c.Kind == lasuitev1alpha1.ComponentObjectStorage && !c.Managed && c.External != nil {
				meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionS3EndpointsOpen,
					Status: metav1.ConditionTrue, ObservedGeneration: sp.Generation, Reason: lasuitev1alpha1.ReasonNoAllowedS3Endpoints,
					Message: "spec.allowedS3Endpoints is empty while a Suite uses an external S3 service: the operator calls the service " +
						"that a team names to check its buckets; list the services that the Suites may use"})
				return nil
			}
		}
	}
	meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionS3EndpointsOpen)
	return nil
}

// conflictClears are the conditions of a platform that a NamespaceConflict removes: the identity (its Suites gate on IdentityReady),
// the transport of Keycloak and the check of the backup key, all said by passes that may have read the namespace of another platform.
var conflictClears = []string{lasuitev1alpha1.ConditionIdentityReady, lasuitev1alpha1.ConditionKeycloakOverHTTP,
	lasuitev1alpha1.ConditionKeycloakRouteAnswers, lasuitev1alpha1.ConditionHTTPCloseBlocked,
	lasuitev1alpha1.ConditionBackupKeyUnverified}

// clearOnConflict removes the conditions of conflictClears from a platform whose namespace is another's.
func clearOnConflict(sp *lasuitev1alpha1.SuitePlatform) {
	for _, t := range conflictClears {
		meta.RemoveStatusCondition(&sp.Status.Conditions, t)
	}
}

// ensureNamespace checks the platform namespace and sets the conditions. The operator does not create it (ADR-0028): the
// cluster admin does, with the RoleBinding that gives the operator the right to write there, and without them nothing is
// done in it. It returns true when it stopped for that reason. A namespace that has the right and no label of a platform
// gets the label of this one, with a patch that names only that key.
func (r *SuitePlatformReconciler) ensureNamespace(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (ctrl.Result, bool, error) {
	log := logf.FromContext(ctx)
	name := sp.Spec.Namespace
	checker := r.Access
	if checker == nil {
		checker = access.Permissive(r.Client)
	}
	ns, refusal, err := checker.Platform(ctx, name)
	switch {
	case err != nil:
		return ctrl.Result{}, true, err
	case refusal != nil:
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, refusal.Reason, refusal.Message)
		return ctrl.Result{RequeueAfter: namespaceRetryDelay}, true, nil
	}
	// The label of another platform first, whatever the namespace is going through (A-F2 of the v0.11.4 review: a taken namespace
	// that is being deleted was no conflict before).
	owner, labelled := ns.Labels[lasuitev1alpha1.LabelPlatform]
	if labelled && owner != sp.Name {
		msg := fmt.Sprintf("namespace %s belongs to SuitePlatform %s", name, owner)
		if owner == "" {
			// An empty value names no platform (A3' of lsn-main's round-3 verdict): say so, as the Suites do.
			msg = fmt.Sprintf("namespace %s carries the label %s with an empty value, not the name of this platform", name,
				lasuitev1alpha1.LabelPlatform)
		}
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonNamespaceConflict, msg)
		// The pass ends here: the namespace is another platform's, so no identity, egress or provider work may read or write in it
		// (P1 of lsn-security, pre-existing since v0.2). What an earlier pass said about the identity, its transport and its
		// backups goes too, so that no Suite reads this platform as ready (A-F4 of the v0.11.4 review).
		clearOnConflict(sp)
		return ctrl.Result{}, true, nil
	}
	if !ns.DeletionTimestamp.IsZero() {
		// A namespace that is being deleted is no place to write the state of Keycloak: the pass ends here too (A-F2).
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonNamespaceTerminating,
			fmt.Sprintf("namespace %s is being deleted; the cluster admin creates it again once it is gone", name))
		return ctrl.Result{RequeueAfter: namespaceRetryDelay}, true, nil
	}
	if !labelled {
		// The patch carries the resourceVersion that was read: of two platforms that label one namespace in the same moment, the
		// second gets a Conflict and reads the label of the first at its next pass (P1b).
		patch := client.MergeFromWithOptions(ns.DeepCopy(), client.MergeFromWithOptimisticLock{})
		if ns.Labels == nil {
			ns.Labels = map[string]string{}
		}
		ns.Labels[lasuitev1alpha1.LabelPlatform] = sp.Name
		if err := r.Patch(ctx, ns, patch); err != nil {
			return ctrl.Result{}, true, err
		}
		log.Info("labelled the platform namespace", "namespace", name)
	}
	// The live label decides, not the copy that was read or patched (P1b): no identity, egress or provider work goes on in a
	// namespace whose label does not name this platform now.
	if reason, why := platformNamespaceVerdict(ctx, r.reader(), name, sp.Name, rolePlatform); why != "" {
		if reason == lasuitev1alpha1.ReasonNamespaceConflict {
			clearOnConflict(sp) // the conflict that the live re-read finds clears them too (A3 of lsn-main's round-2 verdict)
		}
		setState(&sp.Status.Conditions, sp.Generation, namespaceStopState(sp, reason), reason, why)
		return ctrl.Result{RequeueAfter: namespaceRetryDelay}, true, nil
	}

	setState(&sp.Status.Conditions, sp.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled,
		fmt.Sprintf("platform %s, namespace %s", sp.Status.DetectedPlatform, name))
	return ctrl.Result{}, false, nil
}

// reconcileDelete removes the finalizer once no Suite references the platform. The
// platform namespace is kept.
func (r *SuitePlatformReconciler) reconcileDelete(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (ctrl.Result, error) {
	r.stampPasses.Delete(sp.UID)
	if !controllerutil.ContainsFinalizer(sp, lasuitev1alpha1.Finalizer) {
		return ctrl.Result{}, nil
	}
	statusBefore := sp.Status.DeepCopy()
	// A platform that is being deleted when v0.12 starts writes its starts too, with their list rules and no Keycloak call: else the
	// deletions of its Suites wait for the marking to begin while it waits for them (B4 of lsn-security's reviewer B on 7150abd4).
	retry := sooner(r.ensureFirstStart(ctx, sp), r.reconcileStamping(ctx, sp)) // item 6 of round 4: tried again on a failure
	suites, err := suitesOf(ctx, r.Client, sp.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(suites) > 0 {
		setState(&sp.Status.Conditions, sp.Generation, stateDegraded, lasuitev1alpha1.ReasonInUse,
			"deletion waits for the Suites that reference this platform: "+strings.Join(suites, ", "))
		return ctrl.Result{RequeueAfter: retry}, r.updateStatus(ctx, sp, statusBefore, nil)
	}
	return ctrl.Result{}, patchFinalizer(ctx, r.Client, sp, false)
}

// updateStatus writes the status when it differs from before, and returns reconcileErr, or the
// update error. A pass that finds nothing new writes nothing and does not wake the watch of its own object.
func (r *SuitePlatformReconciler) updateStatus(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	before *lasuitev1alpha1.SuitePlatformStatus, reconcileErr error) error {
	sp.Status.ObservedGeneration = sp.Generation
	sp.Status.Conditions = settleConditions(before.Conditions, sp.Status.Conditions)
	if !apiequality.Semantic.DeepEqual(before, &sp.Status) {
		if err := r.Status().Update(ctx, sp); err != nil {
			return err
		}
	}
	return reconcileErr
}

// suitesOf returns the Suites that reference a platform, as sorted namespace/name strings.
func suitesOf(ctx context.Context, c client.Client, platformName string) ([]string, error) {
	list := &lasuitev1alpha1.SuiteList{}
	if err := c.List(ctx, list); err != nil {
		return nil, err
	}
	var names []string
	for _, s := range list.Items {
		if s.Spec.PlatformRef.Name == platformName {
			names = append(names, s.Namespace+"/"+s.Name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// platformsOfNamespace is the requests for the SuitePlatforms whose namespace it is.
func (r *SuitePlatformReconciler) platformsOfNamespace(ctx context.Context, namespace string) []reconcile.Request {
	list := &lasuitev1alpha1.SuitePlatformList{}
	if err := r.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "cannot list the SuitePlatforms of a namespace", "namespace", namespace)
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if list.Items[i].Spec.Namespace == namespace {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKey{Name: list.Items[i].Name}})
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager. It also watches the Suites, for
// the deletion guard, the labelled platform namespaces, to create them again, and the
// provider CustomResourceDefinitions, to report a provider installed or removed.
func (r *SuitePlatformReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.APIReader == nil {
		// The proof of the transport and the Secrets are read without cache: with no reader the closure of the HTTP port would be decided on a
		// cache that lags.
		return errors.New("the controller of SuitePlatform has no API reader: set APIReader (mgr.GetAPIReader())")
	}
	b := watchProviders(ctrl.NewControllerManagedBy(mgr), r.Client, r.Providers, &lasuitev1alpha1.SuitePlatformList{},
		func(l client.ObjectList) []reconcile.Request {
			items := l.(*lasuitev1alpha1.SuitePlatformList).Items
			requests := make([]reconcile.Request, 0, len(items))
			for _, sp := range items {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}})
			}
			return requests
		})
	return b.
		For(&lasuitev1alpha1.SuitePlatform{}).
		Watches(&lasuitev1alpha1.Suite{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, obj client.Object) []reconcile.Request {
				s, ok := obj.(*lasuitev1alpha1.Suite)
				if !ok {
					return nil
				}
				return []reconcile.Request{{NamespacedName: client.ObjectKey{Name: s.Spec.PlatformRef.Name}}}
			})).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(
			func(_ context.Context, obj client.Object) []reconcile.Request {
				return []reconcile.Request{{NamespacedName: client.ObjectKey{
					Name: obj.GetLabels()[lasuitev1alpha1.LabelPlatform],
				}}}
			}),
			builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {
				return obj.GetLabels()[lasuitev1alpha1.LabelPlatform] != ""
			}))).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(egressPolicyChanged(r.platformsOfNamespace))).
		Owns(&networkingv1.NetworkPolicy{}).
		WithOptions(controller.Options{MaxConcurrentReconciles: platformWorkers}).
		Named("suiteplatform").
		Complete(r)
}
