/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// SuiteReconciler reconciles a Suite object.
type SuiteReconciler struct {
	client.Client
	// Access checks that the namespace of a Suite is enrolled and that the operator may write in it (ADR-0028); nil
	// checks nothing, for the tests.
	Access *access.Checker
	// APIReader reads the generated passwords without the cache; the client when nil.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	// Providers checks the providers of the managed components of the Suite.
	Providers platform.ProviderChecker
	// PostgreSQLLogin checks an external database; infra.PostgreSQLLogin when nil.
	PostgreSQLLogin infra.PostgreSQLLoginFunc
	// ValkeyPing checks an external Valkey; infra.ValkeyPing when nil.
	ValkeyPing infra.ValkeyPingFunc
	// S3Inspect reads an external bucket; infra.S3Inspect when nil.
	S3Inspect infra.S3InspectFunc
	// OpenSearchPing checks an external OpenSearch; infra.OpenSearchPing when nil.
	OpenSearchPing infra.OpenSearchPingFunc
	// NewKeycloakAdmin makes the Admin API clients of the realms; keycloak.New when nil.
	NewKeycloakAdmin NewKeycloakAdmin
	// Fetch reads the suite release of a Suite, for the capabilities of its apps. Without
	// it, the capabilities are not checked.
	Fetch ReleaseFetcher
	// Recorder says in an event that the upgrade gate refuses a suite release.
	Recorder events.EventRecorder

	// now is the clock, replaced in tests.
	now func() time.Time

	admins   adminCache
	releases sync.Map
	// reported holds the unverifiable releases already logged (reportUnverifiable).
	reported sync.Map
}

// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites/finalizers,verbs=update
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms,verbs=get;list;watch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=postgresql.cnpg.io,resources=clusters;databases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=barmancloud.cnpg.io,resources=objectstores,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=postgresql.cnpg.io,resources=backups,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets;services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=docs;drives;messages;filescanners,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes,verbs=get;list;watch

// Reconcile follows the SuitePlatform of a Suite, checks the providers of its components
// and provides the components that its enabled apps need, with their connection Secrets
// (ADR-0005, ADR-0015). On deletion, deletionPolicy Retain keeps the infrastructure
// objects by removing the Suite's owner references; Delete leaves them to the garbage
// collector.
func (r *SuiteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.reconcile(ctx, req))
}

func (r *SuiteReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	s := &lasuitev1alpha1.Suite{}
	if err := r.Get(ctx, req.NamespacedName, s); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !s.DeletionTimestamp.IsZero() {
		if !controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer) {
			return ctrl.Result{}, nil
		}
		if s.Spec.DeletionPolicy == lasuitev1alpha1.DeletionPolicyDelete {
			if err := r.deleteRealm(ctx, s); err != nil {
				return ctrl.Result{}, fmt.Errorf("delete the realm of the Suite: %w", err)
			}
		}
		if err := r.deleteOpenSearchAccess(ctx, s); err != nil {
			return ctrl.Result{}, fmt.Errorf("delete the OpenSearch user of the Suite: %w", err)
		}
		if s.Spec.DeletionPolicy != lasuitev1alpha1.DeletionPolicyDelete {
			if err := r.releaseInfra(ctx, s); err != nil {
				return ctrl.Result{}, err
			}
			logf.FromContext(ctx).Info("kept the infrastructure of the Suite", "deletionPolicy", s.Spec.DeletionPolicy)
		}
		return ctrl.Result{}, patchFinalizer(ctx, r.Client, s, false)
	}

	if !controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer) {
		if err := patchFinalizer(ctx, r.Client, s, true); err != nil {
			return ctrl.Result{}, err
		}
	}

	statusBefore := s.Status.DeepCopy()
	// Nothing is applied in a namespace that the cluster admin has not enrolled for the platform of the Suite, or where
	// the operator has no right to write (ADR-0028). What runs there keeps running.
	if r.Access != nil {
		refusal, err := r.Access.Tenant(ctx, s.Namespace, s.Spec.PlatformRef.Name)
		if err != nil {
			return ctrl.Result{}, err
		}
		if refusal != nil {
			setState(&s.Status.Conditions, s.Generation, stateDegraded, refusal.Reason, refusal.Message)
			s.Status.ObservedGeneration = s.Generation
			return ctrl.Result{RequeueAfter: namespaceRetryDelay}, r.Status().Update(ctx, s)
		}
	}

	sp, err := r.followPlatform(ctx, s)
	if err != nil {
		return ctrl.Result{}, err
	}
	if refusal, err := r.guardrails(ctx, s, sp); err != nil {
		return ctrl.Result{}, err
	} else if refusal != nil {
		setState(&s.Status.Conditions, s.Generation, stateDegraded, refusal.Reason, refusal.Message)
		s.Status.ObservedGeneration = s.Generation
		return ctrl.Result{RequeueAfter: namespaceRetryDelay}, r.Status().Update(ctx, s)
	}
	var result ctrl.Result
	var stepErr error
	var gateRetry time.Duration
	var gateBefore *metav1.Condition
	policiesRan := false
	if sp != nil && sp.DeletionTimestamp.IsZero() {
		gateBefore = meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionReleaseResolved).DeepCopy()
		gateRetry, stepErr = r.gateVersion(ctx, s, sp)
		if stepErr == nil {
			var psaWait time.Duration
			psaWait, stepErr = r.reconcilePodSecurity(ctx, s, sp)
			result.RequeueAfter = sooner(result.RequeueAfter, psaWait)
		}
		if stepErr == nil {
			stepErr = r.reconcilePolicies(ctx, s, sp)
			policiesRan = stepErr == nil
		}
		comps := infra.Effective(sp.Spec.Components, s.Spec.Components)
		var missing map[lasuitev1alpha1.ComponentKind]string
		var retry time.Duration
		if stepErr == nil {
			missing, retry, stepErr = setProviders(ctx, r.Providers, &s.Status.Conditions, s.Generation, comps,
				infra.Needed(s.Spec.Apps))
		}
		if stepErr == nil {
			result.RequeueAfter, stepErr = r.reconcileInfra(ctx, s, sp, missing)
			result.RequeueAfter = sooner(result.RequeueAfter, retry)
		}
		if stepErr == nil {
			followInfrastructure(s)
			var identityRetry time.Duration
			identityRetry, stepErr = r.reconcileIdentity(ctx, s, sp)
			result.RequeueAfter = sooner(result.RequeueAfter, identityRetry)
			followIdentity(s)
		}
		if stepErr == nil {
			var appsRetry time.Duration
			appsRetry, stepErr = r.appsStep(ctx, s, sp)
			result.RequeueAfter = sooner(result.RequeueAfter, appsRetry)
		}
	}
	// Only when the policies were reconciled in this pass: a condition left by an earlier pass does not ask for a retry.
	if policiesRan && meta.IsStatusConditionFalse(s.Status.Conditions, lasuitev1alpha1.ConditionEgressPolicyApplied) {
		result.RequeueAfter = sooner(result.RequeueAfter, egressRetry)
	}
	result.RequeueAfter = sooner(result.RequeueAfter, gateRetry)
	s.Status.ObservedGeneration = s.Generation
	pruneDigests(s)
	// The status is written only when it changed: a pass that finds nothing new, such as one that meets
	// the same lasting refusal, changes nothing and does not wake the watch of its own object.
	if !apiequality.Semantic.DeepEqual(statusBefore, &s.Status) {
		if err := r.Status().Update(ctx, s); err != nil {
			return ctrl.Result{}, err
		}
	}
	r.announceGate(s, gateBefore)
	return result, stepErr
}

// suitesOfNamespace is the requests for the Suites of a namespace.
func (r *SuiteReconciler) suitesOfNamespace(ctx context.Context, namespace string) []reconcile.Request {
	list := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, list, client.InNamespace(namespace)); err != nil {
		logf.FromContext(ctx).Error(err, "cannot list the Suites of a namespace", "namespace", namespace)
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}

// guardrails checks the Suite against the namespaces and the domains that its platform allows (ADR-0028). A platform that
// sets none allows everything.
func (r *SuiteReconciler) guardrails(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (*access.Refusal, error) {
	if r.Access == nil || sp == nil {
		return nil, nil
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: s.Namespace}, ns); err != nil {
		return nil, err
	}
	return access.Guardrails(sp, s.Namespace, ns.Labels, s.Spec.Domain), nil
}

// followPlatform sets the conditions of the Suite from its SuitePlatform, and returns the
// platform when it exists.
func (r *SuiteReconciler) followPlatform(ctx context.Context, s *lasuitev1alpha1.Suite) (*lasuitev1alpha1.SuitePlatform, error) {
	name := s.Spec.PlatformRef.Name
	sp := &lasuitev1alpha1.SuitePlatform{}
	err := r.Get(ctx, client.ObjectKey{Name: name}, sp)
	switch {
	case apierrors.IsNotFound(err):
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotFound,
			fmt.Sprintf("SuitePlatform %s does not exist", name))
		return nil, nil
	case err != nil:
		return nil, err
	case !sp.DeletionTimestamp.IsZero():
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("SuitePlatform %s is being deleted", name))
		return sp, nil
	}

	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil &&
		c.Status == metav1.ConditionTrue {
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("SuitePlatform %s is degraded: %s", name, c.Message))
		return sp, nil
	}
	if !meta.IsStatusConditionTrue(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
		setState(&s.Status.Conditions, s.Generation, stateProgressing, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("waiting for SuitePlatform %s to be available", name))
		return sp, nil
	}
	setState(&s.Status.Conditions, s.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled,
		fmt.Sprintf("SuitePlatform %s is available and the infrastructure is ready", name))
	return sp, nil
}

// followInfrastructure makes a Suite that follows an Available platform wait for its
// infrastructure: Progressing while a component is being created, Degraded when a
// provider is missing or an external component fails its check.
func followInfrastructure(s *lasuitev1alpha1.Suite) {
	if !meta.IsStatusConditionTrue(s.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
		return
	}
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionInfrastructureReady)
	if c == nil || c.Status == metav1.ConditionTrue {
		return
	}
	state := stateDegraded
	if c.Reason == lasuitev1alpha1.ReasonComponentNotReady {
		state = stateProgressing
	}
	setState(&s.Status.Conditions, s.Generation, state, c.Reason, c.Message)
}

// SetupWithManager sets up the controller with the Manager. A change of a SuitePlatform
// reconciles the Suites that reference it.
func (r *SuiteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := watchProviders(ctrl.NewControllerManagedBy(mgr), r.Client, r.Providers, &lasuitev1alpha1.SuiteList{},
		func(l client.ObjectList) []reconcile.Request {
			items := l.(*lasuitev1alpha1.SuiteList).Items
			requests := make([]reconcile.Request, 0, len(items))
			for _, s := range items {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&s)})
			}
			return requests
		})
	return b.
		For(&lasuitev1alpha1.Suite{}).
		Owns(&lasuitev1alpha1.Docs{}).
		Owns(&lasuitev1alpha1.Drive{}).
		Owns(&lasuitev1alpha1.Messages{}).
		Owns(&lasuitev1alpha1.FileScanner{}).
		Owns(&corev1.Secret{}).
		Owns(&corev1.Service{}).
		Owns(&appsv1.StatefulSet{}).
		Owns(&networkingv1.NetworkPolicy{}).
		Watches(&lasuitev1alpha1.SuitePlatform{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []reconcile.Request {
				list := &lasuitev1alpha1.SuiteList{}
				if err := r.List(ctx, list); err != nil {
					logf.FromContext(ctx).Error(err, "cannot list the Suites of a SuitePlatform", "platform", obj.GetName())
					return nil
				}
				var requests []reconcile.Request
				for _, s := range list.Items {
					if s.Spec.PlatformRef.Name == obj.GetName() {
						requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&s)})
					}
				}
				return requests
			})).
		Watches(&networkingv1.NetworkPolicy{}, handler.EnqueueRequestsFromMapFunc(egressPolicyChanged(r.suitesOfNamespace))).
		Named("suite").
		Complete(r)
}
