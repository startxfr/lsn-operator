/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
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
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/apps/grist"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// SuiteReconciler reconciles a Suite object.
type SuiteReconciler struct {
	client.Client
	// EnableGrist runs the Grist app (the flag --enable-grist, off by default until WP-0014 T7 and the release gate are met). Off, a Suite that enables Grist creates nothing for it and says why.
	EnableGrist bool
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

// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites/finalizers,verbs=update
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms/status,verbs=get;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms,verbs=get;list;watch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=postgresql.cnpg.io,resources=clusters;databases,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=barmancloud.cnpg.io,resources=objectstores,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=postgresql.cnpg.io,resources=backups,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets;services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=docs;drives;messages;filescanners;grists,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes,verbs=get;list;watch

// Reconcile follows the SuitePlatform of a Suite, checks the providers of its components
// and provides the components that its enabled apps need, with their connection Secrets
// (ADR-0005, ADR-0015). On deletion, deletionPolicy Retain keeps the infrastructure
// objects by removing the Suite's owner references; Delete leaves them to the garbage
// collector.
func (r *SuiteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	// One list of the realms of each Keycloak per pass (S1 of lsn-main's review of a979a23f).
	return retryOnConflict(r.reconcile(keycloak.WithProbeMemo(ctx), req))
}

func (r *SuiteReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	s := &lasuitev1alpha1.Suite{}
	if err := r.Get(ctx, req.NamespacedName, s); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !s.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, s)
	}

	statusBefore := s.Status.DeepCopy()
	// Nothing is applied in a namespace that the cluster admin has not enrolled for the platform of the Suite, or where
	// the operator has no right to write (ADR-0028). What runs there keeps running. The finalizer comes after the checks:
	// a Suite that never passed them has nothing to clean up, on the platform side least of all.
	refusal, err := r.refusalAfterTheKillSwitch(ctx, s)
	if err != nil {
		return ctrl.Result{}, err
	}
	if refusal != nil {
		setState(&s.Status.Conditions, s.Generation, stateDegraded, refusal.Reason, refusal.Message)
		s.Status.ObservedGeneration = s.Generation
		return ctrl.Result{RequeueAfter: namespaceRetryDelay}, r.writeStatus(ctx, s, statusBefore)
	}

	// The platform guardrails come before the finalizer, and before the conditions that follow the platform: the patch of
	// the finalizer returns the object as the server has it, without what was set in memory.
	named := &lasuitev1alpha1.SuitePlatform{}
	switch err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, named); {
	case apierrors.IsNotFound(err):
		named = nil
	case err != nil:
		return ctrl.Result{}, err
	}
	if refusal, err := r.guardrails(ctx, s, named); err != nil {
		return ctrl.Result{}, err
	} else if refusal != nil {
		return r.refusedByGuardrails(ctx, s, named, refusal, statusBefore)
	}
	if !controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer) {
		if err := patchFinalizer(ctx, r.Client, s, true); err != nil {
			return ctrl.Result{}, err
		}
	}
	// The platform that guardrails checked, never a second read (A1 of lsn-main's round-2 verdict): one that appeared, went or was
	// made again since that read waits for the next pass.
	sp := followPlatform(s, named)
	var result ctrl.Result
	var stepErr, leftErr error
	var gateRetry time.Duration
	var gateBefore *metav1.Condition
	policiesRan := false
	if sp != nil && sp.DeletionTimestamp.IsZero() {
		// The clients of the realms that the Suite left are revoked first, whatever the steps after it say: a release, an
		// infrastructure or an identity that fails does not keep them alive (M10 of lsn-security). Its error is returned at the end,
		// and stops nothing.
		var leftRetry time.Duration
		leftRetry, leftErr = r.reconcileLeftIdentity(ctx, s, sp)
		result.RequeueAfter = sooner(result.RequeueAfter, leftRetry)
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
				infra.Needed(r.infraApps(s, sp)))
		}
		if stepErr == nil {
			// Every step only brings the next pass sooner: an assignment would drop what the left path asked for (M5b, S1 of
			// lsn-main's review of 11fc4df1).
			var infraRetry time.Duration
			infraRetry, stepErr = r.reconcileInfra(ctx, s, sp, missing)
			result.RequeueAfter = sooner(result.RequeueAfter, sooner(infraRetry, retry))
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
	// A Secret planted under a name that the Suite uses stops the pass where it is met: the Suite says so in its conditions, and
	// does not record the generation as observed, so that its apps keep waiting for it (suiteWroteItsApps).
	var notControlled *secretNotControlledError
	if errors.As(stepErr, &notControlled) {
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonSecretNotControlled,
			notControlled.Error())
		result.RequeueAfter, stepErr = sooner(result.RequeueAfter, namespaceRetryDelay), nil
		// Whatever step met it (the infrastructure, the identity or the apps), the apps that the Suite no longer enables go.
		if sp != nil && sp.DeletionTimestamp.IsZero() {
			// A Conflict (a cache that has not seen the delete of the step of the apps yet) is read again on the next pass.
			if err := r.deleteDisabledApps(ctx, s); !apierrors.IsConflict(err) {
				stepErr = err
			}
		}
	} else {
		s.Status.ObservedGeneration = s.Generation
	}
	pruneDigests(s)
	// The status is written only when it changed: a pass that finds nothing new, such as one that meets
	// the same lasting refusal, changes nothing and does not wake the watch of its own object.
	if err := r.writeStatus(ctx, s, statusBefore); err != nil {
		return ctrl.Result{}, err
	}
	r.announceGate(s, gateBefore)
	return result, errors.Join(stepErr, leftErr)
}

// platformSideOfDelete decides the platform side of the delete of a Suite from the live label of the namespace of its platform (P1b,
// design (b') of lsn-main's round-2 verdict, with lsn-security's conditions). platformSide is the SuitePlatform that it read and
// checked, only under the platform's own label, else nil: every platform-side step of the delete runs on that object and reads the
// platform by name no more (A1' of lsn-main's round-3 verdict). hold keeps the finalizer and retries. No message ever names a relabel
// as the way out.
//   - the platform is gone: no platform side, and nothing read again later (A1);
//   - the namespace is not found: release with no platform-side cleanup, and a Warning that names what is left;
//   - another platform's label (or an empty value), or NamespaceConflict on the platform: release with the cleanup of the Suite's own
//     namespace only (releaseInfra, deletionPolicy honoured), and a Warning that names what is left, valid client secrets included;
//   - no label yet: hold while the platform lives and is not being deleted (its next pass labels it); else release as for not found;
//   - a read that is forbidden or fails: hold and retry.
func (r *SuiteReconciler) platformSideOfDelete(ctx context.Context, s *lasuitev1alpha1.Suite,
	before *lasuitev1alpha1.SuiteStatus) (platformSide *lasuitev1alpha1.SuitePlatform, hold bool, err error) {
	leftNoNamespace := "the realm and the clients of this Suite in Keycloak, whose secrets stay valid until someone removes them, " +
		"and its OpenSearch user"
	sp := &lasuitev1alpha1.SuitePlatform{}
	switch err := r.Get(ctx, client.ObjectKey{Name: s.Spec.PlatformRef.Name}, sp); {
	case apierrors.IsNotFound(err):
		// Released with no platform side, and said (C4-F1 of lsn-security's round 4: a gone platform and a namespace no longer
		// enrolled wrote no Warning since round 3).
		r.warn(s, "PlatformCleanupSkipped", "SuitePlatform %s does not exist any more: the operator releases this Suite with no "+
			"cleanup on the platform side; left for the cluster admin: %s", s.Spec.PlatformRef.Name, leftNoNamespace)
		return nil, false, nil
	case err != nil:
		return nil, true, err
	}
	kind, reason, why := platformNamespaceStopKind(ctx, r.reader(), sp)
	switch {
	case kind == nsOK:
		return sp, false, nil
	case kind == nsNoLabel && sp.DeletionTimestamp.IsZero():
		msg := why + "; the deletion of this Suite waits for it, and its finalizer stays"
		r.warn(s, "PlatformCleanupHeld", "%s", msg)
		setState(&s.Status.Conditions, s.Generation, namespaceStopState(sp, reason), reason, msg)
		return nil, true, r.writeStatus(ctx, s, before)
	case kind == nsUnreadable:
		msg := why + "; the deletion of this Suite waits and retries, and its finalizer stays (the operator needs get on namespaces)"
		r.warn(s, "PlatformCleanupHeld", "%s", msg)
		setState(&s.Status.Conditions, s.Generation, stateDegraded, reason, msg)
		return nil, true, r.writeStatus(ctx, s, before)
	case kind == nsOtherLabel:
		r.warn(s, "PlatformCleanupSkipped", "%s; the operator releases this Suite and cleans up only in its own namespace "+
			"(deletionPolicy %s honoured): nothing on the platform side; left for the owner of namespace %s and the admin of "+
			"SuitePlatform %s: %s", why, s.Spec.DeletionPolicy, sp.Spec.Namespace, sp.Name, leftNoNamespace)
		return nil, false, nil
	}
	// Not found, or no label while the platform is being deleted: no wait text then, the platform labels nothing any more.
	if kind == nsNoLabel {
		why = "namespace " + sp.Spec.Namespace + " of SuitePlatform " + sp.Name + ", which is being deleted, carries no label " +
			lasuitev1alpha1.LabelPlatform
	}
	r.warn(s, "PlatformCleanupSkipped", "%s; the operator releases this Suite with no cleanup on the platform side; left for the "+
		"cluster admin: %s", why, leftNoNamespace)
	return nil, false, nil
}

// refusedByGuardrails ends the pass of a Suite that its guardrails refuse: Degraded with the refusal, nothing applied. A host
// that is refused stops the Suite, not the removal of the apps that it disables: an app disabled after a flaw goes at once.
// deleteDisabledApps reads no host and deletes only the resources that this Suite controls (its UID). The namespace was checked
// before the hosts (guardrails), so a namespace that the platform refuses gets no write.
func (r *SuiteReconciler) refusedByGuardrails(ctx context.Context, s *lasuitev1alpha1.Suite, named *lasuitev1alpha1.SuitePlatform,
	refusal *access.Refusal, statusBefore *lasuitev1alpha1.SuiteStatus) (ctrl.Result, error) {
	st := stateDegraded
	if named != nil {
		st = namespaceStopState(named, refusal.Reason) // a namespace that its platform has not labelled yet: a wait (P1b)
	}
	setState(&s.Status.Conditions, s.Generation, st, refusal.Reason, refusal.Message)
	s.Status.ObservedGeneration = s.Generation
	var deleteErr error
	if refusal.Reason == lasuitev1alpha1.ReasonDomainNotAllowed && named != nil && named.DeletionTimestamp.IsZero() {
		if err := r.deleteDisabledApps(ctx, s); err != nil && !apierrors.IsConflict(err) {
			deleteErr = err
		}
		// A refused host does not keep alive the clients of a realm that the Suite left: the revocation only removes, and reads no
		// host (M10 of lsn-security).
		if _, err := r.reconcileLeftIdentity(ctx, s, named); err != nil {
			deleteErr = errors.Join(deleteErr, err)
		}
	}
	// The refusal is written whatever the delete gave: a failed delete is retried, and never hides the refusal.
	if err := errors.Join(deleteErr, r.writeStatus(ctx, s, statusBefore)); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: namespaceRetryDelay}, nil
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

// guardrails checks the Suite against the namespaces that its platform allows, then its hostnames, then the domains that
// its platform allows (ADR-0028). A platform that sets none allows every namespace and every domain, not a host that is no
// hostname: that check needs no platform, and comes before every step that reads a hostname (the expected bucket CORS rule,
// the Keycloak clients, the URLs that the apps get). The apps of a refused Suite wait too (suiteHostsRefusal).
func (r *SuiteReconciler) guardrails(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (*access.Refusal, error) {
	// The namespace of the platform before anything else: no step of the Suite reads or writes there (its credentials, its Keycloak
	// client, its OpenSearch) unless its live label names this platform (P1b). The refusal ends the pass with Degraded, and what the
	// Suite deployed stays as it is: refusedByGuardrails deletes the disabled apps and revokes the left realms only for a refused
	// domain, never for this reason.
	if sp != nil {
		if reason, why := platformNamespaceStop(ctx, r.reader(), sp); why != "" {
			return &access.Refusal{Reason: reason, Message: why}, nil
		}
	}
	guarded := r.Access != nil && sp != nil
	if guarded {
		// The namespace first: a refusal of the hosts lets the Suite delete the apps it disables, which needs a namespace that the
		// platform allows.
		ns := &corev1.Namespace{}
		if err := r.Get(ctx, client.ObjectKey{Name: s.Namespace}, ns); err != nil {
			return nil, err
		}
		if refusal := access.Guardrails(sp, s.Namespace, ns.Labels); refusal != nil {
			return refusal, nil
		}
	}
	if refusal := access.HostnameRefusal(suiteHostnames(s)...); refusal != nil {
		return refusal, nil
	}
	if !guarded {
		return nil, nil
	}
	return access.DomainsRefusal(sp, suiteHosts(s)...), nil
}

// suiteHosts are the hosts that a Suite names: its domain, the hostname of each enabled app (the one it sets, or the one
// the Suite derives, <app>.<domain>; the file scanner has none), and the mail domains and the technical domain of Messages.
func suiteHosts(s *lasuitev1alpha1.Suite) []string {
	hosts := append([]string{s.Spec.Domain}, suiteHostnames(s)...)
	if m := s.Spec.Apps.Messages; m != nil && m.Enabled {
		hosts = append(hosts, m.MailDomains...)
		if m.TechnicalDomain != "" {
			hosts = append(hosts, m.TechnicalDomain)
		}
	}
	return hosts
}

// suiteHostnames are the hostnames that a Suite names: the hostname of each enabled app, the one it sets or <app>.<domain>,
// as appHostname, writeAppsSecrets, driveSDKDefaults and suiteOwnedSpec derive it. The domain itself names no Route and no
// URL (its CRD pattern checks it), nor do the mail domains.
func suiteHostnames(s *lasuitev1alpha1.Suite) []string {
	var hosts []string
	host := func(app string, settings *lasuitev1alpha1.SuiteApp) {
		if settings == nil || !settings.Enabled {
			return
		}
		if settings.Hostname != "" {
			hosts = append(hosts, settings.Hostname)
		} else {
			hosts = append(hosts, app+"."+s.Spec.Domain)
		}
	}
	host(release.AppDocs, s.Spec.Apps.Docs)
	host(release.AppDrive, s.Spec.Apps.Drive)
	if g := s.Spec.Apps.Grist; g != nil {
		host(release.AppGrist, &g.SuiteApp)
		if g.Enabled {
			// Every name that Grist serves: the untrusted content, the domain of the doc workers (the domain of the Suite by default) and the host of each worker, as the app resource has them (review S-F).
			workersDomain, workers := g.WorkersDomain, int32(1)
			if workersDomain == "" {
				workersDomain = s.Spec.Domain
			}
			if g.DocWorkers != nil && g.DocWorkers.Replicas > 0 {
				workers = g.DocWorkers.Replicas
			}
			for _, h := range grist.PublicHosts(release.AppGrist, g.UntrustedHostname, workersDomain, workers) {
				if h != "" {
					hosts = append(hosts, h)
				}
			}
		}
	}
	if m := s.Spec.Apps.Messages; m != nil {
		host(release.AppMessages, &m.SuiteApp)
	}
	return hosts
}

// suiteHostsRefusal refuses a Suite that names a hostname that is no DNS name, or a host that its platform does not allow:
// the checks of guardrails on hosts, which its apps repeat because some of their values come from the Suite and not from
// their own fields (the SDK origin of Drive is the hostname of Messages). The namespace is checked by each app (guardApp).
func suiteHostsRefusal(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) *access.Refusal {
	if refusal := access.HostnameRefusal(suiteHostnames(s)...); refusal != nil {
		return refusal
	}
	return access.DomainsRefusal(sp, suiteHosts(s)...)
}

// platformNamespaceRefusal refuses a Suite in a namespace that is the namespace of a SuitePlatform, which holds the admin
// credentials of the external components, whatever the labels say (lsn-security S8).
func (r *SuiteReconciler) platformNamespaceRefusal(ctx context.Context, s *lasuitev1alpha1.Suite) (*access.Refusal, error) {
	platforms := &lasuitev1alpha1.SuitePlatformList{}
	if err := r.List(ctx, platforms); err != nil {
		return nil, err
	}
	for i := range platforms.Items {
		if platforms.Items[i].Spec.Namespace == s.Namespace {
			return &access.Refusal{Reason: lasuitev1alpha1.ReasonNamespaceRefused, Message: fmt.Sprintf(
				"the namespace %s is the namespace of the SuitePlatform %s: a Suite never runs there, where the admin "+
					"credentials of the external components are", s.Namespace, platforms.Items[i].Name)}, nil
		}
	}
	return nil, nil
}

// reconcileDelete releases a Suite that is being deleted. What is outside its namespace, on the platform side (the realm,
// the OpenSearch user and its Secret), is deleted only when the namespace is still enrolled for the platform that the
// Suite names, and only what this Suite made (lsn-security S1): a Suite that names another platform, or that lost its
// enrolment, leaves the other side alone and says so.
func (r *SuiteReconciler) reconcileDelete(ctx context.Context, s *lasuitev1alpha1.Suite) (ctrl.Result, error) {
	before := s.Status.DeepCopy()
	if !controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer) {
		return ctrl.Result{}, nil
	}
	// A stale copy of a Suite whose name was made again (another UID) stops here: nothing that is matched by the name, as the
	// OpenSearch user, is touched for the new one (S4 of lsn-main's review of a979a23f).
	if live, err := r.liveSuite(ctx, s); live == nil {
		return ctrl.Result{}, err
	}
	// The platform side of the delete, decided once from the live label of the namespace of the platform (P1b, design (b') of
	// lsn-main's round-2 verdict): every platform-side step below runs only when platformSide says so, on that one read.
	platformSide, hold, err := r.platformSideOfDelete(ctx, s, before)
	if hold || err != nil {
		return ctrl.Result{RequeueAfter: namespaceRetryDelay}, err
	}
	goingSince, err := r.namespaceGoingSince(ctx, s.Namespace)
	if err != nil {
		return ctrl.Result{}, err
	}
	going := goingSince != nil
	enrolled := true
	// rightOnly: the namespace keeps the label with which the cluster admin enrolled it, and only the right of the operator there is
	// gone (a team that deletes the RoleBinding, say). The Keycloak part needs no right in the namespace: it still runs, from the
	// record, so that deleting the RoleBinding is no way out of the cleanup (M4 of lsn-security's R11).
	rightOnly := false
	if r.Access != nil {
		refusal, err := r.Access.Tenant(ctx, s.Namespace, s.Spec.PlatformRef.Name)
		if err != nil {
			return ctrl.Result{}, err
		}
		if refusal != nil && going && refusal.Reason == lasuitev1alpha1.ReasonNamespaceNotManaged {
			// The RoleBinding goes with the namespace, and the answer of the access review is kept for minutes. Tenant has
			// checked the label of the platform before the right: a refusal for the right alone, in a namespace that goes
			// away, is a namespace that was enrolled, and the cleanup of the platform side needs no right in it. A refusal
			// for the label or for a platform namespace (NamespaceNotEnrolled, NamespaceRefused) stays a refusal.
			refusal = nil
		}
		enrolled = refusal == nil
		rightOnly = refusal != nil && refusal.Reason == lasuitev1alpha1.ReasonNamespaceNotManaged
		// A delete with no platform side has said what it leaves in the Warning of platformSideOfDelete: no second Warning from the
		// same pass (A3' of lsn-main's round-3 verdict).
		if !enrolled && platformSide != nil {
			left := "its OpenSearch user and Secret, its realm and its clients in Keycloak, whose secrets stay valid until someone " +
				"removes them, which status.identityResiduals of the platform lists" // RA4 SHOULD-2
			if rightOnly {
				left = "its OpenSearch user and Secret; its clients in Keycloak are still revoked"
			}
			r.warn(s, "PlatformCleanupSkipped", "the namespace is not enrolled for the SuitePlatform %s any more (%s): the "+
				"operator leaves what this Suite made on the platform side (%s) for the cluster admin to remove",
				s.Spec.PlatformRef.Name, refusal.Reason, left)
		}
	}
	// With Retain, the infrastructure is released first: a Keycloak that fails or refuses then holds only the clients of the
	// Suite, never the data that it keeps (M6 of lsn-security). releaseInfra leaves the client Secrets to the Suite, so that they
	// go with it.
	if !going && s.Spec.DeletionPolicy != lasuitev1alpha1.DeletionPolicyDelete {
		if err := r.releaseInfra(ctx, s); err != nil {
			if apierrors.IsForbidden(err) {
				// Fail-safe on purpose: the infrastructure of a Retain Suite stays owned by it while the operator cannot
				// release it, and the garbage collector would delete it with the Suite. The Suite stays in deletion
				// until the cluster admin binds the tenant role again, and says why.
				msg := "the operator has no right in the namespace to release the infrastructure that this Suite keeps " +
					"(deletionPolicy " + string(s.Spec.DeletionPolicy) + "): the cluster admin binds the tenant role there " +
					"again, or the infrastructure is deleted with the Suite"
				r.warn(s, "ReleaseInfraForbidden", "%s", msg)
				setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonNamespaceNotManaged, msg)
				_ = r.writeStatus(ctx, s, before)
			}
			return ctrl.Result{}, err
		}
		logf.FromContext(ctx).Info("kept the infrastructure of the Suite", "deletionPolicy", s.Spec.DeletionPolicy)
	}
	if platformSide != nil {
		if err := r.cleanUpPlatformSide(ctx, s, platformSide, enrolled, rightOnly, goingSince); err != nil {
			return ctrl.Result{}, err
		}
	}
	// A namespace that is going away keeps nothing, and its RoleBinding goes with it: the infrastructure of a Retain Suite
	// cannot be kept there, and waiting for a right that nobody can give back would hold the Suite for ever (lsn-main R1).
	if going && s.Spec.DeletionPolicy != lasuitev1alpha1.DeletionPolicyDelete {
		// The API server drops an event that is created in a namespace that is being deleted: the log says it too.
		logf.FromContext(ctx).Info("the namespace is being deleted: the infrastructure of the Suite is not kept in it",
			"namespace", s.Namespace, "deletionPolicy", s.Spec.DeletionPolicy)
		r.warn(s, "NamespaceGoing", "the namespace %s is being deleted: nothing of the infrastructure of this Suite (deletionPolicy %s) "+
			"can be kept in it, and the Suite is released", s.Namespace, s.Spec.DeletionPolicy)
	}
	return ctrl.Result{}, patchFinalizer(ctx, r.Client, s, false)
}

// cleanUpPlatformSide is the platform side of the delete of a Suite, only when platformSideOfDelete allows it: the identity (from the
// record when the namespace is not enrolled any more) and the OpenSearch user, on sp, the SuitePlatform that platformSideOfDelete
// checked.
func (r *SuiteReconciler) cleanUpPlatformSide(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	enrolled, rightOnly bool, goingSince *time.Time) error {
	switch {
	case !enrolled && !rightOnly:
		// What the record still names goes to the platform, for the cluster admin.
		return r.residualsWhenNotEnrolledOf(ctx, s, sp)
	case !enrolled:
		if err := r.cleanUpIdentityOf(ctx, s, sp, goingSince); err != nil {
			if errors.Is(err, errHoldHTTPS) {
				r.warn(s, "RealmDeleteWaiting", "the identity of the Suite is not cleaned up yet: %s", holdHTTPSMessage)
			}
			return fmt.Errorf("clean up the identity of the Suite: %w", err)
		}
		return nil
	}
	if err := r.cleanUpIdentityOf(ctx, s, sp, goingSince); err != nil {
		if errors.Is(err, errHoldHTTPS) {
			// The finalizer waits, and nothing in the status of a Suite that is being deleted is looked at: the event is what the
			// person who deletes it can read.
			r.warn(s, "RealmDeleteWaiting", "the identity of the Suite is not cleaned up yet: %s", holdHTTPSMessage)
		}
		return fmt.Errorf("clean up the identity of the Suite: %w", err)
	}
	if err := r.deleteOpenSearchAccessOf(ctx, s, sp); err != nil {
		return fmt.Errorf("delete the OpenSearch user of the Suite: %w", err)
	}
	return nil
}

// namespaceGoingSince is when a namespace began to be deleted, or nil while it is not.
func (r *SuiteReconciler) namespaceGoingSince(ctx context.Context, name string) (*time.Time, error) {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, client.ObjectKey{Name: name}, ns); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if ns.DeletionTimestamp.IsZero() {
		return nil, nil
	}
	since := ns.DeletionTimestamp.Time
	return &since, nil
}

// warn emits a Warning event on a Suite, when the reconciler has a recorder.
func (r *SuiteReconciler) warn(s *lasuitev1alpha1.Suite, reason, format string, args ...any) {
	if r.Recorder != nil {
		// Cut to what events.k8s.io takes: names chosen by a team (a realm of 255 bytes) must not make its own Warning disappear
		// (lsn-security's review of 11fc4df1).
		r.Recorder.Eventf(s, nil, corev1.EventTypeWarning, reason, "Delete", "%s", capNote(fmt.Sprintf(format, args...)))
	}
}

// followPlatform sets the conditions of the Suite from its SuitePlatform, and returns the
// platform when it exists.
func followPlatform(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.SuitePlatform {
	name := s.Spec.PlatformRef.Name
	switch {
	case sp == nil:
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotFound,
			fmt.Sprintf("SuitePlatform %s does not exist", name))
		return nil
	case !sp.DeletionTimestamp.IsZero():
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("SuitePlatform %s is being deleted", name))
		return sp
	}

	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil &&
		c.Status == metav1.ConditionTrue {
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("SuitePlatform %s is degraded: %s", name, c.Message))
		return sp
	}
	if !meta.IsStatusConditionTrue(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
		setState(&s.Status.Conditions, s.Generation, stateProgressing, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("waiting for SuitePlatform %s to be available", name))
		return sp
	}
	setState(&s.Status.Conditions, s.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled,
		fmt.Sprintf("SuitePlatform %s is available and the infrastructure is ready", name))
	return sp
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
	if r.APIReader == nil {
		// The status of the platform is read again without cache before a client of the Keycloak Admin API is made: with no reader that
		// client could go to the HTTP URL on a cache that lags.
		return errors.New("the controller of Suite has no API reader: set APIReader (mgr.GetAPIReader())")
	}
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
		Owns(&lasuitev1alpha1.Grist{}).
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
		WithOptions(controller.Options{MaxConcurrentReconciles: suiteWorkers}).
		Named("suite").
		Complete(r)
}

// suiteWorkers is how many Suites are reconciled at the same time, and platformWorkers how many platforms. The queue never gives the
// same key to two workers. With one worker, a server that a team writes and that never answers holds every other team for as long as
// its probes take; the probes of a pass are bounded as well (probePassBudget).
const (
	suiteWorkers    = 4
	platformWorkers = 2
)

// proConnectWarning says, on a Suite in public-sector mode, that this version of the operator does not configure ProConnect
// (ConditionProConnectNotConfigured; user decision of 2026-12-21, for v0.11.0): nothing is refused, and the condition goes when the
// Suite leaves public-sector mode. writeStatus calls it, so that every status write of a Suite carries it.
func proConnectWarning(s *lasuitev1alpha1.Suite) {
	if s.Spec.Identity.Mode != lasuitev1alpha1.IdentityPublicSector {
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionProConnectNotConfigured)
		return
	}
	msg := "ProConnect is not configured by this version of the operator: the realm runs as a private one, and the " +
		"ProConnect client Secret is not read"
	if s.Spec.Identity.Clients != nil {
		msg = "ProConnect is not configured by this version of the operator: the Suite gives its own clients, so ProConnect " +
			"is configured in your realm or provider"
	}
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionProConnectNotConfigured,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonProConnectNotConfigured, Message: msg,
		ObservedGeneration: s.Generation})
}

// gristWarning says, on a Suite that enables Grist, that this operator does not run it (ConditionGristNotAvailable; F1 of the B9 lab
// gate of v0.11.0, lsn-main): spec.apps.grist was ignored in silence. Nothing is made for Grist and nothing is refused; the condition
// goes when the Suite no longer enables it. writeStatus calls it, as proConnectWarning.
func gristWarning(s *lasuitev1alpha1.Suite) {
	if g := s.Spec.Apps.Grist; g == nil || !g.Enabled {
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionGristNotAvailable)
		return
	}
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionGristNotAvailable,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonFeatureDisabled,
		Message: "this operator does not run Grist: spec.apps.grist is ignored and nothing is made for it (Grist comes in a later " +
			"release, behind the operator flag --enable-grist)", ObservedGeneration: s.Generation})
}

// writeStatus writes the status of a Suite when it differs from the one that was read, and keeps the transition time of the
// conditions whose status did not change: a Suite that waits goes through Available and Progressing in one pass, and
// stamping the times again would write its status at every pass, each write starting the next pass.
func (r *SuiteReconciler) writeStatus(ctx context.Context, s *lasuitev1alpha1.Suite, before *lasuitev1alpha1.SuiteStatus) error {
	// On every write, the refusals before the finalizer included: a public-sector Suite in a namespace that is not enrolled
	// says it too, and a Suite that leaves public-sector mode while refused loses the condition.
	proConnectWarning(s)
	gristWarning(s)
	s.Status.Conditions = settleConditions(before.Conditions, s.Status.Conditions)
	if apiequality.Semantic.DeepEqual(before, &s.Status) {
		return nil
	}
	return crdsTooOld(r.Status().Update(ctx, s, strictFields), "the status of Suite "+s.Namespace+"/"+s.Name)
}

// refusalAfterTheKillSwitch runs the kill switch of Grist (D4) before every check that can stop the pass: with the flag off the Grist that this Suite made goes, whatever the platform, the namespace, the
// release, the infrastructure or the identity say. Then it gives the refusal of the namespace, if any; when the delete was Forbidden, the refusal says that the Grist keeps running (the event alone is
// not where a user looks).
func (r *SuiteReconciler) refusalAfterTheKillSwitch(ctx context.Context, s *lasuitev1alpha1.Suite) (*access.Refusal, error) {
	forbidden, err := r.tryKillSwitchGrist(ctx, s)
	if err != nil {
		return nil, err
	}
	refusal, err := r.namespaceRefusal(ctx, s)
	if err != nil || refusal == nil || !forbidden {
		return refusal, err
	}
	noted := *refusal
	noted.Message += " The Grist that this Suite made keeps running: the operator may not delete it here."
	return &noted, nil
}

// namespaceRefusal says why nothing is applied in the namespace of a Suite, or nil: the cluster admin has not enrolled it for the platform of the Suite, or the operator has no right to write there
// (ADR-0028). Without the access check of the operator there is no refusal.
func (r *SuiteReconciler) namespaceRefusal(ctx context.Context, s *lasuitev1alpha1.Suite) (*access.Refusal, error) {
	if r.Access == nil {
		return nil, nil
	}
	refusal, err := r.Access.Tenant(ctx, s.Namespace, s.Spec.PlatformRef.Name)
	if err == nil && refusal == nil {
		refusal, err = r.platformNamespaceRefusal(ctx, s)
	}
	return refusal, err
}

// infraApps are the apps the infrastructure of the Suite is made for: spec.apps, without Grist when this operator does not run it
// (--enable-grist is off), so that nothing is created for an app the operator will not start (its database, its Valkey, its bucket).
func (r *SuiteReconciler) infraApps(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) lasuitev1alpha1.SuiteApps {
	apps := s.Spec.Apps
	if !r.EnableGrist || gristPlatformDefaultRefusal(sp, s.Spec.Components) != "" {
		apps.Grist = nil
	}
	return apps
}
