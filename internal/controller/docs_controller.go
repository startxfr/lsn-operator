/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/apps/docs"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

const (
	// docsKind is the kind in the app label of the objects of a Docs resource.
	docsKind = "Docs"
	// connectionsIndex indexes Docs resources by the Secrets their connections name.
	connectionsIndex = ".spec.connections"
	// waitDelay is how often a Docs resource is checked while its apply waits.
	waitDelay = 15 * time.Second
	// resyncDelay corrects drift on the kinds that are not watched, such as Routes.
	resyncDelay = 10 * time.Minute
	// retryDelay is how long to wait after a failure that a watch cannot end.
	retryDelay = time.Minute
)

// ReleaseFetcher fetches a suite release. release.Fetch in production.
type ReleaseFetcher func(ctx context.Context, src release.Source, version string) (*release.Resolved, error)

// DocsReconciler deploys Docs from the chart of its suite release (ADR-0006, ADR-0013).
type DocsReconciler struct {
	client.Client
	// APIReader reads the generated Secret without cache, so that no key is generated
	// twice; the client when nil.
	APIReader client.Reader
	Scheme    *runtime.Scheme
	Discovery discovery.DiscoveryInterface
	Detector  platform.Detector
	Fetch     ReleaseFetcher
	Charts    *chart.Puller
	Recorder  events.EventRecorder

	// releases caches fetched releases: a published release never changes.
	releases sync.Map
}

// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=docs,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=docs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=docs/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets;configmaps;services;serviceaccounts,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=apps,resources=deployments;statefulsets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=batch,resources=jobs;cronjobs,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=route.openshift.io,resources=routes/custom-host,verbs=create;update;patch
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles;rolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=monitoring.coreos.com,resources=servicemonitors;podmonitors,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile renders and applies the Docs chart of the suite release.
func (r *DocsReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.reconcile(ctx, req))
}

// step is the outcome of one part of a reconcile: the condition to write when it stops
// the reconcile, and when to look again.
type step struct {
	state   state
	reason  string
	message string
	requeue time.Duration
}

func (r *DocsReconciler) reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &lasuitev1alpha1.Docs{}
	if err := r.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !d.DeletionTimestamp.IsZero() {
		// The rendered objects and the generated Secret are owned: the garbage collector
		// deletes them.
		return ctrl.Result{}, nil
	}

	before := d.Status.DeepCopy()
	s := r.run(ctx, d)
	d.Status.ObservedGeneration = d.Generation
	setState(&d.Status.Conditions, d.Generation, s.state, s.reason, s.message)
	if !equalStatus(before, &d.Status) {
		if err := r.Status().Update(ctx, d); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: s.requeue}, nil
}

// run does the reconcile and returns the state to report. It also writes the
// ReleaseResolved and Supported conditions, the URL, the chart version and the inventory.
func (r *DocsReconciler) run(ctx context.Context, d *lasuitev1alpha1.Docs) step {
	gen := d.Generation
	setCond := func(t string, ok bool, reason, message string) {
		status := metav1.ConditionFalse
		if ok {
			status = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&d.Status.Conditions, metav1.Condition{
			Type: t, Status: status, ObservedGeneration: gen, Reason: reason, Message: message})
	}

	if d.Spec.Hostname == "" {
		return step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, "spec.hostname is required", 0}
	}
	d.Status.URL = "https://" + d.Spec.Hostname

	// Suite release and chart.
	src := release.Source{Repository: lasuitev1alpha1.DefaultReleaseRepository}
	if rel := d.Spec.Release; rel != nil {
		if rel.Repository != "" {
			src.Repository = rel.Repository
		}
		src.PlainHTTP = rel.PlainHTTP
	}
	resolved, err := r.release(ctx, src, d.Spec.Version)
	if err != nil {
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, err.Error())
		return step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, err.Error(), retryDelay}
	}
	app, ok := resolved.Release.Apps[release.AppDocs]
	if !ok {
		msg := fmt.Sprintf("suite release %s does not list docs", d.Spec.Version)
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, msg)
		return step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, msg, 0}
	}
	ch, err := r.Charts.Pull(chart.Ref{Repository: app.Chart.Repository, Version: app.Chart.Version,
		Digest: app.Chart.Digest, PlainHTTP: src.PlainHTTP})
	if err != nil {
		setCond(lasuitev1alpha1.ConditionReleaseResolved, false, lasuitev1alpha1.ReasonReleaseUnavailable, err.Error())
		return step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable, err.Error(), retryDelay}
	}
	setCond(lasuitev1alpha1.ConditionReleaseResolved, true, lasuitev1alpha1.ReasonResolved,
		fmt.Sprintf("suite release %s (%s), chart %s %s", d.Spec.Version, resolved.Digest, ch.Name(), app.Chart.Version))
	d.Status.ChartVersion = app.Chart.Version

	// Operator-owned values. The generated Secret holds the key of the connections hash.
	generated, err := r.ensureGeneratedSecret(ctx, d)
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	params, s := r.params(ctx, d, generated[docs.KeyConnectionsHashKey])
	if s != nil {
		return *s
	}
	operator, err := docs.Values(params)
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	user, err := userValues(d.Spec.Values)
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	caps, err := render.Capabilities(r.Discovery)
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}

	appLabel := apply.AppLabelValue(docsKind, d.Namespace, d.Name)
	res, err := render.Render(ctx, render.Input{
		Chart: ch, App: app, Name: d.Name, Namespace: d.Namespace, AppLabel: appLabel,
		UserValues: user, OperatorValues: operator, OperatorDefaults: docs.Defaults(),
		Placements:   placements(app, d.Spec.AppSettings),
		Capabilities: caps,
	})
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}

	// Supported: what the operator cannot vouch for.
	var unsupported []string
	reason := lasuitev1alpha1.ReasonSupported
	if d.Spec.Chart != nil {
		reason = lasuitev1alpha1.ReasonChartOverride
		unsupported = append(unsupported, "spec.chart is not applied yet; the chart of the suite release is used")
	}
	if len(res.Conflicts) > 0 {
		reason = lasuitev1alpha1.ReasonValuesConflict
		unsupported = append(unsupported, "spec.values keys owned by the operator are ignored: "+strings.Join(res.Conflicts, ", "))
	}
	if len(res.Refused) > 0 {
		refused := make([]string, 0, len(res.Refused))
		for _, rf := range res.Refused {
			refused = append(refused, rf.String())
		}
		msg := "the chart renders objects the operator does not apply: " + strings.Join(refused, "; ")
		setCond(lasuitev1alpha1.ConditionSupported, false, lasuitev1alpha1.ReasonUnsupportedKind, msg)
		return step{stateDegraded, lasuitev1alpha1.ReasonUnsupportedKind, msg, 0}
	}
	setCond(lasuitev1alpha1.ConditionSupported, len(unsupported) == 0, reason, strings.Join(unsupported, "; "))
	for _, j := range res.UnlistedJobs {
		r.event(d, corev1.EventTypeWarning, "UnlistedJob", "Job from %s is in no phase of the suite release; it runs with the main phase", j)
	}

	// Apply.
	if err := r.ensureCAConfigMap(ctx, d, params); err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	applier := &apply.Applier{Client: r.Client}
	out, err := applier.Apply(ctx, d, appLabel, res, d.Status.Inventory)
	d.Status.Inventory = out.Inventory
	if err != nil {
		return step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, err.Error(), retryDelay}
	}
	for _, e := range out.Pruned {
		r.event(d, corev1.EventTypeNormal, "Pruned", "%s %s is no longer rendered; deleted", e.Kind, e.Name)
	}
	switch {
	case out.Failed != "":
		return step{stateDegraded, lasuitev1alpha1.ReasonJobFailed, out.Failed, retryDelay}
	case !out.Done:
		return step{stateProgressing, lasuitev1alpha1.ReasonReconciling,
			fmt.Sprintf("%s phase: waiting for %s", out.Phase, out.Waiting), waitDelay}
	}
	return step{stateAvailable, lasuitev1alpha1.ReasonReconciled, "", resyncDelay}
}

// release fetches a suite release, from the cache when it was fetched before.
func (r *DocsReconciler) release(ctx context.Context, src release.Source, version string) (*release.Resolved, error) {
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

// params reads what the Docs values need from the cluster: the platform and the
// non-secret values of the connection Secrets.
func (r *DocsReconciler) params(ctx context.Context, d *lasuitev1alpha1.Docs, hashKey []byte) (docs.Params, *step) {
	p := docs.Params{Name: d.Name, Hostname: d.Spec.Hostname, Connections: d.Spec.Connections}
	if missing := docs.MissingConnections(d.Spec.Connections); len(missing) > 0 {
		return p, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			"spec.connections needs " + strings.Join(missing, ", "), 0}
	}
	if d.Spec.OpenShift != nil {
		p.OpenShift = *d.Spec.OpenShift
	} else {
		t, err := r.Detector.Detect(ctx)
		if err != nil {
			return p, &step{stateDegraded, lasuitev1alpha1.ReasonDetectionFailed, err.Error(), retryDelay}
		}
		p.OpenShift = t == lasuitev1alpha1.PlatformOpenShift
	}

	read := func(ref *corev1.LocalObjectReference, keys map[string]*string, optional ...string) *step {
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: ref.Name}, secret); err != nil {
			return &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
				fmt.Sprintf("Secret %s: %v", ref.Name, err), retryDelay}
		}
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			v, ok := secret.Data[k]
			if !ok && !slices.Contains(optional, k) {
				return &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
					fmt.Sprintf("Secret %s has no key %s", ref.Name, k), 0}
			}
			*keys[k] = string(v)
		}
		return nil
	}
	if s := read(d.Spec.Connections.ObjectStorage, map[string]*string{
		docs.KeyEndpoint: &p.ObjectStorage.Endpoint, docs.KeyBucket: &p.ObjectStorage.Bucket}); s != nil {
		return p, s
	}
	if s := read(d.Spec.Connections.OIDC, map[string]*string{
		docs.KeyIssuer: &p.OIDC.Issuer, docs.KeyIntIssuer: &p.OIDC.InternalIssuer}, docs.KeyIntIssuer); s != nil {
		return p, s
	}
	// The TLS keys of the databases are optional: without them, libpq defaults apply.
	var dbCA, collabCA string
	if s := read(d.Spec.Connections.Database, map[string]*string{
		docs.KeySSLMode: &p.DatabaseTLS.Mode, docs.KeyCACert: &dbCA}, docs.KeySSLMode, docs.KeyCACert); s != nil {
		return p, s
	}
	collab := d.Spec.Connections.Database
	if d.Spec.Connections.CollaborationDatabase != nil {
		collab = d.Spec.Connections.CollaborationDatabase
	}
	if s := read(collab, map[string]*string{
		docs.KeySSLMode: &p.CollaborationTLS.Mode, docs.KeyCACert: &collabCA}, docs.KeySSLMode, docs.KeyCACert); s != nil {
		return p, s
	}
	p.DatabaseTLS.CA, p.CollaborationTLS.CA = []byte(dbCA), []byte(collabCA)
	hash, err := r.connectionsHash(ctx, d, hashKey)
	if err != nil {
		return p, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash
	return p, nil
}

// connectionsHash is a keyed hash of the names and the data of the connection Secrets of
// a Docs resource, in a fixed order: a changed value changes it. The key, in the
// generated Secret, keeps a weak credential from being guessed offline from the hash that
// the pod templates publish.
func (r *DocsReconciler) connectionsHash(ctx context.Context, d *lasuitev1alpha1.Docs, key []byte) (string, error) {
	c := d.Spec.Connections
	var parts [][]byte
	for _, ref := range []*corev1.LocalObjectReference{c.Database, c.CollaborationDatabase, c.Cache,
		c.DurableCache, c.ObjectStorage, c.Search, c.OIDC} {
		if ref == nil {
			parts = append(parts, nil)
			continue
		}
		secret := &corev1.Secret{}
		if err := r.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: ref.Name}, secret); err != nil {
			return "", fmt.Errorf("read connection Secret %s: %w", ref.Name, err)
		}
		parts = append(parts, []byte(ref.Name))
		for _, k := range slices.Sorted(maps.Keys(secret.Data)) {
			parts = append(parts, []byte(k), secret.Data[k])
		}
	}
	return infra.KeyedHash(key, parts...), nil
}

// ensureCAConfigMap copies the CAs of the database Secrets into the ConfigMap that the
// chart mounts, and deletes it when no database has a CA any more.
func (r *DocsReconciler) ensureCAConfigMap(ctx context.Context, d *lasuitev1alpha1.Docs, p docs.Params) error {
	cm := docs.CAConfigMap(d.Namespace, p)
	if cm == nil {
		old := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: d.Namespace, Name: docs.CAConfigMapName(d.Name)}}
		return client.IgnoreNotFound(r.Delete(ctx, old))
	}
	if err := controllerutil.SetControllerReference(d, cm, r.Scheme); err != nil {
		return err
	}
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(cm)
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{Object: m}
	unstructured.RemoveNestedField(u.Object, "metadata", "creationTimestamp")
	return r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}

// ensureGeneratedSecret creates the Secret of generated keys once, and adds a key that a
// newer operator needs to an existing Secret. A key is never rotated. It returns the
// keys, read without cache so that none is generated twice.
func (r *DocsReconciler) ensureGeneratedSecret(ctx context.Context, d *lasuitev1alpha1.Docs) (map[string][]byte, error) {
	key := client.ObjectKey{Namespace: d.Namespace, Name: docs.GeneratedSecretName(d.Name)}
	reader := client.Reader(r.Client)
	if r.APIReader != nil {
		reader = r.APIReader
	}
	secret := &corev1.Secret{}
	err := reader.Get(ctx, key, secret)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	exists := err == nil
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	added := false
	for _, k := range []string{docs.KeyDjangoSecretKey, docs.KeyServerToServer, docs.KeyYProviderAPIKey, docs.KeyConnectionsHashKey} {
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
	if err := controllerutil.SetControllerReference(d, secret, r.Scheme); err != nil {
		return nil, err
	}
	return secret.Data, r.Create(ctx, secret)
}

func (r *DocsReconciler) event(d *lasuitev1alpha1.Docs, eventType, reason, format string, args ...any) {
	if r.Recorder != nil {
		r.Recorder.Eventf(d, nil, eventType, reason, "Reconcile", format, args...)
	}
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

func userValues(v *apiextensionsv1.JSON) (map[string]any, error) {
	if v == nil || len(v.Raw) == 0 {
		return nil, nil
	}
	var out map[string]any
	if err := json.Unmarshal(v.Raw, &out); err != nil {
		return nil, errors.New("spec.values must be an object")
	}
	return out, nil
}

func equalStatus(a, b *lasuitev1alpha1.AppStatus) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// SetupWithManager sets up the controller with the Manager. The owned kinds are watched
// so that a change by hand is corrected; the connection Secrets so that a change renders
// again.
func (r *DocsReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &lasuitev1alpha1.Docs{}, connectionsIndex,
		func(obj client.Object) []string {
			return connectionSecrets(obj.(*lasuitev1alpha1.Docs).Spec.Connections)
		}); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&lasuitev1alpha1.Docs{}).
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
				list := &lasuitev1alpha1.DocsList{}
				if err := r.List(ctx, list, client.InNamespace(obj.GetNamespace()),
					client.MatchingFields{connectionsIndex: obj.GetName()}); err != nil {
					logf.FromContext(ctx).Error(err, "cannot list the Docs of a connection Secret", "secret", obj.GetName())
					return nil
				}
				requests := make([]reconcile.Request, 0, len(list.Items))
				for _, item := range list.Items {
					requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&item)})
				}
				return requests
			})).
		Named("docs").
		Complete(r)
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
