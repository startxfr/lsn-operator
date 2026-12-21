/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/apps/docs"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// docsKind is the kind in the app label of the objects of a Docs resource.
const docsKind = "Docs"

// DocsReconciler deploys Docs from the chart of its suite release (ADR-0006, ADR-0013).
type DocsReconciler struct {
	client.Client
	// APIReader reads the generated Secret without cache, so that no key is generated
	// twice; the client when nil.
	APIReader client.Reader
	// Access checks that the operator may write in the namespace of the app (ADR-0028); nil checks nothing.
	Access *access.Checker
	// AllowedReleaseRepositories are the release repositories, besides the default one, that an app without a Suite may name.
	AllowedReleaseRepositories []string
	Scheme                     *runtime.Scheme
	Discovery                  discovery.DiscoveryInterface
	Detector                   platform.Detector
	Fetch                      ReleaseFetcher
	Charts                     *chart.Puller
	Recorder                   events.EventRecorder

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
	return retryOnConflict(r.app().reconcile(ctx, req))
}

// SetupWithManager sets up the controller with the Manager.
func (r *DocsReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return r.app().setup(mgr, "docs")
}

// app is the generic app reconciler of Docs.
func (r *DocsReconciler) app() *appReconciler {
	return &appReconciler{Client: r.Client, apiReader: r.APIReader, scheme: r.Scheme, discovery: r.Discovery,
		detector: r.Detector, fetch: r.Fetch, charts: r.Charts, recorder: r.Recorder, access: r.Access, allowedRepositories: r.AllowedReleaseRepositories, releases: &r.releases,
		app: docsApp{}}
}

// docsApp is the appKind of Docs.
type docsApp struct{}

func (docsApp) kind() string               { return docsKind }
func (docsApp) releaseApp() string         { return release.AppDocs }
func (docsApp) newObject() appObject       { return &lasuitev1alpha1.Docs{} }
func (docsApp) newList() client.ObjectList { return &lasuitev1alpha1.DocsList{} }

func (docsApp) listItems(list client.ObjectList) []client.Object {
	items := list.(*lasuitev1alpha1.DocsList).Items
	out := make([]client.Object, 0, len(items))
	for i := range items {
		out = append(out, &items[i])
	}
	return out
}

func (docsApp) generatedSecret(name string) (string, []string, string) {
	return docs.GeneratedSecretName(name),
		[]string{docs.KeyDjangoSecretKey, docs.KeyServerToServer, docs.KeyYProviderAPIKey, docs.KeyConnectionsHashKey},
		docs.KeyConnectionsHashKey
}

func (k docsApp) values(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte) (appValues, *step) {
	_, _, hashKey := k.generatedSecret(a.GetName())
	params, s := docsParams(ctx, r, a, generated[hashKey])
	if s != nil {
		return appValues{}, s
	}
	operator, err := docs.Values(params)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	return appValues{operator: operator, defaults: docs.Defaults(), fileScanner: params.FileScanner, prepare: func(ctx context.Context) error {
		return ensureDocsCAConfigMap(ctx, r, a, params)
	}}, nil
}

// docsParams reads what the Docs values need from the cluster: the platform and the
// non-secret values of the connection Secrets.
func docsParams(ctx context.Context, r *appReconciler, a appObject, hashKey []byte) (docs.Params, *step) {
	spec := a.GetAppSpec()
	p := docs.Params{Name: a.GetName(), Hostname: spec.Hostname, Connections: spec.Connections}
	if missing := docs.MissingConnections(spec.Connections); len(missing) > 0 {
		return p, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			"spec.connections needs " + strings.Join(missing, ", "), 0}
	}
	openshift, s := r.openShift(ctx, a)
	if s != nil {
		return p, s
	}
	p.OpenShift = openshift
	p.Namespace = a.GetNamespace()
	if p.FileScanner, s = r.fileScanner(ctx, a); s != nil {
		return p, s
	}

	c := spec.Connections
	if s := r.readKeys(ctx, a, c.ObjectStorage, map[string]*string{
		docs.KeyEndpoint: &p.ObjectStorage.Endpoint, docs.KeyBucket: &p.ObjectStorage.Bucket}); s != nil {
		return p, s
	}
	// The CA bundle for Keycloak is there when the platform reaches it over HTTPS (ADR-0030).
	var oidcCA string
	oidcSecret, s := r.readKeysOf(ctx, a, c.OIDC, map[string]*string{
		docs.KeyIssuer: &p.OIDC.Issuer, docs.KeyIntIssuer: &p.OIDC.InternalIssuer, docs.KeyCACert: &oidcCA},
		docs.KeyIntIssuer, docs.KeyCACert)
	if s != nil {
		return p, s
	}
	trusted, s := r.oidcCATrusted(ctx, a, oidcSecret)
	if s != nil {
		return p, s
	}
	p.OIDC.CA = oidcCA != "" && trusted
	// The TLS keys of the databases are optional: without them, libpq defaults apply.
	var dbCA, collabCA string
	if s := r.readKeys(ctx, a, c.Database, map[string]*string{
		docs.KeySSLMode: &p.DatabaseTLS.Mode, docs.KeyCACert: &dbCA}, docs.KeySSLMode, docs.KeyCACert); s != nil {
		return p, s
	}
	collab := c.Database
	if c.CollaborationDatabase != nil {
		collab = c.CollaborationDatabase
	}
	if s := r.readKeys(ctx, a, collab, map[string]*string{
		docs.KeySSLMode: &p.CollaborationTLS.Mode, docs.KeyCACert: &collabCA}, docs.KeySSLMode, docs.KeyCACert); s != nil {
		return p, s
	}
	p.DatabaseTLS.CA, p.CollaborationTLS.CA = []byte(dbCA), []byte(collabCA)
	hash, err := r.connectionsHash(ctx, a, hashKey)
	if err != nil {
		return p, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash
	return p, nil
}

// ensureDocsCAConfigMap copies the CAs of the database Secrets into the ConfigMap that
// the chart mounts, and deletes it when no database has a CA any more.
func ensureDocsCAConfigMap(ctx context.Context, r *appReconciler, a appObject, p docs.Params) error {
	cm := docs.CAConfigMap(a.GetNamespace(), p)
	if cm == nil {
		old := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: a.GetNamespace(), Name: docs.CAConfigMapName(a.GetName())}}
		return client.IgnoreNotFound(r.Delete(ctx, old))
	}
	if err := controllerutil.SetControllerReference(a, cm, r.scheme); err != nil {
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
