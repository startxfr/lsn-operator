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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/apps/filescanner"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// fileScannerKind is the kind in the app label of the objects of a FileScanner resource.
const fileScannerKind = "FileScanner"

// FileScannerReconciler deploys the file scanner from the chart of its suite release
// (ADR-0006, ADR-0018). It has no public host: Docs and Drive reach it by its Service.
type FileScannerReconciler struct {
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
	// singleNode caches whether the OpenShift control plane runs on a single node.
	singleNode singleNodeCache
}

// The objects that the file scanner renders are those of Docs: their RBAC is on
// DocsReconciler.
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=filescanners,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=filescanners/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=filescanners/finalizers,verbs=update
// +kubebuilder:rbac:groups=config.openshift.io,resources=infrastructures,resourceNames=cluster,verbs=get

// Reconcile renders and applies the file-scanner chart of the suite release.
func (r *FileScannerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.app().reconcile(ctx, req))
}

// SetupWithManager sets up the controller with the Manager.
func (r *FileScannerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return r.app().setup(mgr, "filescanner")
}

// app is the generic app reconciler of the file scanner.
func (r *FileScannerReconciler) app() *appReconciler {
	return &appReconciler{Client: r.Client, apiReader: r.APIReader, scheme: r.Scheme, discovery: r.Discovery,
		detector: r.Detector, fetch: r.Fetch, charts: r.Charts, recorder: r.Recorder, access: r.Access, allowedRepositories: r.AllowedReleaseRepositories, releases: &r.releases,
		app: fileScannerApp{singleNode: &r.singleNode}}
}

// fileScannerApp is the appKind of the file scanner. singleNode is nil when the Suite
// uses it only to create the resource.
type fileScannerApp struct {
	singleNode *singleNodeCache
}

func (fileScannerApp) kind() string               { return fileScannerKind }
func (fileScannerApp) releaseApp() string         { return release.AppFileScanner }
func (fileScannerApp) newObject() appObject       { return &lasuitev1alpha1.FileScanner{} }
func (fileScannerApp) newList() client.ObjectList { return &lasuitev1alpha1.FileScannerList{} }

func (fileScannerApp) listItems(list client.ObjectList) []client.Object {
	items := list.(*lasuitev1alpha1.FileScannerList).Items
	out := make([]client.Object, 0, len(items))
	for i := range items {
		out = append(out, &items[i])
	}
	return out
}

func (fileScannerApp) generatedSecret(name string) (string, []string, string) {
	return filescanner.GeneratedSecretName(name), []string{filescanner.KeyConnectionsHashKey},
		filescanner.KeyConnectionsHashKey
}

// serviceURL makes the file scanner an internal app: no hostname, and its URL is that of
// its Service.
func (fileScannerApp) serviceURL(a appObject) string {
	return filescanner.ServiceURL(a.GetName(), a.GetNamespace())
}

// values reads what the file-scanner values need from the cluster: the platform and the
// non-secret keys of the apps Secret.
func (k fileScannerApp) values(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte) (appValues, *step) {
	conn := a.GetAppSpec().Connections
	p := filescanner.Params{Name: a.GetName(), Connections: conn}
	if missing := filescanner.MissingConnections(conn); len(missing) > 0 {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			"spec.connections needs " + strings.Join(missing, ", "), 0}
	}
	openshift, s := r.openShift(ctx, a)
	if s != nil {
		return appValues{}, s
	}
	p.OpenShift = openshift

	// The signing key is read only to check that it is there: it reaches the pods as a
	// secretKeyRef.
	var signingKey string
	set := &p.Settings
	if s := r.readKeys(ctx, a, conn.Apps, map[string]*string{
		filescanner.KeySigningKey: &signingKey, filescanner.KeySigningKID: &set.SigningKID,
		filescanner.KeyIssuerKeys: &set.IssuerKeys, filescanner.KeyAllowedURLHosts: &set.AllowedURLHosts,
		filescanner.KeySSRFAllowedHosts: &set.SSRFAllowedHosts,
	}, filescanner.KeyAllowedURLHosts, filescanner.KeySSRFAllowedHosts); s != nil {
		return appValues{}, s
	}
	_, _, hashKey := k.generatedSecret(a.GetName())
	hash, err := r.connectionsHash(ctx, a, generated[hashKey])
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash

	operator, err := filescanner.Values(p)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	return appValues{operator: operator, defaults: filescanner.Defaults(k.disruptionBudgets(ctx, r, a, openshift))}, nil
}

// disruptionBudgets tells whether the PodDisruptionBudgets of the scanner are on by default
// (ADR-0020): always, except on an OpenShift whose control plane runs on a single node,
// where they would stall every drain, the machine-config ones included. The values of the
// release and the user win over this default, in both directions.
func (k fileScannerApp) disruptionBudgets(ctx context.Context, r *appReconciler, a appObject, openshift bool) bool {
	if !openshift || k.singleNode == nil {
		return true
	}
	var reader client.Reader = r.Client
	if r.apiReader != nil {
		reader = r.apiReader
	}
	single, first := k.singleNode.get(ctx, reader)
	if single && first {
		const msg = "PodDisruptionBudgets of the file scanner not rendered: single-node control plane"
		logf.FromContext(ctx).Info(msg)
		r.event(a, corev1.EventTypeNormal, "DisruptionBudgetsOff", "%s", msg)
	}
	return !single
}
