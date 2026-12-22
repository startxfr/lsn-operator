/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/drive"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// driveKind is the kind in the app label of the objects of a Drive resource.
const driveKind = "Drive"

// DriveReconciler deploys Drive from the chart of its suite release (ADR-0006, ADR-0013).
type DriveReconciler struct {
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

// The objects that Drive renders are those of Docs: their RBAC is on DocsReconciler.
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=drives,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=drives/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=drives/finalizers,verbs=update

// Reconcile renders and applies the Drive chart of the suite release.
func (r *DriveReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.app().reconcile(ctx, req))
}

// SetupWithManager sets up the controller with the Manager.
func (r *DriveReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return r.app().setup(mgr, "drive")
}

// app is the generic app reconciler of Drive.
func (r *DriveReconciler) app() *appReconciler {
	return &appReconciler{Client: r.Client, apiReader: r.APIReader, scheme: r.Scheme, discovery: r.Discovery,
		detector: r.Detector, fetch: r.Fetch, charts: r.Charts, recorder: r.Recorder, access: r.Access, allowedRepositories: r.AllowedReleaseRepositories, releases: &r.releases,
		app: driveApp{}}
}

// driveApp is the appKind of Drive.
type driveApp struct{}

func (driveApp) kind() string               { return driveKind }
func (driveApp) releaseApp() string         { return release.AppDrive }
func (driveApp) newObject() appObject       { return &lasuitev1alpha1.Drive{} }
func (driveApp) newList() client.ObjectList { return &lasuitev1alpha1.DriveList{} }

func (driveApp) listItems(list client.ObjectList) []client.Object {
	items := list.(*lasuitev1alpha1.DriveList).Items
	out := make([]client.Object, 0, len(items))
	for i := range items {
		out = append(out, &items[i])
	}
	return out
}

func (driveApp) generatedSecret(name string) (string, []string, string) {
	return drive.GeneratedSecretName(name),
		[]string{drive.KeyDjangoSecretKey, drive.KeyConnectionsHashKey}, drive.KeyConnectionsHashKey
}

// values reads what the Drive values need from the cluster: the platform and the
// non-secret values of the connection Secrets.
func (k driveApp) values(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte) (appValues, *step) {
	spec := a.GetAppSpec()
	conn := spec.Connections
	p := drive.Params{Name: a.GetName(), Hostname: spec.Hostname, Connections: conn}
	if missing := drive.MissingConnections(conn); len(missing) > 0 {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			"spec.connections needs " + strings.Join(missing, ", "), 0}
	}
	openshift, s := r.openShift(ctx, a)
	if s != nil {
		return appValues{}, s
	}
	p.OpenShift = openshift
	p.Namespace = a.GetNamespace()
	if p.FileScanner, s = r.fileScanner(ctx, a); s != nil {
		return appValues{}, s
	}

	if s := r.readKeys(ctx, a, conn.ObjectStorage, map[string]*string{
		c.KeyEndpoint: &p.ObjectStorage.Endpoint, c.KeyBucket: &p.ObjectStorage.Bucket}); s != nil {
		return appValues{}, s
	}
	// The CA bundle for Keycloak is there when the platform reaches it over HTTPS (ADR-0030).
	var oidcCA string
	oidcSecret, s := r.readKeysOf(ctx, a, conn.OIDC, map[string]*string{
		c.KeyIssuer: &p.OIDC.Issuer, c.KeyIntIssuer: &p.OIDC.InternalIssuer, c.KeyCACert: &oidcCA},
		c.KeyIntIssuer, c.KeyCACert)
	if s != nil {
		return appValues{}, s
	}
	trusted, s := r.oidcCATrusted(ctx, a, oidcSecret)
	if s != nil {
		return appValues{}, s
	}
	p.OIDC.CA = oidcCA != "" && trusted
	// The TLS keys of the database are optional: without them, libpq defaults apply.
	var ca string
	if s := r.readKeys(ctx, a, conn.Database, map[string]*string{
		c.KeySSLMode: &p.DatabaseSSLMode, c.KeyCACert: &ca}, c.KeySSLMode, c.KeyCACert); s != nil {
		return appValues{}, s
	}
	p.DatabaseCA = ca != ""
	_, _, hashKey := k.generatedSecret(a.GetName())
	hash, err := r.connectionsHash(ctx, a, generated[hashKey])
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash

	operator, err := drive.Values(p)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	defaults := drive.Defaults()
	suite, err := r.owningSuite(ctx, a)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, err.Error(), retryDelay}
	}
	if suite != nil {
		sdk, stop := r.checkedDriveSDKDefaults(ctx, suite)
		if stop != nil {
			return appValues{}, stop
		}
		if sdk != nil {
			defaults = mergeDefaults(defaults, sdk)
		}
	}
	return appValues{operator: operator, defaults: defaults, fileScanner: p.FileScanner}, nil
}

// checkedDriveSDKDefaults are the SDK defaults of the Drive of a Suite (driveSDKDefaults), from the hostname of Messages. This
// read of the Suite comes after the one that suiteManagedStep checked, so the hosts of the Suite are checked again on the copy
// that is used (lsn-security, v0.11.3): a refused Suite gives a step, never an origin.
func (r *appReconciler) checkedDriveSDKDefaults(ctx context.Context, suite *lasuitev1alpha1.Suite) (map[string]any, *step) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: suite.Spec.PlatformRef.Name}, sp); err != nil {
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable,
			fmt.Sprintf("the SuitePlatform %s of the Suite cannot be read", suite.Spec.PlatformRef.Name), retryDelay}
	}
	if refusal := suiteHostsRefusal(suite, sp); refusal != nil {
		return nil, &step{stateDegraded, refusal.Reason, fmt.Sprintf("the Suite %s is refused, and nothing is applied until it "+
			"is not: %s", suite.Name, refusal.Message), retryDelay}
	}
	return driveSDKDefaults(suite), nil
}
