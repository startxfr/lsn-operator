/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/messages"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// messagesKind is the kind in the app label of the objects of a Messages resource.
const messagesKind = "Messages"

// MessagesReconciler deploys Messages from the chart of its suite release (ADR-0006,
// ADR-0013). Inbound mail is off until v0.8.
type MessagesReconciler struct {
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

// The objects that Messages renders are those of Docs: their RBAC is on DocsReconciler.
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=messages,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=messages/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=messages/finalizers,verbs=update

// Reconcile renders and applies the Messages chart of the suite release.
func (r *MessagesReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.app().reconcile(ctx, req))
}

// SetupWithManager sets up the controller with the Manager.
func (r *MessagesReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return r.app().setup(mgr, "messages")
}

// app is the generic app reconciler of Messages.
func (r *MessagesReconciler) app() *appReconciler {
	return &appReconciler{Client: r.Client, apiReader: r.APIReader, scheme: r.Scheme, discovery: r.Discovery,
		detector: r.Detector, fetch: r.Fetch, charts: r.Charts, recorder: r.Recorder, releases: &r.releases,
		app: messagesApp{}}
}

// messagesApp is the appKind of Messages.
type messagesApp struct{}

func (messagesApp) kind() string               { return messagesKind }
func (messagesApp) releaseApp() string         { return release.AppMessages }
func (messagesApp) newObject() appObject       { return &lasuitev1alpha1.Messages{} }
func (messagesApp) newList() client.ObjectList { return &lasuitev1alpha1.MessagesList{} }

func (messagesApp) listItems(list client.ObjectList) []client.Object {
	items := list.(*lasuitev1alpha1.MessagesList).Items
	out := make([]client.Object, 0, len(items))
	for i := range items {
		out = append(out, &items[i])
	}
	return out
}

func (messagesApp) generatedSecret(name string) (string, []string, string) {
	return messages.GeneratedSecretName(name),
		[]string{messages.KeyDjangoSecretKey, messages.KeyMDAAPISecret, messages.KeySaltKey, messages.KeyConnectionsHashKey},
		messages.KeyConnectionsHashKey
}

// values reads what the Messages values need from the cluster: the platform and the
// non-secret values of the connection Secrets, which the chart takes as values.
func (k messagesApp) values(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte) (appValues, *step) {
	spec := a.GetAppSpec()
	conn := spec.Connections
	p := messages.Params{Name: a.GetName(), Hostname: spec.Hostname, Connections: conn}
	if missing := messages.MissingConnections(conn); len(missing) > 0 {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			"spec.connections needs " + strings.Join(missing, ", "), 0}
	}
	openshift, s := r.openShift(ctx, a)
	if s != nil {
		return appValues{}, s
	}
	p.OpenShift = openshift

	// The TLS keys of the database are optional: without them, libpq defaults apply.
	var ca string
	if s := r.readKeys(ctx, a, conn.Database, map[string]*string{
		c.KeyHost: &p.Database.Host, c.KeyPort: &p.Database.Port, c.KeyDBName: &p.Database.DBName,
		c.KeySSLMode: &p.Database.SSLMode, c.KeyCACert: &ca}, c.KeySSLMode, c.KeyCACert); s != nil {
		return appValues{}, s
	}
	p.Database.CA = ca != ""
	if s := r.readKeys(ctx, a, conn.ObjectStorage, map[string]*string{
		c.KeyEndpoint: &p.ObjectStorage.Endpoint, c.KeyBucket: &p.ObjectStorage.Bucket,
		c.KeyRegion: &p.ObjectStorage.Region, c.KeySignature: &p.ObjectStorage.SignatureVersion},
		c.KeyRegion, c.KeySignature); s != nil {
		return appValues{}, s
	}
	if s := r.readKeys(ctx, a, conn.OIDC, map[string]*string{
		c.KeyIssuer: &p.OIDC.Issuer, c.KeyIntIssuer: &p.OIDC.InternalIssuer}, c.KeyIntIssuer); s != nil {
		return appValues{}, s
	}
	if conn.Search != nil {
		if s := r.readKeys(ctx, a, conn.Search, map[string]*string{c.KeyIndexPrefix: &p.IndexPrefix}); s != nil {
			return appValues{}, s
		}
	}
	_, _, hashKey := k.generatedSecret(a.GetName())
	hash, err := r.connectionsHash(ctx, a, generated[hashKey])
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash

	operator, err := messages.Values(p)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	return appValues{operator: operator, defaults: messages.Defaults()}, nil
}
