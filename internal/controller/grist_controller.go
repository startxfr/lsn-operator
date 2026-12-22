/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/grist"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// gristDisabled is what a Grist and a Suite that enables it are told while the operator runs without --enable-grist.
// suiteUnreadable is the message of a pass that cannot read the Suites of the namespace.
const suiteUnreadable = "the Suite of the app cannot be read"

const gristDisabled = "this operator version does not run Grist yet (the flag --enable-grist is off): nothing is applied"

// gate refuses a Grist before the release is read when the operator runs without --enable-grist.
func (k gristApp) gate(ctx context.Context, r *appReconciler, a appObject) *step {
	if !k.enabled {
		return &step{stateDegraded, lasuitev1alpha1.ReasonUnsupportedKind, gristDisabled, 0}
	}
	if s := k.noPlatformDefaultService(ctx, r, a); s != nil {
		return s
	}
	if s := k.noLeftoverOIDC(ctx, r, a); s != nil {
		return s
	}
	if s := k.ownSecretsOnly(ctx, r, a.(*lasuitev1alpha1.Grist)); s != nil {
		return s
	}
	return k.noStaleClaims(ctx, r, a)
}

// noLeftoverOIDC makes the Grist of a Suite wait, with nothing applied, while its oidc Secret is one that the operator made and the Suite no longer manages the identity (connection-only
// or external, a platform that stops managing the realms, a Suite made again after Retain): the Secret still holds the issuer and the client of the old realm, and an app that is kept in step
// would render them again while IdentityReady says that the team's own provider is in use (lsn-security's R11 on 8d9967c, the pairing of connectionOnly with the app, as L2's clientsRefused).
// The team replaces the Secret with its own; the Suite says so in IdentityReady. A running Grist keeps the values that it has until then.
func (k gristApp) noLeftoverOIDC(ctx context.Context, r *appReconciler, a appObject) *step {
	ref := a.GetAppSpec().Connections.OIDC
	if ref == nil {
		return nil
	}
	sec := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: a.GetNamespace(), Name: ref.Name}, sec); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, "the oidc Secret of Grist cannot be read", retryDelay}
	}
	return k.waitOnLeftover(ctx, r, a, sec)
}

// waitOnLeftover is the decision of noLeftoverOIDC on one Secret. The values run it again on the Secret that they read (the object that they render, not the one of the gate), under the same
// decision about the Suite. The Suite does not use the identity of the operator when its platform does not manage the realms, or when it gives its own provider or clients; a Suite that gives
// clients to a platform that manages the realms is held by clientsRefused, which says the right thing, so it is left to that.
func (gristApp) waitOnLeftover(ctx context.Context, r *appReconciler, a appObject, sec *corev1.Secret) *step {
	suite, err := r.owningSuite(ctx, a)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
	}
	if suite == nil {
		return nil
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: suite.Spec.PlatformRef.Name}, sp); err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, platformUnreadable, retryDelay}
	}
	if identity.UsesManagedIdentity(suite, sp) || identity.ClientsRefused(suite, sp) || !leftoverOIDC(sec) {
		return nil
	}
	msg := leftoverWaitMessage(sec.Name, suite.Name)
	r.event(a, corev1.EventTypeWarning, "OIDCSecretWaiting", "%s", msg)
	return &step{stateWaiting, lasuitev1alpha1.ReasonComponentNotReady, msg, trustWait}
}

// leftoverWaitMessage is what an app says while it waits on an oidc Secret that the operator made for a realm that its Suite no
// longer manages (waitOnLeftover, oidcCATrusted).
func leftoverWaitMessage(secret, suite string) string {
	return fmt.Sprintf("the Secret %s was made by the operator for a realm that the Suite %s no longer manages, or is being deleted: waiting until the team replaces it with its own (clientId, clientSecret and issuer; "+
		"no label lasuite.startx.fr/suite, no label app.kubernetes.io/managed-by=lsn-operator, and no owner that is a Suite or an object of the operator)", secret, suite)
}

// noPlatformDefaultService refuses a Grist that a Suite made while that Suite would give it the PostgreSQL or the object storage that the platform gives to every Suite (D2, the user, 2026-12-22): nothing is applied
// and the condition says why, whatever the Suite did before (the Suite itself makes nothing for such a Grist: gristPlatformDefaultRefusal). A Grist that no Suite owns names its own connections and is not concerned.
// The platform is not watched: the refusal is read again after retryDelay, so that a Suite or a platform that is fixed lets Grist go on.
func (gristApp) noPlatformDefaultService(ctx context.Context, r *appReconciler, a appObject) *step {
	suite, err := r.owningSuite(ctx, a)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
	}
	if suite == nil {
		return nil
	}
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKey{Name: suite.Spec.PlatformRef.Name}, sp); err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, platformUnreadable, retryDelay}
	}
	if msg := gristPlatformDefaultRefusal(sp, suite.Spec.Components); msg != "" {
		return &step{stateDegraded, lasuitev1alpha1.ReasonPlatformDefaultServiceRefused, msg, retryDelay}
	}
	return nil
}

// maxDocWorkers is the largest number of doc workers that a Grist may ask for (the CRD maximum of spec.docWorkers.replicas): the
// ordinals 0 to 19 of the claims that its StatefulSet may mount.
const maxDocWorkers = grist.MaxDocWorkers

// staleGristClaims gives the claims that the StatefulSet of the doc workers of a Grist of this name would mount, persist-<name>-doc-<i>
// for every ordinal that a Grist may reach, read by name with no cache, that were made before the given time (the creation of the
// Grist; the zero time for a Grist that does not exist yet: every claim). A claim older than its Grist is the one of an earlier Grist,
// possibly of a team, with the local copies that it wrote (decision of the user, 2026-12-20, on residual 19 of ADR-0031).
func staleGristClaims(ctx context.Context, reader client.Reader, namespace, name string, made time.Time) ([]string, error) {
	var out []string
	for i := range maxDocWorkers {
		claim := &corev1.PersistentVolumeClaim{}
		key := client.ObjectKey{Namespace: namespace, Name: fmt.Sprintf("persist-%s-doc-%d", name, i)}
		err := reader.Get(ctx, key, claim)
		switch {
		case err == nil && (made.IsZero() || claim.CreationTimestamp.Time.Before(made)):
			out = append(out, key.Name)
		case err != nil && !apierrors.IsNotFound(err):
			return nil, err
		}
	}
	return out, nil
}

// claimsNamed is the text of stale claims for a condition: three names at most, and how many in all.
func claimsNamed(claims []string) string {
	if len(claims) <= 3 {
		return strings.Join(claims, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(claims[:3], ", "), len(claims)-3)
}

// noStaleClaims refuses a Grist, the Suite's or a team's, while a claim that its doc workers would mount is older than the Grist resource:
// the claims that its own StatefulSet makes come after it. The operator deletes nothing; the exit is to delete the claims.
func (gristApp) noStaleClaims(ctx context.Context, r *appReconciler, a appObject) *step {
	reader := client.Reader(r.Client)
	if r.apiReader != nil {
		reader = r.apiReader
	}
	claims, err := staleGristClaims(ctx, reader, a.GetNamespace(), a.GetName(), a.GetCreationTimestamp().Time)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonApplyFailed, "the claims of the doc workers cannot be read", retryDelay}
	}
	if len(claims) == 0 {
		return nil
	}
	// Requeued: the claims are not watched, and their deletion must end the refusal (review B-F1).
	return &step{stateDegraded, lasuitev1alpha1.ReasonAppConflict, "the claims " + claimsNamed(claims) + " are older than this " +
		"Grist and its doc workers would mount them (an earlier Grist of this name left them, or they were restored before it): " +
		"nothing is applied until they are deleted; delete them once no pod of this Grist runs, as they may hold edits that a " +
		"worker has not pushed to the object storage yet", retryDelay}
}

// ownSecretsOnly refuses, for a Grist without a Suite, a connection Secret that the operator made for a Suite (review S4 of lsn-security): the labels of the Secrets that the operator writes are
// what a Suite carries, so an app of a team that names one would read the database, the bucket or the client of a Suite. A new kind must not add that flaw: such a Secret is refused here, and the
// same change for the other kinds is noted in WP-0013. A Grist of a Suite is not asked: its Suite wrote the Secrets.
func (gristApp) ownSecretsOnly(ctx context.Context, r *appReconciler, g *lasuitev1alpha1.Grist) *step {
	suite, err := r.suiteOf(ctx, g)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
	}
	if suite != nil {
		return nil
	}
	awaited, err := r.awaitedBySuite(ctx, g)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
	}
	if awaited != "" {
		// Between the create of the Suite and its record, the Secrets of the Suite are not refused: the pass waits (review A-2 of
		// lsn-security), as the release step does. A Grist that the Suite will never record waits too, and the Suite says AppConflict.
		return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, fmt.Sprintf("the Suite %s has not recorded this Grist "+
			"as the app that it manages (status.createdApps): nothing is applied until it does", awaited), waitDelay}
	}
	conn := g.Spec.Connections
	// Every reference of the connections, the ones that Grist does not read included: they are hashed into the pods too.
	for _, ref := range []*corev1.LocalObjectReference{conn.Database, conn.CollaborationDatabase, conn.Cache, conn.DurableCache, conn.ObjectStorage, conn.Search, conn.OIDC, conn.Apps} {
		if ref == nil {
			continue
		}
		secret := &corev1.Secret{}
		switch err := r.Get(ctx, client.ObjectKey{Namespace: g.Namespace, Name: ref.Name}, secret); {
		case apierrors.IsNotFound(err):
			// readKeys says that it is missing, where the keys are read
		case err != nil:
			return &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, "a connection Secret cannot be read", retryDelay}
		case madeByTheOperator(secret):
			return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused,
				"a connection Secret was made by the operator for a Suite: an app without a Suite takes the Secrets that its team wrote", 0}
		}
	}
	return nil
}

// suiteOf is the Suite of the namespace that made this app, nil when none did: the Suite enables it (the same name and kind), controls it by name and UID, AND recorded its UID as the app
// that it manages (status.createdApps, which only the operator writes: P4, record-on-equal). The owner reference alone decides nothing: its user writes it (review N2 of lsn-security), and a user
// who created the app first and wrote the reference of a Suite is not recorded by it (review Q1, which an Apply-only field manager answered before P4: the Suites now create their apps with
// Create and record them).
func (r *appReconciler) suiteOf(ctx context.Context, a appObject) (*lasuitev1alpha1.Suite, error) {
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites, client.InNamespace(a.GetNamespace())); err != nil {
		return nil, err
	}
	owner := metav1.GetControllerOf(a)
	if owner == nil || owner.Kind != kindSuite || owner.APIVersion != lasuitev1alpha1.GroupVersion.String() {
		return nil, nil
	}
	for i := range suites.Items {
		s := &suites.Items[i]
		if s.DeletionTimestamp.IsZero() && s.Name == owner.Name && s.UID == owner.UID && r.enables(s, a) && recordedBy(s, a) {
			return s, nil
		}
	}
	return nil, nil
}

// awaitedBySuite names the Suite of the namespace that the controller reference of the app names, by name and UID, that enables it and
// has not recorded it; "" when there is none.
func (r *appReconciler) awaitedBySuite(ctx context.Context, a appObject) (string, error) {
	owner := metav1.GetControllerOf(a)
	if owner == nil || owner.Kind != kindSuite || owner.APIVersion != lasuitev1alpha1.GroupVersion.String() {
		return "", nil
	}
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites, client.InNamespace(a.GetNamespace())); err != nil {
		return "", err
	}
	for i := range suites.Items {
		s := &suites.Items[i]
		if s.DeletionTimestamp.IsZero() && s.Name == owner.Name && s.UID == owner.UID && r.enables(s, a) && !recordedBy(s, a) {
			return s.Name, nil
		}
	}
	return "", nil
}

// podLabels are the labels that the pods of a Grist carry (the chart selector, without the component): the pods are read as the cluster holds them.
func (gristApp) podLabels(a appObject) map[string]string {
	return map[string]string{"app.kubernetes.io/name": "grist", "app.kubernetes.io/instance": a.GetName()}
}

// gristKind is the kind in the app label of the objects of a Grist resource.
const gristKind = "Grist"

// GristReconciler deploys Grist from the chart of its suite release (ADR-0006, ADR-0031).
type GristReconciler struct {
	client.Client
	// Enabled is the flag --enable-grist: off, a Grist resource is refused and nothing is applied.
	Enabled bool
	// APIReader reads the generated Secret without cache, so that no key is generated twice; the client when nil.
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
	// former keeps in memory the live check of the last Equal render of each Grist (see formerChecks).
	former formerChecks
}

// The objects that Grist renders (Deployment, StatefulSet, Services, Routes or Ingresses, the ServiceAccount) are those of Docs: their RBAC is on DocsReconciler.
// The pods of the app are read as the cluster holds them (the effect check): one namespaced list through the API reader, with no cache and no watch, so the role gets list on pods and nothing else (review S-G).
// +kubebuilder:rbac:groups="",resources=pods,verbs=list
// The claims that a new Grist would mount are looked up by name, with no cache (staleGristClaims): get on claims, nothing else.
// +kubebuilder:rbac:groups="",resources=persistentvolumeclaims,verbs=get
// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=list
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=grists,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=grists/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=grists/finalizers,verbs=update

// Reconcile renders and applies the Grist chart of the suite release.
func (r *GristReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(r.app().reconcile(ctx, req))
}

// SetupWithManager sets up the controller with the Manager.
func (r *GristReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return r.app().setup(mgr, "grist")
}

// app is the generic app reconciler of Grist.
func (r *GristReconciler) app() *appReconciler {
	return &appReconciler{Client: r.Client, apiReader: r.APIReader, scheme: r.Scheme, discovery: r.Discovery,
		detector: r.Detector, fetch: r.Fetch, charts: r.Charts, recorder: r.Recorder, access: r.Access, allowedRepositories: r.AllowedReleaseRepositories, releases: &r.releases,
		formerChecks: &r.former, app: gristApp{enabled: r.Enabled}}
}

// gristApp is the appKind of Grist.
type gristApp struct{ enabled bool }

func (gristApp) kind() string               { return gristKind }
func (gristApp) releaseApp() string         { return release.AppGrist }
func (gristApp) newObject() appObject       { return &lasuitev1alpha1.Grist{} }
func (gristApp) newList() client.ObjectList { return &lasuitev1alpha1.GristList{} }

func (gristApp) listItems(list client.ObjectList) []client.Object {
	items := list.(*lasuitev1alpha1.GristList).Items
	out := make([]client.Object, 0, len(items))
	for i := range items {
		out = append(out, &items[i])
	}
	return out
}

func (gristApp) generatedSecret(name string) (string, []string, string) {
	return grist.GeneratedSecretName(name),
		[]string{grist.KeySession, grist.KeyBootKey, grist.KeyConnectionsHashKey}, grist.KeyConnectionsHashKey
}

// values is not used: the image of the community edition comes from the entry of the suite release, which valuesWithRelease reads.
func (k gristApp) values(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte) (appValues, *step) {
	return k.valuesWithRelease(ctx, r, a, generated, release.App{})
}

// valuesWithRelease reads what the Grist values need from the cluster and from the release: the platform, the non-secret values of the
// connection Secrets, and the image.
func (k gristApp) valuesWithRelease(ctx context.Context, r *appReconciler, a appObject, generated map[string][]byte,
	app release.App) (appValues, *step) {
	g := a.(*lasuitev1alpha1.Grist)
	spec := g.GetAppSpec()
	conn := spec.Connections
	if missing := grist.MissingConnections(conn); len(missing) > 0 {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			"spec.connections needs " + strings.Join(missing, ", "), 0}
	}
	// Only the community edition is run for now: edition full is refused, with the reason and nothing else (the image, the registry and
	// the key are not named: other tenants read this condition).
	// Anything that is not the community edition is refused, not only the one value that exists today (review nit).
	if g.Spec.Edition != lasuitev1alpha1.GristEditionCommunity {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused,
			"the full edition is refused by this operator version", 0}
	}
	// No placement for Grist in this version (decision of 2026-12-20): the chart has none and the live check does not compare one, so a placement that is asked is refused, not
	// dropped. A Suite does not give its own placement to its Grist; one asked on the Grist entry of a Suite reaches the Grist and is refused here.
	if gristPlacementAsked(spec.AppSettings) {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused,
			"a placement (spec.placement or spec.components) is set: Grist has no placement in this operator version", 0}
	}
	// The suite release must limit the values that a user may set for Grist: the parser requires it, and this is the same rule again where the values are made (defence in depth).
	if !app.Restricts() {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable,
			"the suite release does not list the values that a user may set for grist", 0}
	}
	if len(app.Components) > 0 {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable,
			"the suite release gives grist components that receive a placement, which this operator version does not support", 0}
	}
	if g.Spec.UntrustedHostname == "" {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec,
			"spec.untrustedHostname is required: the content of widgets is served from another site than the app, never from a subdomain of it", 0}
	}
	if g.Spec.WorkersDomain == "" {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, "spec.workersDomain is required", 0}
	}
	if stop := gristHostsRefusal(g); stop != nil {
		return appValues{}, stop
	}
	if len(app.Images) != 1 {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonReleaseUnavailable,
			"the suite release must list one image for grist", 0}
	}
	openshift, s := r.openShift(ctx, a)
	if s != nil {
		return appValues{}, s
	}
	adminEmail, st := effectiveAdminEmail(ctx, r, g)
	if st != nil {
		return appValues{}, st
	}
	p := grist.Params{
		Name: a.GetName(), Namespace: a.GetNamespace(), Image: app.Images[0], OpenShift: openshift,
		Hostname: spec.Hostname, UntrustedHostname: g.Spec.UntrustedHostname, WorkersDomain: g.Spec.WorkersDomain,
		SingleOrg: a.GetNamespace(), AdminEmail: adminEmail, Connections: conn,
	}
	if g.Spec.DocWorkers != nil {
		p.DocWorkers = g.Spec.DocWorkers.Replicas
	}
	var s3 string
	if s := r.readKeys(ctx, a, conn.ObjectStorage, map[string]*string{c.KeyEndpoint: &s3}); s != nil {
		return appValues{}, s
	}
	p.Storage = grist.Storage{Endpoint: s3}
	// The CA bundle for Keycloak is there when the platform reaches it over HTTPS (ADR-0030).
	var oidcCA string
	oidcSecret, s := r.readKeysOf(ctx, a, conn.OIDC, map[string]*string{c.KeyIssuer: &p.OIDC.Issuer, c.KeyCACert: &oidcCA}, c.KeyCACert)
	if s != nil {
		return appValues{}, s
	}
	// The same path as the other apps (0.11.1): the ca.crt is used only when it is, byte for byte, the bundle that the platform gives now, in a Secret that the operator wrote for this app of its Suite; the
	// app waits, and applies nothing, while the Secret holds other issuers than the platform's or the bundle is not there yet.
	// The gate read the Secret before: oidcCATrusted checks the object that is rendered again, under the same decision about the Suite.
	trusted, s := r.oidcCATrusted(ctx, a, oidcSecret)
	if s != nil {
		return appValues{}, s
	}
	p.OIDC.CA = oidcCA != "" && trusted
	// The TLS of the connection to PostgreSQL is decided here, never read freely from the Secret (grist.DatabaseTLS): verify-full with the CA of the Secret for the PostgreSQL of the Suite, whatever the
	// Secret says, and for another database only verify-full with a CA or an explicit disable; anything else is refused, never a silent cleartext.
	var dbMode, dbCA string
	dbSecret, s := r.readKeysOf(ctx, a, conn.Database, map[string]*string{c.KeySSLMode: &dbMode, c.KeyCACert: &dbCA, c.KeyHost: &p.DatabaseHost, c.KeyPort: &p.DatabasePort},
		c.KeySSLMode, c.KeyCACert)
	if s != nil {
		return appValues{}, s
	}
	dbTLS, s := r.gristDatabaseTLS(ctx, g, dbSecret, dbMode, dbCA)
	if s != nil {
		return appValues{}, s
	}
	p.DatabaseSSLMode, p.DatabaseCA = dbTLS, dbTLS == grist.SSLVerifyFull
	_, _, hashKey := k.generatedSecret(a.GetName())
	hash, err := r.connectionsHash(ctx, a, generated[hashKey])
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash

	operator, err := grist.Values(p)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	setGristAdmin(g, adminEmail)
	setGristDatabaseTLS(g, dbTLS)
	effect := grist.Effect(p)
	return appValues{operator: operator, defaults: grist.Defaults(),
		check: func(objs []*unstructured.Unstructured) []string { return grist.EffectViolations(objs, effect) },
		withRender: func(workloads []*unstructured.Unstructured) func([]*unstructured.Unstructured, podFacts) liveFindings {
			rendered := effect
			rendered.Rendered = workloads
			return func(objs []*unstructured.Unstructured, f podFacts) liveFindings {
				return gristLiveFindings(objs, rendered, f)
			}
		}}, nil
}

// gristLiveFindings runs the live check of Grist and gives its findings to the reconciler.
func gristLiveFindings(objs []*unstructured.Unstructured, effect grist.EffectParams, f podFacts) liveFindings {
	found := grist.LiveFindings(objs, effect, grist.LiveFacts{Live: true, Workloads: f.workloads})
	out := liveFindings{objects: make(map[string]objectFindings, len(found.Objects)), other: found.Other}
	for key, o := range found.Objects {
		out.objects[key] = objectFindings{workload: o.Workload, violations: o.Violations}
	}
	return out
}

// gristPlacementAsked tells whether the app or one of its components asks for a node selector, tolerations or a priority class.
func gristPlacementAsked(s lasuitev1alpha1.AppSettings) bool {
	set := func(p *lasuitev1alpha1.AppPlacement) bool {
		return p != nil && (len(p.NodeSelector) > 0 || len(p.Tolerations) > 0 || p.PriorityClassName != "")
	}
	if set(s.Placement) {
		return true
	}
	for _, comp := range s.Components {
		if set(comp.Placement) {
			return true
		}
	}
	return false
}

// effectiveAdminEmail is the address of the first administrator that the pods get. On a Grist that a Suite manages, the Suite owns adminEmail: the leaf of the Grist is not read, whoever wrote it (a delegated
// administrator of the app cannot make themselves the administrator of the install, review Q1); when the Suite sets none, the pods get the reserved address. A Grist with no Suite keeps its own, written by
// the administrator of its namespace.
func effectiveAdminEmail(ctx context.Context, r *appReconciler, g *lasuitev1alpha1.Grist) (string, *step) {
	suite, err := r.suiteOf(ctx, g)
	if err != nil {
		return "", &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
	}
	if suite != nil && suite.Spec.Apps.Grist != nil {
		return suite.Spec.Apps.Grist.AdminEmail, nil
	}
	return g.Spec.AdminEmail, nil
}

// setGristAdmin writes the condition GristAdmin: whether an administrator is configured, never who.
func setGristAdmin(g *lasuitev1alpha1.Grist, adminEmail string) {
	cond := metav1.Condition{Type: lasuitev1alpha1.ConditionGristAdmin, Status: metav1.ConditionTrue, ObservedGeneration: g.Generation,
		Reason: lasuitev1alpha1.ReasonAdminConfigured, Message: "an administrator address is configured"}
	if adminEmail == "" {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, lasuitev1alpha1.ReasonNoAdmin,
			"no administrator is configured: nobody can administer the instance"
	}
	meta.SetStatusCondition(&g.Status.Conditions, cond)
}

// gristDatabaseTLS decides the TLS of the connection to PostgreSQL from the origin of the Secret, its ca.crt and its sslmode (grist.DatabaseTLS), and returns the step that stops the pass when it does not
// decide: waiting for a CA that is not there, for a CA that is not made of certificates, or for the Suite to write its Secret again; refusing a value that Grist cannot honour; never a silent cleartext.
func (r *appReconciler) gristDatabaseTLS(ctx context.Context, g *lasuitev1alpha1.Grist, dbSecret *corev1.Secret, dbMode, dbCA string) (string, *step) {
	origin, err := r.databaseOrigin(ctx, g, dbSecret)
	if err != nil {
		return "", &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
	}
	// A ca.crt that is not a bundle of certificates is not a CA: the app waits, so that the condition never says Verified while the pods cannot start (the same parse as the identity CA).
	if dbCA != "" {
		if _, err := infra.CertificatesOnly([]byte(dbCA)); err != nil {
			return "", &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, errDatabaseCANotCertificates, waitDelay}
		}
	}
	// The Secret of the Suite: the PostgreSQL of the Suite is a cluster of CloudNativePG (always verify-full with its CA, whatever the Secret says), or an external server, whose sslMode is the choice of the
	// administrator who wrote the effective PostgreSQL component (the Suite's own, else the SuitePlatform's), read here and never taken from the Secret (WP-0014 T5 and T13). Whichever it is, the host (and for an
	// external server the port) of the Secret must be the one that the effective component names: the Suite keeps the old Secret when its pass fails or stops before the infrastructure, so a Secret that is
	// not the component's is a Secret of another server, and the mode of one server is never applied to the host of another.
	if origin == grist.DatabaseOfTheSuite {
		suite, err := r.suiteOf(ctx, g)
		if err != nil || suite == nil {
			return "", &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, suiteUnreadable, retryDelay}
		}
		sp := &lasuitev1alpha1.SuitePlatform{}
		if err := r.Get(ctx, client.ObjectKey{Name: suite.Spec.PlatformRef.Name}, sp); err != nil {
			// NotFound, Forbidden or any other error: the mode cannot be known, so nothing is decided and nothing is rendered (the read is retried; it never falls back to the Secret).
			return "", &step{stateDegraded, lasuitev1alpha1.ReasonSuiteUnreadable, platformUnreadable, retryDelay}
		}
		component := infra.Effective(sp.Spec.Components, suite.Spec.Components)[lasuitev1alpha1.ComponentPostgreSQL]
		switch {
		case !component.Managed:
			if !databaseSecretIsOfTheServer(dbSecret, component.External) {
				return "", &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, errDatabaseSecretNotOfTheServer, waitDelay}
			}
			origin, dbMode = grist.DatabaseOfTheSuiteExternal, infra.SSLMode(component.External)
		case string(dbSecret.Data[c.KeyHost]) != infra.ClusterHost(suite.Namespace, suite.Name):
			return "", &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, errDatabaseSecretNotOfTheCluster, waitDelay}
		}
	}
	dbTLS, err := grist.DatabaseTLS(dbMode, dbCA != "", origin)
	switch {
	case errors.Is(err, grist.ErrDatabaseCAPending), errors.Is(err, grist.ErrExternalCAPending), errors.Is(err, grist.ErrDatabaseSecretNotTheSuites):
		return "", &step{stateProgressing, lasuitev1alpha1.ReasonReconciling, err.Error(), waitDelay}
	case err != nil:
		// A refusal that comes from the PostgreSQL component of the Suite or of the platform is read again later: the component is not watched, and an administrator who fixes it must not have to touch the Grist.
		refusal := time.Duration(0)
		if origin == grist.DatabaseOfTheSuiteExternal {
			refusal = retryDelay
		}
		return "", &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), refusal}
	}
	return dbTLS, nil
}

// platformUnreadable is the message of a SuitePlatform that cannot be read (absent, forbidden, or an error): the PostgreSQL component that decides the TLS is not known.
const platformUnreadable = "the SuitePlatform of the Suite cannot be read, so the PostgreSQL component that decides the TLS of the database connection is not known: nothing is rendered until it is, and the read is retried"

// errDatabaseSecretNotOfTheServer is the wait message when the database connection Secret of the Suite does not hold the host and the port of the external PostgreSQL that the effective component names (no value is echoed).
const errDatabaseSecretNotOfTheServer = "the database connection Secret of the Suite does not point to the external PostgreSQL server of the effective PostgreSQL component yet (host and port): Grist waits for the Suite to write it, " +
	"and never applies the mode of one server to the host of another; see the InfrastructureReady condition of the Suite"

// errDatabaseSecretNotOfTheCluster is the wait message when the PostgreSQL of the Suite is a managed cluster and the database connection Secret does not hold the host of that cluster (no value is echoed).
const errDatabaseSecretNotOfTheCluster = "the database connection Secret of the Suite does not point to the PostgreSQL cluster that the operator manages for the Suite yet: Grist waits for the Suite to write it, " +
	"and never applies the mode of one server to the host of another; see the InfrastructureReady condition of the Suite"

// databaseSecretIsOfTheServer tells whether the Secret holds the host and the port of the external PostgreSQL component, as the Suite writes them (infra.ParseEndpoint of the endpoint). A component that has no
// external server, or an endpoint that cannot be parsed, is not matched: the answer is no, and the app waits.
func databaseSecretIsOfTheServer(secret *corev1.Secret, external *lasuitev1alpha1.ExternalComponent) bool {
	if secret == nil || external == nil {
		return false
	}
	endpoint, err := infra.ParseEndpoint(external.Endpoint, infra.PostgreSQLPort)
	if err != nil {
		return false
	}
	return string(secret.Data[c.KeyHost]) == endpoint.Host && string(secret.Data[c.KeyPort]) == strconv.Itoa(endpoint.Port)
}

// errDatabaseCANotCertificates is the wait message when the ca.crt of the database Secret is not made of certificates (the content is never echoed).
const errDatabaseCANotCertificates = "the ca.crt of the database Secret is not a bundle of valid certificates: Grist waits for a CA, and never connects without checking the certificate"

// databaseOrigin says whose database this is. The Suite is the one that made the app (suiteOf: owner and record). A Grist that a Suite made has only two cases: the Secret is controlled by that Suite by
// UID, kind and apiVersion, under the name that the Suite records for the database of Grist (DatabaseOfTheSuite), or it is not and the app waits (DatabaseSecretNotTheSuites): the rules of an external
// database, which honour an sslmode, are for a Grist that no Suite made, never a fallback for one that a Suite did. A label decides nothing: whoever can write a Secret can write a label.
func (r *appReconciler) databaseOrigin(ctx context.Context, g *lasuitev1alpha1.Grist, secret *corev1.Secret) (grist.DatabaseOrigin, error) {
	suite, err := r.suiteOf(ctx, g)
	if err != nil {
		return grist.DatabaseExternal, err
	}
	if suite == nil {
		return grist.DatabaseExternal, nil
	}
	owner := metav1.GetControllerOf(secret)
	if owner != nil && owner.UID == suite.UID && owner.Kind == kindSuite && owner.APIVersion == lasuitev1alpha1.GroupVersion.String() &&
		secret.Name == infra.SecretName(suite.Name, release.AppGrist, infra.ConnectionDatabase) {
		return grist.DatabaseOfTheSuite, nil
	}
	return grist.DatabaseSecretNotTheSuites, nil
}

// setGristDatabaseTLS says whether the connection to PostgreSQL checks the certificate: true with verify-full, false, with the reason Cleartext, for an explicit disable.
func setGristDatabaseTLS(g *lasuitev1alpha1.Grist, mode string) {
	cond := metav1.Condition{Type: lasuitev1alpha1.ConditionGristDatabaseTLS, Status: metav1.ConditionTrue, ObservedGeneration: g.Generation,
		Reason: lasuitev1alpha1.ReasonDatabaseVerified, Message: "the connection to PostgreSQL checks the certificate and the host name against the CA of the database connection Secret"}
	if mode != grist.SSLVerifyFull {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseCleartext,
			"the connection to PostgreSQL is in cleartext: sslmode disable was chosen, in the database Secret of this Grist or in the effective PostgreSQL component (of the Suite, or else of the platform)"
	}
	meta.SetStatusCondition(&g.Status.Conditions, cond)
}

// gristHostsRefusal refuses an untrusted hostname or a workers domain that is no lowercase DNS name, as publicURL does for spec.hostname
// (v0.11.3): they reach the Routes, APP_UNTRUSTED_URL and the hosts of the doc workers as written. The Suite checks the same names
// (suiteHostnames); a Grist that no Suite owns is checked here.
func gristHostsRefusal(g *lasuitev1alpha1.Grist) *step {
	if refusal := access.HostnameRefusal(g.Spec.UntrustedHostname, g.Spec.WorkersDomain); refusal != nil {
		return &step{stateDegraded, refusal.Reason, refusal.Message, 0}
	}
	return nil
}
