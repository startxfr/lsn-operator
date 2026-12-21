/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/apps/messages"
	"github.com/startxfr/lsn-operator/internal/chart"
	"github.com/startxfr/lsn-operator/internal/platform"
	"github.com/startxfr/lsn-operator/internal/release"
)

// messagesKind is the kind in the app label of the objects of a Messages resource.
const messagesKind = "Messages"

// MessagesReconciler deploys Messages from the chart of its suite release (ADR-0006,
// ADR-0013). Inbound mail is on when spec.inbound is set.
type MessagesReconciler struct {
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
		detector: r.Detector, fetch: r.Fetch, charts: r.Charts, recorder: r.Recorder, access: r.Access, allowedRepositories: r.AllowedReleaseRepositories, releases: &r.releases,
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
	if s := suiteMailOnly(a); s != nil {
		return appValues{}, s
	}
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
	if conn.Search != nil {
		if s := r.readKeys(ctx, a, conn.Search, map[string]*string{c.KeyIndexPrefix: &p.IndexPrefix}); s != nil {
			return appValues{}, s
		}
	}
	m := a.(*lasuitev1alpha1.Messages)
	p.TechnicalDomain = m.Spec.TechnicalDomain
	var relaySecret []string
	if rl := m.Spec.Relay; rl != nil {
		p.Relay = &messages.Relay{Host: rl.Host, Port: rl.Port}
		if rl.SecretRef != nil {
			// Only checks that the keys are there: the chart reads them as secretKeyRef.
			var user, password string
			if s := r.readKeys(ctx, a, rl.SecretRef, map[string]*string{
				messages.KeyRelayUsername: &user, messages.KeyRelayPassword: &password}); s != nil {
				s.requeue = retryDelay
				return appValues{}, s
			}
			p.Relay.Secret = rl.SecretRef.Name
			relaySecret = append(relaySecret, rl.SecretRef.Name)
		}
	}
	notApplied, s := k.inbound(ctx, r, m, &p)
	if s != nil {
		return appValues{}, s
	}

	_, _, hashKey := k.generatedSecret(a.GetName())
	hash, err := r.connectionsHash(ctx, a, generated[hashKey], relaySecret...)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing, err.Error(), retryDelay}
	}
	p.ConnectionsHash = hash

	operator, err := messages.Values(p)
	if err != nil {
		return appValues{}, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	return appValues{operator: operator, defaults: messages.Defaults(p.Relay), notApplied: notApplied}, nil
}

// inbound reads the inbound mail settings: the LoadBalancer annotations, and the hash of
// the certificate of pymta when the values give it a Secret. It lists the settings that
// the chart cannot take.
func (messagesApp) inbound(ctx context.Context, r *appReconciler, m *lasuitev1alpha1.Messages,
	p *messages.Params) ([]string, *step) {
	in := m.Spec.Inbound
	if in == nil {
		return nil, nil
	}
	p.Inbound = true
	var notApplied []string
	if in.LoadBalancerIP != "" {
		notApplied = append(notApplied, "spec.inbound.loadBalancerIP (the chart has no value for it)")
	}
	if lb := in.LoadBalancer; lb != nil {
		p.LoadBalancerAnnotations = lb.Annotations
		if lb.Class != "" {
			notApplied = append(notApplied, "spec.inbound.loadBalancer.class (the chart has no value for it)")
		}
	}
	name, err := pymtaTLSSecret(m)
	if err != nil {
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	if name == "" {
		return notApplied, nil
	}
	secret := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: m.Namespace, Name: name}, secret); err != nil {
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			fmt.Sprintf("Secret %s of pymta.tls.existingSecret: %v", name, apierrors.ReasonForError(err)), retryDelay}
	}
	// pymta mounts the whole Secret: it must be a certificate and nothing else, which the operator did not make for something
	// else (a connection of the Suite, a key of the operator). The values of the Suite name it (user decision D3 of 2026-12-19,
	// the one exception to the list of Messages).
	if refused := pymtaCertificateRefused(secret); refused != "" {
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused,
			fmt.Sprintf("Secret %s of pymta.tls.existingSecret %s; nothing is applied", name, refused), 0}
	}
	crt, ok := secret.Data[corev1.TLSCertKey]
	if !ok || len(crt) == 0 {
		return nil, &step{stateDegraded, lasuitev1alpha1.ReasonConnectionMissing,
			fmt.Sprintf("Secret %s of pymta.tls.existingSecret has no %s", name, corev1.TLSCertKey), retryDelay}
	}
	sum := sha256.Sum256(crt)
	p.PymtaTLSHash = hex.EncodeToString(sum[:])
	return notApplied, nil
}

// pymtaCertificateRefused says why pymta may not mount a Secret as its certificate, or returns "": it must be of type
// kubernetes.io/tls, hold tls.crt and tls.key and no other key, and not be made by the operator or one of its operands.
func pymtaCertificateRefused(secret *corev1.Secret) string {
	switch {
	case secret.Type != corev1.SecretTypeTLS:
		return "is not of type " + string(corev1.SecretTypeTLS)
	case madeByTheOperator(secret):
		return "was made by the operator for something else"
	}
	for k := range secret.Data {
		if k != corev1.TLSCertKey && k != corev1.TLSPrivateKeyKey {
			return "holds other keys than " + corev1.TLSCertKey + " and " + corev1.TLSPrivateKeyKey
		}
	}
	return ""
}

// suiteMailPaths are the values of a Messages that decide where its mail goes and with which certificate: the certificate that
// pymta mounts (D3), and the outbound relay and its TLS level, which the operator writes only when the Suite has a relay. On a
// Suite-managed Messages they come from the values of the Suite only (user decision P4: the connections of a Suite-managed app
// come from the Suite).
var suiteMailPaths = [][]string{{"pymta", "tls"}, {"smtp", "relay"}, {"smtp", "tlsSecurityLevel"}}

// suiteMailOnly refuses a Messages of a Suite whose spec.values sets one of suiteMailPaths, or sets a parent of one to something
// that is not a map (null, a scalar, a list), which would erase the value of the Suite in the merge.
func suiteMailOnly(a appObject) *step {
	if !suiteControlled(a) {
		return nil
	}
	v, err := objectValues("spec.values", a.GetAppSpec().Values)
	if err != nil {
		return &step{stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, err.Error(), 0}
	}
	var set []string
	for _, path := range suiteMailPaths {
		if p := setsPath(v, path); p != "" && !slices.Contains(set, p) {
			set = append(set, p)
		}
	}
	set = append(set, relayVariables(v)...)
	if len(set) == 0 {
		return nil
	}
	return &step{stateDegraded, lasuitev1alpha1.ReasonPolicyRefused, "spec.values sets " + strings.Join(namedFirst(set), ", ") +
		": the certificate of pymta and the relay of a Messages of a Suite come from the Suite only (spec.apps.messages, " +
		"and its values), and nothing is applied", 0}
}

// relayVariablePrefix starts the variables that the chart of Messages derives from smtp.relay and smtp.tlsSecurityLevel
// (MTA_OUT_RELAY_HOST, MTA_OUT_SMTP_TLS_SECURITY_LEVEL...). The chart layers envVars, then the envVars of each component, over
// them, the last one winning: setting one there would send the mail, and the credentials of the relay of the Suite, elsewhere.
const relayVariablePrefix = "MTA_OUT_"

// relayVariables returns the paths at which values sets a variable of the relay in envVars or in the envVars of a component.
func relayVariables(values map[string]any) []string {
	var out []string
	check := func(prefix string, env any) {
		vars, ok := env.(map[string]any)
		if !ok {
			return
		}
		for _, name := range slices.Sorted(maps.Keys(vars)) {
			if strings.HasPrefix(name, relayVariablePrefix) {
				out = append(out, prefix+"envVars."+name)
			}
		}
	}
	check("", values["envVars"])
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if component, ok := values[key].(map[string]any); ok {
			check(key+".", component["envVars"])
		}
	}
	return out
}

// setsPath returns the dotted path at which values sets path or replaces one of its parents with something that is not a map, or
// "" when it does neither.
func setsPath(values map[string]any, path []string) string {
	cur := values
	for i, k := range path {
		v, ok := cur[k]
		if !ok {
			return ""
		}
		if i == len(path)-1 {
			return strings.Join(path, ".")
		}
		next, isMap := v.(map[string]any)
		if !isMap {
			return strings.Join(path[:i+1], ".") + " (not a map)"
		}
		cur = next
	}
	return ""
}

// pymtaTLSSecret is the Secret of the pymta certificate that the values give
// (pymta.tls.enabled and pymta.tls.existingSecret), the app values winning over those of
// the Suite. Empty when there is none. A Messages of a Suite reads the values of the Suite only.
// The chart mounts pymta.tls.existingSecret whenever it is set, enabled or not: so does this.
func pymtaTLSSecret(a appObject) (string, error) {
	spec := a.GetAppSpec()
	layers := []struct {
		path string
		raw  *apiextensionsv1.JSON
	}{{"spec.suiteValues", spec.SuiteValues}, {"spec.values", spec.Values}}
	if suiteControlled(a) {
		layers = layers[:1]
	}
	enabled, name := false, ""
	for _, field := range layers {
		v, err := objectValues(field.path, field.raw)
		if err != nil {
			return "", err
		}
		tls, _, _ := unstructured.NestedMap(v, "pymta", "tls")
		if e, ok := tls["enabled"].(bool); ok {
			enabled = e
		}
		if n, ok := tls["existingSecret"].(string); ok {
			name = n
		}
	}
	if name == "" && !enabled {
		return "", nil
	}
	return name, nil
}

// watchedSecrets are the relay Secret and the Secret of the pymta certificate: a change of
// the credentials rolls the backend image, and a renewal of the certificate rolls pymta.
func (messagesApp) watchedSecrets(a appObject) []string {
	m := a.(*lasuitev1alpha1.Messages)
	var names []string
	if rl := m.Spec.Relay; rl != nil && rl.SecretRef != nil {
		names = append(names, rl.SecretRef.Name)
	}
	if m.Spec.Inbound != nil {
		if name, err := pymtaTLSSecret(m); err == nil && name != "" {
			names = append(names, name)
		}
	}
	return names
}

// afterApply waits for the address of the inbound SMTP Service, which the LoadBalancer
// gives: the target of the MX records. No address is not a failure: some clusters take
// minutes, and a cluster without a LoadBalancer implementation never gives one.
func (messagesApp) afterApply(ctx context.Context, r *appReconciler, a appObject) *step {
	m := a.(*lasuitev1alpha1.Messages)
	if m.Spec.Inbound == nil {
		m.Status.Inbound = nil
		return nil
	}
	if m.Status.Inbound == nil {
		m.Status.Inbound = &lasuitev1alpha1.MessagesInboundStatus{}
	}
	svc := &corev1.Service{}
	name := messages.PymtaService(m.Name)
	if err := r.Get(ctx, client.ObjectKey{Namespace: m.Namespace, Name: name}, svc); err != nil {
		return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling,
			fmt.Sprintf("inbound SMTP: Service %s: %v", name, apierrors.ReasonForError(err)), waitDelay}
	}
	m.Status.Inbound.Address = ""
	for _, ing := range svc.Status.LoadBalancer.Ingress {
		if ing.Hostname != "" {
			m.Status.Inbound.Address = ing.Hostname
			break
		}
		if ing.IP != "" {
			m.Status.Inbound.Address = ing.IP
			break
		}
	}
	if m.Status.Inbound.Address == "" {
		return &step{stateProgressing, lasuitev1alpha1.ReasonReconciling,
			"inbound SMTP: no LoadBalancer address yet for Service " + name, waitDelay}
	}
	return nil
}
