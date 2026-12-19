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
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// +kubebuilder:rbac:groups=config.openshift.io,resources=networks,resourceNames=cluster,verbs=get
// +kubebuilder:rbac:groups=operator.openshift.io,resources=ingresscontrollers,resourceNames=default,verbs=get
// +kubebuilder:rbac:groups="",resources=nodes,verbs=list

// openShiftNetwork is the network configuration of an OpenShift cluster, which names the cluster network.
var openShiftNetwork = schema.GroupVersionKind{Group: "config.openshift.io", Version: "v1", Kind: "Network"}

// maxTrustedProxies is how many ranges the operator gives Keycloak: the same number as the CRD lets an admin write. A cluster that names
// more fails closed, so that the Keycloak resource, and its pods, do not change at every node that comes or goes.
const maxTrustedProxies = 32

// keycloakTLS makes the certificate of a managed Keycloak on OpenShift ready (ADR-0030): the Service of our own whose annotation
// has OpenShift make the serving certificate, the ConfigMap that OpenShift fills with the trusted CA bundle, the CA of the service
// certificates, and the addresses that Keycloak trusts as the router. It returns what the Keycloak resource and its Route need, or
// why they must wait. Off OpenShift it returns nothing: Keycloak stays behind a router that ends TLS, over HTTP.
//
// HTTP is closed once, for good: when HTTPS is recorded and no Suite is left that may still use the HTTP URL, the platform records
// httpsOnly in its status, and only then is the HTTP port closed on the Keycloak resource. From then on nothing is recomputed, so a
// Suite that comes later, or a Suite that does not report, never opens it again.
func (r *SuitePlatformReconciler) keycloakTLS(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (
	tls identity.KeycloakTLS, serviceCA, why string, err error) {
	// What the platform was already recorded to be, read from the API and not from the cache that a patch of the last pass may not
	// have reached, and what the live Keycloak says: before any decision that keeps HTTP open, or that applies Keycloak.
	if err := r.adoptLiveTransport(ctx, sp); err != nil {
		return tls, "", "", err
	}
	if sp.Status.DetectedPlatform != lasuitev1alpha1.PlatformOpenShift {
		if identity.HTTPSRecorded(sp) {
			// Never back to HTTP: a Keycloak that was moved to HTTPS is not put back behind a router that ends TLS because the
			// platform is not detected as OpenShift any more (spec.platform, or a discovery that failed).
			return tls, "", "the Keycloak of this platform was moved to HTTPS and the platform is not detected as OpenShift any " +
				"more: the operator does not go back to HTTP, and waits (spec.platform)", nil
		}
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)
		return identity.KeycloakTLS{}, "", "", nil
	}
	if err := r.applyOwned(ctx, sp, identity.TLSService(sp)); err != nil {
		return tls, "", "", fmt.Errorf("apply the Service of the Keycloak certificate: %w", err)
	}
	// OpenShift fills this ConfigMap with the trusted CA bundle of the cluster. It is in the namespace of the platform, which the
	// cluster admin owns, and the apps of every Suite read it there: in a namespace of a Suite, a person who can edit ConfigMaps
	// could add a CA that the apps then trust.
	if err := r.applyOwned(ctx, sp, identity.TrustedCAConfigMap(sp)); err != nil {
		return tls, "", "", fmt.Errorf("apply the ConfigMap that OpenShift fills with the trusted CA bundle: %w", err)
	}
	name := identity.TLSServiceName(sp.Name)
	secret := &corev1.Secret{}
	switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: name}, secret); {
	case apierrors.IsNotFound(err) || err == nil && len(secret.Data[corev1.TLSCertKey]) == 0:
		return tls, "", fmt.Sprintf("waiting for OpenShift to make the certificate of the Service %s (Secret %s/%s)", name,
			sp.Spec.Namespace, name), nil
	case err != nil:
		return tls, "", "", err
	}
	ca := &corev1.ConfigMap{}
	switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.ServiceCAConfigMap}, ca); {
	case apierrors.IsNotFound(err) || err == nil && ca.Data[identity.ServiceCAKey] == "":
		return tls, "", fmt.Sprintf("waiting for OpenShift to write the CA of its service certificates (ConfigMap %s/%s, key %s)",
			sp.Spec.Namespace, identity.ServiceCAConfigMap, identity.ServiceCAKey), nil
	case err != nil:
		return tls, "", "", err
	}
	// What goes in the Route and in the trust of the operator is certificates and nothing else, as it is for the apps.
	certs, err := infra.CertificatesOnly([]byte(ca.Data[identity.ServiceCAKey]))
	if err != nil {
		return tls, "", fmt.Sprintf("waiting for the CA of the service certificates (ConfigMap %s/%s, key %s) to hold certificates: %v",
			sp.Spec.Namespace, identity.ServiceCAConfigMap, identity.ServiceCAKey, err), nil
	}
	sum := sha256.Sum256(append(slices.Clone(secret.Data[corev1.TLSCertKey]), certs...))
	proxies, note, err := r.trustedProxies(ctx, sp)
	if err != nil {
		return tls, "", "", err
	}
	tls = identity.KeycloakTLS{Secret: name, Hash: hex.EncodeToString(sum[:16]), TrustedProxies: proxies, Note: note}
	switch sp.Status.IdentityTransport {
	case identity.TransportHTTPSOnly:
		tls.HTTPOff = true
	case identity.TransportHTTPS:
		blocking, err := r.suitesBlocking(ctx, sp)
		if err != nil {
			return tls, "", "", err
		}
		setHTTPCloseBlocked(sp, blocking)
		if len(blocking) == 0 && routeAnswers(sp) {
			// The closure is recorded, and the record is confirmed, before the HTTP port is closed: if the status cannot be written,
			// nothing is changed on Keycloak, and the next pass looks again.
			recorded, err := r.recordHTTPSOnly(ctx, sp)
			if err != nil {
				return tls, "", "", fmt.Errorf("record that the HTTP port of Keycloak is closed: %w", err)
			}
			tls.HTTPOff = recorded
			if !recorded {
				tls.Note = joinNotes(tls.Note, "waiting for the API to hold the proof that the Route of Keycloak answered before its HTTP port is closed")
			}
		}
	}
	if sp.Status.IdentityTransport == identity.TransportHTTPSOnly {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)
	}
	return tls, string(certs), "", nil
}

// transportRank orders the values of status.identityTransport: it only moves up.
func transportRank(t string) int {
	switch t {
	case identity.TransportHTTP:
		return 1
	case identity.TransportHTTPS:
		return 2
	case identity.TransportHTTPSOnly:
		return 3
	}
	return 0
}

// adoptLiveTransport raises the transport that this pass works from to what is already true, and never lowers it. What the API holds
// for the platform comes first: the cache can lag behind the patch of the last pass, and a pass that read "https" after the closure
// applied Keycloak with its HTTP port open again. Then the Keycloak resource: one that the operator closed (see closedByTheOperator) is
// closed whatever the status says, since what is running is what counts, and an older status that a restore brings back must not
// reopen it. Last, when the API holds no transport (a restore strips the status), a Suite whose status says https says that the
// platform recorded it: only the operator writes the status of a Suite, and it writes https only after the platform has. That one is
// taken on every platform: off OpenShift it makes the platform wait, which is the answer that never goes back to HTTP. It runs before
// the platform is looked at, so that a platform that is not detected as OpenShift any more does not go back either.
func (r *SuitePlatformReconciler) adoptLiveTransport(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) error {
	adopt := func(t string) {
		if transportRank(t) > transportRank(sp.Status.IdentityTransport) {
			sp.Status.IdentityTransport = t
		}
	}
	if sp.Status.IdentityTransport != identity.TransportHTTPSOnly {
		live := &lasuitev1alpha1.SuitePlatform{}
		switch err := r.reader().Get(ctx, client.ObjectKey{Name: sp.Name}, live); {
		case err == nil:
			adopt(live.Status.IdentityTransport)
		case !apierrors.IsNotFound(err):
			return err
		}
	}
	if sp.Status.IdentityTransport == identity.TransportHTTPSOnly || !sp.Spec.Identity.Keycloak.Managed {
		return nil
	}
	kc := &unstructured.Unstructured{}
	kc.SetAPIVersion(identity.KeycloakAPIVersion)
	kc.SetKind("Keycloak")
	switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.KeycloakName(sp.Name)}, kc); {
	case err == nil:
		if closedByTheOperator(kc, sp) {
			adopt(identity.TransportHTTPSOnly)
			return nil
		}
	case !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err):
		return err
	}
	if sp.Status.IdentityTransport != "" {
		return nil
	}
	// The API reader above is the consistent read of the platform; the list of Suites goes through the cache, which can only miss
	// evidence (a Suite that it does not hold yet), never invent it: a pass that misses it asks again.
	suites := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, suites); err != nil {
		return err
	}
	for i := range suites.Items {
		s := &suites.Items[i]
		if s.Spec.PlatformRef.Name == sp.Name && s.Status.IdentityTransport == identity.TransportHTTPS {
			adopt(identity.TransportHTTPS)
			break
		}
	}
	return nil
}

// closedByTheOperator tells whether a Keycloak resource has its HTTP port closed by the operator of this platform: httpEnabled is false,
// the certificate is the one of the Service of this platform, and the annotation that the operator sets in the apply that closes the port
// names this platform. A resource that a person closed by hand does not have the annotation, and says nothing; one that a restore made
// again from a backup has it. (Whoever can write Keycloak resources in the namespace of the platform can write the annotation too: they
// are trusted with it, as with the resource itself.)
func closedByTheOperator(kc *unstructured.Unstructured, sp *lasuitev1alpha1.SuitePlatform) bool {
	if on, found, _ := unstructured.NestedBool(kc.Object, "spec", "http", "httpEnabled"); !found || on {
		return false
	}
	if secret, _, _ := unstructured.NestedString(kc.Object, "spec", "http", "tlsSecret"); secret != identity.TLSServiceName(sp.Name) {
		return false
	}
	return kc.GetAnnotations()[identity.AnnotationHTTPClosedBy] == sp.Name
}

// recordHTTPSOnly writes status.identityTransport: httpsOnly at once, with a patch of that field alone, so that the rest of the
// status, which this pass has not finished, is left to the end of the pass. It does not record when the API does not hold the proof that
// the Route has answered: the conditions that this pass works from come from the cache, and a cache that is behind a restore would show
// a proof that is no longer there. The patch carries the version of the object that it was made from, so that it is refused when that
// version is not the current one: a closure is never decided on a copy that is one step behind. The version that the patch gave is kept.
func (r *SuitePlatformReconciler) recordHTTPSOnly(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (bool, error) {
	fresh := &lasuitev1alpha1.SuitePlatform{}
	if err := r.reader().Get(ctx, client.ObjectKey{Name: sp.Name}, fresh); err != nil {
		return false, err
	}
	if !routeAnswers(fresh) {
		return false, nil
	}
	base, next := sp.DeepCopy(), sp.DeepCopy()
	next.Status.IdentityTransport = identity.TransportHTTPSOnly
	if err := r.Status().Patch(ctx, next, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return false, err
	}
	sp.Status.IdentityTransport = identity.TransportHTTPSOnly
	sp.ResourceVersion = next.ResourceVersion
	return true, nil
}

// setHTTPCloseBlocked says, in a Warning condition that does not change IdentityReady, which Suites keep the HTTP port of Keycloak
// open, or removes it.
func setHTTPCloseBlocked(sp *lasuitev1alpha1.SuitePlatform, blocking []string) {
	if len(blocking) == 0 {
		meta.RemoveStatusCondition(&sp.Status.Conditions, lasuitev1alpha1.ConditionHTTPCloseBlocked)
		return
	}
	names := blocking
	if len(names) > maxNamedSuites {
		names = append(slices.Clone(names[:maxNamedSuites]), fmt.Sprintf("and %d more", len(blocking)-maxNamedSuites))
	}
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionHTTPCloseBlocked,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonSuitesNotMoved, ObservedGeneration: sp.Generation,
		Message: "the HTTP port of Keycloak stays open until the apps of these Suites use HTTPS: " + strings.Join(names, ", ") +
			". Look at their IdentityReady condition and fix them, or delete them if they are no longer used"})
}

// maxNamedSuites is how many Suites the message of HTTPCloseBlocked names.
const maxNamedSuites = 5

// suitesBlocking are the Suites (namespace/name) that keep the HTTP port of Keycloak open: those that sign in through it and whose
// apps may still hold the HTTP URL. That is a Suite whose status says http, and a Suite whose status says nothing about the
// transport while it has the condition IdentityReady, since an operator before v0.11 reconciled its identity and its oidc Secrets
// have the HTTP URL. A Suite with no IdentityReady condition yet is new: it writes HTTPS from its first pass, and blocks nothing. A
// Suite of v0.11 has the condition before it has a transport only until its first pass that reaches Keycloak ends, so it blocks,
// at worst, for that time, and only before the closure. A Suite that is being deleted blocks nothing.
func (r *SuitePlatformReconciler) suitesBlocking(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) ([]string, error) {
	list := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, list); err != nil {
		return nil, err
	}
	var out []string
	for i := range list.Items {
		s := &list.Items[i]
		if s.Spec.PlatformRef.Name != sp.Name || !s.DeletionTimestamp.IsZero() || !identity.UsesManagedIdentity(s, sp) {
			continue
		}
		hasIdentity := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady) != nil
		if s.Status.IdentityTransport == identity.TransportHTTP || s.Status.IdentityTransport == "" && hasIdentity {
			out = append(out, s.Namespace+"/"+s.Name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// ingressControllerGVK is the router of OpenShift, whose publishing strategy says where its pods run.
var ingressControllerGVK = schema.GroupVersionKind{Group: "operator.openshift.io", Version: "v1", Kind: "IngressController"}

// routerNamespace and routerName are the ingress controller that serves the Route of the Keycloak of a platform.
const (
	routerNamespace = "openshift-ingress-operator"
	routerName      = "default"
)

// minProxyBits is the shortest prefix of a range that Keycloak is given to trust: a wider range is every address. A prefix of 8 bits is
// a range of IPv4, and a lot of IPv6: the minimum is by family.
const (
	minProxyBits   = 8
	minProxyBits6  = 32
	mappedPrefixes = 96
)

// trustedProxies are the addresses that Keycloak trusts to send X-Forwarded-For: those of the routers, as the cluster says them,
// never everything. A router on the host network of the nodes has their addresses: the machine network of the installation when the
// cluster has it, otherwise the addresses of the nodes, gathered by subnet so that a node that comes or goes changes nothing. A
// router in pods has addresses of the cluster network, which is also what a pod of a tenant has: Keycloak then believes a client
// address that a pod sends, and the note says it. A range of fewer than 8 bits is never used, from whatever source. When the
// cluster does not say, or says too much (more than 32 ranges), only the loopback is trusted: the public URL of Keycloak does not
// depend on it, only the client address that its brute-force detection and its logs see.
func (r *SuitePlatformReconciler) trustedProxies(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) ([]string, string, error) {
	if given := sp.Spec.Identity.Keycloak.TrustedProxies; len(given) > 0 {
		return given, "", nil
	}
	closed := func(why string) ([]string, string, error) {
		return identity.FailClosedProxies, why + ": Keycloak trusts the forwarded client address of no pod (the public URL does not " +
			"depend on it); set identity.keycloak.trustedProxies", nil
	}
	router := &unstructured.Unstructured{}
	router.SetGroupVersionKind(ingressControllerGVK)
	switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: routerNamespace, Name: routerName}, router); {
	case err == nil:
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || meta.IsNoMatchError(err):
		return closed("the ingress controller of the cluster could not be read")
	default:
		return nil, "", err
	}
	publishing, _, _ := unstructured.NestedString(router.Object, "status", "endpointPublishingStrategy", "type")
	if publishing == "" {
		// An ingress controller that does not say how its routers are published is not one that runs them in pods.
		return closed("the ingress controller does not say how its routers are published")
	}
	var out []string
	var note string
	if publishing != "HostNetwork" {
		network := &unstructured.Unstructured{}
		network.SetGroupVersionKind(openShiftNetwork)
		switch err := r.reader().Get(ctx, client.ObjectKey{Name: "cluster"}, network); {
		case err == nil:
			entries, _, _ := unstructured.NestedSlice(network.Object, "status", "clusterNetwork")
			for _, e := range entries {
				if m, ok := e.(map[string]any); ok {
					if cidr, _ := m["cidr"].(string); cidr != "" {
						out = append(out, wideEnough(cidr)...)
					}
				}
			}
		case !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err) && !apierrors.IsForbidden(err):
			return nil, "", err
		}
		if len(out) > 0 {
			note = "the routers of the cluster run in pods: Keycloak believes the forwarded client address of every pod of the cluster " +
				"network, including those of the tenants, so a client address in its logs and its brute-force detection can be forged " +
				"from the pod network"
		}
	}
	machine, err := r.machineNetworks(ctx)
	if err != nil {
		return nil, "", err
	}
	if len(machine) == 0 {
		// Through the API reader and not the cache: the cache would start an informer on every Node of the cluster (and wait for it to sync,
		// for good where the right to watch is not there), to read a few addresses.
		nodes := &corev1.NodeList{}
		switch err := r.reader().List(ctx, nodes, client.Limit(maxNodesRead)); {
		case err == nil && nodes.Continue != "":
			return closed("the cluster has more than " + strconv.Itoa(maxNodesRead) + " nodes")
		case err == nil:
			var addrs []netip.Addr
			for i := range nodes.Items {
				for _, a := range nodes.Items[i].Status.Addresses {
					if ip, err := netip.ParseAddr(a.Address); err == nil && a.Type == corev1.NodeInternalIP {
						// An IPv4 address written as an IPv6 one (::ffff:a.b.c.d) is an IPv4 address: as a /64 it would cover all of them.
						addrs = append(addrs, ip.Unmap())
					}
				}
			}
			machine = subnets(addrs)
		case !apierrors.IsForbidden(err) && !meta.IsNoMatchError(err):
			return nil, "", err
		}
	}
	out = append(out, machine...)
	slices.Sort(out)
	out = slices.Compact(out)
	switch {
	case len(out) == 0:
		return closed("the addresses of the routers could not be read from the cluster")
	case len(out) > maxTrustedProxies:
		return closed("the cluster names more than 32 ranges for its routers")
	}
	return out, note, nil
}

// maxNodesRead is how many Nodes one read of the addresses takes: a cluster with more fails closed, with a note.
const maxNodesRead = 500

// wideEnough returns the range if it has the shortest prefix that may be trusted for its family, nothing otherwise. An IPv4 range that is
// written as IPv6 (::ffff:a.b.c.d/n) is measured as the IPv4 range that it is, so that ::ffff:0:0/96 is every IPv4 address and is refused.
func wideEnough(cidr string) []string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil
	}
	bits := p.Bits()
	switch {
	case p.Addr().Is4In6():
		bits -= mappedPrefixes
		if bits < minProxyBits {
			return nil
		}
	case p.Addr().Is4():
		if bits < minProxyBits {
			return nil
		}
	case bits < minProxyBits6:
		return nil
	}
	return []string{p.Masked().String()}
}

// machineNetworks are the networks of the machines that the installation of the cluster was given, from its install-config.
func (r *SuitePlatformReconciler) machineNetworks(ctx context.Context) ([]string, error) {
	cm := &corev1.ConfigMap{}
	switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: "kube-system", Name: "cluster-config-v1"}, cm); {
	case apierrors.IsNotFound(err) || apierrors.IsForbidden(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	var config struct {
		Networking struct {
			MachineNetwork []struct {
				CIDR string `json:"cidr"`
			} `json:"machineNetwork"`
		} `json:"networking"`
	}
	if err := yaml.Unmarshal([]byte(cm.Data["install-config"]), &config); err != nil {
		return nil, nil // not the shape that was expected: the addresses of the nodes are used
	}
	var out []string
	for _, m := range config.Networking.MachineNetwork {
		out = append(out, wideEnough(m.CIDR)...)
	}
	return out, nil
}

// subnets gathers addresses into their /24 (IPv4) or /64 (IPv6), so that the list does not change at each node.
func subnets(addrs []netip.Addr) []string {
	var out []string
	for _, a := range addrs {
		bits := 24
		if a.Is6() {
			bits = 64
		}
		if p, err := a.Prefix(bits); err == nil {
			out = append(out, p.String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
