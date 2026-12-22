/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package identity builds the objects of the platform Keycloak (ADR-0007, ADR-0014): the
// k8s.keycloak.org Keycloak resource that a Keycloak operator runs, and its Route or
// Ingress. The SuitePlatform controller applies them in the platform namespace.
package identity

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"reflect"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// KeycloakAPIVersion is the API of the Keycloak resource, served by the Red Hat build of
// Keycloak operator and by the community operator.
const KeycloakAPIVersion = "k8s.keycloak.org/v2beta1"

// conditionTrue is the status of a condition of the Keycloak resource that holds.
const conditionTrue = "True"

// Keys of the unstructured objects that recur.
const (
	keySpec = "spec"
	keyName = "name"
	keyHost = "host"
	keyPort = "port"
	keyHTTP = "http"
	// keyValue, keyHostname and keyURL recur in the Keycloak resource and in the connection Secrets.
	keyValue    = "value"
	keyHostname = "hostname"
	keyURL      = "url"
)

// The ports of the Service that the Keycloak operator creates, and of the Service of our own that carries the certificate.
const (
	keycloakHTTPPort  = 8080
	keycloakHTTPSPort = 8443
)

// Transports of a managed Keycloak inside the cluster (status.identityTransport of a platform and of a Suite). A platform moves
// from none to https, when Keycloak answers over HTTPS and the apps can be moved, then to httpsOnly, when its HTTP port is closed;
// a Suite says http or https.
const (
	TransportHTTP      = "http"
	TransportHTTPS     = "https"
	TransportHTTPSOnly = "httpsOnly"
)

// AnnotationHTTPClosedBy, on the Keycloak resource, is the name of the platform whose operator closed its HTTP port: it is set in the same
// apply that sets httpEnabled to false. It is the evidence of that closure that a restore keeps, and that an edit by hand does not add.
const AnnotationHTTPClosedBy = "lasuite.startx.fr/http-closed-by"

// HTTPSRecorded tells whether the platform has recorded that its managed Keycloak is reached over HTTPS inside the cluster,
// with its HTTP port open (https) or closed (httpsOnly).
func HTTPSRecorded(sp *lasuitev1alpha1.SuitePlatform) bool {
	return sp.Status.IdentityTransport == TransportHTTPS || sp.Status.IdentityTransport == TransportHTTPSOnly
}

// FailClosedProxies is what Keycloak trusts to send the X-Forwarded-For header when nobody says which addresses are the routers:
// the loopback, so that no address that a pod sends is believed. Only the client address is lost.
var FailClosedProxies = []string{"127.0.0.1/32"}

// KeycloakName is the name of the Keycloak resource of a platform; its operator names the
// Service <name>-service and the initial admin Secret <name>-initial-admin.
func KeycloakName(platform string) string { return platform + "-keycloak" }

// InitialAdminSecretName is the Secret where the Keycloak operator writes the initial
// admin of the master realm, used only to bootstrap the operator's client.
func InitialAdminSecretName(platform string) string { return KeycloakName(platform) + "-initial-admin" }

// BootstrapAdminSecretName is the Secret, in the platform namespace, where a person gives an admin of the master realm when
// the initial admin is disabled (ADR-0025 D3) and the client of the operator must be bootstrapped again: the keys username
// and password. The operator deletes it after it has been used.
func BootstrapAdminSecretName(platform string) string {
	return KeycloakName(platform) + "-bootstrap-admin"
}

// OperatorClientSecretName is the operator's Secret with the credentials of its own
// client in the master realm.
func OperatorClientSecretName(platform string) string {
	return KeycloakName(platform) + "-operator-client"
}

// OperatorClientID is the client of the operator in the master realm for a platform: one
// per SuitePlatform, so that two platforms on one Keycloak never share it.
func OperatorClientID(platform string) string { return LegacyOperatorClientID + "-" + platform }

// LegacyOperatorClientID is the client of the operator in the master realm up to v0.5,
// shared by every platform; a platform moves from it to its own OperatorClientID.
const LegacyOperatorClientID = "lsn-operator"

// AdminURL is the in-cluster URL of a managed Keycloak for the Admin API and for the apps: the Service of its certificate over
// HTTPS once the platform has recorded that Keycloak answers over HTTPS (it never goes back), and its own Service over HTTP
// before. The public URL of the issuer does not depend on it.
func AdminURL(sp *lasuitev1alpha1.SuitePlatform) string {
	if HTTPSRecorded(sp) {
		return TLSURL(sp)
	}
	return fmt.Sprintf("http://%s-service.%s.svc:%d", KeycloakName(sp.Name), sp.Spec.Namespace, keycloakHTTPPort)
}

// TLSURL is the URL of the Service that carries the certificate of a managed Keycloak, whatever the transport that is recorded.
func TLSURL(sp *lasuitev1alpha1.SuitePlatform) string {
	return fmt.Sprintf("https://%s.%s.svc:%d", TLSServiceName(sp.Name), sp.Spec.Namespace, keycloakHTTPSPort)
}

// TLSServiceName is the Service of our own, in front of the pods of Keycloak, whose certificate OpenShift makes and rotates; the
// Secret of the certificate has the same name.
func TLSServiceName(platform string) string { return KeycloakName(platform) + "-serving" }

// ServiceCAConfigMap is the ConfigMap that OpenShift writes in every namespace with the CA of the service-serving certificates;
// ServiceCAKey is its key.
const (
	ServiceCAConfigMap = "openshift-service-ca.crt"
	ServiceCAKey       = "service-ca.crt"
)

// OverHTTPS tells whether the managed Keycloak of a platform can only be reached over HTTPS inside the cluster: its HTTP port is
// closed (httpsOnly), not merely served on HTTPS beside it. A Keycloak that the customer runs is not the operator's to say: it is
// true for it, as it does not apply. ProConnect needs it (the rule of the user, 2026-12-13): the real provider is not connected
// while a managed Keycloak can be reached over HTTP, or the transport is not known.
func OverHTTPS(sp *lasuitev1alpha1.SuitePlatform) bool {
	return !sp.Spec.Identity.Keycloak.Managed || sp.Status.IdentityTransport == TransportHTTPSOnly
}

// TrustedCAConfigMap is the ConfigMap, in the namespace of the platform, that OpenShift fills with the trusted CA bundle of the
// cluster because of its label (the system roots, and the CA of the cluster proxy). The apps of every Suite of the platform read it
// there, and nowhere else.
func TrustedCAConfigMap(sp *lasuitev1alpha1.SuitePlatform) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{}}
	u.SetAPIVersion("v1")
	u.SetKind("ConfigMap")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(TrustedCAConfigMapName)
	u.SetLabels(map[string]string{InjectTrustedCALabel: "true", lasuitev1alpha1.LabelPlatform: sp.Name,
		lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue})
	return u
}

// TrustedCAConfigMapName, TrustedCAKey and InjectTrustedCALabel are the ConfigMap that OpenShift fills with the trusted CA bundle,
// the key that it writes it under, and the label that asks for it.
const (
	TrustedCAConfigMapName = "lsn-trusted-ca"
	TrustedCAKey           = "ca-bundle.crt"
	InjectTrustedCALabel   = "config.openshift.io/inject-trusted-cabundle"
)

// TLSService is the Service of our own that carries the serving certificate of Keycloak. Its selector is the two labels that
// the Keycloak operator puts on the pods of the resource, and nothing else, so that it never selects another pod.
func TLSService(sp *lasuitev1alpha1.SuitePlatform) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		"selector": map[string]any{"app": "keycloak", "app.kubernetes.io/instance": KeycloakName(sp.Name)},
		"ports": []any{map[string]any{keyName: "https", keyPort: int64(keycloakHTTPSPort), "targetPort": int64(keycloakHTTPSPort),
			"protocol": "TCP"}},
	}}}
	u.SetAPIVersion("v1")
	u.SetKind("Service")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(TLSServiceName(sp.Name))
	u.SetLabels(Labels(sp.Name))
	// OpenShift makes the certificate in the Secret that has the name of the Service.
	u.SetAnnotations(map[string]string{"service.beta.openshift.io/serving-cert-secret-name": TLSServiceName(sp.Name)})
	return u
}

// DatabaseClusterName is the CNPG cluster of the managed Keycloak database (WP-0004 T7).
func DatabaseClusterName(platform string) string { return platform + "-keycloak-db" }

// DatabaseName is the database of Keycloak in its cluster.
const DatabaseName = "keycloak"

// Labels marks the identity objects of a platform.
func Labels(platform string) map[string]string {
	return map[string]string{
		lasuitev1alpha1.LabelPlatform:  platform,
		lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue,
		"app.kubernetes.io/component":  "identity",
	}
}

// Keycloak is the Keycloak resource of a managed Keycloak: its instances and hostname,
// HTTP behind the router or ingress that terminates TLS, the database of the managed mode
// over verify-full with the CA of DatabaseTrustSecretName, and the platform placement.
// IngressTrust is the truststore of the certificates of the apps, for the back-channel
// logout calls of Keycloak: the Secret of their CA bundle, and a hash of it that restarts
// Keycloak when the bundle changes, since Keycloak reads its truststores at start.
type IngressTrust struct {
	Secret, Hash string
	// Bundle is the PEM bundle itself, for the operator to trust the router when it calls the public URL of Keycloak. It is not
	// rendered.
	Bundle []byte
}

// ingressTruststore names the CA of the apps in the truststores of the Keycloak resource.
const ingressTruststore = "ingress"

// IngressTrustSecretName holds the CA bundle that Keycloak trusts for the apps: the
// OpenShift router CA and the CA of network.tls.trustedCASecretRef.
func IngressTrustSecretName(platform string) string { return KeycloakName(platform) + "-ingress-trust" }

// KeycloakTLS is what a Keycloak resource needs to serve HTTPS with the certificate of its Service (ADR-0030). The zero value
// is Keycloak behind a router that ends TLS, over HTTP.
type KeycloakTLS struct {
	// Secret is the Secret of the serving certificate, kubernetes.io/tls; empty for no TLS.
	Secret string
	// Hash changes when the certificate does, so that Keycloak, which reads it at start, restarts.
	Hash string
	// HTTPOff closes the HTTP port: the platform has recorded, before it applied this, that it is closed for good (httpsOnly).
	HTTPOff bool
	// TrustedProxies are the CIDRs that may send the X-Forwarded-For header; never empty in what is applied (the loopback only
	// when nothing else is known), since a Keycloak that is given none trusts every address.
	TrustedProxies []string
	// Note says, for the condition of the platform, what the operator could not read from the cluster. It is not rendered.
	Note string
}

func Keycloak(sp *lasuitev1alpha1.SuitePlatform, db DBConnection, trust IngressTrust, tls KeycloakTLS) *unstructured.Unstructured {
	kc := sp.Spec.Identity.Keycloak
	instances := kc.Instances
	if instances < 1 {
		instances = 1
	}
	spec := map[string]any{
		"instances": int64(instances),
		"db": map[string]any{
			"vendor":         "postgres",
			"url":            db.URL,
			"usernameSecret": map[string]any{keyName: db.CredentialsSecret, "key": "username"},
			"passwordSecret": map[string]any{keyName: db.CredentialsSecret, "key": "password"},
		},
		// TLS ends at the Route or the Ingress; Keycloak trusts its X-Forwarded headers.
		keyHTTP:     map[string]any{"httpEnabled": true},
		"proxy":     map[string]any{"headers": "xforwarded"},
		keyHostname: map[string]any{keyHostname: "https://" + kc.Hostname, "backchannelDynamic": true},
		"ingress":   map[string]any{"enabled": false},
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "300m", "memory": "768Mi"},
			"limits":   map[string]any{"memory": "1536Mi"},
		},
	}
	if tls.Secret != "" {
		// The certificate of the Service, and HTTP closed once HTTPS is recorded. The hostname is fixed to the public URL and
		// strict, so that a forwarded Host or Proto never changes the issuer or the URLs; the trusted addresses then only decide
		// the client address, which feeds the brute-force detection and the logs.
		spec[keyHTTP] = map[string]any{"httpEnabled": !tls.HTTPOff, "tlsSecret": tls.Secret}
		spec[keyHostname] = map[string]any{keyHostname: "https://" + kc.Hostname, "backchannelDynamic": true, "strict": true}
		proxies := tls.TrustedProxies
		if len(proxies) == 0 {
			proxies = FailClosedProxies
		}
		spec["additionalOptions"] = []any{map[string]any{keyName: "proxy-trusted-addresses", keyValue: strings.Join(proxies, ",")}}
	}
	var env []any
	if tls.Hash != "" {
		env = append(env, map[string]any{keyName: "LSN_TLS_HASH", keyValue: tls.Hash})
	}
	if db.Hash != "" {
		// Keycloak reads its database credentials at start: a changed connection must
		// restart it, which a change of its environment does, through its operator.
		env = append(env, map[string]any{keyName: "LSN_DATABASE_HASH", keyValue: db.Hash})
	}
	if trust.Hash != "" {
		env = append(env, map[string]any{keyName: "LSN_INGRESS_TRUST_HASH", keyValue: trust.Hash})
	}
	if len(env) > 0 {
		spec["env"] = env
	}
	stores := map[string]any{}
	if db.TrustSecret != "" {
		stores[truststoreName] = map[string]any{"secret": map[string]any{keyName: db.TrustSecret}}
	}
	if trust.Secret != "" {
		stores[ingressTruststore] = map[string]any{"secret": map[string]any{keyName: trust.Secret}}
	}
	if len(stores) > 0 {
		spec["truststores"] = stores
	}
	if s := scheduling(sp.Spec.Placement); len(s) > 0 {
		spec["scheduling"] = s
	}
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: spec}}
	u.SetAPIVersion(KeycloakAPIVersion)
	u.SetKind("Keycloak")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(KeycloakName(sp.Name))
	u.SetLabels(Labels(sp.Name))
	annotations := map[string]string{}
	if db.Hash != "" {
		annotations[AnnotationDatabaseHash] = db.Hash
	}
	if tls.Secret != "" && tls.HTTPOff {
		// Set in the same apply that closes the port: it says, on the resource itself, that the operator closed it, for this platform.
		// A restore that makes the resource again keeps an annotation, which it does not keep of the managed fields, so that the closure
		// is found again from it. A resource that someone closed by hand does not have it.
		annotations[AnnotationHTTPClosedBy] = sp.Name
	}
	if len(annotations) > 0 {
		u.SetAnnotations(annotations)
	}
	return u
}

// MonitoringNamespaces are the namespaces that may reach the management port of Keycloak: the monitoring of the cluster, and the
// monitoring of the user workloads, which the service monitor of the Red Hat build of Keycloak (enabled by default) is scraped by.
var MonitoringNamespaces = []string{"openshift-monitoring", "openshift-user-workload-monitoring"}

// SetNetworkPolicy restricts the ports of a Keycloak resource to peers, through the policy that the Keycloak operator writes
// (ADR-0019). With TLS the HTTPS port gets the same peers as the HTTP port, and the management port is open to the monitoring of
// the cluster only (the probes of the kubelet need no rule). peers are NetworkPolicyPeer objects as unstructured maps.
func SetNetworkPolicy(kc *unstructured.Unstructured, peers []any, tls bool) {
	spec, _ := kc.Object[keySpec].(map[string]any)
	policy := map[string]any{"enabled": true, keyHTTP: peers}
	if tls {
		policy["https"] = peers
		monitoring := make([]any, 0, len(MonitoringNamespaces))
		for _, namespace := range MonitoringNamespaces {
			monitoring = append(monitoring, map[string]any{"namespaceSelector": map[string]any{
				"matchLabels": map[string]any{"kubernetes.io/metadata.name": namespace}}})
		}
		policy["management"] = monitoring
	}
	spec["networkPolicy"] = policy
}

// scheduling turns a placement into the scheduling section of a Keycloak resource, which
// has no node selector: its labels become a required node affinity, added to every term
// of the placement's own required node affinity (the terms are ORed, their expressions
// ANDed).
func scheduling(p *lasuitev1alpha1.Placement) map[string]any {
	if p == nil {
		return nil
	}
	out := map[string]any{}
	affinity := &corev1.Affinity{}
	if p.Affinity != nil {
		affinity = p.Affinity.DeepCopy()
	}
	if len(p.NodeSelector) > 0 {
		var exprs []corev1.NodeSelectorRequirement
		for _, k := range slices.Sorted(maps.Keys(p.NodeSelector)) {
			exprs = append(exprs, corev1.NodeSelectorRequirement{
				Key: k, Operator: corev1.NodeSelectorOpIn, Values: []string{p.NodeSelector[k]}})
		}
		if affinity.NodeAffinity == nil {
			affinity.NodeAffinity = &corev1.NodeAffinity{}
		}
		req := affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
		if req == nil || len(req.NodeSelectorTerms) == 0 {
			req = &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{}}}
		}
		for i := range req.NodeSelectorTerms {
			req.NodeSelectorTerms[i].MatchExpressions = append(req.NodeSelectorTerms[i].MatchExpressions, exprs...)
		}
		affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution = req
	}
	if affinity.NodeAffinity != nil || affinity.PodAffinity != nil || affinity.PodAntiAffinity != nil {
		out["affinity"] = plain(affinity)
	}
	if len(p.Tolerations) > 0 {
		out["tolerations"] = plain(p.Tolerations)
	}
	if len(p.TopologySpreadConstraints) > 0 {
		out["topologySpreadConstraints"] = plain(p.TopologySpreadConstraints)
	}
	if p.PriorityClassName != "" {
		out["priorityClassName"] = p.PriorityClassName
	}
	return out
}

// Route exposes the Keycloak of a platform on OpenShift. Without the CA of the service-serving certificates it ends TLS at the
// router (edge) and reaches the Service over HTTP. With it, it re-encrypts to the Service of the certificate, which the router
// verifies with that CA (ADR-0030), and replaces the X-Forwarded-For header, so that a client cannot send its own in first place.
func Route(sp *lasuitev1alpha1.SuitePlatform, serviceCA string) *unstructured.Unstructured {
	to := KeycloakName(sp.Name) + "-service"
	target := "http"
	tls := map[string]any{"termination": "edge", "insecureEdgeTerminationPolicy": "Redirect"}
	if serviceCA != "" {
		to, target = TLSServiceName(sp.Name), "https"
		tls = map[string]any{"termination": "reencrypt", "insecureEdgeTerminationPolicy": "Redirect",
			"destinationCACertificate": serviceCA}
	}
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		keyHost: sp.Spec.Identity.Keycloak.Hostname,
		"to":    map[string]any{"kind": "Service", keyName: to},
		keyPort: map[string]any{"targetPort": target},
		"tls":   tls,
	}}}
	u.SetAPIVersion("route.openshift.io/v1")
	u.SetKind("Route")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(KeycloakName(sp.Name))
	u.SetLabels(Labels(sp.Name))
	if serviceCA != "" {
		u.SetAnnotations(map[string]string{"haproxy.router.openshift.io/set-forwarded-headers": "replace"})
	}
	return u
}

// Ingress exposes the Keycloak of a platform on Kubernetes, through the default ingress
// class, with TLS from the cert-manager issuer of network.tls.issuerRef when it is set;
// without it, TLS is terminated in front of the ingress controller.
func Ingress(sp *lasuitev1alpha1.SuitePlatform) *unstructured.Unstructured {
	backend := map[string]any{"service": map[string]any{
		keyName: KeycloakName(sp.Name) + "-service",
		keyPort: map[string]any{"number": int64(keycloakHTTPPort)},
	}}
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		"rules": []any{map[string]any{
			keyHost: sp.Spec.Identity.Keycloak.Hostname,
			keyHTTP: map[string]any{"paths": []any{map[string]any{
				"path": "/", "pathType": "Prefix", "backend": backend,
			}}},
		}},
	}}}
	if ref := sp.Spec.Network.TLS.IssuerRef; ref != nil {
		// cert-manager issues the certificate of the host from the annotation, into the
		// Secret of the TLS block.
		annotation := "cert-manager.io/cluster-issuer"
		if ref.Kind == "Issuer" {
			annotation = "cert-manager.io/issuer"
		}
		u.SetAnnotations(map[string]string{annotation: ref.Name})
		u.Object[keySpec].(map[string]any)["tls"] = []any{map[string]any{
			"hosts":      []any{sp.Spec.Identity.Keycloak.Hostname},
			"secretName": IngressTLSSecretName(sp.Name),
		}}
	}
	u.SetAPIVersion("networking.k8s.io/v1")
	u.SetKind("Ingress")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(KeycloakName(sp.Name))
	u.SetLabels(Labels(sp.Name))
	return u
}

// IngressTLSSecretName holds the certificate of the Keycloak Ingress, issued by
// cert-manager from network.tls.issuerRef.
func IngressTLSSecretName(platform string) string { return KeycloakName(platform) + "-tls" }

// KeycloakReady tells whether the Keycloak operator reports the resource ready, and
// otherwise why not.
func KeycloakReady(u *unstructured.Unstructured) (bool, string) {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	var ready, errors map[string]any
	for _, c := range conds {
		m, _ := c.(map[string]any)
		switch m["type"] {
		case "Ready":
			ready = m
		case "HasErrors":
			errors = m
		}
	}
	name := u.GetName()
	switch {
	case ready != nil && ready["status"] == conditionTrue:
		return true, fmt.Sprintf("Keycloak %s is ready", name)
	case errors != nil && errors["status"] == conditionTrue && errors["message"] != "":
		return false, fmt.Sprintf("Keycloak %s has errors: %v", name, errors["message"])
	case ready != nil && ready["message"] != nil && ready["message"] != "":
		return false, fmt.Sprintf("Keycloak %s is not ready: %v", name, ready["message"])
	default:
		return false, fmt.Sprintf("Keycloak %s is starting", name)
	}
}

// KeycloakRolledOut tells whether the Ready condition of the Keycloak resource is the one of its current generation: the Keycloak operator
// may still report Ready for the generation before, while the pods of that generation run. A condition that carries no generation is not
// taken for current: it cannot tell which pods it measures, and the warning that waits on it stays (the Keycloak operator that the operator
// supports sets it).
func KeycloakRolledOut(u *unstructured.Unstructured) bool {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conds {
		m, _ := c.(map[string]any)
		if m["type"] != "Ready" {
			continue
		}
		if m["status"] != conditionTrue {
			return false
		}
		switch g := m["observedGeneration"].(type) {
		case int64:
			return g >= u.GetGeneration()
		case float64:
			return int64(g) >= u.GetGeneration()
		}
		return false
	}
	return false
}

// keycloakHTTPEnv is the variable through which the Keycloak operator gives spec.http.httpEnabled to the Keycloak container. RHBK
// writes it explicitly, "false" when the port is closed (read on the SNO lab at the v0.11.0-rc.1 gate, the StatefulSet of a platform
// whose port was closed): a value other than "false", a value from a reference, or no value at all is taken as open.
const keycloakHTTPEnv = "KC_HTTP_ENABLED"

// KeycloakPodsServeNoHTTP tells whether the pods of a Keycloak resource no longer serve HTTP, from the StatefulSet that the Keycloak
// operator runs for it, or why not: the Ready condition of the resource is not enough, as the Keycloak operator may report it for the
// new generation before its StatefulSet rolls (G1 of the v0.11.0-rc.1 gate). It holds when:
//   - the StatefulSet is owned by that very Keycloak resource (ownedByKeycloak): the platform namespace is written by the cluster admin,
//     the Keycloak operator and this operator only, never by a team (ADR-0028), and anything else there is not taken as the pods of
//     Keycloak;
//   - its pods run the Keycloak container alone, as the Keycloak operator writes them (KeycloakDeploymentDependentResource of
//     release/26.6 and of 26.8.4, read upstream: one container, named keycloak, and no init container): another container may
//     serve HTTP itself, a native sidecar (an init container that restarts) too, and any init container may write a
//     configuration where Keycloak reads it;
//   - that container has HTTP off in its template (keycloakHTTPEnv is "false"), and sets http-enabled nowhere else
//     (setsHTTPElsewhere);
//   - it has rolled that template out: its status is of its generation, every replica is updated, ready and available, and the current
//     revision is the update revision.
func KeycloakPodsServeNoHTTP(kc *unstructured.Unstructured, sts *appsv1.StatefulSet) (bool, string) {
	if !ownedByKeycloak(sts, kc) {
		return false, fmt.Sprintf("the StatefulSet %s is not owned by the Keycloak resource, or another object controls it", sts.Name)
	}
	pod := sts.Spec.Template.Spec
	if len(pod.InitContainers) > 0 || len(pod.Containers) != 1 || pod.Containers[0].Name != keycloakContainer {
		return false, fmt.Sprintf("the pods of the StatefulSet %s run a container other than %s, or an init container, which the "+
			"operator does not read", sts.Name, keycloakContainer)
	}
	httpOff := false
	for _, c := range pod.Containers {
		if setsHTTPElsewhere(c) {
			return false, fmt.Sprintf("the Keycloak container of the StatefulSet %s may set http-enabled, open a debug port or start "+
				"Keycloak another way, in its command, its arguments or its environment, which the operator does not read", sts.Name)
		}
		for _, e := range c.Env {
			if e.Name == keycloakHTTPEnv {
				httpOff = e.ValueFrom == nil && e.Value == "false"
			}
		}
	}
	if !httpOff {
		return false, fmt.Sprintf("the pods of the StatefulSet %s are not made with HTTP off yet", sts.Name)
	}
	want := int32(1)
	if sts.Spec.Replicas != nil {
		want = *sts.Spec.Replicas
	}
	st := sts.Status
	if st.ObservedGeneration < sts.Generation || st.Replicas != want || st.UpdatedReplicas != want || st.ReadyReplicas != want ||
		st.AvailableReplicas != want || st.UpdateRevision == "" || st.CurrentRevision != st.UpdateRevision {
		return false, fmt.Sprintf("the StatefulSet %s has not rolled out its pods with HTTP off yet", sts.Name)
	}
	return true, ""
}

// keycloakContainer is the name of the container that the Keycloak operator writes for Keycloak, the only one of its pods.
const keycloakContainer = "keycloak"

// keycloakMount tells whether a mount of the Keycloak container is one that the Keycloak operator writes (KeycloakDeployment-
// DependentResource of release/26.6 and of 26.8.4, read upstream, with its Constants): the certificate of HTTPS in
// /mnt/certificates, the file of the cache in /opt/keycloak/conf/cache, and one directory per truststore in
// /opt/keycloak/conf/truststores (secret-<name> or configmap-<name>). Any other mount may put a keycloak.conf, a provider, a library
// or a program where Keycloak, its launcher or the loader of the JVM reads it; a path that is not absolute is read from the
// working directory of the image, /opt/keycloak.
func keycloakMount(m corev1.VolumeMount) bool {
	p := path.Clean(m.MountPath)
	if p == "/mnt/certificates" || p == "/opt/keycloak/conf/cache" {
		return true
	}
	store, ok := strings.CutPrefix(p, "/opt/keycloak/conf/truststores/")
	return ok && !strings.Contains(store, "/") && (strings.HasPrefix(store, "secret-") || strings.HasPrefix(store, "configmap-")) &&
		len(store) > len("secret-")
}

// keycloakLauncher is the script that starts Keycloak in its image (the entrypoint of the Red Hat build of Keycloak and of the
// community image): the only command that the Keycloak container may name.
const keycloakLauncher = "/opt/keycloak/bin/kc.sh"

// keycloakArgs are the arguments that the Keycloak operator gives to keycloakLauncher (KeycloakDeploymentDependentResource of
// release/26.6 and of 26.8.4, read upstream: --verbose start when the template has none, --optimized for an optimized image, and
// the address of JGroups first): the only arguments that the Keycloak container may hold, in any order.
var keycloakArgs = []string{"-Djgroups.bind.address=$(POD_IP)", "--verbose", "start", "--optimized"}

// keycloakEnvNames are the names of the variables, other than the KC_ and KCKEY_ ones and those of options of the JVM (jvmOptions),
// that the Keycloak container may hold: those that the Keycloak operator writes (POD_IP, and HTTP_PROXY, HTTPS_PROXY and NO_PROXY
// that it copies from its own environment; KeycloakDeploymentDependentResource of release/26.6 and of 26.8.4, read upstream) and
// those that lsn-operator puts in spec.env of the Keycloak resource (the hashes that roll it). Read on the SNO lab (RHBK 26.6.10,
// both Keycloak StatefulSets, 2026-12-21): every name there is a KC_ or KCKEY_ one or one of these.
var keycloakEnvNames = []string{"POD_IP", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "LSN_TLS_HASH", "LSN_DATABASE_HASH",
	"LSN_INGRESS_TRUST_HASH"}

// keycloakEnvName tells whether the Keycloak container may hold a variable of that name. Any other name may change what
// keycloakLauncher, the shell that runs it or the loader of the JVM do (kc.sh of release/26.6 and of 26.8.4, read upstream):
// CONFIG_ARGS and result are never set by kc.sh before it adds to them, and both reach its eval; JAVA, JAVA_HOME and PATH choose
// the program that it runs; DEBUG and DEBUG_PORT open a JDWP port; SHELLOPTS with PS4, ENV, BASH_ENV, BASH_FUNC_* and the LD_ ones
// run code in the shell or the JVM.
func keycloakEnvName(name string) bool {
	return strings.HasPrefix(name, "KC_") || strings.HasPrefix(name, "KCKEY_") || jvmOptions(name) || slices.Contains(keycloakEnvNames, name)
}

// debugVariables are the KC_ variables that keycloakLauncher reads to open a JDWP port (KC_DEBUG=true adds -agentlib:jdwp to the
// options of the JVM), whatever their value: they are no option of Keycloak.
var debugVariables = []string{"KC_DEBUG", "KC_DEBUG_PORT", "KC_DEBUG_SUSPEND"}

// openWords are the words, in lower case and with every character that is not a letter or a digit removed, of the options that may
// open the pods to more than HTTPS: http-enabled and the Quarkus option behind it (insecure-requests), the scheme of the
// management port (http-management-scheme), the profile (dev mode serves HTTP), a file or a location of configuration that may set
// any option (config-file, quarkus.config.locations; the cache-config-file that the Keycloak operator writes for spec.cache is not
// one), a keystore of configuration (config-keystore) or another home of Keycloak (kc.home.dir), and the agents and remote ports of
// the JVM (jdwp, -agentlib, -agentpath, -javaagent, com.sun.management.jmxremote).
var openWords = []string{"httpenabled", "insecurerequests", "managementscheme", "kcprofile", "quarkusprofile", "configfile",
	"configlocations", "configkeystore", "kchomedir", "jdwp", "agentlib", "agentpath", "javaagent", "jmxremote"}

// setsHTTPElsewhere tells whether the Keycloak container may set http-enabled other than through keycloakHTTPEnv, open a debug
// port, or start Keycloak other than through keycloakLauncher with the arguments of the Keycloak operator:
//   - its command names a program other than keycloakLauncher: a shell (sh -c "KC_HTTP_ENABLED=true ...", bash -c), env, java, or
//     any other program, which may start Keycloak with any option;
//   - the rest of its command or its arguments hold anything but keycloakArgs (start-dev, --profile=dev, --http-enabled=true,
//     --debug, --config-file, a system property), or not start: Keycloak takes its command line before its variables, and
//     keycloakLauncher passes -D arguments to the JVM;
//   - a variable has a name that keycloakEnvName does not allow, or one of debugVariables, whatever its value, or a name that an
//     entry before it has (the Keycloak operator writes each name once; which entry the container gets is not read);
//   - a variable other than keycloakHTTPEnv names one of openWords in its name (kc_http_enabled, KC_HTTP.ENABLED, KC_PROFILE) or
//     in its value (KCKEY_X=http-enabled with KC_X=true: a KCKEY_ variable gives the option key of a KC_ variable;
//     -Dkc.http-enabled or -agentlib:jdwp in JAVA_OPTS);
//   - a KCKEY_ variable or a variable of options of the JVM (JAVA_OPTS, JAVA_OPTS_APPEND, ..., JAVA_TOOL_OPTIONS,
//     JDK_JAVA_OPTIONS, _JAVA_OPTIONS, JAVA_ADD_OPENS, JAVA_LOCALE) comes from a reference, whose value the operator cannot see;
//   - the arguments, a KCKEY_ variable or a variable of options of the JVM hold a reference $(VAR) that the kubelet expands from
//     another variable, but $(POD_IP) when every POD_IP variable of the container is the address of the pod (podIPFromTheField);
//   - the container takes variables from envFrom, which the operator does not read (it may hold any of the variables above);
//   - it mounts anything but what the Keycloak operator mounts (keycloakMount), or a device;
//   - it has a lifecycle hook (postStart, preStop) or an exec probe, which run a command in the container: the Keycloak operator
//     writes only HTTP probes.
//
// A cluster admin can add these through spec.unsupported.podTemplate or spec.env of the Keycloak resource; the Keycloak operator
// sets none (it gives the options as variables, and sets no command). Any of them keeps the pods taken as open, whatever its value:
// the operator does not try to parse the options of Keycloak. This catches a mistake, not a cluster admin who means to hide the
// option. The image is not read either: a custom spec.image may carry its own kc.sh or keycloak.conf.
func setsHTTPElsewhere(c corev1.Container) bool {
	podIP := podIPFromTheField(c.Env)
	expands := func(s string) bool {
		if podIP {
			s = strings.ReplaceAll(s, "$(POD_IP)", "")
		}
		return strings.Contains(s, "$(")
	}
	return runsMoreThanKeycloak(c) || argsOpen(c, expands) || envOpen(c.Env, expands)
}

// runsMoreThanKeycloak tells whether the Keycloak container takes variables from envFrom, mounts anything but what the Keycloak
// operator mounts or a device, has a working directory (the Keycloak operator sets none; relative paths of the options would read
// from it), or runs a command through a lifecycle hook or an exec probe (setsHTTPElsewhere).
func runsMoreThanKeycloak(c corev1.Container) bool {
	execProbe := func(p *corev1.Probe) bool { return p != nil && p.Exec != nil }
	return len(c.EnvFrom) > 0 || len(c.VolumeDevices) > 0 || c.WorkingDir != "" ||
		slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return !keycloakMount(m) }) ||
		c.Lifecycle != nil || execProbe(c.LivenessProbe) || execProbe(c.ReadinessProbe) || execProbe(c.StartupProbe)
}

// argsOpen tells whether the command of the Keycloak container is not keycloakLauncher, or its arguments are not keycloakArgs with
// start among them (setsHTTPElsewhere).
func argsOpen(c corev1.Container, expands func(string) bool) bool {
	args := c.Args
	if len(c.Command) > 0 {
		if c.Command[0] != keycloakLauncher {
			return true
		}
		args = slices.Concat(c.Command[1:], c.Args)
	}
	if !slices.Contains(args, "start") {
		return true
	}
	return slices.ContainsFunc(args, func(arg string) bool { return !slices.Contains(keycloakArgs, arg) || expands(arg) })
}

// envOpen tells whether a variable of the Keycloak container has a name that it may not hold, or a name twice, or names an option
// of openWords, or is a KCKEY_ or JVM variable from a reference or that the kubelet expands (setsHTTPElsewhere).
func envOpen(env []corev1.EnvVar, expands func(string) bool) bool {
	names := func(s string) bool {
		var b strings.Builder
		for _, r := range strings.ToLower(s) {
			if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				b.WriteRune(r)
			}
		}
		w := strings.ReplaceAll(b.String(), "cacheconfigfile", "")
		return slices.ContainsFunc(openWords, func(o string) bool { return strings.Contains(w, o) })
	}
	seen := map[string]bool{}
	for _, e := range env {
		if !keycloakEnvName(e.Name) || slices.Contains(debugVariables, e.Name) || (e.Name != keycloakHTTPEnv && names(e.Name)) ||
			names(e.Value) || seen[e.Name] {
			return true
		}
		seen[e.Name] = true
		if (strings.HasPrefix(e.Name, "KCKEY_") || jvmOptions(e.Name)) && (e.ValueFrom != nil || expands(e.Value)) {
			return true
		}
		if jvmOptions(e.Name) && jvmOptionsFromAFile(e.Value) {
			return true
		}
	}
	return false
}

// jvmOptionsFromAFile tells whether the value of a variable of options of the JVM loads options, a library, classes or a command
// that the operator does not read: -Xrun<lib> (an agent library, as -agentlib), an @argfile of the java launcher, and jvmFileOptions
// (R11 of lsn-security on 7a0343e..e64a7db, low). A file in a mount that the Keycloak operator writes could hold any option.
func jvmOptionsFromAFile(value string) bool {
	for _, field := range strings.Fields(value) {
		// kc.sh passes the options through xargs printf, and the java launcher reads JDK_JAVA_OPTIONS, both of which drop quotes and
		// backslashes: "@/mnt/args", '@'/mnt/args, \@/mnt/args and -X'run'hprof are the same options once they reach the JVM.
		field = strings.Map(func(r rune) rune {
			if r == '\'' || r == '"' || r == '\\' {
				return -1
			}
			return r
		}, field)
		lower := strings.ToLower(field)
		if strings.HasPrefix(field, "@") || strings.HasPrefix(lower, "-xrun") ||
			slices.ContainsFunc(jvmFileOptions, func(o string) bool { return strings.Contains(lower, o) }) {
			return true
		}
	}
	return false
}

// jvmFileOptions are the options of the JVM, in lower case, that load options, a library, classes or a command that the operator does
// not read (R11 of lsn-security on 958a33f..4991d04, L4). The list is not exhaustive: the check catches a mistake, not a cluster admin
// who means to hide an option.
var jvmFileOptions = []string{"vmoptionsfile", "-xx:flags=", "-xx:onerror=", "-xx:onoutofmemoryerror=", "-xbootclasspath",
	"--patch-module", "java.system.class.loader", "java.library.path"}

// podIPFromTheField tells whether every POD_IP variable among the variables of a container is the address of the pod: a reference
// to the field status.podIP and nothing else, as the Keycloak operator writes it. The kubelet expands $(POD_IP) in the command and
// the arguments from the last entry of the name, and in the value of a variable from the last entry before it: every entry must
// be the address. With no POD_IP variable, the kubelet leaves $(POD_IP) as it is.
func podIPFromTheField(env []corev1.EnvVar) bool {
	for _, e := range env {
		if e.Name != "POD_IP" {
			continue
		}
		f := e.ValueFrom
		if e.Value != "" || f == nil || f.FieldRef == nil || f.FieldRef.FieldPath != "status.podIP" ||
			(f.FieldRef.APIVersion != "" && f.FieldRef.APIVersion != "v1") ||
			!reflect.DeepEqual(*f, corev1.EnvVarSource{FieldRef: f.FieldRef}) {
			return false
		}
	}
	return true
}

// jvmOptions tells whether a variable holds options of the JVM: those of the scripts of Keycloak (JAVA_OPTS and the variables that
// start with it, JAVA_ADD_OPENS, JAVA_LOCALE), and those that the JVM and the java launcher read themselves.
func jvmOptions(name string) bool {
	return strings.HasPrefix(name, "JAVA_OPTS") || slices.Contains([]string{"JAVA_ADD_OPENS", "JAVA_LOCALE", "JAVA_TOOL_OPTIONS",
		"JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}, name)
}

// ownedByKeycloak tells whether a StatefulSet belongs to a Keycloak resource: one of its ownerReferences is of the group of the
// Keycloak resources (any version), of kind Keycloak, of the name of the resource and of its UID, which binds it (assigned by the
// API server; the name and the kind are cross-checks), and no other ownerReference claims to control it. The controller flag of
// the reference is not required: the Keycloak operator does not set it. Read on the SNO lab at the v0.11.0-rc.1 gate, RHBK 26.6.9
// (the StatefulSets of two platforms): one ownerReference, k8s.keycloak.org/v2beta1 Keycloak, the UID of the resource, controller
// and blockOwnerDeletion unset. Upstream, the Keycloak operator's KeycloakDeploymentDependentResource is a plain dependent
// resource of the Java Operator SDK, whose KubernetesDependentResource.addReferenceHandlingMetadata calls fabric8's
// HasMetadata.addOwnerReference, which sets neither. A future version that sets controller passes as well.
func ownedByKeycloak(sts *appsv1.StatefulSet, kc *unstructured.Unstructured) bool {
	if kc.GetUID() == "" {
		return false
	}
	group := schema.FromAPIVersionAndKind(KeycloakAPIVersion, "Keycloak").Group
	owned := false
	for _, ref := range sts.OwnerReferences {
		gv, err := schema.ParseGroupVersion(ref.APIVersion)
		if err == nil && gv.Group == group && ref.Kind == "Keycloak" && ref.Name == kc.GetName() && ref.UID == kc.GetUID() {
			owned = true
			continue
		}
		if ref.Controller != nil && *ref.Controller {
			return false // another object claims to control it
		}
	}
	return owned
}

// plain turns a Kubernetes API value into the maps and slices of an unstructured object.
func plain(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}
