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
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// KeycloakAPIVersion is the API of the Keycloak resource, served by the Red Hat build of
// Keycloak operator and by the community operator.
const KeycloakAPIVersion = "k8s.keycloak.org/v2beta1"

// Keys of the unstructured objects that recur.
const (
	keySpec = "spec"
	keyName = "name"
	keyHost = "host"
	keyPort = "port"
	keyHTTP = "http"
)

// keycloakHTTPPort is the HTTP port of the Service that the Keycloak operator creates.
const keycloakHTTPPort = 8080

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

// AdminURL is the in-cluster URL of a managed Keycloak for the Admin API: its Service,
// over HTTP inside the platform namespace's network.
func AdminURL(sp *lasuitev1alpha1.SuitePlatform) string {
	return fmt.Sprintf("http://%s-service.%s.svc:%d", KeycloakName(sp.Name), sp.Spec.Namespace, keycloakHTTPPort)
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
}

// ingressTruststore names the CA of the apps in the truststores of the Keycloak resource.
const ingressTruststore = "ingress"

// IngressTrustSecretName holds the CA bundle that Keycloak trusts for the apps: the
// OpenShift router CA and the CA of network.tls.trustedCASecretRef.
func IngressTrustSecretName(platform string) string { return KeycloakName(platform) + "-ingress-trust" }

func Keycloak(sp *lasuitev1alpha1.SuitePlatform, db DBConnection, trust IngressTrust) *unstructured.Unstructured {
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
		keyHTTP:    map[string]any{"httpEnabled": true},
		"proxy":    map[string]any{"headers": "xforwarded"},
		"hostname": map[string]any{"hostname": "https://" + kc.Hostname, "backchannelDynamic": true},
		"ingress":  map[string]any{"enabled": false},
		"resources": map[string]any{
			"requests": map[string]any{"cpu": "300m", "memory": "768Mi"},
			"limits":   map[string]any{"memory": "1536Mi"},
		},
	}
	var env []any
	if db.Hash != "" {
		// Keycloak reads its database credentials at start: a changed connection must
		// restart it, which a change of its environment does, through its operator.
		env = append(env, map[string]any{keyName: "LSN_DATABASE_HASH", "value": db.Hash})
	}
	if trust.Hash != "" {
		env = append(env, map[string]any{keyName: "LSN_INGRESS_TRUST_HASH", "value": trust.Hash})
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
	if db.Hash != "" {
		u.SetAnnotations(map[string]string{AnnotationDatabaseHash: db.Hash})
	}
	return u
}

// SetNetworkPolicy restricts the HTTP port of a Keycloak resource to peers, through the
// policy that the Keycloak operator writes (ADR-0019); the management port stays as the
// Keycloak operator opens it. peers are NetworkPolicyPeer objects as unstructured maps.
func SetNetworkPolicy(kc *unstructured.Unstructured, peers []any) {
	spec, _ := kc.Object[keySpec].(map[string]any)
	spec["networkPolicy"] = map[string]any{"enabled": true, keyHTTP: peers}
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

// Route exposes the Keycloak of a platform on OpenShift, with edge TLS and the router
// certificate.
func Route(sp *lasuitev1alpha1.SuitePlatform) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		keyHost: sp.Spec.Identity.Keycloak.Hostname,
		"to":    map[string]any{"kind": "Service", keyName: KeycloakName(sp.Name) + "-service"},
		keyPort: map[string]any{"targetPort": "http"},
		"tls":   map[string]any{"termination": "edge", "insecureEdgeTerminationPolicy": "Redirect"},
	}}}
	u.SetAPIVersion("route.openshift.io/v1")
	u.SetKind("Route")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(KeycloakName(sp.Name))
	u.SetLabels(Labels(sp.Name))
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
	case ready != nil && ready["status"] == "True":
		return true, fmt.Sprintf("Keycloak %s is ready", name)
	case errors != nil && errors["status"] == "True" && errors["message"] != "":
		return false, fmt.Sprintf("Keycloak %s has errors: %v", name, errors["message"])
	case ready != nil && ready["message"] != nil && ready["message"] != "":
		return false, fmt.Sprintf("Keycloak %s is not ready: %v", name, ready["message"])
	default:
		return false, fmt.Sprintf("Keycloak %s is starting", name)
	}
}

// plain turns a Kubernetes API value into the maps and slices of an unstructured object.
func plain(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}
