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

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// +kubebuilder:rbac:groups=config.openshift.io,resources=networks,resourceNames=cluster,verbs=get
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch

// openShiftNetwork is the network configuration of an OpenShift cluster, which names the cluster network.
var openShiftNetwork = schema.GroupVersionKind{Group: "config.openshift.io", Version: "v1", Kind: "Network"}

// keycloakTLS makes the certificate of a managed Keycloak on OpenShift ready (ADR-0030): the Service of our own whose annotation
// has OpenShift make the serving certificate, the CA of those certificates, and the addresses that Keycloak trusts as the router.
// It returns what the Keycloak resource and its Route need, or why they must wait. Off OpenShift it returns nothing: Keycloak
// stays behind a router that ends TLS, over HTTP.
func (r *SuitePlatformReconciler) keycloakTLS(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (
	tls identity.KeycloakTLS, serviceCA, why string, err error) {
	if sp.Status.DetectedPlatform != lasuitev1alpha1.PlatformOpenShift {
		return identity.KeycloakTLS{}, "", "", nil
	}
	if err := r.applyOwned(ctx, sp, identity.TLSService(sp)); err != nil {
		return tls, "", "", fmt.Errorf("apply the Service of the Keycloak certificate: %w", err)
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
	sum := sha256.Sum256(append(slices.Clone(secret.Data[corev1.TLSCertKey]), ca.Data[identity.ServiceCAKey]...))
	proxies := sp.Spec.Identity.Keycloak.TrustedProxies
	if len(proxies) == 0 {
		if proxies, err = r.trustedProxies(ctx); err != nil {
			return tls, "", "", err
		}
	}
	return identity.KeycloakTLS{Secret: name, Hash: hex.EncodeToString(sum[:16]), TrustedProxies: proxies,
		HTTPOff: sp.Status.IdentityTransport == identity.TransportHTTPS}, ca.Data[identity.ServiceCAKey], "", nil
}

// trustedProxies are the addresses that Keycloak trusts to send X-Forwarded-For: the cluster network and the addresses of the
// nodes, exactly as the cluster gives them, never 0.0.0.0/0. The router runs in pods (the cluster network) or on the host network
// of the nodes (their addresses). Nothing is returned when the cluster does not say, and the caller says so.
func (r *SuitePlatformReconciler) trustedProxies(ctx context.Context) ([]string, error) {
	var out []string
	network := &unstructured.Unstructured{}
	network.SetGroupVersionKind(openShiftNetwork)
	switch err := r.reader().Get(ctx, client.ObjectKey{Name: "cluster"}, network); {
	case err == nil:
		entries, _, _ := unstructured.NestedSlice(network.Object, "status", "clusterNetwork")
		for _, e := range entries {
			if m, ok := e.(map[string]any); ok {
				if cidr, _ := m["cidr"].(string); cidr != "" {
					out = append(out, cidr)
				}
			}
		}
	case !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err):
		return nil, err
	}
	nodes := &corev1.NodeList{}
	if err := r.reader().List(ctx, nodes); err != nil {
		return nil, err
	}
	for i := range nodes.Items {
		for _, a := range nodes.Items[i].Status.Addresses {
			if a.Type != corev1.NodeInternalIP {
				continue
			}
			if ip, err := netip.ParseAddr(a.Address); err == nil {
				out = append(out, netip.PrefixFrom(ip, ip.BitLen()).String())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
