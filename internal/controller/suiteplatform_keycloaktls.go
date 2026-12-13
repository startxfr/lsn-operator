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
	"sigs.k8s.io/yaml"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// +kubebuilder:rbac:groups=config.openshift.io,resources=networks,resourceNames=cluster,verbs=get
// +kubebuilder:rbac:groups="",resources=nodes,verbs=list;watch

// openShiftNetwork is the network configuration of an OpenShift cluster, which names the cluster network.
var openShiftNetwork = schema.GroupVersionKind{Group: "config.openshift.io", Version: "v1", Kind: "Network"}

// maxTrustedProxies is how many ranges the operator gives Keycloak: more than the CRD lets an admin write, so that a cluster with many
// nodes is aggregated, and never makes the Keycloak resource, and its pods, change at every node that comes or goes.
const maxTrustedProxies = 32

// keycloakTLS makes the certificate of a managed Keycloak on OpenShift ready (ADR-0030): the Service of our own whose annotation
// has OpenShift make the serving certificate, the CA of those certificates, and the addresses that Keycloak trusts as the router.
// It returns what the Keycloak resource and its Route need, or why they must wait. Off OpenShift it returns nothing: Keycloak
// stays behind a router that ends TLS, over HTTP. HTTP is closed only when HTTPS is recorded and every Suite that uses the Keycloak
// has moved to it.
func (r *SuitePlatformReconciler) keycloakTLS(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (
	tls identity.KeycloakTLS, serviceCA, why string, err error) {
	if sp.Status.DetectedPlatform != lasuitev1alpha1.PlatformOpenShift {
		if sp.Status.IdentityTransport == identity.TransportHTTPS {
			// Never back to HTTP: a Keycloak that was moved to HTTPS is not put back behind a router that ends TLS because the
			// platform is not detected as OpenShift any more (spec.platform, or a discovery that failed).
			return tls, "", "the Keycloak of this platform was moved to HTTPS and the platform is not detected as OpenShift any " +
				"more: the operator does not go back to HTTP, and waits (spec.platform)", nil
		}
		return identity.KeycloakTLS{}, "", "", nil
	}
	if err := r.applyOwned(ctx, sp, identity.TLSService(sp)); err != nil {
		return tls, "", "", fmt.Errorf("apply the Service of the Keycloak certificate: %w", err)
	}
	// A status that was lost (a restore that strips it) does not open HTTP again: a Keycloak that already serves HTTPS only says so.
	if sp.Status.IdentityTransport == "" {
		kc := &unstructured.Unstructured{}
		kc.SetAPIVersion(identity.KeycloakAPIVersion)
		kc.SetKind("Keycloak")
		switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.KeycloakName(sp.Name)}, kc); {
		case err == nil:
			if on, found, _ := unstructured.NestedBool(kc.Object, "spec", "http", "httpEnabled"); found && !on {
				sp.Status.IdentityTransport = identity.TransportHTTPS
			}
		case !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err):
			return tls, "", "", err
		}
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
	httpOff := false
	if sp.Status.IdentityTransport == identity.TransportHTTPS {
		if httpOff, err = r.suitesMoved(ctx, sp); err != nil {
			return tls, "", "", err
		}
	}
	return identity.KeycloakTLS{Secret: name, Hash: hex.EncodeToString(sum[:16]), TrustedProxies: proxies, HTTPOff: httpOff},
		ca.Data[identity.ServiceCAKey], "", nil
}

// suitesMoved tells whether every Suite of the platform that signs in through its Keycloak holds oidc Secrets that reach it over
// HTTPS: only then is the HTTP port closed, so that no app is left on a URL that no longer answers while it waits for its CA bundle.
func (r *SuitePlatformReconciler) suitesMoved(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (bool, error) {
	list := &lasuitev1alpha1.SuiteList{}
	if err := r.List(ctx, list); err != nil {
		return false, err
	}
	for i := range list.Items {
		s := &list.Items[i]
		if s.Spec.PlatformRef.Name != sp.Name || !s.DeletionTimestamp.IsZero() || !identity.UsesManagedIdentity(s, sp) {
			continue
		}
		if s.Status.IdentityTransport != identity.TransportHTTPS {
			return false, nil
		}
	}
	return true, nil
}

// trustedProxies are the addresses that Keycloak trusts to send X-Forwarded-For: the cluster network and the networks of the nodes,
// as the cluster gives them, never everything. The router runs in pods (the cluster network) or on the host network of the nodes
// (their addresses): the machine network of the installation when the cluster has it, otherwise the addresses of the nodes, gathered
// by subnet so that a node that comes or goes changes nothing. Nothing is returned when the cluster does not say, and the caller says
// so: the public URL of Keycloak does not depend on it.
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
	case !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err) && !apierrors.IsForbidden(err):
		return nil, err
	}
	machine, err := r.machineNetworks(ctx)
	if err != nil {
		return nil, err
	}
	if len(machine) == 0 {
		nodes := &corev1.NodeList{}
		switch err := r.List(ctx, nodes); {
		case err == nil:
			var addrs []netip.Addr
			for i := range nodes.Items {
				for _, a := range nodes.Items[i].Status.Addresses {
					if ip, err := netip.ParseAddr(a.Address); err == nil && a.Type == corev1.NodeInternalIP {
						addrs = append(addrs, ip)
					}
				}
			}
			machine = subnets(addrs)
		case !apierrors.IsForbidden(err) && !meta.IsNoMatchError(err):
			return nil, err
		}
	}
	out = append(out, machine...)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxTrustedProxies {
		return nil, nil // too many to name: the cluster admin says them (trustedProxies), and the note says so
	}
	return out, nil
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
		if p, err := netip.ParsePrefix(m.CIDR); err == nil && p.Bits() >= 8 {
			out = append(out, p.Masked().String())
		}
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
