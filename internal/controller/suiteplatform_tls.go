/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// +kubebuilder:rbac:groups=cert-manager.io,resources=issuers;clusterissuers,verbs=get;list;watch

// tlsMissing tells why the certificates of network.tls.issuerRef cannot be issued:
// cert-manager must be installed, and the issuer must exist and be ready. Without
// issuerRef the router or the ingress controller provides the certificates, and there is
// nothing to check. The issuers are not watched: the caller looks again while one is not
// ready.
func (r *SuitePlatformReconciler) tlsMissing(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, error) {
	ref := sp.Spec.Network.TLS.IssuerRef
	if ref == nil || r.Providers == nil {
		return "", nil
	}
	msg, err := r.Providers.Missing(ctx, platform.KindTLS, platform.ProviderCertManager)
	var pending *platform.PendingError
	switch {
	case errors.As(err, &pending):
		return pending.Message, nil
	case err != nil || msg != "":
		return msg, err
	}
	kind := ref.Kind
	if kind == "" {
		kind = "ClusterIssuer"
	}
	issuer := &unstructured.Unstructured{}
	issuer.SetGroupVersionKind(schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: kind})
	key := client.ObjectKey{Name: ref.Name}
	where := ""
	if kind == "Issuer" {
		key.Namespace, where = sp.Spec.Namespace, " in the namespace "+sp.Spec.Namespace
	}
	switch err := r.Get(ctx, key, issuer); {
	case apierrors.IsNotFound(err):
		return fmt.Sprintf("tls: the %s %s of network.tls.issuerRef does not exist%s", kind, ref.Name, where), nil
	case err != nil:
		return "", err
	}
	conds, _, _ := unstructured.NestedSlice(issuer.Object, "status", "conditions")
	for _, c := range conds {
		m, _ := c.(map[string]any)
		if m["type"] == "Ready" && m["status"] == "True" {
			return "", nil
		}
		if m["type"] == "Ready" {
			if why, _ := m["message"].(string); why != "" {
				return fmt.Sprintf("tls: the %s %s is not ready: %s", kind, ref.Name, why), nil
			}
		}
	}
	return fmt.Sprintf("tls: the %s %s is not ready", kind, ref.Name), nil
}
