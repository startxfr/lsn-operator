/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// injectedCAConfigMap is the ConfigMap of a Suite namespace that OpenShift fills with the trusted CA bundle of the cluster (the
// system roots and the CA of the cluster proxy) because of its label; injectedCAKey is its key.
const (
	injectedCAConfigMap = "lsn-trusted-ca"
	injectedCAKey       = "ca-bundle.crt"
	injectLabel         = "config.openshift.io/inject-trusted-cabundle"
)

// oidcTrust is the CA bundle that the pods of the apps of a Suite trust to reach the Keycloak of its platform over HTTPS (ADR-0030):
// the trusted bundle of the cluster that OpenShift injects (the system roots, so that S3 and every other HTTPS endpoint still
// verify), the CA of the service certificates (which validates only names under .svc), and the ca.crt of
// network.tls.trustedCASecretRef. It is put in the oidc connection Secret of each app, as the key ca.crt, which the apps mount.
// It returns nil while the platform has not recorded HTTPS, or for a Keycloak that is not the operator's, and why it must wait.
func (r *SuiteReconciler) oidcTrust(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) ([]byte, string, error) {
	if !sp.Spec.Identity.Keycloak.Managed || sp.Status.IdentityTransport != identity.TransportHTTPS {
		return nil, "", nil
	}
	inject := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: injectedCAConfigMap, Labels: map[string]string{
			injectLabel: "true", lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue}},
	}
	if err := r.applyOwned(ctx, s, toUnstructured(inject)); err != nil {
		return nil, "", fmt.Errorf("apply the ConfigMap that OpenShift fills with the trusted CA bundle: %w", err)
	}
	read := func(name string) (*corev1.ConfigMap, error) {
		cm := &corev1.ConfigMap{}
		err := r.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: name}, cm)
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return cm, err
	}
	trusted, err := read(injectedCAConfigMap)
	if err != nil {
		return nil, "", err
	}
	if trusted == nil || trusted.Data[injectedCAKey] == "" {
		return nil, fmt.Sprintf("waiting for OpenShift to inject the trusted CA bundle into the ConfigMap %s/%s",
			s.Namespace, injectedCAConfigMap), nil
	}
	// The CA of the service certificates is read in the namespace of the platform, which the cluster admin owns, never in the one of the
	// Suite, where a person who can edit ConfigMaps could change what the apps trust for the moment before OpenShift puts it back.
	service := &corev1.ConfigMap{}
	switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.ServiceCAConfigMap}, service); {
	case apierrors.IsNotFound(err) || err == nil && service.Data[identity.ServiceCAKey] == "":
		return nil, fmt.Sprintf("waiting for OpenShift to write the CA of its service certificates (ConfigMap %s/%s, key %s)",
			sp.Spec.Namespace, identity.ServiceCAConfigMap, identity.ServiceCAKey), nil
	case err != nil:
		return nil, "", err
	}
	var bundle bytes.Buffer
	parts := [][]byte{[]byte(trusted.Data[injectedCAKey]), []byte(service.Data[identity.ServiceCAKey])}
	if ref := sp.Spec.Network.TLS.TrustedCASecretRef; ref != nil {
		secret := &corev1.Secret{}
		err := r.reader().Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: ref.Name}, secret)
		switch {
		case apierrors.IsNotFound(err):
			return nil, fmt.Sprintf("waiting for the Secret %s/%s of network.tls.trustedCASecretRef, with ca.crt",
				sp.Spec.Namespace, ref.Name), nil
		case err != nil:
			return nil, "", err
		}
		parts = append(parts, secret.Data[infra.KeyCACert])
	}
	for i, p := range parts {
		certs, err := infra.CertificatesOnly(p)
		if i == 0 {
			// The bundle that OpenShift injects holds the system roots: one that Go no longer parses (an old root with a negative
			// serial number) must not stop the apps from reaching Keycloak, so the certificates that parse are kept.
			certs, err = parsableCertificates(p)
		}
		if err != nil {
			return nil, fmt.Sprintf("a CA that the apps of the Suite would trust is refused: %v", err), nil
		}
		bundle.Write(certs)
	}
	return bundle.Bytes(), "", nil
}

// parsableCertificates returns the certificates of a bundle that Go parses, and refuses a bundle that holds anything but certificates
// or none that parses.
func parsableCertificates(bundle []byte) ([]byte, error) {
	var out []byte
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the bundle holds a %s, not only certificates", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		}
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("the bundle holds data that is not PEM")
	}
	if len(out) == 0 {
		return nil, errors.New("the bundle holds no certificate that parses")
	}
	return out, nil
}
