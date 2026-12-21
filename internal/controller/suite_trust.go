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
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// oidcTrust is the CA bundle that the pods of the apps of a Suite trust to reach the Keycloak of its platform over HTTPS (ADR-0030):
// the trusted bundle of the cluster that OpenShift injects (the system roots, so that S3 and every other HTTPS endpoint still
// verify), the CA of the service certificates (which validates only names under .svc), and the ca.crt of
// network.tls.trustedCASecretRef. It is put in the oidc connection Secret of each app, as the key ca.crt, which the apps mount.
// Everything is read in the namespace of the platform, which the cluster admin owns: in the namespace of the Suite, a person who
// can edit ConfigMaps could add a CA that the apps then trust. It returns nil while the platform has not recorded HTTPS, or for a
// Keycloak that is not the operator's, and why it must wait.
func (r *SuiteReconciler) oidcTrust(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) ([]byte, string, error) {
	return oidcTrustBundle(ctx, r.reader(), sp)
}

// oidcTrustBundle computes the bundle of oidcTrust with a reader: the Suite writes it in the oidc Secrets of its apps, and each app
// reads it again to check that the ca.crt of its Secret is that very bundle (oidcCATrusted).
func oidcTrustBundle(ctx context.Context, reader client.Reader, sp *lasuitev1alpha1.SuitePlatform) ([]byte, string, error) {
	if !sp.Spec.Identity.Keycloak.Managed || !identity.HTTPSRecorded(sp) {
		return nil, "", nil
	}
	trusted := &corev1.ConfigMap{}
	switch err := reader.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.TrustedCAConfigMapName}, trusted); {
	case apierrors.IsNotFound(err) || err == nil && trusted.Data[identity.TrustedCAKey] == "":
		return nil, fmt.Sprintf("waiting for OpenShift to inject the trusted CA bundle into the ConfigMap %s/%s",
			sp.Spec.Namespace, identity.TrustedCAConfigMapName), nil
	case err != nil:
		return nil, "", err
	}
	// The CA of the service certificates is read in the namespace of the platform, which the cluster admin owns, never in the one of the
	// Suite, where a person who can edit ConfigMaps could change what the apps trust for the moment before OpenShift puts it back.
	service := &corev1.ConfigMap{}
	switch err := reader.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.ServiceCAConfigMap}, service); {
	case apierrors.IsNotFound(err) || err == nil && service.Data[identity.ServiceCAKey] == "":
		return nil, fmt.Sprintf("waiting for OpenShift to write the CA of its service certificates (ConfigMap %s/%s, key %s)",
			sp.Spec.Namespace, identity.ServiceCAConfigMap, identity.ServiceCAKey), nil
	case err != nil:
		return nil, "", err
	}
	var bundle bytes.Buffer
	parts := [][]byte{[]byte(trusted.Data[identity.TrustedCAKey]), []byte(service.Data[identity.ServiceCAKey])}
	if ref := sp.Spec.Network.TLS.TrustedCASecretRef; ref != nil {
		secret := &corev1.Secret{}
		err := reader.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: ref.Name}, secret)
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

// moveWait is when a Suite looks again while its apps have not yet taken the oidc Secrets that carry the URL and the CA of HTTPS.
const moveWait = 15 * time.Second

// appsHoldHTTPS tells whether every app of a Suite that signs in uses the oidc Secret that the Suite wrote: it is Available (its
// workloads are rolled out with it), observed at its generation, and says that the last render read the version of that Secret that
// is there now. Only then do the pods run with the URL and the CA of HTTPS, and not merely do the Secrets hold them. An app that is
// not there yet runs nothing that holds the old URL. It returns the apps that are not there yet.
func (r *SuiteReconciler) appsHoldHTTPS(ctx context.Context, s *lasuitev1alpha1.Suite) ([]string, error) {
	var waiting []string
	for _, app := range suiteApps {
		if app.settings(s.Spec.Apps) == nil || app.name == release.AppFileScanner {
			continue
		}
		current := app.kind.newObject()
		switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, current); {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, err
		case !metav1.IsControlledBy(current, s):
			continue
		}
		secret := &corev1.Secret{}
		switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace,
			Name: infra.SecretName(s.Name, app.name, identity.ConnectionOIDC)}, secret); {
		case apierrors.IsNotFound(err):
			waiting = append(waiting, app.name)
			continue
		case err != nil:
			return nil, err
		}
		st := current.GetAppStatus()
		if !meta.IsStatusConditionTrue(st.Conditions, lasuitev1alpha1.ConditionAvailable) ||
			st.ObservedGeneration != current.GetGeneration() || st.OIDCSecretVersion != secret.ResourceVersion {
			waiting = append(waiting, app.name)
		}
	}
	return waiting, nil
}
