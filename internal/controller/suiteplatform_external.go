/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// reconcileExternalDatabase reconciles a managed Keycloak on an external PostgreSQL
// (ADR-0014 mode 3 and its amendment): the operator copies only the ca.crt of caSecretRef
// for the truststore, and tests a new connection itself before it creates or changes the
// Keycloak resource, since the Keycloak status does not show a broken connection. A
// connection that fails its test leaves the Keycloak resource as it is.
func (r *SuitePlatformReconciler) reconcileExternalDatabase(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	e := sp.Spec.Identity.Keycloak.Database.External
	unavailable := func(msg string) (string, time.Duration, error) {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, msg)
		return "", keycloakPoll, nil
	}
	if identity.ExternalVerifies(e) {
		if why, err := r.copyCA(ctx, sp, sp.Spec.Namespace, e.CASecretRef.Name); err != nil || why != "" {
			if why != "" {
				return unavailable(why)
			}
			return "", 0, err
		}
	}
	db, why, err := r.withHash(ctx, sp, identity.ExternalConnection(sp))
	if err != nil || why != "" {
		if why != "" {
			return unavailable(why)
		}
		return "", 0, err
	}
	current := &unstructured.Unstructured{}
	current.SetAPIVersion(identity.KeycloakAPIVersion)
	current.SetKind("Keycloak")
	err = r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.KeycloakName(sp.Name)}, current)
	if client.IgnoreNotFound(err) != nil {
		return "", 0, err
	}
	if apierrors.IsNotFound(err) || current.GetAnnotations()[identity.AnnotationDatabaseHash] != db.Hash {
		target, err := r.externalTarget(ctx, sp, e)
		if err != nil {
			return "", 0, err
		}
		login := r.PostgreSQLLogin
		if login == nil {
			login = infra.PostgreSQLLogin
		}
		bctx, cancel := context.WithTimeout(ctx, probePassBudget)
		defer cancel()
		if err := login(bctx, target); err != nil {
			return unavailable("the Keycloak database: " + externalUnreachable(ctx, "keycloak database", err) +
				"; the Keycloak resource is not created or changed until it can")
		}
	}
	poll, err := r.reconcileKeycloak(ctx, sp, db)
	return "", poll, err
}

// externalTarget is the connection test of the external database, with the credentials,
// the sslmode and the CA that Keycloak uses.
func (r *SuitePlatformReconciler) externalTarget(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	e *lasuitev1alpha1.ExternalPostgreSQL) (infra.PostgreSQLTarget, error) {
	creds, err := r.secretData(ctx, sp.Spec.Namespace, e.CredentialsSecretRef.Name)
	if err != nil {
		return infra.PostgreSQLTarget{}, err
	}
	var ca []byte
	if identity.ExternalVerifies(e) {
		trust, err := r.secretData(ctx, sp.Spec.Namespace, identity.DatabaseTrustSecretName(sp.Name))
		if err != nil {
			return infra.PostgreSQLTarget{}, err
		}
		ca = trust[infra.KeyCACert]
	}
	return infra.PostgreSQLTarget{
		Host: e.Host, Port: int(identity.ExternalPort(e)), Database: e.Database,
		User: string(creds["username"]), Password: string(creds["password"]),
		TLS: infra.DatabaseTLS{Mode: identity.ExternalSSLMode(e), CA: ca},
	}, nil
}

// secretData reads the data of a Secret.
func (r *SuitePlatformReconciler) secretData(ctx context.Context, namespace, name string) (map[string][]byte, error) {
	s := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, s); err != nil {
		return nil, err
	}
	return s.Data, nil
}
