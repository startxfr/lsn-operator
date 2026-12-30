/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// connectionOnlyFeatures are what a Keycloak used for connection only does not give.
const connectionOnlyFeatures = "ProConnect brokering, the Messages identity sync and the repair of deleted clients " +
	"are unavailable"

// reconcileExternalKeycloak reconciles an external Keycloak (ADR-0014): for connection only
// (realmManagement None), nothing is called and the Suites give their realm and clients;
// with realmManagement Managed, the operator bootstraps its client with the admin of
// adminSecretRef, trusting the CA of caSecretRef, and then manages the realms of the Suites
// as with a managed Keycloak.
func (r *SuitePlatformReconciler) reconcileExternalKeycloak(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	e := sp.Spec.Identity.Keycloak.External
	if e.RealmManagement == lasuitev1alpha1.RealmManagementNone {
		setIdentity(sp, metav1.ConditionTrue, lasuitev1alpha1.ReasonConnectionOnly, fmt.Sprintf(
			"external Keycloak %s, connection only: each Suite gives its realm and clients; %s", capText(e.URL), connectionOnlyFeatures))
		return 0, nil
	}
	cfg, why, err := externalAdminConfig(ctx, r.Client, sp)
	if err != nil || why != "" {
		if why != "" {
			setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, why)
			return keycloakPoll, nil
		}
		return 0, err
	}
	why, note, err := r.bootstrapOperatorClient(ctx, sp, externalTarget(cfg, e.AdminSecretRef.Name))
	switch {
	case err != nil:
		return 0, err
	case why != "":
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, why)
		return keycloakPoll, nil
	}
	setIdentity(sp, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
		// The URL capped: a URL of 2048 characters, multi-byte ones included, never pushes the note out (S1 of lsn-main's verdict on 55ee97a5).
		fmt.Sprintf("external Keycloak %s: the lsn-operator client works%s", capText(e.URL), withNote(note)))
	if !r.stampAfterBootstrap(ctx, sp, cfg) { // the realms are marked with the config that has just worked (decision I)
		return keycloakRecheck, nil
	}
	if note != "" {
		// Work is left (the old shared client of v0.5 is still to be deleted): look again, nothing else wakes the platform.
		return keycloakRecheck, nil
	}
	return 0, nil
}

// externalAdminConfig is the Admin API configuration of the platform Keycloak: its
// endpoint and, for an external Keycloak behind a private CA, the ca.crt of caSecretRef.
// It tells which Secret it waits for, if any.
func externalAdminConfig(ctx context.Context, c client.Reader, sp *lasuitev1alpha1.SuitePlatform) (keycloak.Config, string, error) {
	cfg := keycloak.Config{URL: identity.AdminEndpoint(sp)}
	kc := sp.Spec.Identity.Keycloak
	if kc.Managed && identity.HTTPSRecorded(sp) {
		// A managed Keycloak over HTTPS: the operator trusts only the CA of the service certificates, never the system roots, and
		// there is no way back to HTTP when it is not there: it waits.
		ca := &corev1.ConfigMap{}
		err := c.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.ServiceCAConfigMap}, ca)
		switch {
		case apierrors.IsNotFound(err) || err == nil && ca.Data[identity.ServiceCAKey] == "":
			return cfg, fmt.Sprintf("waiting for the CA of the service certificates (ConfigMap %s/%s, key %s) to reach Keycloak over HTTPS",
				sp.Spec.Namespace, identity.ServiceCAConfigMap, identity.ServiceCAKey), nil
		case err != nil:
			return cfg, "", err
		}
		cfg.CA, cfg.OnlyCA = []byte(ca.Data[identity.ServiceCAKey]), true
		return cfg, "", nil
	}
	if kc.Managed || kc.External == nil || kc.External.CASecretRef == nil {
		return cfg, "", nil
	}
	s := &corev1.Secret{}
	name := kc.External.CASecretRef.Name
	err := c.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: name}, s)
	switch {
	case apierrors.IsNotFound(err) || err == nil && len(s.Data[infra.KeyCACert]) == 0:
		return cfg, fmt.Sprintf("waiting for the CA of the external Keycloak (Secret %s/%s with ca.crt)",
			sp.Spec.Namespace, name), nil
	case err != nil:
		return cfg, "", err
	}
	cfg.CA = s.Data[infra.KeyCACert]
	return cfg, "", nil
}
