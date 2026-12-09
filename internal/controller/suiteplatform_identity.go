/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// keycloakPoll is when to look at a Keycloak resource again while it is not ready: the
// operator does not watch it, since its API may not be served when the operator starts.
const keycloakPoll = 30 * time.Second

// +kubebuilder:rbac:groups=k8s.keycloak.org,resources=keycloaks,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=postgresql.cnpg.io,resources=clusters,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch

// reconcileIdentity reconciles a managed Keycloak whose operator is installed: its
// managed database first, a CloudNativePG cluster in the platform namespace and the
// operator's Secret with the CA certificate of that cluster, then, once the database is
// ready, the Keycloak resource and its Route or Ingress. Starting Keycloak before its
// database leaves its pod crash-looping. It sets IdentityReady and returns a provider
// problem, for ProviderAvailable, and when to look again.
func (r *SuitePlatformReconciler) reconcileIdentity(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (string, time.Duration, error) {
	kc := sp.Spec.Identity.Keycloak
	if !identity.ManagedDatabase(kc) {
		mode := "cnpgClusterRef"
		if kc.Database.External != nil {
			mode = "external"
		}
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable,
			fmt.Sprintf("the %s mode of the Keycloak database is not available in this version", mode))
		return "", 0, nil
	}

	msg, err := r.Providers.Missing(ctx, lasuitev1alpha1.ComponentPostgreSQL, infra.ProviderCNPG)
	var retry time.Duration
	var pe *platform.PendingError
	switch {
	case errors.As(err, &pe):
		msg, retry = pe.Message, pe.RetryAfter
	case err != nil:
		return "", 0, err
	}
	if msg != "" {
		msg = "identity: Keycloak database: " + strings.TrimPrefix(msg, "postgresql: ")
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing, msg)
		return msg, retry, nil
	}

	cluster := identity.DatabaseCluster(sp, infra.Image(infra.EnvPostgreSQLImage, infra.PostgreSQLImage))
	if err := r.applyOwned(ctx, sp, cluster); err != nil {
		return "", 0, fmt.Errorf("apply the Keycloak database cluster: %w", err)
	}
	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(infra.CNPGCluster)
	if err := r.Get(ctx, client.ObjectKeyFromObject(cluster), observed); err != nil {
		return "", 0, err
	}
	if ok, why := infra.ClusterReady(observed, nil); !ok {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable,
			"the Keycloak database is not ready: "+why)
		return "", keycloakPoll, nil
	}
	ca := &corev1.Secret{}
	err = r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.DatabaseCASecretName(sp.Name)}, ca)
	if client.IgnoreNotFound(err) != nil {
		return "", 0, err
	}
	if len(ca.Data[infra.KeyCACert]) == 0 {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonDatabaseUnavailable, fmt.Sprintf(
			"waiting for the CA of the Keycloak database (Secret %s)", identity.DatabaseCASecretName(sp.Name)))
		return "", keycloakPoll, nil
	}
	if err := r.applyOwned(ctx, sp, identity.DatabaseTrustSecret(sp, ca.Data[infra.KeyCACert])); err != nil {
		return "", 0, fmt.Errorf("apply the CA Secret of the Keycloak database: %w", err)
	}
	poll, err := r.reconcileKeycloak(ctx, sp)
	return "", poll, err
}

// reconcileKeycloak applies the Keycloak resource of a managed Keycloak and its Route or
// Ingress in the platform namespace, owned by the SuitePlatform, and sets IdentityReady
// from the readiness of the resource. It returns when to look again.
func (r *SuitePlatformReconciler) reconcileKeycloak(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	kc := identity.Keycloak(sp)
	if err := r.applyOwned(ctx, sp, kc); err != nil {
		return 0, fmt.Errorf("apply the Keycloak resource: %w", err)
	}
	exposure := identity.Ingress(sp)
	if sp.Status.DetectedPlatform == lasuitev1alpha1.PlatformOpenShift {
		exposure = identity.Route(sp)
	}
	if err := r.applyOwned(ctx, sp, exposure); err != nil {
		return 0, fmt.Errorf("apply the Keycloak %s: %w", exposure.GetKind(), err)
	}

	observed := &unstructured.Unstructured{}
	observed.SetGroupVersionKind(kc.GroupVersionKind())
	if err := r.Get(ctx, client.ObjectKeyFromObject(kc), observed); err != nil {
		return 0, err
	}
	ready, msg := identity.KeycloakReady(observed)
	if !ready {
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, msg)
		return keycloakPoll, nil
	}
	why, err := r.bootstrapOperatorClient(ctx, sp, observed)
	switch {
	case err != nil:
		return 0, err
	case why != "":
		setIdentity(sp, metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, why)
		return keycloakPoll, nil
	}
	setIdentity(sp, metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
		msg+"; the lsn-operator client works")
	return 0, nil
}

// setIdentity sets the IdentityReady condition of a platform.
func setIdentity(sp *lasuitev1alpha1.SuitePlatform, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
		Status: status, ObservedGeneration: sp.Generation, Reason: reason, Message: msg})
}

// applyOwned applies obj with server-side apply, owned by the SuitePlatform, so that the
// garbage collector deletes it with the platform.
func (r *SuitePlatformReconciler) applyOwned(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	obj *unstructured.Unstructured) error {
	if err := controllerutil.SetControllerReference(sp, obj, r.Scheme); err != nil {
		return err
	}
	return r.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj),
		client.FieldOwner(apply.FieldOwner), client.ForceOwnership)
}
