/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apply"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// keycloakPoll is when to look at a Keycloak resource again while it is not ready: the
// operator does not watch it, since its API may not be served when the operator starts.
const keycloakPoll = 30 * time.Second

// +kubebuilder:rbac:groups=k8s.keycloak.org,resources=keycloaks,verbs=get;list;watch;create;update;patch;delete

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
	cond := metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady, ObservedGeneration: sp.Generation,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled, Message: msg}
	var poll time.Duration
	if !ready {
		cond.Status, cond.Reason, poll = metav1.ConditionFalse, lasuitev1alpha1.ReasonComponentNotReady, keycloakPoll
	}
	meta.SetStatusCondition(&sp.Status.Conditions, cond)
	return poll, nil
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
