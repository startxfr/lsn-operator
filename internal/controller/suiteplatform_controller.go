/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"

	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// SuitePlatformReconciler reconciles a SuitePlatform object
type SuitePlatformReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms/finalizers,verbs=update

// Reconcile is empty in v0.1: the API types exist, reconciliation does not. v0.2 adds the
// finalizer, observedGeneration and the Available, Progressing and Degraded conditions
// (docs/wp/WP-0001-bootstrap-operator-project.md).
func (r *SuitePlatformReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	_ = logf.FromContext(ctx)

	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *SuitePlatformReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&lasuitev1alpha1.SuitePlatform{}).
		Named("suiteplatform").
		Complete(r)
}
