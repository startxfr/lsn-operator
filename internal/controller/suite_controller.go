/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// SuiteReconciler reconciles a Suite object.
type SuiteReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Providers checks the providers of the managed components of the Suite.
	Providers platform.ProviderChecker
}

// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suites/finalizers,verbs=update
// +kubebuilder:rbac:groups=lasuite.startx.fr,resources=suiteplatforms,verbs=get;list;watch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch

// Reconcile follows the SuitePlatform of a Suite (WP-0001, v0.2). The Suite is Available
// when its platform is. Apps are reconciled from v0.3, and the deletion policy is honoured
// once the Suite creates objects; in v0.2 the finalizer has nothing to clean up.
func (r *SuiteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return retryOnConflict(ctrl.Result{}, r.reconcile(ctx, req))
}

func (r *SuiteReconciler) reconcile(ctx context.Context, req ctrl.Request) error {
	s := &lasuitev1alpha1.Suite{}
	if err := r.Get(ctx, req.NamespacedName, s); err != nil {
		return client.IgnoreNotFound(err)
	}

	if !s.DeletionTimestamp.IsZero() {
		if controllerutil.RemoveFinalizer(s, lasuitev1alpha1.Finalizer) {
			logf.FromContext(ctx).Info("nothing to clean up in v0.2", "deletionPolicy", s.Spec.DeletionPolicy)
			return r.Update(ctx, s)
		}
		return nil
	}

	if controllerutil.AddFinalizer(s, lasuitev1alpha1.Finalizer) {
		if err := r.Update(ctx, s); err != nil {
			return err
		}
	}

	sp, err := r.followPlatform(ctx, s)
	if err != nil {
		return err
	}
	var checkErr error
	if sp != nil {
		checkErr = setProviders(ctx, r.Providers, &s.Status.Conditions, s.Generation,
			infra.Effective(sp.Spec.Components, s.Spec.Components), infra.Needed(s.Spec.Apps))
	}
	s.Status.ObservedGeneration = s.Generation
	if err := r.Status().Update(ctx, s); err != nil {
		return err
	}
	return checkErr
}

// followPlatform sets the conditions of the Suite from its SuitePlatform, and returns the
// platform when it exists.
func (r *SuiteReconciler) followPlatform(ctx context.Context, s *lasuitev1alpha1.Suite) (*lasuitev1alpha1.SuitePlatform, error) {
	name := s.Spec.PlatformRef.Name
	sp := &lasuitev1alpha1.SuitePlatform{}
	err := r.Get(ctx, client.ObjectKey{Name: name}, sp)
	switch {
	case apierrors.IsNotFound(err):
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotFound,
			fmt.Sprintf("SuitePlatform %s does not exist", name))
		return nil, nil
	case err != nil:
		return nil, err
	case !sp.DeletionTimestamp.IsZero():
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("SuitePlatform %s is being deleted", name))
		return sp, nil
	}

	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c != nil &&
		c.Status == metav1.ConditionTrue {
		setState(&s.Status.Conditions, s.Generation, stateDegraded, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("SuitePlatform %s is degraded: %s", name, c.Message))
		return sp, nil
	}
	if !meta.IsStatusConditionTrue(sp.Status.Conditions, lasuitev1alpha1.ConditionAvailable) {
		setState(&s.Status.Conditions, s.Generation, stateProgressing, lasuitev1alpha1.ReasonPlatformNotReady,
			fmt.Sprintf("waiting for SuitePlatform %s to be available", name))
		return sp, nil
	}
	setState(&s.Status.Conditions, s.Generation, stateAvailable, lasuitev1alpha1.ReasonReconciled,
		fmt.Sprintf("SuitePlatform %s is available; apps are reconciled from v0.3", name))
	return sp, nil
}

// SetupWithManager sets up the controller with the Manager. A change of a SuitePlatform
// reconciles the Suites that reference it.
func (r *SuiteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := watchProviders(ctrl.NewControllerManagedBy(mgr), r.Client, r.Providers, &lasuitev1alpha1.SuiteList{},
		func(l client.ObjectList) []reconcile.Request {
			items := l.(*lasuitev1alpha1.SuiteList).Items
			requests := make([]reconcile.Request, 0, len(items))
			for _, s := range items {
				requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&s)})
			}
			return requests
		})
	return b.
		For(&lasuitev1alpha1.Suite{}).
		Watches(&lasuitev1alpha1.SuitePlatform{}, handler.EnqueueRequestsFromMapFunc(
			func(ctx context.Context, obj client.Object) []reconcile.Request {
				list := &lasuitev1alpha1.SuiteList{}
				if err := r.List(ctx, list); err != nil {
					logf.FromContext(ctx).Error(err, "cannot list the Suites of a SuitePlatform", "platform", obj.GetName())
					return nil
				}
				var requests []reconcile.Request
				for _, s := range list.Items {
					if s.Spec.PlatformRef.Name == obj.GetName() {
						requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&s)})
					}
				}
				return requests
			})).
		Named("suite").
		Complete(r)
}
