/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// state is the summary of a reconcile, written as the three standard conditions.
type state int

const (
	// stateAvailable: Available=True, Progressing=False, Degraded=False.
	stateAvailable state = iota
	// stateProgressing: Available=False, Progressing=True, Degraded=False.
	stateProgressing
	// stateDegraded: Available=False, Progressing=False, Degraded=True.
	stateDegraded
	// stateWaiting: Progressing=True, Degraded=False, and Available as it was (False when it was not set): an app that waits for its
	// Suite applies nothing, so its running pods are what they were (F2 of lsn-security on 7a0343e..04ef54c: a rotation of the CA
	// bundle of the platform must not take every running app to Available=False until each Suite writes its Secrets again).
	stateWaiting
)

// conflictRetryDelay is how long to wait before reconciling again after a write conflict.
const conflictRetryDelay = time.Second

// retryOnConflict turns a write conflict, which only means that the cache was older than
// the object, into a quiet retry instead of a logged reconcile error.
func retryOnConflict(result ctrl.Result, err error) (ctrl.Result, error) {
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: conflictRetryDelay}, nil
	}
	return result, err
}

// setState writes Available, Progressing and Degraded for one state, with the same reason
// and message on the three conditions. LastTransitionTime only moves when a status changes.
func setState(conditions *[]metav1.Condition, generation int64, s state, reason, message string) {
	status := func(b bool) metav1.ConditionStatus {
		if b {
			return metav1.ConditionTrue
		}
		return metav1.ConditionFalse
	}
	conds := map[string]bool{
		lasuitev1alpha1.ConditionAvailable:   s == stateAvailable,
		lasuitev1alpha1.ConditionProgressing: s == stateProgressing || s == stateWaiting,
		lasuitev1alpha1.ConditionDegraded:    s == stateDegraded,
	}
	if s == stateWaiting && meta.FindStatusCondition(*conditions, lasuitev1alpha1.ConditionAvailable) != nil {
		delete(conds, lasuitev1alpha1.ConditionAvailable)
	}
	for condType, on := range conds {
		meta.SetStatusCondition(conditions, metav1.Condition{
			Type:               condType,
			Status:             status(on),
			ObservedGeneration: generation,
			Reason:             reason,
			Message:            message,
		})
	}
}

// setProviders writes ProviderAvailable for the managed components among kinds and
// returns the problem of each component, and when to check again a provider that is being
// installed (0 when none is). extra adds the problems of other providers, such as the
// Keycloak operator. On a discovery error it sets the condition to Unknown and returns the
// error.
func setProviders(ctx context.Context, checker platform.ProviderChecker, conditions *[]metav1.Condition,
	generation int64, components map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component,
	kinds []lasuitev1alpha1.ComponentKind, extra ...string) (map[lasuitev1alpha1.ComponentKind]string, time.Duration, error) {
	cond := metav1.Condition{Type: lasuitev1alpha1.ConditionProviderAvailable, ObservedGeneration: generation}
	missing, retry, err := platform.CheckProviders(ctx, checker, components, kinds)
	var msgs []string
	for _, k := range kinds {
		if m := missing[k]; m != "" {
			msgs = append(msgs, m)
		}
	}
	for _, m := range extra {
		if m != "" {
			msgs = append(msgs, m)
		}
	}
	switch {
	case err != nil:
		// A fixed text, the error in the log and returned (F5 of lsn-main's list on 2fbec518).
		logf.FromContext(ctx).Error(err, "cannot check the providers of the managed components")
		cond.Status, cond.Reason, cond.Message = metav1.ConditionUnknown, lasuitev1alpha1.ReasonDetectionFailed,
			"the operator cannot read the providers that the cluster serves (the operator log has the error)"
	case len(msgs) > 0:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, lasuitev1alpha1.ReasonProviderMissing,
			strings.Join(msgs, "; ")
	default:
		cond.Status, cond.Reason, cond.Message = metav1.ConditionTrue, lasuitev1alpha1.ReasonReconciled,
			"the providers of the managed components are installed"
	}
	meta.SetStatusCondition(conditions, cond)
	return missing, retry, err
}

// sooner returns the shorter of two requeue delays, 0 meaning none.
func sooner(a, b time.Duration) time.Duration {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

// watchProviders makes a controller forget the discovered providers and reconcile every
// object of list when a provider CustomResourceDefinition is created, changed or deleted.
func watchProviders(b *builder.TypedBuilder[reconcile.Request], c client.Client, checker platform.ProviderChecker,
	list client.ObjectList, requests func(client.ObjectList) []reconcile.Request) *builder.TypedBuilder[reconcile.Request] {
	crd := &metav1.PartialObjectMetadata{}
	crd.SetGroupVersionKind(platform.CRDGVK)
	names := platform.CRDNames()
	return b.WatchesMetadata(crd, handler.EnqueueRequestsFromMapFunc(
		func(ctx context.Context, _ client.Object) []reconcile.Request {
			checker.Invalidate()
			if err := c.List(ctx, list); err != nil {
				return nil
			}
			return requests(list)
		}),
		builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {
			return slices.Contains(names, obj.GetName())
		})))
}

// patchFinalizer adds or removes the finalizer of the operator with a patch of the
// metadata only. An update would send the whole object as the Go type writes it, and an
// optional object field that the user left out, such as a Suite's apps, would come back
// as {}: a spec change that bumps the generation.
func patchFinalizer(ctx context.Context, c client.Client, obj client.Object, add bool) error {
	orig, ok := obj.DeepCopyObject().(client.Object)
	if !ok {
		return fmt.Errorf("%T is not a client.Object", obj)
	}
	if add {
		controllerutil.AddFinalizer(obj, lasuitev1alpha1.Finalizer)
	} else {
		controllerutil.RemoveFinalizer(obj, lasuitev1alpha1.Finalizer)
	}
	return c.Patch(ctx, obj, client.MergeFromWithOptions(orig, client.MergeFromWithOptimisticLock{}))
}

// settleConditions gives each condition of now the transition time that it had in before when its status is the same: a
// reconcile that goes through several states in one pass (Available, then Progressing) leaves the status that it read,
// except for the times, and the status must then be left as it is. The time of a condition is the time its status last
// changed, not the time of the last pass.
func settleConditions(before, now []metav1.Condition) []metav1.Condition {
	if now == nil {
		return nil
	}
	out := make([]metav1.Condition, len(now))
	for i, c := range now {
		if old := meta.FindStatusCondition(before, c.Type); old != nil && old.Status == c.Status {
			c.LastTransitionTime = old.LastTransitionTime
		}
		out[i] = c
	}
	return out
}
