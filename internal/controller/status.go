/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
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
	for condType, on := range map[string]bool{
		lasuitev1alpha1.ConditionAvailable:   s == stateAvailable,
		lasuitev1alpha1.ConditionProgressing: s == stateProgressing,
		lasuitev1alpha1.ConditionDegraded:    s == stateDegraded,
	} {
		meta.SetStatusCondition(conditions, metav1.Condition{
			Type:               condType,
			Status:             status(on),
			ObservedGeneration: generation,
			Reason:             reason,
			Message:            message,
		})
	}
}
