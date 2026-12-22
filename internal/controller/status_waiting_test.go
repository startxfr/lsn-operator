/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestWaitingKeepsAvailable checks F2 of lsn-security on 7a0343e..04ef54c: an app that waits for its Suite (stateWaiting) is
// Progressing, not Degraded, and keeps Available as it was, since it applies nothing and its pods run as before; with no Available yet
// it is False.
func TestWaitingKeepsAvailable(t *testing.T) {
	get := func(c []metav1.Condition, typ string) metav1.ConditionStatus {
		if x := meta.FindStatusCondition(c, typ); x != nil {
			return x.Status
		}
		return ""
	}
	var c []metav1.Condition
	setState(&c, 1, stateWaiting, lasuitev1alpha1.ReasonComponentNotReady, "waiting")
	if get(c, lasuitev1alpha1.ConditionAvailable) != metav1.ConditionFalse ||
		get(c, lasuitev1alpha1.ConditionProgressing) != metav1.ConditionTrue ||
		get(c, lasuitev1alpha1.ConditionDegraded) != metav1.ConditionFalse {
		t.Fatalf("a first wait: %+v", c)
	}
	setState(&c, 2, stateAvailable, lasuitev1alpha1.ReasonReconciled, "ok")
	setState(&c, 3, stateWaiting, lasuitev1alpha1.ReasonComponentNotReady, "waiting")
	if get(c, lasuitev1alpha1.ConditionAvailable) != metav1.ConditionTrue {
		t.Errorf("a wait after Available: Available %s", get(c, lasuitev1alpha1.ConditionAvailable))
	}
	if get(c, lasuitev1alpha1.ConditionProgressing) != metav1.ConditionTrue || get(c, lasuitev1alpha1.ConditionDegraded) != metav1.ConditionFalse {
		t.Errorf("a wait after Available: %+v", c)
	}
	setState(&c, 4, stateDegraded, lasuitev1alpha1.ReasonInvalidSpec, "bad")
	setState(&c, 5, stateWaiting, lasuitev1alpha1.ReasonComponentNotReady, "waiting")
	if get(c, lasuitev1alpha1.ConditionAvailable) != metav1.ConditionFalse || get(c, lasuitev1alpha1.ConditionDegraded) != metav1.ConditionFalse {
		t.Errorf("a wait after Degraded: %+v", c)
	}
}
