/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSettleConditions(t *testing.T) {
	old := metav1.NewTime(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	now := metav1.NewTime(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	cond := func(typ string, status metav1.ConditionStatus, reason string, at metav1.Time) metav1.Condition {
		return metav1.Condition{Type: typ, Status: status, Reason: reason, LastTransitionTime: at}
	}
	before := []metav1.Condition{cond("A", metav1.ConditionTrue, "R", old), cond("B", metav1.ConditionFalse, "R", old),
		cond("Gone", metav1.ConditionTrue, "R", old)}
	got := settleConditions(before, []metav1.Condition{
		cond("A", metav1.ConditionTrue, "Other", now), // same status, new reason: keeps the time
		cond("B", metav1.ConditionTrue, "R", now),     // changed status: the new time
		cond("New", metav1.ConditionTrue, "R", now),   // added: its own time
	})
	want := map[string]metav1.Time{"A": old, "B": now, "New": now}
	if len(got) != 3 {
		t.Fatalf("conditions = %v", got)
	}
	for _, c := range got {
		if !c.LastTransitionTime.Equal(&metav1.Time{Time: want[c.Type].Time}) {
			t.Errorf("%s: time %v, want %v", c.Type, c.LastTransitionTime, want[c.Type])
		}
	}
	if got[0].Reason != "Other" {
		t.Errorf("the reason was changed: %v", got[0])
	}
	// What was removed stays removed, and nothing before gives nothing, and nil stays nil.
	if got := settleConditions(before, nil); got != nil {
		t.Errorf("settleConditions(before, nil) = %v, want nil", got)
	}
	if got := settleConditions(nil, []metav1.Condition{cond("A", metav1.ConditionTrue, "R", now)}); len(got) != 1 ||
		!got[0].LastTransitionTime.Equal(&now) {
		t.Errorf("without a before: %v", got)
	}
}
