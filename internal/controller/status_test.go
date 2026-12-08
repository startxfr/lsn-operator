/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"errors"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
)

func TestRetryOnConflict(t *testing.T) {
	gr := schema.GroupResource{Group: "lasuite.startx.fr", Resource: "suiteplatforms"}

	result, err := retryOnConflict(ctrl.Result{}, apierrors.NewConflict(gr, "e2e", errors.New("modified")))
	if err != nil || result.RequeueAfter != conflictRetryDelay {
		t.Errorf("conflict: got %+v, %v; want a retry after %s and no error", result, err, conflictRetryDelay)
	}

	other := errors.New("boom")
	if _, err := retryOnConflict(ctrl.Result{}, other); !errors.Is(err, other) {
		t.Errorf("other error: got %v, want %v", err, other)
	}

	want := ctrl.Result{RequeueAfter: namespaceRetryDelay}
	if result, err := retryOnConflict(want, nil); err != nil || result != want {
		t.Errorf("success: got %+v, %v; want %+v", result, err, want)
	}
}
