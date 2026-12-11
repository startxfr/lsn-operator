/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// topologyReader answers the read of Infrastructure/cluster with its next answer: a
// topology, or an error when empty.
type topologyReader struct{ answers []string }

func (r *topologyReader) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	next := r.answers[0]
	r.answers = r.answers[1:]
	if next == "" {
		return errors.New("forbidden")
	}
	return unstructured.SetNestedField(obj.(*unstructured.Unstructured).Object, next, "status", "controlPlaneTopology")
}

func (r *topologyReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("not used")
}

// TestSingleNodeCache checks that a failed read means multi-node and is tried again, and
// that the first answer is kept: a later failed read never turns the budgets back on.
func TestSingleNodeCache(t *testing.T) {
	ctx := context.Background()
	r := &topologyReader{answers: []string{"", "SingleReplica", ""}}
	var c singleNodeCache
	for i, want := range []struct{ single, first bool }{{false, false}, {true, true}, {true, false}, {true, false}} {
		if single, first := c.get(ctx, r); single != want.single || first != want.first {
			t.Errorf("call %d: get() = %v, %v, want %v, %v", i, single, first, want.single, want.first)
		}
	}
	if len(r.answers) != 1 {
		t.Errorf("reads after the topology was known: %d answers left, want 1", len(r.answers))
	}

	r = &topologyReader{answers: []string{"HighlyAvailable"}}
	var ha singleNodeCache
	if single, first := ha.get(ctx, r); single || !first {
		t.Errorf("HighlyAvailable: get() = %v, %v, want false, true", single, first)
	}
}
