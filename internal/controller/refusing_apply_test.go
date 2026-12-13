/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"

	networkingv1 "k8s.io/api/networking/v1"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// refusingApply is a client whose server-side apply of one object, by name, is refused as an
// admission policy (Gatekeeper, Kyverno) would refuse it.
type refusingApply struct {
	client.Client
	name string
	// varying makes the text of the refusal change at every call, as an admission webhook that adds a request id does
	varying *int
	// fail, when set, is the error of the apply instead of a refusal (a timeout, a dial error)
	fail error
}

func (c refusingApply) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	if named, ok := obj.(interface{ GetName() string }); ok && named.GetName() == c.name {
		if c.fail != nil {
			return c.fail
		}
		cause := errAdmissionDenied
		if c.varying != nil {
			*c.varying++
			cause = fmt.Errorf("%w (request %d)", errAdmissionDenied, *c.varying)
		}
		return apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "networkpolicies"}, c.name, cause)
	}
	return c.Client.Apply(ctx, obj, opts...)
}

var errAdmissionDenied = errors.New("admission webhook denied the request: ipBlock 0.0.0.0/0 is not allowed")

// listFailing is a client that cannot list NetworkPolicies.
type listFailing struct{ client.Client }

func (c listFailing) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*networkingv1.NetworkPolicyList); ok {
		return errors.New("the API server is not answering")
	}
	return c.Client.List(ctx, list, opts...)
}

// recordedEvents is an event recorder that keeps the notes.
type recordedEvents struct{ notes []string }

func (e *recordedEvents) Eventf(_, _ runtime.Object, _, _, _, note string, args ...any) {
	e.notes = append(e.notes, fmt.Sprintf(note, args...))
}

// getFailing is a client that cannot read a NetworkPolicy.
type getFailing struct{ client.Client }

func (c getFailing) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*networkingv1.NetworkPolicy); ok {
		return errors.New("the API server is not answering")
	}
	return c.Client.Get(ctx, key, obj, opts...)
}
