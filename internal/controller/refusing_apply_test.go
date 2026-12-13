/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"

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
}

func (c refusingApply) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	if named, ok := obj.(interface{ GetName() string }); ok && named.GetName() == c.name {
		return apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "networkpolicies"}, c.name,
			errAdmissionDenied)
	}
	return c.Client.Apply(ctx, obj, opts...)
}

var errAdmissionDenied = errors.New("admission webhook denied the request: ipBlock 0.0.0.0/0 is not allowed")
