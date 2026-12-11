/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// InfrastructureGVK is the cluster-wide Infrastructure of OpenShift. Its object is named
// cluster.
var InfrastructureGVK = schema.GroupVersionKind{Group: "config.openshift.io", Version: "v1", Kind: "Infrastructure"}

// TopologySingleReplica is the controlPlaneTopology of a single-node OpenShift.
const TopologySingleReplica = "SingleReplica"

// ControlPlaneTopology reads status.controlPlaneTopology of Infrastructure/cluster:
// SingleReplica on a single-node OpenShift, HighlyAvailable otherwise. It is set at
// install and never changes. The object is read as unstructured, so that the operator
// does not depend on the OpenShift API types.
func ControlPlaneTopology(ctx context.Context, reader client.Reader) (string, error) {
	infra := &unstructured.Unstructured{}
	infra.SetGroupVersionKind(InfrastructureGVK)
	if err := reader.Get(ctx, client.ObjectKey{Name: "cluster"}, infra); err != nil {
		return "", fmt.Errorf("read Infrastructure cluster: %w", err)
	}
	t, _, err := unstructured.NestedString(infra.Object, "status", "controlPlaneTopology")
	if err != nil {
		return "", fmt.Errorf("read Infrastructure cluster: %w", err)
	}
	if t == "" {
		return "", fmt.Errorf("read Infrastructure cluster: no status.controlPlaneTopology")
	}
	return t, nil
}
