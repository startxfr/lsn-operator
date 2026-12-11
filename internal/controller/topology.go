/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"sync"

	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/startxfr/lsn-operator/internal/platform"
)

// singleNodeCache remembers whether the OpenShift control plane runs on a single node.
// The topology is fixed at install, so the first answer is kept for the life of the
// operator: a later failed read never changes the decision. Until a read succeeds, the
// cluster is taken as multi-node, the default of ADR-0020.
type singleNodeCache struct {
	mu     sync.Mutex
	known  bool
	single bool
}

// get returns whether the control plane runs on a single node, and first is true on the
// call that made the decision. A failed read (no RBAC, NotFound, any API error) returns
// false and is tried again on the next call.
func (c *singleNodeCache) get(ctx context.Context, reader client.Reader) (single, first bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.known {
		return c.single, false
	}
	t, err := platform.ControlPlaneTopology(ctx, reader)
	if err != nil {
		logf.FromContext(ctx).V(1).Info("control plane topology unknown, taken as multi-node", "error", err.Error())
		return false, false
	}
	c.known, c.single = true, t == platform.TopologySingleReplica
	return c.single, true
}
