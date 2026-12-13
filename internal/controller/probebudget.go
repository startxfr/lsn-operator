/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"sync"
	"time"
)

// probePassBudget is how much time the checks of the services that a team names may take in one pass of the reconcile of a Suite:
// the object storage, the backup buckets, PostgreSQL, Valkey and OpenSearch together. Each check is bounded by itself, but a Suite has
// several, and a server that never answers would hold the worker for the sum of them, every pass, for as many Suites as point at it.
// It is a deadline, not a count: a check that is running when it passes is cut, and a pass that waits for the check of another worker
// (one call at a time for a key) is cut with it. What was not asked is pending, and the pass is asked again soon: the condition never
// depends on a slow server.
var probePassBudget = 6 * time.Second

type probeDeadlineKey struct{}

// probeDeadline is the deadline of the checks of a pass, which starts at the first check: what the pass does before it (reads of the
// cluster) does not use it.
type probeDeadline struct {
	mu      sync.Mutex
	limit   time.Duration
	at      time.Time
	started bool
}

func (d *probeDeadline) start() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.started {
		d.started, d.at = true, time.Now().Add(d.limit)
	}
	return d.at
}

// over tells whether the deadline was started and has passed.
func (d *probeDeadline) over() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.started && !time.Now().Before(d.at)
}

// withProbeBudget gives a pass a deadline for its checks. The context that it returns has no deadline of its own: what the pass writes
// to the cluster is not cut. A check calls withinBudget to get the one that it runs under.
func withProbeBudget(ctx context.Context, limit time.Duration) context.Context {
	return context.WithValue(ctx, probeDeadlineKey{}, &probeDeadline{limit: limit})
}

// withinBudget is the context under which a check of a service that a team names runs: cut at the deadline of the pass, which this
// call starts if no check did. A pass with no budget has no deadline.
func withinBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	if d, ok := ctx.Value(probeDeadlineKey{}).(*probeDeadline); ok {
		return context.WithDeadline(ctx, d.start())
	}
	return ctx, func() {}
}

// budgetLeft tells whether the pass may still ask a service.
func budgetLeft(ctx context.Context) bool {
	if d, ok := ctx.Value(probeDeadlineKey{}).(*probeDeadline); ok {
		if d.over() {
			return false
		}
	}
	return ctx.Err() == nil
}
