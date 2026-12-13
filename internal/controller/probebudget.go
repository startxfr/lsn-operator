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

// probePassBudget is how much time the probes of the services that a team names may take in one pass of the reconcile of a Suite.
// Each probe is bounded by itself, but a Suite has several buckets, and a server that never answers would hold the worker for the
// sum of them, every minute, for as many Suites as point at it. Once the budget is used the pass asks no more: what was not asked
// is pending, and the pass is asked again soon. The condition never depends on a slow server.
var probePassBudget = 6 * time.Second

// probeBudget is the time that the probes of a pass have used.
type probeBudget struct {
	mu    sync.Mutex
	used  time.Duration
	limit time.Duration
}

type probeBudgetKey struct{}

// withProbeBudget gives a pass a budget of limit.
func withProbeBudget(ctx context.Context, limit time.Duration) context.Context {
	return context.WithValue(ctx, probeBudgetKey{}, &probeBudget{limit: limit})
}

// budgetLeft tells whether the pass may still ask a service; a pass with no budget has no limit.
func budgetLeft(ctx context.Context) bool {
	b, _ := ctx.Value(probeBudgetKey{}).(*probeBudget)
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used < b.limit
}

// spendBudget adds the time since start to what the pass has used.
func spendBudget(ctx context.Context, start time.Time) {
	if b, _ := ctx.Value(probeBudgetKey{}).(*probeBudget); b != nil {
		b.mu.Lock()
		b.used += time.Since(start)
		b.mu.Unlock()
	}
}
