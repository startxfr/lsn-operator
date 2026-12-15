/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"sync"
	"time"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// probePassBudget is how much time the checks of the services that a team names may take in one pass of the reconcile of a Suite:
// the object storage, the backup buckets, PostgreSQL, Valkey and OpenSearch together. Each check is bounded by itself, but a Suite has
// several, and a server that never answers would hold the worker for the sum of them, every pass, for as many Suites as point at it.
// It is a deadline, not a count: a check of a team starts only with the time of a check left (callRoom) and then runs under a timeout of its
// own; the checks of the platform and a pass that waits for the call of another worker for a key of the platform are cut at the deadline.
// What was not asked is pending, and the pass is asked again soon: the condition never depends on a slow server.
var probePassBudget = 12 * time.Second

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

// startBudget starts the deadline of the checks of the pass, if it was not started: the first check of a pass, whatever it is, starts it.
func startBudget(ctx context.Context) {
	if d, ok := ctx.Value(probeDeadlineKey{}).(*probeDeadline); ok {
		d.start()
	}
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

// left is how much time the checks of the pass have left: all of it when none has started.
func (d *probeDeadline) left() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.started {
		return d.limit
	}
	return time.Until(d.at)
}

// teamCallTimeout is the time that a call of a team may take once it started (a variable for the tests, which make it a few milliseconds).
var teamCallTimeout = infra.CheckTimeout

// callRoomNeeded is the time that a check of a team needs left in the pass to start (a variable for the tests, which make a pass of a few
// milliseconds).
var callRoomNeeded = infra.CheckTimeout + time.Second

// callRoom tells whether a check of a team may start: the pass has time, and at least the time that a check may take (infra.CheckTimeout)
// and a second more, which is the margin that keeps the call from ending after the pass, whatever the scheduler does.
// A call that starts with less would be cut by the deadline of the pass, and a cut is neutral: a team could make a target cost nothing by
// making the pass late with a slow service of its own, and a library that retries would send ten requests for it. A check that starts
// is ended by its own timeout, which is an answer. A pass with no deadline always has room.
func callRoom(ctx context.Context) bool {
	if !budgetLeft(ctx) {
		return false
	}
	if d, ok := ctx.Value(probeDeadlineKey{}).(*probeDeadline); ok {
		return d.left() >= callRoomNeeded
	}
	return true
}
