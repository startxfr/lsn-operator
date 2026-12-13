/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"sync"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// externalFailure is what a condition says when the check of an external service of a team failed. It is the same text for every cause
// (a name that does not resolve, a refused connection, a certificate, a wrong password), so that a team that writes the host cannot
// use the status to map a network that it cannot reach: the detail, cut short, is in the log of the operator.
const externalFailure = "cannot connect to the external service (the detail is in the operator log)"

// externalUnreachable logs why the check of an external service failed, and gives the text of the condition. It is for the checks of
// what the cluster admin writes, which are not under the backoff.
func externalUnreachable(ctx context.Context, component string, err error) string {
	logf.FromContext(ctx).Info("the check of an external service failed", "component", component, "error", errText(err))
	return externalFailure
}

// externalOutcome is what became of a check of an external service of a team.
type externalOutcome int

const (
	// outcomeOK: the service answered.
	outcomeOK externalOutcome = iota
	// outcomeFailed: it did not, or it was not asked, since it failed a moment ago: the condition says externalFailure.
	outcomeFailed
	// outcomeCut: the pass had no time for it: nothing is known, and the pass says that it asks again.
	outcomeCut
)

// externalCheck runs the check of a service that a team of namespace names (a PostgreSQL, a Valkey, an OpenSearch). It runs under the
// deadline of the pass and under the names that a team may use (infra.ForTeam), and it is not asked again right after a failure: the
// time to wait doubles from a minute to a quarter of an hour at each failure of the same namespace and component, whatever the team
// edits, so that the status cannot be used to guess a password, and a success starts it again. A call that the deadline cut is no
// failure.
//
// For a failure it gives the text of the condition: the same words whatever the cause, and when the check is asked again, so that an
// admin who fixed a password knows when the Suite notices.
func (st *infraStatus) externalCheck(ctx context.Context, namespace, component string, call func(context.Context) error) (
	externalOutcome, string) {
	if st.outOfTime(ctx, component) {
		return outcomeCut, ""
	}
	key := namespace + "/" + component
	if wait := externalBackoff.remaining(key); wait > 0 {
		st.retry = sooner(st.retry, wait)
		return outcomeFailed, failureText(externalBackoff.now().Add(wait))
	}
	bctx, cancel := withinBudget(ctx)
	defer cancel()
	err := call(infra.ForTeam(bctx, namespace))
	switch {
	case err == nil:
		externalBackoff.reset(key)
		return outcomeOK, ""
	case bctx.Err() != nil && ctx.Err() == nil:
		st.cut(component)
		return outcomeCut, ""
	}
	wait := externalBackoff.failed(key)
	st.retry = sooner(st.retry, wait)
	logf.FromContext(ctx).Info("the check of an external service failed", "component", component, "error", errText(err),
		"askedAgainIn", wait.String())
	return outcomeFailed, failureText(externalBackoff.now().Add(wait))
}

// failureText is externalFailure with the time of the next check, to the minute, in UTC.
func failureText(next time.Time) string {
	return externalFailure + "; next check at " + next.UTC().Add(59*time.Second).Truncate(time.Minute).Format("15:04 MST")
}

// failureBackoff remembers, per namespace and component, how many times in a row a check failed and when it may be asked again.
type failureBackoff struct {
	mu      sync.Mutex
	entries map[string]*backoffEntry
	now     func() time.Time
}

type backoffEntry struct {
	failures int
	until    time.Time
	at       time.Time
}

const (
	backoffFirst   = time.Minute
	backoffMax     = 15 * time.Minute
	backoffEntries = 4096
)

// externalBackoff is shared by the reconcilers of the Suites.
var externalBackoff = &failureBackoff{entries: map[string]*backoffEntry{}, now: time.Now}

// remaining is how long the key must wait before it is asked again, zero if it may be asked.
func (b *failureBackoff) remaining(key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.entries[key]; e != nil {
		return max(e.until.Sub(b.now()), 0)
	}
	return 0
}

// failed records a failure and returns how long to wait. There are at most backoffEntries keys: the oldest goes first.
func (b *failureBackoff) failed(key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	e := b.entries[key]
	if e == nil {
		if len(b.entries) >= backoffEntries {
			var oldest string
			for k, v := range b.entries {
				if oldest == "" || v.at.Before(b.entries[oldest].at) {
					oldest = k
				}
			}
			delete(b.entries, oldest)
		}
		e = &backoffEntry{}
		b.entries[key] = e
	}
	e.failures++
	wait := backoffMax
	if e.failures <= 5 { // 1, 2, 4, 8, 16 minutes: the last is cut to the maximum
		wait = min(backoffFirst<<(e.failures-1), backoffMax)
	}
	e.until, e.at = now.Add(wait), now
	return wait
}

// reset forgets the failures of a key: the service answered.
func (b *failureBackoff) reset(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.entries, key)
}

// forget drops everything, for the tests.
func (b *failureBackoff) forget() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = map[string]*backoffEntry{}
}
