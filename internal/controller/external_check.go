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

// externalCheck runs the check of a service that is named by a Suite: a PostgreSQL, a Valkey, an OpenSearch. target says which one (the
// host, the port and the user, never the password), and team whether a team wrote it in its Suite, as against a default of the
// platform, which the cluster admin writes and which is neither read as a name of a team nor put off by its failures.
//
// A check of a team runs under the deadline of the pass and under the names that a team may use (infra.ForTeam). It is not asked again
// right after a failure: the time to wait doubles from a minute to a quarter of an hour at each failure of the same namespace,
// component and target, whatever the team edits, and only a success of that same target starts it again. A namespace also has a budget
// of failed checks for an hour, across all its targets and components, which no success gives back: several names for one victim, or
// several Suites, do not add up to a faster guess. The status cannot be used to guess a password. A call that the deadline cut is no
// failure.
//
// For a failure it gives the text of the condition: the same words whatever the cause, and when the check is asked again, so that an
// admin who fixed a password knows when the Suite notices.
func (st *infraStatus) externalCheck(ctx context.Context, namespace, component, target string, team bool,
	call func(context.Context) error) (externalOutcome, string) {
	if st.outOfTime(ctx, component) {
		return outcomeCut, ""
	}
	if !team {
		return st.runUnderTheDeadline(ctx, component, call)
	}
	key := bucketKey(namespace, component, target)
	if wait := externalBackoff.remaining(key, namespace); wait > 0 {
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
	case ctx.Err() != nil:
		return outcomeCut, "" // the reconcile itself was stopped: nothing is known of the service, and nothing is said
	case bctx.Err() != nil:
		st.cut(component)
		return outcomeCut, ""
	}
	wait := externalBackoff.failed(key, namespace)
	st.retry = sooner(st.retry, wait)
	logf.FromContext(ctx).Info("the check of an external service failed", "component", component, "error", errText(err),
		"askedAgainIn", wait.String())
	return outcomeFailed, failureText(externalBackoff.now().Add(wait))
}

// runUnderTheDeadline is the check of a service that the cluster admin wrote: the deadline of the pass, and no rule on the names, no
// wait after a failure.
func (st *infraStatus) runUnderTheDeadline(ctx context.Context, component string, call func(context.Context) error) (externalOutcome, string) {
	bctx, cancel := withinBudget(ctx)
	defer cancel()
	err := call(bctx)
	switch {
	case err == nil:
		return outcomeOK, ""
	case ctx.Err() != nil:
		return outcomeCut, ""
	case bctx.Err() != nil:
		st.cut(component)
		return outcomeCut, ""
	}
	return outcomeFailed, externalUnreachable(ctx, component, err)
}

// failureText is externalFailure with the time of the next check, to the minute, in UTC.
func failureText(next time.Time) string {
	return externalFailure + "; next check at " + next.UTC().Add(59*time.Second).Truncate(time.Minute).Format("15:04 MST")
}

// failureBackoff remembers, per key (a namespace, a component and a target), how many times in a row a check failed and when it may be
// asked again, and, per namespace, the failures of the last hour.
type failureBackoff struct {
	mu         sync.Mutex
	entries    map[string]*backoffEntry
	namespaces map[string][]time.Time
	now        func() time.Time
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
	// namespaceFailures is how many checks of a namespace may fail in namespaceWindow: past it, every check of the namespace waits for the
	// window to give one back. A success does not give it back.
	namespaceFailures = 10
	namespaceWindow   = time.Hour
)

// externalBackoff is shared by the reconcilers of the Suites.
var externalBackoff = newFailureBackoff()

func newFailureBackoff() *failureBackoff {
	return &failureBackoff{entries: map[string]*backoffEntry{}, namespaces: map[string][]time.Time{}, now: time.Now}
}

// remaining is how long the key must wait before it is asked again, zero if it may be asked: the longer of its own wait and, when the
// namespace has used its failures, the time until the oldest of them leaves the window.
func (b *failureBackoff) remaining(key, namespace string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	var wait time.Duration
	if e := b.entries[key]; e != nil {
		wait = e.until.Sub(now)
	}
	if recent := b.recent(namespace, now); len(recent) >= namespaceFailures {
		wait = max(wait, recent[0].Add(namespaceWindow).Sub(now))
	}
	return max(wait, 0)
}

// recent is the failures of the namespace that are still in the window, the caller holding the lock.
func (b *failureBackoff) recent(namespace string, now time.Time) []time.Time {
	kept := b.namespaces[namespace][:0]
	for _, at := range b.namespaces[namespace] {
		if now.Sub(at) < namespaceWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) == 0 {
		delete(b.namespaces, namespace)
		return nil
	}
	b.namespaces[namespace] = kept
	return kept
}

// failed records a failure and returns how long to wait. There are at most backoffEntries keys, and as many namespaces: the oldest go
// first.
func (b *failureBackoff) failed(key, namespace string) time.Duration {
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
	if _, known := b.namespaces[namespace]; !known && len(b.namespaces) >= backoffEntries {
		for ns := range b.namespaces {
			b.recent(ns, now) // forgets the namespaces whose failures are out of the window
		}
		for ns := range b.namespaces { // still full: a flood of namespaces, any one goes
			if len(b.namespaces) < backoffEntries {
				break
			}
			delete(b.namespaces, ns)
		}
	}
	b.namespaces[namespace] = append(b.recent(namespace, now), now)
	if recent := b.namespaces[namespace]; len(recent) >= namespaceFailures {
		wait = max(wait, recent[0].Add(namespaceWindow).Sub(now))
	}
	return wait
}

// reset forgets the failures of a key: the service answered. The failures of its namespace stay.
func (b *failureBackoff) reset(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.entries, key)
}

// forget drops everything, for the tests.
func (b *failureBackoff) forget() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries, b.namespaces = map[string]*backoffEntry{}, map[string][]time.Time{}
}
