/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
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
// host, the port and the user, and the database for a PostgreSQL, never the password), and team whether a team wrote it in its Suite, as
// against a default of the platform, which the cluster admin writes and which is neither read as a name of a team nor put off by its
// failures.
//
// A check of a team runs under the deadline of the pass and under the names that a team may use (infra.ForTeam). It is not asked again
// right after a failure: the time to wait doubles from a minute to a quarter of an hour at each failure of the same namespace,
// component and target, whatever the team edits, and only a success of that same target starts it again. Only one worker asks a target
// at a time. A namespace also has a budget of failed checks for an hour, across all its targets and components, which no success gives
// back: several names for one victim, or several Suites, do not add up to a faster guess. The budget stops the targets that have not
// answered in the hour, so that a service that works stays checked while another of the namespace is misconfigured. This is a brake on a
// fast guess of a password (at most twenty tries an hour for a namespace, more for the namespaces of one tenant), not a proof against it. A call that the deadline cut is no
// failure.
//
// For a failure it gives the text of the condition: the same words whatever the cause, and when the check is asked again, so that an
// admin who fixed a password knows when the Suite notices.
func (st *infraStatus) externalCheck(ctx context.Context, namespace, component, target string, team bool,
	call func(context.Context) error) (externalOutcome, string) {
	return st.externalCheckWith(ctx, namespace, component, target, "", team, call)
}

// externalCheckWith is externalCheck for a check whose every input is in inputs (a digest, see verdictInputs): a team's check that
// answered well is not made again for goodFloor to the same inputs, and a change of any of them is another question. With no inputs the
// check is made every time.
func (st *infraStatus) externalCheckWith(ctx context.Context, namespace, component, target, inputs string, team bool,
	call func(context.Context) error) (externalOutcome, string) {
	startBudget(ctx) // the deadline of the pass starts with the first check, whatever it is: a call of a team no longer starts it
	if !team {
		if st.outOfTime(ctx, component) {
			return outcomeCut, ""
		}
		return st.runUnderTheDeadline(ctx, component, call)
	}
	key := bucketKey(namespace, component, normalTarget(target))
	// What costs no time is said whatever the time of the pass: a good answer to these inputs a moment ago is served and the service is not
	// asked, and a key that waits for its failures says so.
	if externalBackoff.good(key, inputs) {
		return outcomeOK, ""
	}
	if wait := externalBackoff.waitOf(key); wait > 0 {
		st.retry = sooner(st.retry, wait)
		return outcomeFailed, failureText(externalBackoff.at().Add(wait))
	}
	// A check that is put off says nothing of the target. A key whose last result is a good answer to these very inputs keeps it, and a Suite
	// that runs does not go to not ready; one that has none is pending.
	kept := externalBackoff.keeps(key, inputs)
	if !budgetLeft(ctx) || !callRoom(ctx) { // a check that the deadline of the pass would cut says nothing of its target: it is not started
		if kept {
			return outcomeOK, ""
		}
		st.cut(component)
		return outcomeCut, ""
	}
	wait, state := externalBackoff.begin(key, namespace)
	switch state {
	case beginSpent:
		// The namespace has used the time that its checks may take: nothing is decided, nothing is written, and it says when it is asked again.
		if kept {
			return outcomeOK, ""
		}
		st.retry = sooner(st.retry, wait)
		st.notReady = append(st.notReady, fmt.Sprintf("%s: not asked again before this time; %s", component,
			nextCheckText(externalBackoff.at().Add(wait))))
		return outcomeCut, ""
	case beginBusy:
		if kept {
			return outcomeOK, ""
		}
		st.notReady = append(st.notReady, component+": the check is under way for another Suite, it is asked again soon")
		st.cuts++ // nothing was asked: it counts as a cut, which grows the delay, and no other pass can reset it by a short retry
		return outcomeCut, ""
	case beginWait:
		st.retry = sooner(st.retry, wait)
		if !externalBackoff.failedBefore(key) {
			// The key never failed: what it waits for is the budget of the namespace, and it is not told that it cannot connect.
			if kept {
				return outcomeOK, ""
			}
			st.notReady = append(st.notReady, fmt.Sprintf("%s: not asked again before this time; %s", component,
				nextCheckText(externalBackoff.at().Add(wait))))
			return outcomeCut, ""
		}
		return outcomeFailed, failureText(externalBackoff.at().Add(wait))
	}
	// The call runs under its own timeout and not under the deadline of the pass: callRoom left it the time, and a call that the deadline cut
	// would be free. Only the stop of the reconcile cuts it.
	bctx, cancel := context.WithTimeout(ctx, teamCallTimeout)
	defer cancel()
	// Whatever happens to the call, even a panic that the controller recovers, the key is released: a reservation that is not ends in a key
	// that is "under way" for ever and a namespace that counts a check that never ends. A panic is a failure of the service (it is what a
	// reply that the check cannot read does), and is charged as one.
	finished := false
	started := time.Now() // the real time of the call is charged to the namespace, a cut one too
	defer func() {
		if !finished {
			externalBackoff.finishFor(key, namespace, callFailed, time.Since(started))
		}
	}()
	err := call(infra.ForTeam(bctx, namespace))
	finished = true
	took := time.Since(started)
	switch {
	case err == nil:
		externalBackoff.finishWith(key, namespace, callOK, took, inputs)
		return outcomeOK, ""
	case ctx.Err() != nil:
		externalBackoff.finishFor(key, namespace, callCut, took) // the reconcile itself was stopped: nothing is known, and nothing is said
		return outcomeCut, ""
	}
	wait = externalBackoff.finishFor(key, namespace, callFailed, took)
	st.retry = sooner(st.retry, wait)
	logf.FromContext(ctx).Info("the check of an external service failed", "component", component, "error", errText(err),
		"askedAgainIn", wait.String())
	return outcomeFailed, failureText(externalBackoff.at().Add(wait))
}

// targetEnds is what the host of a target is cut at, to write it in one way.
var targetEnds = strings.NewReplacer(".:", ":", "./", "/")

// normalTarget writes a target in one way, whatever its case or the final dot of its host: a team that writes a name another way has not
// found another target.
func normalTarget(target string) string {
	return strings.TrimSuffix(targetEnds.Replace(strings.ToLower(target)), ".")
}

// cutByTheDeadline tells whether a call failed because the time of the pass was gone: the deadline is over and the error is the one of
// a deadline or a timeout. A server that answered, with whatever status, is a failure of the service even if the deadline passed a
// moment later.
func cutByTheDeadline(bctx context.Context, err error) bool {
	if bctx.Err() == nil {
		return false
	}
	var network net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &network) && network.Timeout()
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
	case cutByTheDeadline(bctx, err):
		st.cut(component)
		return outcomeCut, ""
	}
	return outcomeFailed, externalUnreachable(ctx, component, err)
}

// failureText is externalFailure with the time of the next check, to the minute, in UTC.
func failureText(next time.Time) string { return externalFailure + "; " + nextCheckText(next) }

// nextCheckText says when a check is asked again, to the minute, in UTC.
func nextCheckText(next time.Time) string {
	return "next check at " + next.UTC().Add(59*time.Second).Truncate(time.Minute).Format("15:04 MST")
}

// failureBackoff remembers, per key (a namespace, a component and a target), how many times in a row a check failed, when it may be asked
// again and when it last answered, and, per namespace, the failures of the last hour and the checks that are under way.
type failureBackoff struct {
	mu         sync.Mutex
	entries    map[string]*backoffEntry
	namespaces map[string]*namespaceBudget
	now        func() time.Time
}

type backoffEntry struct {
	failures int
	until    time.Time
	at       time.Time // the last time that the key was asked: the oldest keys go first
	okAt     time.Time // the last time that the key answered
	// goodAt and goodInputs: when the key last answered well, and a digest of every input of that verdict (the target, the credentials, the
	// TLS settings). An answer that is good is served for goodFloor to the same inputs, and to no others.
	goodAt     time.Time
	goodInputs string
	// okInputs is the digest of the inputs of the last good answer, until a failure of the key: a check that is put off (the namespace
	// has no time, a worker is at it, the pass is out of time) keeps that verdict for okKeep after okAt, and is not shown as not ready.
	okInputs string
	inflight bool
	exempt   bool // the key was exempt from the budget when it was asked
	// namespace is the namespace of the key: a namespace holds at most namespaceEntries keys, and loses its own oldest first.
	namespace string
}

type namespaceBudget struct {
	failures []time.Time
	// at is the last time that the namespace was seen: the oldest namespace that has nothing under way goes first.
	at time.Time
	// exempt are the failures of the keys that were exempt when they were asked: they have a budget of their own.
	exempt []time.Time
	// notThere are the times of the buckets that were not there (a 404 to the HEAD) in the window: a budget of their own, so that a team that
	// creates its buckets late, or guesses names, defers the checks of S3 of its namespace and never its PostgreSQL, Valkey and OpenSearch.
	notThere []time.Time
	pending  int // the checks of the namespace that are under way: each counts as a failure until it answers
	// pendingExempt are the checks under way of the targets that were exempt: each counts against the exempt cap until it answers.
	pendingExempt int
	// spent is the time that the checks of the namespace have taken from the workers, which leaks at the rate of probeBudget an hour:
	// what is over probeBudget is not asked until it has leaked. spentAt is when it was last brought up to date.
	spent   time.Duration
	spentAt time.Time
}

const (
	backoffFirst   = time.Minute
	backoffMax     = 15 * time.Minute
	backoffEntries = 4096
	// namespaceEntries is how many keys a namespace holds: a team that makes up names loses its own. Past backoffEntries in all, the oldest key of the namespace that holds the most goes, so that
	// the namespace that makes them up pays for them before the others do.
	namespaceEntries = 256
	// namespaceFailures is how many checks of a namespace may fail in namespaceWindow: past it, every target of the namespace that did not
	// answer in the window waits for the window to give one back. A success does not give it back. The targets that answered, whose last
	// result is a success, are exempt, and their failures have as many of their own: so a namespace has at most twice this number an hour.
	namespaceFailures = 10
	// namespaceNotThere is how many buckets that are not there a namespace learns of in namespaceWindow: past it, the S3 checks of the
	// namespace wait for the window to give one back, whatever the names that it makes up. Four buckets that a Suite asks for before they are
	// made use about 30 of them in the first hour, through the wait of each key, so the wait of a bucket stays the 1 to 15 minutes of its key.
	namespaceNotThere = 40
	namespaceWindow   = time.Hour
	// goodFloor is how long a good answer of a PostgreSQL, a Valkey or an OpenSearch of a team is served again to the same inputs.
	goodFloor = time.Minute
	// okKeep is how long a check that is put off keeps the good answer that it had to the same inputs: a Suite that runs is not shown as not
	// ready because the namespace has no time, or a worker is at another check, or the pass is out of time.
	okKeep = 30 * time.Minute
)

// probeBudget is the time of the workers that the checks of a namespace may take in an hour, the real time of each call (a cut included).
// An honest namespace never reaches it: four Suites whose services each take eleven seconds (the whole pass of twelve) and that are asked
// every ten minutes take 4 x 6 x 12 = 288 seconds an hour; the budget is twice that, rounded. It is a variable for the tests.
var probeBudget = 10 * time.Minute

// leak brings the time that the namespace has spent up to now.
func (n *namespaceBudget) leak(now time.Time) {
	if !n.spentAt.IsZero() && now.After(n.spentAt) {
		n.spent = max(n.spent-time.Duration(float64(now.Sub(n.spentAt))*float64(probeBudget)/float64(namespaceWindow)), 0)
	}
	n.spentAt = now
}

// over tells whether the namespace has used its time, and how long until it has leaked enough for one more check: never less than a minute.
func (n *namespaceBudget) over() (bool, time.Duration) {
	if probeBudget <= 0 {
		return true, namespaceWindow
	}
	if n.spent < probeBudget {
		return false, 0
	}
	excess := n.spent - probeBudget + time.Second
	return true, min(max(time.Duration(float64(excess)*float64(namespaceWindow)/float64(probeBudget)), time.Minute), namespaceWindow)
}

// namespaceInFlight is how many checks of a team of one namespace may run at the same time: one, so that a namespace holds at most one
// worker of the four with its probes, whatever the number of its Suites. It is a variable for the tests of the budget.
var namespaceInFlight = 1

// beginState is what begin says of a key.
type beginState int

const (
	// beginGo: the key is asked, and is reserved until finish.
	beginGo beginState = iota
	// beginWait: the key waits, for the wait that begin gives.
	beginWait
	// beginBusy: another worker is asking the key.
	beginBusy
	// beginSpent: the namespace has used the time that its checks may take: nothing of it is asked until the time that begin gives.
	beginSpent
)

// callResult is how a call that begin allowed ended.
type callResult int

const (
	callOK callResult = iota
	callFailed
	callCut
	// callNotThere: the bucket was not there. It is charged to the key as a failure, to the budget of the buckets that are not there and not
	// to the one of the failures, and the key earns no exemption.
	callNotThere
)

// externalBackoff is shared by the reconcilers of the Suites.
var externalBackoff = newFailureBackoff()

func newFailureBackoff() *failureBackoff {
	return &failureBackoff{entries: map[string]*backoffEntry{}, namespaces: map[string]*namespaceBudget{}, now: time.Now}
}

// begin says whether the key may be asked now, and reserves it if it may: its own wait is over, no other worker asks it, and the
// namespace has failures left (counting the checks that are under way), unless the key answered within the window, which the failures of
// the others do not stop. The reservation is what keeps the workers that run together from asking more than the budget.
func (b *failureBackoff) begin(key, namespace string) (time.Duration, beginState) {
	return b.beginFor(key, namespace, false)
}

// beginFor is begin for a key of an S3 service when s3 is true: it also waits while the namespace has learned of as many buckets that are not
// there as it may in the window.
func (b *failureBackoff) beginFor(key, namespace string, s3 bool) (time.Duration, beginState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	e := b.entries[key]
	if e == nil {
		b.makeRoom(namespace)
		e = &backoffEntry{namespace: namespace}
		b.entries[key] = e
	}
	if e.inflight {
		return 0, beginBusy
	}
	wait := e.until.Sub(now)
	budget := b.budget(namespace, now)
	if budget == nil { // every namespace holds a check under way or has used its time: this one is not taken in, and waits
		return time.Minute, beginSpent
	}
	if over, until := budget.over(); over {
		return until, beginSpent
	}
	if budget.pending+budget.pendingExempt >= namespaceInFlight { // one check of a namespace at a time: the others of it are asked again soon
		return 0, beginBusy
	}
	// A target is exempt from the budget of the namespace while its last result is an answer: one failure puts it back under it. A name
	// that a team points at its own server and then at a victim would otherwise earn the exemption and spend it.
	exempt := e.answeredRecently(now)
	// The budget of the buckets that are not there stops the keys that are guessing: a bucket that answered is not one of them, and a
	// namespace at the limit does not lose the Suites that work.
	if s3 && !exempt && len(budget.notThere) >= namespaceNotThere {
		return max(budget.notThere[0].Add(namespaceWindow).Sub(now), retryWait), beginWait
	}
	spent, used := budget.failures, len(budget.failures)+budget.pending
	if exempt {
		spent, used = budget.exempt, len(budget.exempt)+budget.pendingExempt
	}
	if used >= namespaceFailures {
		until := now.Add(retryWait) // only checks that are under way: they say soon
		if len(spent) > 0 {
			until = spent[0].Add(namespaceWindow)
		}
		wait = max(wait, until.Sub(now))
	}
	if wait > 0 {
		return wait, beginWait
	}
	e.inflight, e.at, e.exempt = true, now, exempt
	if exempt {
		budget.pendingExempt++
	} else {
		budget.pending++
	}
	return 0, beginGo
}

// finish ends a call that begin allowed. A failure counts against the key and the namespace and gives the wait; an answer starts the wait
// of the key again and keeps the failures of the namespace; a call that was cut counts for nothing.
func (b *failureBackoff) finish(key, namespace string, result callResult) time.Duration {
	return b.finishFor(key, namespace, result, 0)
}

// finishFor is finish for a call that took d of the real time of a worker, whatever its result: the namespace is charged for it.
func (b *failureBackoff) finishFor(key, namespace string, result callResult, d time.Duration) time.Duration {
	return b.finishWith(key, namespace, result, d, "")
}

// finishWith is finishFor for a check whose every input is in inputs: a good answer is marked good in the same step that releases the
// key, so that a failure of the same key by another worker cannot come between the two and be served as good for a minute.
func (b *failureBackoff) finishWith(key, namespace string, result callResult, d time.Duration, inputs string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	e := b.entries[key]
	if e == nil { // forgotten while it ran (the tests): what it reserved is still given back
		if n := b.namespaces[namespace]; n != nil { // the reservation that was made: an ordinary one, or one of an exempt key
			if n.pending > 0 {
				n.pending--
			} else {
				n.pendingExempt = max(n.pendingExempt-1, 0)
			}
		}
		return 0
	}
	e.inflight = false
	budget := b.namespaces[namespace]
	if budget == nil { // never: a namespace with a check under way is not evicted
		budget = b.budget(namespace, now)
		if budget == nil {
			return 0
		}
	}
	budget.leak(now)
	budget.spent += d
	if e.exempt {
		budget.pendingExempt = max(budget.pendingExempt-1, 0)
	} else {
		budget.pending = max(budget.pending-1, 0)
	}
	switch result {
	case callOK:
		e.failures, e.until, e.okAt, e.okInputs = 0, time.Time{}, now, inputs
		if inputs != "" {
			e.goodAt, e.goodInputs = now, inputs
		}
		return 0
	case callCut:
		return 0
	}
	e.goodAt, e.goodInputs, e.okInputs = time.Time{}, "", "" // a failure ends what was good
	e.failures++
	wait := backoffMax
	if e.failures <= 5 { // 1, 2, 4, 8, 16 minutes: the last is cut to the maximum
		wait = min(backoffFirst<<(e.failures-1), backoffMax)
	}
	if result == callNotThere { // its own budget: the failures of the namespace, and the checks that are not S3, are not touched
		budget.notThere = append(budget.notThere, now)
		e.until = now.Add(wait)
		return wait
	}
	spent := &budget.failures
	if e.exempt {
		spent = &budget.exempt
	}
	*spent = append(*spent, now)
	if len(*spent) >= namespaceFailures {
		wait = max(wait, (*spent)[0].Add(namespaceWindow).Sub(now))
	}
	e.until = now.Add(wait)
	return wait
}

// answeredRecently tells whether the last result of the key is an answer, given within the window.
func (e *backoffEntry) answeredRecently(now time.Time) bool {
	return e.failures == 0 && !e.okAt.IsZero() && now.Sub(e.okAt) < namespaceWindow
}

// budget is the budget of a namespace with the failures that are still in the window, the caller holding the lock. There are at most
// backoffEntries namespaces: one that holds nothing goes first.
func (b *failureBackoff) budget(namespace string, now time.Time) *namespaceBudget {
	n := b.namespaces[namespace]
	if n == nil {
		if len(b.namespaces) >= backoffEntries {
			var oldest string
			empty := false // a namespace with an empty budget goes before one that holds failures of the window
			for ns, other := range b.namespaces {
				other.failures, other.exempt, other.notThere = recent(other.failures, now), recent(other.exempt, now), recent(other.notThere, now)
				other.leak(now)
				if other.spent*2 >= probeBudget || len(other.notThere)*2 >= namespaceNotThere || len(other.failures)*2 >= namespaceFailures ||
					len(other.exempt)*2 >= namespaceFailures || other.pending+other.pendingExempt > 0 {
					continue // one that has used half of its time, of its failures or of the buckets that are not there, is not freed: it would start again with all of it
				}
				nothing := len(other.failures)+len(other.exempt)+len(other.notThere) == 0
				if oldest == "" || nothing && !empty || nothing == empty && other.at.Before(b.namespaces[oldest].at) {
					oldest, empty = ns, nothing
				}
			}
			if oldest == "" {
				return nil // nothing may go: the namespace is not taken in, and the caller defers
			}
			delete(b.namespaces, oldest) // the namespace that was seen the longest ago, and has nothing under way, goes
		}
		n = &namespaceBudget{}
		b.namespaces[namespace] = n
	}
	n.at = now
	n.failures, n.exempt, n.notThere = recent(n.failures, now), recent(n.exempt, now), recent(n.notThere, now)
	n.leak(now)
	return n
}

// recent is the failures that are still in the window.
func recent(failures []time.Time, now time.Time) []time.Time {
	kept := failures[:0]
	for _, at := range failures {
		if now.Sub(at) < namespaceWindow {
			kept = append(kept, at)
		}
	}
	return kept
}

// makeRoom drops a key when a namespace holds namespaceEntries (its own oldest) or when there are too many (the oldest of the namespace that
// holds the most, so that a team that makes up names loses its own), the caller holding the lock. A key that is under way stays.
func (b *failureBackoff) makeRoom(namespace string) {
	held := map[string]int{}
	oldest := map[string]string{} // the oldest key that is not under way, per namespace
	for k, v := range b.entries {
		held[v.namespace]++
		if !v.inflight && (oldest[v.namespace] == "" || v.at.Before(b.entries[oldest[v.namespace]].at)) {
			oldest[v.namespace] = k
		}
	}
	switch {
	case held[namespace] >= namespaceEntries && oldest[namespace] != "":
		delete(b.entries, oldest[namespace])
	case len(b.entries) >= backoffEntries:
		largest := ""
		for ns := range oldest { // a namespace with nothing but keys under way has nothing to drop
			if largest == "" || held[ns] > held[largest] || held[ns] == held[largest] &&
				b.entries[oldest[ns]].at.Before(b.entries[oldest[largest]].at) {
				largest = ns
			}
		}
		if largest != "" {
			delete(b.entries, oldest[largest])
		}
	}
}

// waitOf is how long the key waits for its own failures, without asking it.
func (b *failureBackoff) waitOf(key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.entries[key]; e != nil {
		return max(e.until.Sub(b.now()), 0)
	}
	return 0
}

// good tells whether the key answered well within goodFloor to these very inputs.
func (b *failureBackoff) good(key, inputs string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[key]
	return inputs != "" && e != nil && e.goodInputs == inputs && !e.goodAt.IsZero() && b.now().Sub(e.goodAt) < goodFloor
}

// keeps tells whether the last result of the key is a good answer to these inputs, no older than okKeep: what a check that is put off says.
func (b *failureBackoff) keeps(key, inputs string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	e := b.entries[key]
	return inputs != "" && e != nil && e.okInputs == inputs && e.failures == 0 && !e.okAt.IsZero() && now.Sub(e.okAt) < okKeep
}

// inputsKey is a key of this process alone, so that the digest of a password cannot be tried against a list of passwords.
var inputsKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err) // no source of randomness: the operator does not start
	}
	return key
}()

// verdictInputs is a digest of every input of the verdict of a check, so that a good answer is never served for another: a changed
// password, user, endpoint or TLS setting is another digest. It is kept in memory only, and holds nothing that can be read back.
func verdictInputs(parts ...string) string {
	h := hmac.New(sha256.New, inputsKey)
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:%s;", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// failedBefore tells whether the key has failures of its own that it waits for.
func (b *failureBackoff) failedBefore(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[key]
	return e != nil && e.failures > 0 && e.until.After(b.now())
}

// at is the time of the backoff, read under its lock (a test sets the clock).
func (b *failureBackoff) at() time.Time {
	b.mu.Lock()
	clock := b.now
	b.mu.Unlock()
	return clock()
}

// forget drops everything, for the tests.
func (b *failureBackoff) forget() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries, b.namespaces = map[string]*backoffEntry{}, map[string]*namespaceBudget{}
}

// s3Turn is the turn of a team at a bucket of an S3 service that it writes: the scheme, the host and the port of the endpoint (not its path:
// the service is dialled at its host), the access key ID and the bucket, whatever region or Secret the settings give. A bucket that
// fails does not put off the others that the same key opens, and the budget of the namespace counts every failing bucket. The access key ID
// is compared in lower case, which merges two keys that differ by their case: conservative.
type s3Turn struct {
	key, namespace string
	// own is true when the turn was not given because this key failed a moment ago (and not because of the budget of the namespace).
	own bool
	// started is the real time when the turn was given: the call is charged to the namespace.
	started time.Time
	// chargeNotThere makes a bucket that is not there a failure that is charged to the key and to the budget of the buckets that are not
	// there, with no exemption: a team can name a web server of the network, which answers any path with a 404, and a service of its
	// admin that holds the buckets of other teams.
	chargeNotThere bool
}

// beginS3 asks the backoff of the namespace for a turn at an S3 service, and says how long to wait when it is not given: only the
// failures of the service count, and a target whose last result is an answer (the bucket was there) is exempt from the budget of the
// namespace, as for the other components.
func beginS3(namespace, endpoint, accessKeyID, bucket string) (s3Turn, time.Duration, beginState) {
	t := s3Turn{key: bucketKey(namespace, "s3", normalTarget(infra.EndpointLabel(endpoint)+"/"+accessKeyID+"/"+bucket)), namespace: namespace}
	wait, state := externalBackoff.beginFor(t.key, namespace, true)
	t.own = state == beginWait && externalBackoff.failedBefore(t.key)
	t.started = time.Now()
	return t, wait, state
}

// end ends the turn, with the context of the reconcile (and not the one of the call, whose timeout is an answer): whatever arrives once the
// reconcile was stopped is neutral, a success included, since nothing is kept of it. Otherwise an error of the service is a failure, and a
// bucket that is there is an answer (it starts the wait again and earns the exemption). One that is not there (an HTTP 404 to the HEAD,
// which any server can say) is a failure that is charged, with no exemption, when chargeNotThere is set (a team's probe), and says nothing
// of the key otherwise.
func (t s3Turn) end(ctx context.Context, err error, exists bool) {
	result := callCut
	switch {
	case ctx.Err() != nil:
		result = callCut
	case err != nil:
		result = callFailed
	case exists:
		result = callOK
	case t.chargeNotThere:
		result = callNotThere
	}
	externalBackoff.finishFor(t.key, t.namespace, result, time.Since(t.started))
}

// panicked ends the turn of a call that panicked: it is charged, as a failure of the service is.
func (t s3Turn) panicked() {
	externalBackoff.finishFor(t.key, t.namespace, callFailed, time.Since(t.started))
}

// cutDelays is how long a Suite waits to be asked again when its checks are cut again and again: the checks of a service that answers
// slowly, pass after pass, would otherwise cost a pass of a worker every few seconds for nothing. The wait doubles from the usual few
// seconds to five minutes, and a pass with no cut gives it back.
type cutDelays struct {
	mu     sync.Mutex
	passes map[string]int
}

const (
	cutDelayMax     = 5 * time.Minute
	cutDelaysKeysAt = 4096
)

var cuts = &cutDelays{passes: map[string]int{}}

// next is the delay after one more pass with a cut for the Suite named key.
func (c *cutDelays) next(key string) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.passes[key]; !known && len(c.passes) >= cutDelaysKeysAt {
		for k := range c.passes { // a flood of Suites: any one goes, it only starts from the short delay again
			delete(c.passes, k)
			break
		}
	}
	n := c.passes[key]
	c.passes[key] = n + 1
	if n >= 6 {
		return cutDelayMax
	}
	return min(retryWait<<n, cutDelayMax)
}

// reset gives the delay back: a pass with no cut.
func (c *cutDelays) reset(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.passes, key)
}
