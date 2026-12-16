/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// reach is what the key of a database says about its bucket.
type reach int

const (
	// reachOK: the key opens the bucket (S3 HEAD answers 200).
	reachOK reach = iota + 1
	// reachNo: anything else, whatever the cause: no such bucket, a key that is refused, a redirect to another region, a timeout, a
	// service that the platform does not allow.
	reachNo
	// reachLater: nothing is known about this key yet, and the service is not asked now: it was asked a moment ago with another
	// version of the Secret and the floor is not over, or the pass of the reconcile has no time left for it.
	reachLater
	// reachWaiting: the service is not asked now because this key failed a moment ago or the namespace spent its budget: the wait is the
	// time that is left of it, and the answer is kept for no one.
	reachWaiting
	// reachNoWaiting: the service is not asked now because this key failed a moment ago: it is said as the failure was, and asked again when
	// the wait is over.
	reachNoWaiting
)

// The answers of the services that a team names are remembered, so that no edit of a team makes the operator a request pump or grows
// its memory. bucketCheckFloor is the least time between two calls to the same service for the same bucket and the same Secret,
// whatever the edits of the Secret. An answer is kept for bucketCheckKeep, which bounds the memory: none that is older than the
// floor is served as an answer (check), and one that is not older than bucketCheckKeep is shown by a caller that was put off or that has
// less time than the call under way (lastKnown), for the same version of the Secret. There are at most bucketCheckMax of them, and bucketCheckPerNamespace for one namespace, so that a team that
// cycles through names evicts its own answers, never those of another team: the one that was remembered first goes first (a FIFO,
// not an LRU). Their keys are hashes, so that what a team writes, however long, takes a fixed size.
const (
	bucketCheckFloor        = time.Minute
	bucketCheckKeep         = 10 * time.Minute
	bucketCheckMax          = 1024
	bucketCheckPerNamespace = 64
)

// probeStatus is what a probe says about its own answer.
type probeStatus int

const (
	// probeDone: an answer, which is kept.
	probeDone probeStatus = iota + 1
	// probeUncached: an answer for this call alone, which is not kept: a probe that panicked.
	probeUncached
	// probeDeferred: no answer, since no time was left for the question.
	probeDeferred
)

// answerState is what check knows about a key.
type answerState int

const (
	// answerFresh: an answer for this key and this version of the Secret, asked now, kept within the floor, or (lastKnown) kept within
	// bucketCheckKeep for a caller that was put off.
	answerFresh answerState = iota + 1
	// answerStale: the answer of another version of the Secret, kept within the floor, which is not asked again before the floor is
	// over. The value is that answer. A trust decision never takes it for the answer of this version; a condition may show it.
	answerStale
	// answerNone: no answer, and none asked: the pass had no time, or the call under way was made with another version.
	answerNone
)

// answer is the last answer of a service for a key: the version of the Secret that was asked with is part of it, so that the answer
// for a key is never taken for the answer of the key of another version.
type answer[T any] struct {
	key, namespace, version string
	value                   T
	at                      time.Time
	global, local           *list.Element
}

// answers remembers the answers of the services that a team names, by a key, and lets one call at a time go to the service for a key.
type answers[T any] struct {
	mu       sync.Mutex
	order    *list.List // of *answer[T], the newest first
	byNS     map[string]*list.List
	byKey    map[string]*answer[T]
	inflight map[string]*flight[T]
	now      func() time.Time
	// failure is the answer of a probe that panicked.
	failure T
	// waiting is how many callers wait for a call under way (the tests wait for it, where a sleep would only hope).
	waiting atomic.Int32
}

// flight is a call to a service that is under way: the callers of the same key of the platform wait for its answer, which is for the
// version of the Secret that it was made with; those of a key of a team are told at once that nothing was asked (checkFor).
type flight[T any] struct {
	done    chan struct{}
	version string
	value   T
	status  probeStatus
}

func newAnswers[T any](failure T) *answers[T] {
	return &answers[T]{order: list.New(), byNS: map[string]*list.List{}, byKey: map[string]*answer[T]{},
		inflight: map[string]*flight[T]{}, now: time.Now, failure: failure}
}

// checkedBuckets is what the keys of the backups say about their buckets, shared by the reconcilers of the Suites and of the
// platforms.
var checkedBuckets = newAnswers(false)

// bucketKey is the key of an answer: a hash of the fields that a team writes, which are separated by a byte that none of them holds
// (a name of a megabyte is a key of 64 characters).
func bucketKey(fields ...string) string {
	h := sha256.New()
	for _, f := range fields {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// retryWait is how long to wait before asking again when a probe was not made.
const retryWait = 5 * time.Second

// check returns the answer for key and the version of the Secret of namespace, asking probe when no answer younger than the floor is
// known, and never twice at the same time.
//
// An answer that was given for another version of the Secret, within the floor, is not the answer for this one: check does not ask,
// says answerStale with that answer, and wait is what is left of the floor, never less than a nanosecond. A probe that panics gives
// the failure of the cache for the callers of that call and is not kept, and never leaves the key held; a caller that waits for a
// call under way gives up when its context is done. A probe that has no time left gives answerNone and is not kept.
func (c *answers[T]) check(ctx context.Context, namespace, key, version string, probe func(context.Context) (T, probeStatus)) (
	value T, state answerState, wait time.Duration) {
	return c.ask(ctx, namespace, key, version, true, probe)
}

// checkFor is check for a key that a team writes when team is true: a caller whose key has a call in flight is told at once that nothing
// was asked (answerNone), and does not wait for it with its worker. Several Suites of one namespace that ask the same bucket would otherwise
// hold as many workers as they are, for one call that is charged once. The keys of the platform are shared by the Suites of every
// namespace, and their callers wait: a Suite that is ready must not flip to not ready because another one asked first.
func (c *answers[T]) checkFor(ctx context.Context, team bool, namespace, key, version string, probe func(context.Context) (T, probeStatus)) (
	value T, state answerState, wait time.Duration) {
	return c.ask(ctx, namespace, key, version, !team, probe)
}

// ask is check and checkFor: patient says whether a caller whose key has a call in flight waits for it.
func (c *answers[T]) ask(ctx context.Context, namespace, key, version string, patient bool, probe func(context.Context) (T, probeStatus)) (
	value T, state answerState, wait time.Duration) {
	for attempt := 0; ; attempt++ {
		c.mu.Lock()
		if a, found := c.byKey[key]; found {
			if age := c.now().Sub(a.at); age < bucketCheckFloor {
				c.mu.Unlock()
				if a.version != version {
					return a.value, answerStale, bucketCheckFloor - age
				}
				return a.value, answerFresh, 0
			}
		}
		f, found := c.inflight[key]
		if !found {
			break // the lock is held: this caller makes the call
		}
		c.mu.Unlock()
		if !patient { // the call of another worker is under way for this very key of a team: nothing was asked, and it asks again soon
			return value, answerNone, retryWait
		}
		c.waiting.Add(1)
		select {
		case <-f.done:
			c.waiting.Add(-1)
		case <-ctx.Done():
			c.waiting.Add(-1)
			// This caller has less time than the call: what was last known for the same Secret, if it is not older than bucketCheckKeep, is
			// still the answer, and a Suite that is ready does not flip for the time of another pass.
			return c.lastKnown(key, version)
		}
		switch {
		case f.status == probeDeferred && f.version == version && attempt < flightRetries && ctx.Err() == nil:
			continue // the owner had no time, or was cut: the call says nothing of the service, and this caller asks it under its own time
		case f.version != version || f.status == probeDeferred:
			return value, answerNone, retryWait
		}
		return f.value, answerFresh, 0
	}
	f := &flight[T]{done: make(chan struct{}), version: version}
	c.inflight[key] = f
	c.mu.Unlock()

	// Whatever the probe does, the key is released and the callers that wait are woken.
	defer func() {
		c.mu.Lock()
		delete(c.inflight, key)
		if f.status == probeDone {
			c.store(namespace, key, version, f.value)
		}
		c.mu.Unlock()
		close(f.done)
	}()
	f.value, f.status = c.run(ctx, probe)
	// A call that was cut (the pass ran out of time, or its worker was told to stop) says nothing of the service: what it saw is the
	// cut, not an answer, and it is not kept for the floor.
	if f.status == probeDone && ctx.Err() != nil {
		f.status = probeDeferred
	}
	if f.status == probeDeferred {
		return value, answerNone, retryWait
	}
	return f.value, answerFresh, 0
}

// flightRetries is how many times a caller that waited for a call that was cut asks the service itself: a call that is cut again is the
// time of that pass, and it is said so.
const flightRetries = 2

// lastKnown is the answer that was last kept for key, when it was made with this version of the Secret, past the floor and not past
// bucketCheckKeep: a cache that nobody writes to is not pruned, so the age is read here.
func (c *answers[T]) lastKnown(key, version string) (value T, state answerState, wait time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a, found := c.byKey[key]; found && a.version == version && c.now().Sub(a.at) < bucketCheckKeep {
		return a.value, answerFresh, 0
	}
	return value, answerNone, retryWait
}

// run calls the probe, and turns a panic into the failure of the cache, which is not kept: the probe talks to a server that a team
// writes, and a bug in what it reads must not take the worker of the reconcile with it, nor leave the key held.
func (c *answers[T]) run(ctx context.Context, probe func(context.Context) (T, probeStatus)) (value T, status probeStatus) {
	defer func() {
		if r := recover(); r != nil {
			logf.FromContext(ctx).Info("the probe of a service panicked", "panic", infra.Shorten(fmt.Sprint(r), 256))
			value, status = c.failure, probeUncached
		}
	}()
	return probe(ctx)
}

// store keeps an answer, the caller holding the lock: at most bucketCheckPerNamespace for a namespace, bucketCheckMax in all, and none
// older than bucketCheckKeep. What goes first is the oldest of the namespace; when the cache is full, the oldest of the namespace that holds the most.
func (c *answers[T]) store(namespace, key, version string, value T) {
	now := c.now()
	if old, found := c.byKey[key]; found {
		c.drop(old)
	}
	a := &answer[T]{key: key, namespace: namespace, version: version, value: value, at: now}
	a.global = c.order.PushFront(a)
	local := c.byNS[namespace]
	if local == nil {
		local = list.New()
		c.byNS[namespace] = local
	}
	a.local = local.PushFront(a)
	c.byKey[key] = a
	for local.Len() > bucketCheckPerNamespace {
		c.drop(local.Back().Value.(*answer[T]))
	}
	for e := c.order.Back(); e != nil && now.Sub(e.Value.(*answer[T]).at) >= bucketCheckKeep; e = c.order.Back() {
		c.drop(e.Value.(*answer[T]))
	}
	for c.order.Len() > bucketCheckMax {
		c.drop(c.oldestOfTheLargest())
	}
}

// oldestOfTheLargest is the answer to forget when the cache is full: the oldest of the namespace that holds the most, and of those the
// one whose oldest answer is the oldest. Namespaces that fill their share cannot push out the answers of the others, who have a few.
func (c *answers[T]) oldestOfTheLargest() *answer[T] {
	var chosen *answer[T]
	most := 0
	for _, local := range c.byNS {
		oldest := local.Back().Value.(*answer[T])
		if n := local.Len(); n > most || n == most && oldest.at.Before(chosen.at) {
			chosen, most = oldest, n
		}
	}
	return chosen
}

// drop forgets an answer, the caller holding the lock.
func (c *answers[T]) drop(a *answer[T]) {
	c.order.Remove(a.global)
	if local := c.byNS[a.namespace]; local != nil {
		local.Remove(a.local)
		if local.Len() == 0 {
			delete(c.byNS, a.namespace)
		}
	}
	delete(c.byKey, a.key)
}

// forget drops every answer, for the tests.
func (c *answers[T]) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order, c.byNS, c.byKey = list.New(), map[string]*list.List{}, map[string]*answer[T]{}
}

// reachFunc tells whether the key of a database opens the bucket that its settings name, and, for reachLater, how long to wait
// before the question can be asked.
type reachFunc func(ctx context.Context, want infra.BackupLocation) (reach, time.Duration, error)

// bucketReach is the reachFunc of a database whose key is in secret, in namespace. The check is an S3 HEAD of the bucket with that
// key: the bucket must exist and the key must open it, and the answer is the same for every other case. What S3 answers is never in
// the result: it goes to the log of the operator, cut short. A positive answer proves that the key opens the bucket, not that it is
// limited to it: that is the work of the cluster admin, who makes one key per bucket.
func bucketReach(inspect infra.S3InspectFunc, secret *corev1.Secret, b lasuitev1alpha1.DatabaseBackup) reachFunc {
	return bucketReachFor(inspect, secret, b, false)
}

// bucketReachFor is bucketReach, and when team is true the turns at the service are under the backoff of the namespace of the Secret: the
// key of a Suite is the team's, and a team that changes the Secret or the region asks the same service about the same key and bucket again.
func bucketReachFor(inspect infra.S3InspectFunc, secret *corev1.Secret, b lasuitev1alpha1.DatabaseBackup, team bool) reachFunc {
	if inspect == nil {
		inspect = infra.S3Inspect
	}
	return func(ctx context.Context, want infra.BackupLocation) (reach, time.Duration, error) {
		target := infra.S3Target{Endpoint: b.EndpointURL, AccessKeyID: string(secret.Data[infra.KeyAccessKeyID]),
			SecretAccessKey: string(secret.Data[infra.KeySecretAccessKey])}
		if target.Endpoint == "" {
			target.Endpoint = "https://s3.amazonaws.com"
		}
		for _, k := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
			if r := string(secret.Data[k]); r != "" {
				target.Region = r
			}
		}
		name := secret.Namespace + "/" + secret.Name
		// The endpoint as it is written, with only its case, its slash and its default port set aside: two regions of AWS are two
		// places for a request, whatever they are for the name of a bucket.
		key := bucketKey(secret.Namespace, secret.Name, infra.EndpointKey(b.EndpointURL), want.Bucket)
		bctx, cancel := withinBudget(ctx)
		defer cancel()
		var waited time.Duration
		var own bool
		opened, state, wait := checkedBuckets.checkFor(bctx, team, secret.Namespace, key, secret.ResourceVersion,
			func(pctx context.Context) (bool, probeStatus) {
				if !budgetLeft(pctx) || team && !callRoom(pctx) {
					return false, probeDeferred
				}
				if team {
					turn, w, begun := beginS3(secret.Namespace, target.Endpoint, target.AccessKeyID, want.Bucket)
					switch begun {
					case beginBusy:
						return false, probeDeferred
					case beginWait, beginSpent:
						waited, own = w, turn.own
						return false, probeDeferred
					}
					ended := false
					defer func() {
						if !ended {
							turn.panicked() // released, and charged as a failure of the service
						}
					}()
					// The call runs under its own timeout, and not under the deadline of the pass that callRoom let it start in.
					callCtx, stop := context.WithTimeout(ctx, teamCallTimeout)
					defer stop()
					turn.chargeNotThere = true
					oneTry := target
					oneTry.OneTry = true
					got, err := inspect(callCtx, oneTry, want.Bucket, false)
					ended = true
					turn.end(ctx, err, got.Exists)
					return bucketVerdict(ctx, got, err, want.Bucket, name, b.EndpointURL)
				}
				got, err := inspect(pctx, target, want.Bucket, false)
				return bucketVerdict(pctx, got, err, want.Bucket, name, b.EndpointURL)
			})
		if waited > 0 && own {
			return reachNoWaiting, waited, nil
		}
		if waited > 0 {
			return reachWaiting, waited, nil
		}
		switch {
		case state == answerFresh && opened:
			return reachOK, 0, nil
		case state == answerFresh:
			return reachNo, 0, nil
		}
		return reachLater, wait, nil
	}
}

// bucketVerdict says whether the key opened the bucket, and logs why when it did not.
func bucketVerdict(ctx context.Context, got infra.S3Bucket, err error, bucket, secret, endpoint string) (bool, probeStatus) {
	if err != nil || !got.Exists {
		logf.FromContext(ctx).Info("the key of the backups does not open the bucket", "bucket", infra.Shorten(bucket, 64),
			"secret", secret, "endpoint", infra.EndpointLabel(endpoint), "error", errText(err))
		return false, probeDone
	}
	return true, probeDone
}

// errText is the text of an error that may be nil, cut short: a server that a team writes can answer with a megabyte.
func errText(err error) string {
	if err == nil {
		return "the bucket does not exist"
	}
	return infra.Shorten(err.Error(), logTextMax)
}

// logTextMax is the longest text that comes from a server that a team writes, in the log of the operator.
const logTextMax = 512

// resetBucketChecks forgets the answers and the backoff of the checks, for the tests.
func resetBucketChecks() {
	checkedBuckets.forget()
	checkedStorage.forget()
	externalBackoff.forget()
}
