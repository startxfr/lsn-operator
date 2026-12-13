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
	"sync"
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
	// reachLater: the service was asked a moment ago with another version of the Secret, and is not asked again before the floor is
	// over: nothing is known about this key yet.
	reachLater
)

// bucketCheckFloor is the least time between two calls to the same service for the same bucket and the same Secret, whatever the
// edits of the Secret, so that editing it in a loop cannot make the operator a request pump. The answers are remembered for
// bucketCheckKeep, and at most bucketCheckMax of them: the first that was remembered goes first (a FIFO, not an LRU: the age only
// decides which answers are too old to be kept, not which are used most). Their keys are hashes, so that what a team writes, however
// long, takes a fixed size.
const (
	bucketCheckFloor = time.Minute
	bucketCheckKeep  = 10 * time.Minute
	bucketCheckMax   = 1024
)

// answer is the last answer of a service for a key: the version of the Secret that was asked with is part of it, so that the answer
// for a key is never taken for the answer of the key of another version.
type answer[T any] struct {
	key     string
	version string
	value   T
	at      time.Time
}

// answers remembers the answers of the services that a team names, by a key, and lets one call at a time go to the service for a key.
type answers[T any] struct {
	mu       sync.Mutex
	order    *list.List // of *answer[T], the newest first
	byKey    map[string]*list.Element
	inflight map[string]*flight[T]
	now      func() time.Time
}

// flight is a call to a service that is under way: the callers of the same key wait for its answer, which is for the version of the
// Secret that it was made with.
type flight[T any] struct {
	done    chan struct{}
	version string
	value   T
}

func newAnswers[T any]() *answers[T] {
	return &answers[T]{order: list.New(), byKey: map[string]*list.Element{}, inflight: map[string]*flight[T]{}, now: time.Now}
}

// checkedBuckets is what the keys of the backups say about their buckets, shared by the reconcilers of the Suites and of the
// platforms.
var checkedBuckets = newAnswers[bool]()

// bucketKey is the key of an answer: a hash of the namespace of the Secret, its name, the endpoint and the bucket, which are what a
// team writes (a name of a megabyte is a key of 64 characters). The fields are separated by a byte that none of them holds.
func bucketKey(namespace, secret, endpoint, bucket string) string {
	sum := sha256.Sum256([]byte(namespace + "\x00" + secret + "\x00" + endpoint + "\x00" + bucket))
	return hex.EncodeToString(sum[:])
}

// check returns the answer for key and the version of the Secret, asking probe when no answer younger than the floor is known, and
// never twice at the same time. An answer that was given for another version of the Secret, within the floor, is not the answer for
// this one: check says not yet (wait is what is left of the floor) and does not ask. The answer is never one that another version
// of the Secret made.
func (c *answers[T]) check(key, version string, probe func() T) (value T, wait time.Duration) {
	c.mu.Lock()
	if e, found := c.byKey[key]; found {
		if v := e.Value.(*answer[T]); c.now().Sub(v.at) < bucketCheckFloor {
			c.mu.Unlock()
			if v.version != version {
				return value, bucketCheckFloor - c.now().Sub(v.at)
			}
			return v.value, 0
		}
	}
	if f, found := c.inflight[key]; found {
		c.mu.Unlock()
		<-f.done
		if f.version != version {
			return value, bucketCheckFloor
		}
		return f.value, 0
	}
	f := &flight[T]{done: make(chan struct{}), version: version}
	c.inflight[key] = f
	c.mu.Unlock()

	f.value = probe()

	c.mu.Lock()
	delete(c.inflight, key)
	now := c.now()
	if e, found := c.byKey[key]; found {
		c.order.Remove(e)
	}
	c.byKey[key] = c.order.PushFront(&answer[T]{key: key, version: version, value: f.value, at: now})
	for e := c.order.Back(); e != nil && (c.order.Len() > bucketCheckMax || now.Sub(e.Value.(*answer[T]).at) >= bucketCheckKeep); e = c.order.Back() {
		delete(c.byKey, e.Value.(*answer[T]).key)
		c.order.Remove(e)
	}
	c.mu.Unlock()
	close(f.done)
	return f.value, 0
}

// forget drops every answer, for the tests.
func (c *answers[T]) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order, c.byKey = list.New(), map[string]*list.Element{}
}

// reachFunc tells whether the key of a database opens the bucket that its settings name, and, for reachLater, how long to wait
// before the question can be asked.
type reachFunc func(ctx context.Context, want infra.BackupLocation) (reach, time.Duration, error)

// bucketReach is the reachFunc of a database whose key is in secret, in namespace. The check is an S3 HEAD of the bucket with that
// key: the bucket must exist and the key must open it, and the answer is the same for every other case. What S3 answers is never in
// the result: it goes to the log of the operator. allowed, when it is not nil, says which endpoints the platform lets a team use: the
// others get no request at all. A positive answer proves that the key opens the bucket, not that it is limited to it: that is the
// work of the cluster admin, who makes one key per bucket.
func bucketReach(inspect infra.S3InspectFunc, secret *corev1.Secret, b lasuitev1alpha1.DatabaseBackup,
	allowed func(infra.BackupLocation) bool) reachFunc {
	if inspect == nil {
		inspect = infra.S3Inspect
	}
	return func(ctx context.Context, want infra.BackupLocation) (reach, time.Duration, error) {
		if allowed != nil && !allowed(want) {
			logf.FromContext(ctx).Info("the endpoint of the backups is not one that the platform allows", "endpoint", want.Endpoint)
			return reachNo, 0, nil
		}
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
		key := bucketKey(secret.Namespace, secret.Name, want.Endpoint, want.Bucket)
		opened, wait := checkedBuckets.check(key, secret.ResourceVersion, func() bool {
			got, err := inspect(ctx, target, want.Bucket, false)
			if err != nil || !got.Exists {
				logf.FromContext(ctx).Info("the key of the backups does not open the bucket", "bucket", want.Bucket, "secret", name,
					"error", errText(err))
				return false
			}
			return true
		})
		switch {
		case wait > 0:
			return reachLater, wait, nil
		case opened:
			return reachOK, 0, nil
		}
		return reachNo, 0, nil
	}
}

// errText is the text of an error that may be nil.
func errText(err error) string {
	if err == nil {
		return "the bucket does not exist"
	}
	return err.Error()
}

// resetBucketChecks forgets the answers, for the tests.
func resetBucketChecks() {
	checkedBuckets.forget()
	checkedStorage.forget()
}
