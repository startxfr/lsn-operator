/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"container/list"
	"context"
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
)

// bucketCheckFloor is the least time between two calls to the same service for the same bucket and the same Secret, whatever the
// edits of the Secret, so that editing it in a loop cannot make the operator a request pump. The answers are remembered for
// bucketCheckKeep, and at most bucketCheckMax of them: the oldest go first.
const (
	bucketCheckFloor = time.Minute
	bucketCheckKeep  = 10 * time.Minute
	bucketCheckMax   = 1024
)

// bucketVerdict is the last answer of a bucket for a key.
type bucketVerdict struct {
	key string
	ok  bool
	at  time.Time
}

// bucketChecks remembers the answers, by endpoint, bucket and Secret (its namespace and name), and lets one call at a time go to
// the service for a key.
type bucketChecks struct {
	mu       sync.Mutex
	order    *list.List // of *bucketVerdict, the newest first
	byKey    map[string]*list.Element
	inflight map[string]*flight
	now      func() time.Time
}

// flight is a call to a service that is under way: the callers of the same key wait for its answer.
type flight struct {
	done chan struct{}
	ok   bool
}

func newBucketChecks() *bucketChecks {
	return &bucketChecks{order: list.New(), byKey: map[string]*list.Element{}, inflight: map[string]*flight{}, now: time.Now}
}

// checkedBuckets is shared by the reconcilers of the Suites and of the platforms.
var checkedBuckets = newBucketChecks()

// check returns the answer for key, asking probe when no answer younger than the floor is known, and never twice at the same time.
func (c *bucketChecks) check(key string, probe func() bool) bool {
	c.mu.Lock()
	if e, found := c.byKey[key]; found {
		if v := e.Value.(*bucketVerdict); c.now().Sub(v.at) < bucketCheckFloor {
			c.mu.Unlock()
			return v.ok
		}
	}
	if f, found := c.inflight[key]; found {
		c.mu.Unlock()
		<-f.done
		return f.ok
	}
	f := &flight{done: make(chan struct{})}
	c.inflight[key] = f
	c.mu.Unlock()

	f.ok = probe()

	c.mu.Lock()
	delete(c.inflight, key)
	now := c.now()
	if e, found := c.byKey[key]; found {
		c.order.Remove(e)
	}
	c.byKey[key] = c.order.PushFront(&bucketVerdict{key: key, ok: f.ok, at: now})
	for e := c.order.Back(); e != nil && (c.order.Len() > bucketCheckMax || now.Sub(e.Value.(*bucketVerdict).at) >= bucketCheckKeep); e = c.order.Back() {
		delete(c.byKey, e.Value.(*bucketVerdict).key)
		c.order.Remove(e)
	}
	c.mu.Unlock()
	close(f.done)
	return f.ok
}

// reachFunc tells whether the key of a database opens the bucket that its settings name.
type reachFunc func(ctx context.Context, want infra.BackupLocation) (reach, error)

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
	return func(ctx context.Context, want infra.BackupLocation) (reach, error) {
		if allowed != nil && !allowed(want) {
			logf.FromContext(ctx).Info("the endpoint of the backups is not one that the platform allows", "endpoint", want.Endpoint)
			return reachNo, nil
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
		key := want.Endpoint + "|" + want.Bucket + "|" + name
		if checkedBuckets.check(key, func() bool {
			got, err := inspect(ctx, target, want.Bucket, false)
			if err != nil || !got.Exists {
				logf.FromContext(ctx).Info("the key of the backups does not open the bucket", "bucket", want.Bucket, "secret", name,
					"error", errText(err))
				return false
			}
			return true
		}) {
			return reachOK, nil
		}
		return reachNo, nil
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
	checkedBuckets.mu.Lock()
	defer checkedBuckets.mu.Unlock()
	checkedBuckets.order, checkedBuckets.byKey = list.New(), map[string]*list.Element{}
}
