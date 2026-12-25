/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on d11615fd (zz_revb22_clear_test.go), without TestRevB22ASecondConflictOrAFailedReReadNeverActsOnALaterClient (the crash-window residual, lsn-main's ruling).

// Reviewer B (RBAC and failure modes) of the gate on d11615fd: clearOwnMark (N-6). Fake data only (example.org, "fake" values).

import (
	"context"
	"errors"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// revb22Reader fails the Get of the keys that fail() names, as an API server that does not answer that read would.
type revb22Reader struct {
	client.Reader
	fail func(key client.ObjectKey) bool
}

func (r revb22Reader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if r.fail != nil && r.fail(key) {
		return errors.New("fake: the API server does not answer this read")
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// N-6: the second clear of clearOwnMark is under the lock of the fresh read: a mark of another Keycloak written between the re-read
// and that clear stays, and the conflict goes back to the pass. Expected: PASS on d11615fd (kills the mutant that clears with
// setAnnotation, no lock).
func TestRevB22TheSecondClearKeepsAMarkWrittenAfterTheReRead(t *testing.T) {
	const foreign = "url:https://other.example.org"
	d := newD3(t)
	ctx := context.Background()
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	cur := mustCreds(t, d)
	cur.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	patches := 0
	d.r.Client = injectingClient{Client: d.c, before: func(client.Object) {
		patches++
		if patches != 2 {
			return
		}
		now := mustCreds(t, d)
		now.Annotations[annotationLegacyPending] = foreign
		if err := d.c.Update(ctx, now); err != nil {
			t.Fatal(err)
		}
	}}
	err := d.r.clearOwnMark(ctx, stale, tg)
	if patches != 2 || !apierrors.IsConflict(err) || d.annotations()[annotationLegacyPending] != foreign {
		t.Errorf("a foreign mark written after the re-read: patches %d, err %v, mark %q", patches, err,
			d.annotations()[annotationLegacyPending])
	}
}

// N-6: the re-read of clearOwnMark is live (r.reader(), the APIReader in production): with an informer cache that lags, the clear still
// holds. Expected: PASS on d11615fd (kills the mutant that re-reads through r.Client: no spec of the commit sets an APIReader apart
// from the client).
func TestRevB22TheReReadOfTheClearIsLiveWhenTheCacheLags(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	cur := mustCreds(t, d)
	cur.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	d.r.Client = laggingCache{Client: d.c, stale: []client.Object{stale.DeepCopy()}}
	d.r.APIReader = d.c
	if err := d.r.clearOwnMark(ctx, stale.DeepCopy(), tg); err != nil || d.annotations()[annotationLegacyPending] != "" {
		t.Errorf("a clear with a cache that lags: err %v, mark %q", err, d.annotations()[annotationLegacyPending])
	}
}
