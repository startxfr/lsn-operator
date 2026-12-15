/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// The call sites of a team's checks, and not only the cache they use: a caller of a key of a team whose call is under way is told at once
// that nothing was asked, and never waits for it with its worker (lsn-security M2; round 13 mutations backup-team-waits and
// storage-team-waits).

// The key of the backups of a team, asked by a second caller while the first is at the service: the second is not held.
func TestTheBackupsOfATeamDoNotWaitForTheCallUnderWay(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	release, started := make(chan struct{}), make(chan struct{}, 2)
	var asked atomic.Int32
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		asked.Add(1)
		started <- struct{}{}
		<-release
		return infra.S3Bucket{Exists: true}, nil
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("x")}}
	backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt", EndpointURL: "https://s3.example.test"}
	ask := bucketReachFor(inspect, secret, backup, true)
	ctx := withProbeBudget(context.Background(), probePassBudget)
	first := make(chan reach, 1)
	go func() {
		got, _, _ := ask(ctx, infra.BackupLocation{Bucket: "bkt"})
		first <- got
	}()
	<-started
	second := make(chan reach, 1)
	go func() {
		got, _, _ := ask(ctx, infra.BackupLocation{Bucket: "bkt"})
		second <- got
	}()
	select {
	case got := <-second:
		if got != reachLater {
			t.Errorf("the second caller was given %v, want reachLater: nothing was asked for it", got)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the second caller waited for the call under way: it holds a worker")
	}
	close(release)
	if got := <-first; got != reachOK {
		t.Errorf("the first caller was given %v, want reachOK", got)
	}
	if asked.Load() != 1 {
		t.Errorf("%d calls to the service, want 1", asked.Load())
	}
}

// The same through the storage of a Suite whose service is its own: reconcileObjectStorage, twice at once for the same bucket.
func TestTheStorageOfATeamDoesNotWaitForTheCallUnderWay(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "acme", Name: "acme-s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("x")}}
	release, started := make(chan struct{}), make(chan struct{}, 2)
	var asked atomic.Int32
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(creds).Build(),
		S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asked.Add(1)
			started <- struct{}{}
			<-release
			return infra.S3Bucket{Exists: false}, nil // not there: nothing is written, so the test needs no API server
		}}
	component := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentObjectStorage, External: &lasuitev1alpha1.ExternalComponent{
		Endpoint: "https://s3.example.test", Settings: map[string]string{"bucket.docs": "docs-bucket"},
		CredentialsSecretRef: corev1.LocalObjectReference{Name: "acme-s3"}}}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Namespace: "acme", Name: "acme"}, Spec: lasuitev1alpha1.SuiteSpec{
		Domain: "acme.example.test", Components: []lasuitev1alpha1.Component{component},
		Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	sp := &lasuitev1alpha1.SuitePlatform{Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	ctx := withProbeBudget(context.Background(), probePassBudget)
	firstDone := make(chan *infraStatus, 1)
	go func() {
		st := &infraStatus{}
		_ = r.reconcileObjectStorage(ctx, s, sp, component, st)
		firstDone <- st
	}()
	<-started
	secondDone := make(chan *infraStatus, 1)
	go func() {
		st := &infraStatus{}
		_ = r.reconcileObjectStorage(ctx, s, sp, component, st)
		secondDone <- st
	}()
	select {
	case st := <-secondDone:
		if st.cuts != 1 || len(st.checkFailed) != 0 {
			t.Errorf("the second Suite: %d cuts and %v, want one cut and no failure", st.cuts, st.checkFailed)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the second Suite waited for the call under way: it holds a worker")
	}
	close(release)
	<-firstDone
	if asked.Load() != 1 {
		t.Errorf("%d calls to the service, want 1", asked.Load())
	}
}

// A bucket that is not there starts the wait of its key, as a failure does: it is not asked again before the wait, whatever the budget of
// the buckets that are not there still holds (round 13 mutation notthere-key-no-wait).
func TestABucketThatIsNotThereIsNotAskedAgainBeforeTheWaitOfItsKey(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	if _, state := b.beginFor("k", "ns", true); state != beginGo {
		t.Fatalf("the first turn: %v", state)
	}
	if wait := b.finishFor("k", "ns", callNotThere, time.Second); wait != backoffFirst {
		t.Fatalf("the wait after a bucket that is not there is %v, want %v", wait, backoffFirst)
	}
	now = now.Add(backoffFirst - time.Second)
	if wait, state := b.beginFor("k", "ns", true); state != beginWait || wait != time.Second {
		t.Errorf("before the wait: %v and %v, want a wait of 1s", state, wait)
	}
	now = now.Add(time.Second)
	if _, state := b.beginFor("k", "ns", true); state != beginGo {
		t.Errorf("after the wait: %v, want the bucket asked again", state)
	}
}

// What a check that ended after its key was forgotten (the tests do it; a cap does not, for a key that is under way) gives back is what it
// reserved: an ordinary one, or one of an exempt key.
func TestAForgottenKeyGivesBackWhatItReserved(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.beginFor("k", "ns", false)
	b.mu.Lock()
	delete(b.entries, "k")
	reserved := b.namespaces["ns"].pending
	b.mu.Unlock()
	b.finishWith("k", "ns", callOK, 0, "")
	b.mu.Lock()
	left := b.namespaces["ns"].pending
	b.mu.Unlock()
	if reserved != 1 || left != 0 {
		t.Errorf("an ordinary check: %d reserved, %d left, want 1 and 0", reserved, left)
	}
	// One of an exempt key: its last result was an answer.
	b.beginFor("e", "ns", false)
	b.finishWith("e", "ns", callOK, 0, "")
	b.beginFor("e", "ns", false)
	b.mu.Lock()
	delete(b.entries, "e")
	reserved = b.namespaces["ns"].pendingExempt
	b.mu.Unlock()
	b.finishWith("e", "ns", callOK, 0, "")
	b.mu.Lock()
	left = b.namespaces["ns"].pendingExempt
	b.mu.Unlock()
	if reserved != 1 || left != 0 {
		t.Errorf("an exempt check: %d reserved, %d left, want 1 and 0", reserved, left)
	}
}
