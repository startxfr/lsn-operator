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
		_ = r.reconcileObjectStorage(ctx, s, sp, component, st, &infraStatus{})
		firstDone <- st
	}()
	<-started
	secondDone := make(chan *infraStatus, 1)
	go func() {
		st := &infraStatus{}
		_ = r.reconcileObjectStorage(ctx, s, sp, component, st, &infraStatus{})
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

// The time that a call of a team takes is charged to its namespace whatever it ends in: an answer, a missing bucket, an error and a
// panic, on every path (round 13 mutations ext-fail-time-free, s3-time-free and s3-panic-time-free). The fakes sleep for a known time, the
// clock of the backoff does not move, so nothing leaks: only the real time of the calls counts.
const chargedCall = 40 * time.Millisecond

// chargedBy is the time that run adds to the time spent by the namespace.
func chargedBy(namespace string, run func()) time.Duration {
	before := spentBy(externalBackoff, namespace)
	run()
	return spentBy(externalBackoff, namespace) - before
}

func wantCharged(t *testing.T, what string, got time.Duration) {
	t.Helper()
	if got < chargedCall*3/4 {
		t.Errorf("%s was charged %v to its namespace, want about %v", what, got, chargedCall)
	}
}

// A check of PostgreSQL, Valkey or OpenSearch that fails after a known time is charged that time.
func TestAFailedCheckOfAnExternalServiceIsChargedItsTime(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	st := &infraStatus{}
	got := chargedBy("ns-fail", func() {
		out, _ := st.externalCheck(context.Background(), "ns-fail", "valkey", "h:6379/u", true, func(context.Context) error {
			time.Sleep(chargedCall)
			return errTargetRefused
		})
		if out != outcomeFailed {
			t.Errorf("the check ended in %v, want a failure", out)
		}
	})
	wantCharged(t, "a failed check", got)
}

// The S3 checks of a team, through the storage of a Suite and through the backups: one that finds the bucket, one that does not, one that
// fails, and one that panics, each charged the time of its call.
func TestTheS3CallsOfATeamAreChargedTheirTime(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	slow := func(exists bool, err error) infra.S3InspectFunc {
		return func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			time.Sleep(chargedCall)
			return infra.S3Bucket{Exists: exists}, err
		}
	}
	panics := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		time.Sleep(chargedCall)
		panic("a bug")
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	ctx := withProbeBudget(context.Background(), probePassBudget)
	storage := func(namespace, bucket string, inspect infra.S3InspectFunc) func() {
		return func() {
			func() {
				defer func() { _ = recover() }()
				storageProbe{inspect: inspect, target: target, bucket: bucket, team: true, namespace: namespace}.verdict(ctx)
			}()
		}
	}
	secret := func(namespace string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
			infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("x")}}
	}
	backups := func(namespace, bucket string, inspect infra.S3InspectFunc) func() {
		return func() {
			func() {
				defer func() { _ = recover() }()
				_, _, _ = bucketReachFor(inspect, secret(namespace), lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://" + bucket,
					EndpointURL: "https://s3.example.test"}, true)(ctx, infra.BackupLocation{Bucket: bucket})
			}()
		}
	}
	for name, path := range map[string]func(string, string, infra.S3InspectFunc) func(){"the storage": storage, "the backups": backups} {
		for what, inspect := range map[string]infra.S3InspectFunc{
			"a bucket that is there":       slow(true, nil),
			"a bucket that is not there":   slow(false, nil),
			"a call that ends in an error": slow(false, errTargetRefused),
			"a call that panics":           panics,
		} {
			namespace := "ns-" + name + "-" + what // one namespace and one bucket for each, so that nothing is shared
			wantCharged(t, name+", "+what, chargedBy(namespace, path(namespace, "bucket-"+what, inspect)))
		}
	}
}

// A key that answered is not stopped by the budget of the buckets that are not there: a namespace at its limit keeps the Suites that work
// (follow-up 2), and a key that was never asked is stopped.
func TestTheBudgetOfTheMissingBucketsDoesNotStopAKeyThatAnswered(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	if _, state := b.beginFor("works", "ns", true); state != beginGo {
		t.Fatalf("the first turn: %v", state)
	}
	b.finishFor("works", "ns", callOK, 0)
	for i := range namespaceNotThere {
		key := "guess-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if _, state := b.beginFor(key, "ns", true); state != beginGo {
			t.Fatalf("a guess before the limit: %v", state)
		}
		b.finishFor(key, "ns", callNotThere, 0)
	}
	if _, state := b.beginFor("another", "ns", true); state != beginWait {
		t.Errorf("a new key of a namespace at its limit: %v, want it to wait", state)
	}
	if _, state := b.beginFor("works", "ns", true); state != beginGo {
		t.Errorf("a key that answered, in a namespace at its limit: %v, want it asked", state)
	}
	b.finishFor("works", "ns", callNotThere, 0) // its bucket is gone: it is a guess now, and waits like one
	now = now.Add(namespaceWindow / 2)
	if _, state := b.beginFor("works", "ns", true); state != beginWait {
		t.Errorf("the same key after its bucket went: %v, want it to wait", state)
	}
}

// The call of the storage of a team is under the names that a team may use (infra.ForTeam) when the rule on the names applies, and under
// no rule when the platform lists the services (round of the independent review, B).
func TestTheStorageCallCarriesTheNamespaceOfTheTeamWhenTheNamesAreRuled(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	ctx := withProbeBudget(context.Background(), probePassBudget)
	for _, names := range []bool{true, false} {
		var namespace string
		var carried bool
		inspect := func(c context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
			namespace, carried = infra.TeamNamespace(c)
			return infra.S3Bucket{Exists: true}, nil
		}
		resetBucketChecks()
		storageProbe{inspect: inspect, target: target, bucket: "docs", team: true, names: names, namespace: "acme"}.verdict(ctx)
		if carried != names || names && namespace != "acme" {
			t.Errorf("names=%v: the call carried (%q, %v)", names, namespace, carried)
		}
	}
}
