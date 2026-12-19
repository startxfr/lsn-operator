/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"strings"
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

// A check that is put off says nothing of the service: a component whose last result is a good answer to the same inputs keeps it, and a
// Suite that runs does not go to not ready (round of the independent review, D). One that has no such answer is pending, as before.
func TestAPutOffCheckKeepsItsGoodAnswerToTheSameInputs(t *testing.T) {
	const target, inputs = "h:6379/u", "inputs-1"
	good := func(context.Context) error { return nil }
	type setup struct {
		name string
		put  func(t *testing.T, now *time.Time) context.Context // puts the checks off, and gives the context of the pass
		text string                                             // what an unprimed key says
		cuts int                                                // and the cuts that it counts
	}
	for _, tc := range []setup{
		{"the namespace has used its time", func(t *testing.T, _ *time.Time) context.Context {
			externalBackoff.begin("burn", "ns")
			externalBackoff.finishFor("burn", "ns", callOK, probeBudget)
			return withProbeBudget(context.Background(), probePassBudget)
		}, "not asked again before this time", 0},
		{"a worker is at another check of the namespace", func(t *testing.T, _ *time.Time) context.Context {
			externalBackoff.begin("elsewhere", "ns") // reserved, never finished: the namespace has one check under way
			return withProbeBudget(context.Background(), probePassBudget)
		}, "the check is under way for another Suite", 1},
		{"the pass is out of time", func(t *testing.T, _ *time.Time) context.Context {
			ctx := withProbeBudget(context.Background(), time.Millisecond)
			startBudget(ctx)
			time.Sleep(20 * time.Millisecond)
			return ctx
		}, "ran out of time", 1},
		{"the pass has less time than a check needs", func(t *testing.T, _ *time.Time) context.Context {
			return withProbeBudget(context.Background(), callRoomNeeded/2)
		}, "ran out of time", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			useClock(t, &now)
			calls := 0
			counted := func(ctx context.Context) error { calls++; return good(ctx) }
			if out, _ := (&infraStatus{}).externalCheckWith(context.Background(), "ns", "valkey", target, inputs, true, counted); out != outcomeOK || calls != 1 {
				t.Fatalf("the first check: %v, %d calls", out, calls)
			}
			forgetGood() // the floor of a minute is over: only the last answer is left
			ctx := tc.put(t, &now)
			st := &infraStatus{}
			if out, text := st.externalCheckWith(ctx, "ns", "valkey", target, inputs, true, counted); out != outcomeOK || text != "" ||
				calls != 1 || len(st.notReady) != 0 || st.cuts != 0 {
				t.Errorf("a key that answered: %v %q, %d calls, %v, %d cuts: want OK from its last answer and nothing said", out, text, calls, st.notReady, st.cuts)
			}
			// No such answer: pending, as before.
			st = &infraStatus{}
			if out, _ := st.externalCheckWith(ctx, "ns", "valkey", "never:6379/u", "inputs-2", true, counted); out != outcomeCut || len(st.notReady) != 1 ||
				st.cuts != tc.cuts || !strings.Contains(st.notReady[0], tc.text) {
				t.Errorf("a key that never answered: %v, %v, %d cuts: want pending with %q", out, st.notReady, st.cuts, tc.text)
			}
			// Other inputs (a changed password) are another question: not kept.
			st = &infraStatus{}
			if out, _ := st.externalCheckWith(ctx, "ns", "valkey", target, "inputs-changed", true, counted); out != outcomeCut || len(st.notReady) != 1 {
				t.Errorf("other inputs: %v, %v: want pending", out, st.notReady)
			}
		})
	}
}

// An answer that is older than okKeep is not kept.
func TestAnAnswerIsKeptForOkKeepAtMost(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("k", "ns")
	b.finishWith("k", "ns", callOK, 0, "in")
	now = now.Add(okKeep - time.Second)
	if !b.keeps("k", "in") || b.keeps("k", "other") || b.keeps("k", "") {
		t.Error("the answer is kept for the same inputs, and for no others")
	}
	now = now.Add(2 * time.Second)
	if b.keeps("k", "in") {
		t.Errorf("an answer older than %v was kept", okKeep)
	}
}

// A failure ends what was kept: the key waits and says so, and a put-off check does not bring the answer back.
func TestAFailureEndsTheAnswerThatWasKept(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	if out, _ := (&infraStatus{}).externalCheckWith(context.Background(), "ns", "valkey", "h:6379/u", "in", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Fatal("the first check")
	}
	now = now.Add(2 * goodFloor)
	if out, _ := (&infraStatus{}).externalCheckWith(context.Background(), "ns", "valkey", "h:6379/u", "in", true, func(context.Context) error { return errTargetRefused }); out != outcomeFailed {
		t.Fatal("the failure")
	}
	if externalBackoff.keeps(bucketKey("ns", "valkey", normalTarget("h:6379/u")), "in") {
		t.Error("a failure left the answer kept")
	}
}

// What costs no time is said whatever the time of the pass: a good answer served for the floor is OK with no call and no cut, and a key that
// waits for its failures says so (round of the independent review, D).
func TestWhatCostsNoTimeIsSaidWhateverTheTimeOfThePass(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	var calls atomic.Int32
	call := func(context.Context) error { calls.Add(1); return nil }
	if out, _ := (&infraStatus{}).externalCheckWith(context.Background(), "ns", "valkey", "h:6379/u", "in", true, call); out != outcomeOK {
		t.Fatal("the first check")
	}
	late := withProbeBudget(context.Background(), time.Millisecond)
	startBudget(late)
	time.Sleep(20 * time.Millisecond)
	st := &infraStatus{}
	if out, _ := st.externalCheckWith(late, "ns", "valkey", "h:6379/u", "in", true, call); out != outcomeOK || calls.Load() != 1 || st.cuts != 0 || len(st.notReady) != 0 {
		t.Errorf("a good answer within the floor, with no time: %v, %d calls, %d cuts, %v: want OK from the floor", out, calls.Load(), st.cuts, st.notReady)
	}
	// A key that failed waits, and says so with the pass out of time.
	if out, _ := (&infraStatus{}).externalCheckWith(context.Background(), "ns", "valkey", "bad:6379/u", "in", true, func(context.Context) error { return errTargetRefused }); out != outcomeFailed {
		t.Fatal("the failure")
	}
	st = &infraStatus{}
	if out, text := st.externalCheckWith(late, "ns", "valkey", "bad:6379/u", "in", true, call); out != outcomeFailed || text == "" || st.cuts != 0 || len(st.notReady) != 0 ||
		st.retry <= 0 {
		t.Errorf("a key that waits, with no time: %v %q, %d cuts, %v, retry %v: want the failure text", out, text, st.cuts, st.notReady, st.retry)
	}
}

// The storage of a Suite whose check is put off (another call of the same bucket is under way) shows the last answer for the same Secret and
// does not go to not ready, and one that never had an answer is pending.
func TestAPutOffStorageCheckKeepsTheLastAnswer(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	previous := checkedStorage.now
	checkedStorage.now = func() time.Time { return now }
	defer func() { checkedStorage.now = previous }()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "acme", Name: "acme-s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("x")}}
	var calls atomic.Int32
	hold, started, release := atomic.Bool{}, make(chan struct{}, 1), make(chan struct{})
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(creds).Build(),
		S3Inspect: func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			calls.Add(1)
			if hold.Load() {
				started <- struct{}{}
				<-release
			}
			return infra.S3Bucket{Exists: false}, nil // the same answer each time: nothing is written, so no API server is needed
		}}
	component := lasuitev1alpha1.Component{Kind: lasuitev1alpha1.ComponentObjectStorage, External: &lasuitev1alpha1.ExternalComponent{
		Endpoint: "https://s3.example.test", Settings: map[string]string{"bucket.docs": "docs-bucket"},
		CredentialsSecretRef: corev1.LocalObjectReference{Name: "acme-s3"}}}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Namespace: "acme", Name: "acme"}, Spec: lasuitev1alpha1.SuiteSpec{
		Domain: "acme.example.test", Components: []lasuitev1alpha1.Component{component},
		Apps: lasuitev1alpha1.SuiteApps{Docs: &lasuitev1alpha1.SuiteApp{Enabled: true}}}}
	sp := &lasuitev1alpha1.SuitePlatform{Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	ctx := withProbeBudget(context.Background(), probePassBudget)

	// Nothing is known yet: another Suite is at the call, and this one is pending.
	hold.Store(true)
	first := make(chan *infraStatus, 1)
	go func() {
		st := &infraStatus{}
		_ = r.reconcileObjectStorage(ctx, s, sp, component, st, &infraStatus{})
		first <- st
	}()
	<-started
	st := &infraStatus{}
	_ = r.reconcileObjectStorage(ctx, s, sp, component, st, &infraStatus{})
	if st.cuts != 1 || len(st.notReady) != 1 || len(st.checkFailed) != 0 {
		t.Errorf("nothing known and the call under way: %d cuts, %v, %v: want pending", st.cuts, st.notReady, st.checkFailed)
	}
	close(release)
	<-first

	// The answer is known (a bucket that is not there, a failure that is said): a call under way for the same Secret, past the floor, does not
	// replace it with "read again in a moment".
	now = now.Add(2 * bucketCheckFloor)
	release, started = make(chan struct{}), make(chan struct{}, 1)
	go func() {
		st := &infraStatus{}
		_ = r.reconcileObjectStorage(ctx, s, sp, component, st, &infraStatus{})
		first <- st
	}()
	<-started
	st = &infraStatus{}
	_ = r.reconcileObjectStorage(ctx, s, sp, component, st, &infraStatus{})
	if st.cuts != 0 || len(st.notReady) != 0 || len(st.checkFailed) != 1 {
		t.Errorf("the last answer known and the call under way: %d cuts, %v, %v: want the answer that was last known", st.cuts, st.notReady, st.checkFailed)
	}
	close(release)
	<-first
}

// One check of a namespace at a time counts the checks of the keys that answered too: with one of them under way, another key is asked again
// soon (round of the independent review, mutation M02).
func TestOneCheckOfANamespaceAtATimeCountsTheKeysThatAnswered(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("answered", "ns")
	b.finish("answered", "ns", callOK)
	if _, state := b.begin("answered", "ns"); state != beginGo { // exempt: its last result is an answer
		t.Fatalf("the exempt key: %v", state)
	}
	if _, state := b.begin("another", "ns"); state != beginBusy {
		t.Errorf("another key of the namespace while a key that answered is under way: %v, want beginBusy", state)
	}
}

// A namespace that holds half of its failures, exempt or not, is not the one that goes when there are too many namespaces: it would start
// again with all of them.
func TestANamespaceHoldingHalfItsFailuresIsNotEvicted(t *testing.T) {
	for name, fail := range map[string]func(b *failureBackoff, now *time.Time){
		"failures": func(b *failureBackoff, now *time.Time) {
			for i := range namespaceFailures / 2 {
				key := fmt.Sprintf("f-%d", i)
				b.begin(key, "failing")
				b.finish(key, "failing", callFailed)
			}
		},
		"failures of the keys that answered": func(b *failureBackoff, now *time.Time) {
			for i := range namespaceFailures / 2 {
				key := fmt.Sprintf("f-%d", i)
				b.begin(key, "failing")
				b.finish(key, "failing", callOK)
				b.begin(key, "failing") // exempt
				b.finish(key, "failing", callFailed)
			}
		},
		"buckets that are not there": func(b *failureBackoff, now *time.Time) {
			for i := range namespaceNotThere / 2 {
				key := fmt.Sprintf("f-%d", i)
				b.beginFor(key, "failing", true)
				b.finishFor(key, "failing", callNotThere, 0)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			b := backoffAt(&now)
			fail(b, &now)
			// The others hold one failure each, which is less than half: with nothing in them they would all go first, and the test would not
			// tell a namespace that is protected from one that is only the oldest. Set up directly: a begin of each is slow.
			for i := range backoffEntries - 1 {
				b.namespaces[fmt.Sprintf("ns-%d", i)] = &namespaceBudget{at: now.Add(time.Duration(i+1) * time.Millisecond), failures: []time.Time{now}}
			}
			now = now.Add(time.Hour / 2)
			b.begin("new-key", "new")
			if b.namespaces["failing"] == nil {
				t.Error("a namespace that held half of its budget was freed")
			}
			if _, found := b.namespaces["ns-0"]; found {
				t.Error("the oldest namespace that was under its limits was kept")
			}
		})
	}
}

// A key that never failed and waits for the budget of its namespace is pending and says when it is asked again, and is not told that it
// cannot connect (round of the independent review, nit 2).
func TestAKeyThatNeverFailedAndWaitsForTheBudgetIsNotToldItCannotConnect(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	failing := func(context.Context) error { return errTargetRefused }
	for i := range namespaceFailures { // the namespace has made as many failed tries as it may in the hour
		if out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", fmt.Sprintf("bad-%d:6379/u", i), true, failing); out != outcomeFailed {
			t.Fatalf("failure %d: %v", i, out)
		}
	}
	st := &infraStatus{}
	calls := 0
	out, text := st.externalCheck(context.Background(), "ns", "valkey", "new:6379/u", true, func(context.Context) error { calls++; return nil })
	if out != outcomeCut || text != "" || calls != 0 || len(st.notReady) != 1 || !strings.Contains(st.notReady[0], "not asked again before this time; next check at") ||
		st.retry <= 0 {
		t.Errorf("a key that never failed: %v %q, %d calls, %v, retry %v: want pending with the time", out, text, calls, st.notReady, st.retry)
	}
	// A key that did fail is told so.
	if out, text := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "bad-0:6379/u", true, failing); out != outcomeFailed || text == "" {
		t.Errorf("a key that failed: %v %q, want the failure text", out, text)
	}
}

// A check of a team that waits for its own failures does not take the last answer for its own: the storage shows the failure wait, and not a
// bucket that was there before (lsn-security, must-fix 3). One that was put off for another reason takes it.
func TestAKeyThatWaitsForItsOwnFailuresDoesNotKeepTheLastAnswer(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	resetBucketChecks()
	defer resetBucketChecks()
	previous := checkedStorage.now
	checkedStorage.now = func() time.Time { return now }
	defer func() { checkedStorage.now = previous }()
	checkedStorage.checkFor(context.Background(), true, "ns", "k", "1", func(context.Context) (storedBucket, probeStatus) {
		return storedBucket{exists: true}, probeDone
	})
	for name, tc := range map[string]struct {
		team   bool
		waited time.Duration
		own    bool
		kept   bool
	}{
		"put off, nothing waited for":           {true, 0, false, true},
		"waits for the budget of the namespace": {true, time.Minute, false, true},
		"waits for its own failures":            {true, time.Minute, true, false},
		"a key of the platform":                 {false, 0, false, false},
	} {
		got, ok := keptStorageVerdict(tc.team, "k", "1", tc.waited, tc.own)
		if ok != tc.kept || ok && !got.exists {
			t.Errorf("%s: kept %v (%+v), want %v", name, ok, got, tc.kept)
		}
	}
	if _, ok := keptStorageVerdict(true, "k", "2", 0, false); ok {
		t.Error("the answer of another version of the Secret was kept")
	}
}

// A good answer to no inputs is not one to keep: a check that passes none (externalCheck) has nothing that a changed credential could miss.
func TestAnAnswerToNoInputsIsNeverKept(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("k", "ns")
	b.finishWith("k", "ns", callOK, 0, "")
	if b.keeps("k", "") {
		t.Error("an answer to no inputs was kept")
	}
	b.begin("k2", "ns")
	b.finishWith("k2", "ns", callOK, 0, "in")
	if b.keeps("k2", "") {
		t.Error("an answer to some inputs was kept for none")
	}
}
