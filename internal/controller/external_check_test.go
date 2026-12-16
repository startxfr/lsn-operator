/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// backoffAt is a backoff and a clock that the test moves.
func backoffAt(now *time.Time) *failureBackoff {
	b := newFailureBackoff()
	b.now = func() time.Time { return *now }
	return b
}

// waitOf is how long a key waits, without asking it.
func waitOf(b *failureBackoff, key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.entries[key]; e != nil {
		return max(e.until.Sub(b.now()), 0)
	}
	return 0
}

// externalBackoffWait is waitOf for the backoff that the reconcilers share.
func externalBackoffWait(key string) time.Duration { return waitOf(externalBackoff, key) }

// useClock gives the shared backoff a clock that the test moves, and forgets it at the end.
func useClock(t *testing.T, now *time.Time) {
	t.Helper()
	externalBackoff.forget()
	previous := externalBackoff.now
	externalBackoff.now = func() time.Time { return *now }
	t.Cleanup(func() {
		externalBackoff.now = previous
		externalBackoff.forget()
	})
}

var errTargetRefused = errors.New("refused")

// A check that failed is not asked again for a minute, then two, four, eight, and fifteen at most, per namespace, component and target
// (lsn-security I6c).
func TestAFailedCheckWaitsLongerAtEachFailure(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	waits := make([]time.Duration, 0, 7)
	for range 7 {
		if wait, state := b.begin("k", "ns"); state != beginGo {
			t.Fatalf("the key waits (%v) before its time", wait)
		}
		waits = append(waits, b.finish("k", "ns", callFailed))
		now = now.Add(waits[len(waits)-1])
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("failure %d: wait %v, want %v", i+1, waits[i], want[i])
		}
	}
	if wait, state := b.begin("k", "ns"); state != beginGo || wait != 0 {
		t.Error("the key is not asked when its wait is over")
	}
	b.finish("k", "ns", callFailed)
	if wait, state := b.begin("k", "ns"); state != beginWait || wait <= 0 {
		t.Error("a failure does not start the wait")
	}
	if _, state := b.begin("other", "ns2"); state != beginGo {
		t.Error("the wait of one key is the wait of another")
	}
}

// The oldest key is forgotten first when there are too many, a key that is under way never.
func TestTheOldestKeyIsForgottenFirst(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("under-way", "ns")
	for i := range backoffEntries {
		now = now.Add(time.Second)
		b.begin(fmt.Sprintf("k-%d", i), fmt.Sprintf("ns-%d", i))
		b.finish(fmt.Sprintf("k-%d", i), fmt.Sprintf("ns-%d", i), callCut)
	}
	if len(b.entries) > backoffEntries || len(b.namespaces) > backoffEntries {
		t.Errorf("%d keys and %d namespaces, at most %d", len(b.entries), len(b.namespaces), backoffEntries)
	}
	if _, found := b.entries["under-way"]; !found {
		t.Error("a key that is under way was forgotten")
	}
	if _, found := b.entries["k-0"]; found {
		t.Error("the oldest key was kept")
	}
	if _, found := b.entries[fmt.Sprintf("k-%d", backoffEntries-1)]; !found {
		t.Error("the newest key was forgotten")
	}
}

// A target that answers does not start the wait of another, and the failures of a namespace stay when a target answers: a team that puts
// its own server first and the victim second is not asked faster (lsn-security B9).
func TestTheSuccessOfAnotherTargetDoesNotStartTheWaitAgain(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	waits := make([]time.Duration, 0, 5)
	for range 5 {
		st := &infraStatus{}
		if out, _ := st.externalCheck(ctx, "ns", "valkey", "own-server:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
			t.Fatal("the team's own server answers")
		}
		st = &infraStatus{}
		if out, _ := st.externalCheck(ctx, "ns", "valkey", "victim:6379/u", true, func(context.Context) error { return errTargetRefused }); out != outcomeFailed {
			t.Fatal("the victim does not answer")
		}
		waits = append(waits, st.retry)
		now = now.Add(st.retry + time.Second)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("guess %d: wait %v, want %v: the success of the other target gave the wait back", i+1, waits[i], want[i])
		}
	}
}

// Another target of the namespace is not put off by the failures of the first, and a platform default that the admin wrote is neither put
// off nor read as the name of a team (lsn-security B9, I13).
func TestAnotherTargetAndAPlatformDefaultAreNotPutOff(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	(&infraStatus{}).externalCheck(ctx, "ns", "postgresql", "a:5432/u/d", true, func(context.Context) error { return errTargetRefused })
	asked := 0
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "postgresql", "b:5432/u/d", true, func(context.Context) error { asked++; return nil }); out != outcomeOK || asked != 1 {
		t.Errorf("another target of the namespace was not asked: %v, asked %d", out, asked)
	}
	var team bool
	for range 3 {
		if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "postgresql", "a:5432/u/d", false, func(c context.Context) error {
			_, team = infra.TeamNamespace(c)
			return errTargetRefused
		}); out != outcomeFailed {
			t.Fatal("a failed default is a failure")
		}
	}
	if team {
		t.Error("a default of the platform is checked under the rules of the names of a team")
	}
	if (&infraStatus{}).externalCheck(ctx, "ns", "postgresql", "a:5432/u/d", false, func(context.Context) error { asked++; return nil }); asked != 2 {
		t.Error("a default of the platform was put off after its failures")
	}
}

// A namespace that has used its failures stops the targets that did not answer within the window, new names for a victim included, and
// does not stop the target that answered: a service that works stays checked while another of the namespace is misconfigured (lsn-security
// S1, M3, M4).
func TestANamespaceHasABudgetOfFailures(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	start := now
	healthy := func() error { return nil }
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "postgresql", "healthy:5432/u/d", true, func(context.Context) error { return healthy() }); out != outcomeOK {
		t.Fatal("the healthy target answers")
	}
	var last string
	for i := range namespaceFailures {
		now = now.Add(time.Second)
		st := &infraStatus{}
		_, last = st.externalCheck(ctx, "ns", "valkey", fmt.Sprintf("victim-%d:6379/u", i), true, func(context.Context) error { return errTargetRefused })
		now = now.Add(time.Minute) // each target waits its own minute, which is over before the next name
	}
	// The failure that used the budget says when the namespace is asked again, which is the hour, and not the minute of its own wait.
	if want := failureText(start.Add(time.Second + namespaceWindow)); last != want {
		t.Errorf("the failure that used the budget says %q: want the end of the window, %q", last, want)
	}
	asked := 0
	st := &infraStatus{}
	out, text := st.externalCheck(ctx, "ns", "valkey", "another-name-for-the-victim:6379/u", true, func(context.Context) error { asked++; return nil })
	// The oldest failure leaves the window first: the wait is until then, not until the newest.
	// It never failed: it is pending with the time of its next check, and is not told that it cannot connect.
	if out != outcomeCut || asked != 0 || text != "" || len(st.notReady) != 1 || !strings.Contains(st.notReady[0], "next check at") {
		t.Errorf("a new name past the budget: %v, asked %d, %q, %v", out, asked, text, st.notReady)
	}
	if wantWait := start.Add(time.Second + namespaceWindow).Sub(now); st.retry != wantWait {
		t.Errorf("the wait is %v, want %v (until the oldest failure leaves the window)", st.retry, wantWait)
	}
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "postgresql", "healthy:5432/u/d", true, func(context.Context) error { return healthy() }); out != outcomeOK {
		t.Error("a target that answered within the window is stopped by the failures of the others")
	}
	if out, _ := (&infraStatus{}).externalCheck(ctx, "other", "valkey", "x:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Error("the budget of a namespace is the budget of another")
	}
	now = now.Add(namespaceWindow)
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "valkey", "another-name-for-the-victim:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Error("the window does not give the failures back")
	}
}

// Workers that run together never ask more than the budget, and never two at once for one target (lsn-security S2).
func TestWorkersThatRunTogetherNeverExceedTheBudget(t *testing.T) {
	manyInFlight(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	var calls atomic.Int32
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range 40 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			(&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", fmt.Sprintf("alias-%d:6379/u", i), true, func(context.Context) error {
				calls.Add(1)
				time.Sleep(10 * time.Millisecond)
				return errTargetRefused
			})
		}()
	}
	close(start)
	group.Wait()
	if n := calls.Load(); n > namespaceFailures {
		t.Errorf("%d checks of one namespace ran at once, the budget is %d", n, namespaceFailures)
	}

	externalBackoff.forget()
	calls.Store(0)
	start = make(chan struct{})
	for range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			(&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "one-victim:6379/u", true, func(context.Context) error {
				calls.Add(1)
				time.Sleep(10 * time.Millisecond)
				return errTargetRefused
			})
		}()
	}
	close(start)
	group.Wait()
	if n := calls.Load(); n != 1 {
		t.Errorf("%d workers asked one target at the same time, want 1", n)
	}
}

// A check of a team that the pass has no time for is not started and says that it ran out of time; one whose reconcile was stopped says
// nothing and starts no wait; and a call that is started is ended by its own timeout, which is an answer that is charged: the deadline of
// the pass never cuts it (lsn-security MF2, S4).
func TestACutCheckIsNoFailure(t *testing.T) {
	failFast(t, 30*time.Second)
	externalBackoff.forget()
	defer externalBackoff.forget()
	started := 0
	ctx := withProbeBudget(context.Background(), callRoomNeeded-time.Second)
	st := &infraStatus{}
	out, _ := st.externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { started++; return nil })
	if out != outcomeCut || len(st.notReady) != 1 || !strings.Contains(st.notReady[0], "ran out of time") || started != 0 {
		t.Errorf("a check with no time for it: %v, %v, %d started", out, st.notReady, started)
	}
	if waitOf(externalBackoff, bucketKey("ns", "valkey", "h:6379/u")) != 0 {
		t.Error("a check that was not started started a wait")
	}
	stopped, cancel := context.WithCancel(context.Background())
	st = &infraStatus{}
	out, _ = st.externalCheck(stopped, "ns", "valkey", "h2:6379/u", true, func(c context.Context) error { cancel(); return errors.New("canceled") })
	if out != outcomeCut || len(st.notReady) != 0 {
		t.Errorf("a check of a reconcile that was stopped: %v, %v", out, st.notReady)
	}
	// A call that answers at the end of the time that it was given is a failure that is charged, not a cut.
	st = &infraStatus{}
	out, text := st.externalCheck(withProbeBudget(context.Background(), time.Minute), "ns", "valkey", "h3:6379/u", true, func(c context.Context) error {
		if _, ok := c.Deadline(); !ok {
			t.Error("the call was given no timeout of its own")
		}
		return context.DeadlineExceeded
	})
	if out != outcomeFailed || !strings.Contains(text, "next check at") {
		t.Errorf("a call that timed out: %v %q, want a failure that is charged", out, text)
	}
}

// Only the success of the same target starts its wait again (lsn-security B9).
func TestACheckThatAnswersStartsItsWaitAgain(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return errTargetRefused })
	now = now.Add(time.Minute + time.Second)
	(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return errTargetRefused }) // two minutes
	now = now.Add(2*time.Minute + time.Second)
	if out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Fatal("a check that is asked again after its wait, and answers, is ok")
	}
	st := &infraStatus{}
	st.externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { return errTargetRefused })
	if st.retry != time.Minute {
		t.Errorf("after a success the wait starts from a minute again: %v", st.retry)
	}
}

// The text of a failure says when, to the minute, and the same words whatever the cause.
func TestTheTextOfAFailureSaysWhen(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	st := &infraStatus{}
	_, text := st.externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, func(context.Context) error { return errTargetRefused })
	if text != externalFailure+"; next check at 12:01 UTC" {
		t.Errorf("the text of the failure: %q", text)
	}
	_, text = (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, func(context.Context) error { return nil })
	if text != externalFailure+"; next check at 12:01 UTC" {
		t.Errorf("the text of a check that is not asked: %q", text)
	}
}

// A PostgreSQL that works stays checked, and green, while OpenSearch targets of the same namespace keep failing past the budget of the
// namespace (lsn-main, S1).
func TestAHealthyPostgreSQLStaysGreenWhileAnOpenSearchKeepsFailing(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	failing, healthy := 0, 0
	for range 8 { // two hours of passes, a quarter of an hour apart, each with twelve names for the OpenSearch that fails
		st := &infraStatus{}
		if out, _ := st.externalCheck(ctx, "ns", "postgresql", "pg:5432/u/d", true, func(context.Context) error { healthy++; return nil }); out != outcomeOK {
			t.Fatalf("the PostgreSQL that works was %v after %d failures of the OpenSearch", out, failing)
		}
		for i := range 12 {
			(&infraStatus{}).externalCheck(ctx, "ns", "opensearch", fmt.Sprintf("https://search-%d:9200/u", i), true,
				func(context.Context) error { failing++; return errTargetRefused })
		}
		now = now.Add(15 * time.Minute)
	}
	if healthy != 8 {
		t.Errorf("the PostgreSQL was asked %d times in 8 passes", healthy)
	}
	if failing < namespaceFailures || failing > 2*namespaceFailures+2 {
		t.Errorf("the OpenSearch was asked %d times in two hours: the budget of the namespace is %d an hour", failing, namespaceFailures)
	}
}

// A team that points a name at a server of its own that accepts any login, then at a victim, then back, earns no more than the budget
// allows, with one name or with twenty: at most twice the failures of a namespace an hour, whatever the names (lsn-security A1).
func TestTheFlipOfANameBetweenAServerOfItsOwnAndAVictimIsBounded(t *testing.T) {
	for _, names := range []int{1, 20} {
		t.Run(fmt.Sprintf("%d names", names), func(t *testing.T) {
			now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
			useClock(t, &now)
			ctx := context.Background()
			asVictim := make([]bool, names) // what each name points at now: false is the server of the team
			victimFailures := 0
			for step := 0; step < 3600/5; step++ {
				for i := range names {
					target := fmt.Sprintf("name-%d.example.test:6379/u", i)
					st := &infraStatus{}
					st.externalCheck(ctx, "ns", "valkey", target, true, func(context.Context) error {
						if asVictim[i] {
							victimFailures++
							asVictim[i] = false
							return errTargetRefused
						}
						asVictim[i] = true // the next time, the name points at the victim
						return nil
					})
				}
				now = now.Add(5 * time.Second)
			}
			if victimFailures > 2*namespaceFailures {
				t.Errorf("%d guesses in an hour with %d name(s): the bound is %d", victimFailures, names, 2*namespaceFailures)
			}
			if victimFailures == 0 {
				t.Error("the scenario did not run")
			}
		})
	}
}

// A name written with another case, or with a final dot, is the same target.
func TestAHostWrittenAnotherWayIsTheSameTarget(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "Victim.Example.COM:6379/u", true, func(context.Context) error { return errTargetRefused })
	asked := 0
	for _, again := range []string{"victim.example.com:6379/u", "victim.example.com.:6379/u", "VICTIM.example.com.:6379/U"} {
		out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "valkey", again, true, func(context.Context) error { asked++; return nil })
		if out != outcomeFailed || asked != 0 {
			t.Errorf("%q was asked again: %v", again, out)
		}
	}
	if normalTarget("https://Search.Example.test.:9200/User") != "https://search.example.test:9200/user" {
		t.Errorf("an OpenSearch target: %q", normalTarget("https://Search.Example.test.:9200/User"))
	}
}

// A call that panics, as the controller recovers, leaves nothing reserved (lsn-security A2).
func TestACheckThatPanicsReleasesItsKey(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	func() {
		defer func() { _ = recover() }()
		(&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, func(context.Context) error { panic("a bug") })
	}()
	externalBackoff.mu.Lock()
	inflight, pending := false, 0
	for _, e := range externalBackoff.entries {
		inflight = inflight || e.inflight
	}
	for _, n := range externalBackoff.namespaces {
		pending += n.pending
	}
	externalBackoff.mu.Unlock()
	if inflight || pending != 0 {
		t.Errorf("a panic left a key under way (%v) or %d checks pending", inflight, pending)
	}
	// A panic is a failure of the service, and charged as one: the key waits, and the namespace counts it.
	if _, state := externalBackoff.begin(bucketKey("ns", "valkey", "h:6379/u"), "ns"); state != beginWait {
		t.Errorf("the key of a check that panicked is %v, want it charged and waiting", state)
	}
	externalBackoff.mu.Lock()
	failures := len(externalBackoff.namespaces["ns"].failures)
	externalBackoff.mu.Unlock()
	if failures != 1 {
		t.Errorf("a panic was charged %d times to the namespace, want once", failures)
	}
}

// A call that was cut counts for nothing and leaves nothing reserved; a key that is under way is neither a failure nor a wait; the failure
// of a key that was exempt is spent from its own cap, not from the budget of the others (lsn-security B3).
func TestWhatTheBackoffKeepsOfACutCallAndOfABusyKey(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	if _, state := b.begin("k", "ns"); state != beginGo {
		t.Fatal("a new key is asked")
	}
	if wait, state := b.begin("k", "ns"); state != beginBusy || wait != 0 {
		t.Errorf("a key that is under way: %v after %v, want busy with no wait", state, wait)
	}
	b.finish("k", "ns", callCut)
	if e := b.entries["k"]; e.inflight || b.namespaces["ns"].pending != 0 || len(b.namespaces["ns"].failures) != 0 {
		t.Errorf("a cut call left the key under way (%v), %d pending, %d failures", e.inflight, b.namespaces["ns"].pending, len(b.namespaces["ns"].failures))
	}
	// An exempt key (it answered, and its last result is an answer) that fails spends its own cap.
	b.begin("k", "ns")
	b.finish("k", "ns", callOK)
	b.begin("k", "ns")
	b.finish("k", "ns", callFailed)
	if n := b.namespaces["ns"]; len(n.failures) != 0 || len(n.exempt) != 1 {
		t.Errorf("the failure of an exempt key is in the budget of the others (%d) and not in its own (%d)", len(n.failures), len(n.exempt))
	}
	// And a key that failed is no longer exempt: the budget of the namespace applies to it.
	now = now.Add(2 * time.Minute)
	for i := range namespaceFailures {
		key := fmt.Sprintf("other-%d", i)
		b.begin(key, "ns")
		b.finish(key, "ns", callFailed)
	}
	if wait, state := b.begin("k", "ns"); state != beginWait || wait <= 0 {
		t.Errorf("a key that failed is still exempt from the budget: %v after %v", state, wait)
	}
}

// Exempt checks that run together count in the exempt cap: five workers that begin at once on five targets that answered do not send
// more than the cap, and what is under way is counted once, and released once (lsn-security C2, D1).
func TestExemptChecksThatRunTogetherNeverExceedTheirCap(t *testing.T) {
	manyInFlight(t)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	const names = 40
	for i := range names { // every name has answered: it is exempt
		(&infraStatus{}).externalCheck(ctx, "ns", "valkey", fmt.Sprintf("alias-%d:6379/u", i), true, func(context.Context) error { return nil })
	}
	var calls atomic.Int32
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range names {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			(&infraStatus{}).externalCheck(ctx, "ns", "valkey", fmt.Sprintf("alias-%d:6379/u", i), true, func(context.Context) error {
				calls.Add(1)
				time.Sleep(10 * time.Millisecond)
				return errTargetRefused
			})
		}()
	}
	close(start)
	group.Wait()
	if n := calls.Load(); n > namespaceFailures {
		t.Errorf("%d exempt checks ran at once, the cap of the exempt failures is %d", n, namespaceFailures)
	}
	externalBackoff.mu.Lock()
	defer externalBackoff.mu.Unlock()
	if n := externalBackoff.namespaces["ns"]; n.pending != 0 || n.pendingExempt != 0 {
		t.Errorf("checks left pending: %d, exempt %d", n.pending, n.pendingExempt)
	}
}

// A normal call leaves nothing pending, a cut call neither, and finishing twice would not be counted twice (lsn-security D1).
func TestWhatIsPendingIsCountedOnceAndReleasedOnce(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "a:6379/u", true, func(context.Context) error { return nil })
	(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "b:6379/u", true, func(context.Context) error { return errTargetRefused })
	externalBackoff.mu.Lock()
	n := externalBackoff.namespaces["ns"]
	pending, exempt := n.pending, n.pendingExempt
	externalBackoff.mu.Unlock()
	if pending != 0 || exempt != 0 {
		t.Errorf("after two ordinary calls: %d pending, %d exempt pending, want none", pending, exempt)
	}
	// Two checks under way at once, one finished: the other is still counted.
	manyInFlight(t)
	b := backoffAt(&now)
	b.begin("one", "ns")
	b.begin("two", "ns")
	b.finish("one", "ns", callOK)
	if got := b.namespaces["ns"].pending; got != 1 {
		t.Errorf("one of two checks finished: %d pending, want 1", got)
	}
}

// A namespace with a check under way is never the one that goes when there are too many namespaces, whatever its age (lsn-security F4).
func TestANamespaceWithACheckUnderWayIsNotEvicted(t *testing.T) {
	for _, exempt := range []bool{false, true} {
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		b := backoffAt(&now)
		if exempt { // the check under way is the one of a target that answered: it is counted in pendingExempt
			b.begin("busy-key", "busy")
			b.finish("busy-key", "busy", callOK)
		}
		b.begin("busy-key", "busy") // the oldest namespace, with a check under way
		for i := range backoffEntries {
			now = now.Add(time.Millisecond)
			key := fmt.Sprintf("k-%d", i)
			ns := fmt.Sprintf("ns-%d", i)
			b.begin(key, ns)
			b.finish(key, ns, callFailed) // every namespace holds a failure of the last hour
		}
		now = now.Add(time.Millisecond)
		b.begin("new-key", "new") // one more namespace: one must go, and it is not the busy one
		if n := b.namespaces["busy"]; n == nil || n.pending+n.pendingExempt != 1 {
			t.Errorf("exempt=%v: the namespace with a check under way was evicted: %+v", exempt, n)
		}
		if _, found := b.namespaces["ns-0"]; found {
			t.Errorf("exempt=%v: the oldest namespace with nothing under way was kept", exempt)
		}
		if len(b.namespaces) > backoffEntries {
			t.Errorf("exempt=%v: %d namespaces, at most %d", exempt, len(b.namespaces), backoffEntries)
		}
	}
}

// A team that makes up names fills its own share of the keys and pushes out those of no other namespace (lsn-security F5).
func TestATeamThatMakesUpNamesPushesOutNoOtherNamespace(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("other-key", "other")
	b.finish("other-key", "other", callOK)
	for i := range 4 * backoffEntries {
		now = now.Add(time.Second)
		key := fmt.Sprintf("name-%d", i)
		b.begin(key, "team")
		b.finish(key, "team", callOK)
	}
	if _, found := b.entries["other-key"]; !found {
		t.Error("the key of another namespace was pushed out by a team that makes up names")
	}
	held := 0
	for _, e := range b.entries {
		if e.namespace == "team" {
			held++
		}
	}
	if held > namespaceEntries {
		t.Errorf("a namespace holds %d keys, at most %d", held, namespaceEntries)
	}
}

// The turns of a team at a bucket of an S3 service are under the backoff of its namespace, keyed on the scheme, the host, the access key ID
// and the bucket: a team that changes its region, its Secret or the path of its endpoint asks the same service about the same key and bucket,
// and the keys that it makes up are failures that are charged (lsn-security E1, S1).
func TestTheTurnsAtAnS3ServiceAreUnderTheBackoffOfTheNamespace(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	asked := 0
	refuse := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { //nolint:unparam // a service that refuses every key
		asked++
		return infra.S3Bucket{}, errors.New("AccessDenied")
	}
	probe := func(endpoint, access, region, bucket string, team bool) (storedBucket, probeStatus) {
		var waited time.Duration
		p := storageProbe{inspect: refuse, bucket: bucket, team: team, namespace: "ns", waited: &waited,
			target: infra.S3Target{Endpoint: endpoint, AccessKeyID: access, SecretAccessKey: "x", Region: region}}
		return p.verdict(context.Background())
	}
	// One key and one bucket, a hundred regions and paths of the endpoint in a minute: it is asked once, and the others wait.
	for i := range 100 {
		now = now.Add(500 * time.Millisecond)
		probe(fmt.Sprintf("https://s3.example.test/path-%d", i), "AKIA-ONE", fmt.Sprintf("region-%d", i), "bucket", true)
	}
	if asked != 1 {
		t.Errorf("one access key and one bucket, a hundred regions and paths in a minute: the service was asked %d times, want 1", asked)
	}
	// A hundred buckets that do not exist, and a hundred access keys made up: the budget of the namespace stops them at ten each way.
	asked = 0
	for i := range 100 {
		now = now.Add(time.Second)
		probe("https://s3.example.test", "AKIA-ONE", "eu-west-3", fmt.Sprintf("made-up-%d", i), true)
	}
	if asked > namespaceFailures {
		t.Errorf("a hundred buckets made up in two minutes: the service was asked %d times, the budget is %d", asked, namespaceFailures)
	}
	// What the platform wrote is not the team's: it is asked at every turn.
	asked = 0
	for i := range 5 {
		now = now.Add(time.Second)
		probe("https://s3.example.test", "AKIA-PLATFORM", fmt.Sprintf("r-%d", i), "b", false)
	}
	if asked != 5 {
		t.Errorf("the platform default was asked %d times in 5, want 5", asked)
	}
}

// A bucket that fails does not starve the buckets that the same key opens: the failing one first, the good ones after, over several
// passes (lsn-security MF1).
func TestAFailingBucketDoesNotStarveTheOthersOfItsKey(t *testing.T) {
	failFast(t, 20*time.Second)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	inspect := func(_ context.Context, _ infra.S3Target, bucket string, _ bool) (infra.S3Bucket, error) {
		if bucket == "mistyped" {
			return infra.S3Bucket{}, errors.New("AccessDenied")
		}
		return infra.S3Bucket{Exists: true}, nil
	}
	for pass := 1; pass <= 5; pass++ {
		for _, bucket := range []string{"mistyped", "good-one", "good-two"} {
			var waited time.Duration
			p := storageProbe{inspect: inspect, bucket: bucket, team: true, namespace: "ns", waited: &waited,
				target: infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}}
			v, status := p.verdict(context.Background())
			if bucket != "mistyped" && (!v.exists || status != probeDone || waited != 0) {
				t.Errorf("pass %d, %s: exists %v, status %v, waited %v: a failing bucket starved a good one", pass, bucket, v.exists, status, waited)
			}
		}
		now = now.Add(61 * time.Second)
	}
}

// What a wait gives: no answer, nothing kept, the time to wait, and never a success (lsn-security MF2).
func TestTheTurnThatIsNotGivenIsNeitherAnAnswerNorASuccess(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	asked := 0
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { //nolint:unparam // a service that refuses every key
		asked++
		return infra.S3Bucket{}, errors.New("AccessDenied")
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	var waited time.Duration
	p := storageProbe{inspect: inspect, bucket: "b", team: true, namespace: "ns", waited: &waited, target: target}
	p.verdict(context.Background()) // a failure: the target waits
	v, status := p.verdict(context.Background())
	if v.exists || status != probeDeferred || waited <= 0 || asked != 1 {
		t.Errorf("a wait gave exists %v, status %v, waited %v, asked %d: want no answer, deferred, the wait, and no question", v.exists, status, waited, asked)
	}
	// The same for the keys of the backups.
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-B"), infra.KeySecretAccessKey: []byte("x")}}
	reach := bucketReachFor(inspect, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)
	_, _, _ = reach(context.Background(), infra.BackupLocation{Bucket: "bkt"}) // a failure
	checkedBuckets.forget()                                                    // the answer of the cache is not what is under test
	got, wait, err := reach(context.Background(), infra.BackupLocation{Bucket: "bkt"})
	if err != nil || got != reachNoWaiting || wait <= retryWait {
		t.Errorf("a wait of the backups gave %v after %v (err %v), want reachNoWaiting with the wait of the target", got, wait, err)
	}
}

// A turn that is answered by a bucket that is not there says nothing of the key: it is neither charged nor believed, so it earns no
// exemption (an HTTP 404 to the HEAD is what any server can say); one that is there is an answer (lsn-security S2).
func TestABucketThatIsNotThereEarnsNoExemption(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	exists := false
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		return infra.S3Bucket{Exists: exists}, nil
	}
	var waited time.Duration
	p := storageProbe{inspect: inspect, bucket: "b", team: true, namespace: "ns", waited: &waited,
		target: infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}}
	key := bucketKey("ns", "s3", normalTarget(infra.EndpointLabel("https://s3.example.test")+"/AKIA/b"))
	p.verdict(context.Background())
	externalBackoff.mu.Lock()
	notThere := externalBackoff.entries[key].okAt.IsZero()
	externalBackoff.mu.Unlock()
	if !notThere {
		t.Error("a bucket that is not there earned the exemption")
	}
	now = now.Add(2 * time.Minute) // the wait that the 404 started is over
	exists = true
	p.verdict(context.Background())
	externalBackoff.mu.Lock()
	there := !externalBackoff.entries[key].okAt.IsZero()
	externalBackoff.mu.Unlock()
	if !there {
		t.Error("a bucket that is there did not earn it")
	}
}

// A panic of the call at the service is charged, and releases the turn (lsn-security M1, M2, S5); a call cut by the deadline is not
// charged and releases it too (M4).
func TestAPanicAtAnS3ServiceIsChargedAndACutIsNot(t *testing.T) {
	failFast(t, 30*time.Second)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	panics := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { panic("a bug") }
	p := storageProbe{inspect: panics, bucket: "bp", team: true, namespace: "ns", target: target}
	func() {
		defer func() { _ = recover() }()
		p.verdict(context.Background())
	}()
	externalBackoff.mu.Lock()
	failures, pending := len(externalBackoff.namespaces["ns"].failures), externalBackoff.namespaces["ns"].pending
	externalBackoff.mu.Unlock()
	if failures != 1 || pending != 0 {
		t.Errorf("a panic: %d failures charged and %d pending, want 1 and 0", failures, pending)
	}
	cutCall := func(ctx context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		<-ctx.Done()
		return infra.S3Bucket{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	q := storageProbe{inspect: cutCall, bucket: "bc", team: true, namespace: "ns", target: target}
	q.verdict(ctx)
	externalBackoff.mu.Lock()
	failures, pending = len(externalBackoff.namespaces["ns"].failures), externalBackoff.namespaces["ns"].pending
	externalBackoff.mu.Unlock()
	if failures != 1 || pending != 0 {
		t.Errorf("a cut call: %d failures charged and %d pending, want the same 1 and 0", failures, pending)
	}
	// Any error that arrives once the deadline has passed is most likely its consequence: it is not charged either.
	late := func(ctx context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		<-ctx.Done()
		return infra.S3Bucket{}, errors.New("AccessDenied")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	r := storageProbe{inspect: late, bucket: "bl", team: true, namespace: "ns", target: target}
	r.verdict(ctx2)
	externalBackoff.mu.Lock()
	failures = len(externalBackoff.namespaces["ns"].failures)
	externalBackoff.mu.Unlock()
	if failures != 1 {
		t.Errorf("an error at the deadline: %d failures, want it not charged (1)", failures)
	}
}

// A key of the backups is under the backoff of the namespace of its Secret, keyed on the endpoint, the access key ID and the bucket: the
// Secret rewritten, the region and the path changed, are the same question (lsn-security E1, S1).
func TestTheKeyOfTheBackupsOfASuiteIsUnderTheBackoffOfItsNamespace(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	asked := 0
	refuse := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { //nolint:unparam // a service that refuses every key
		asked++
		return infra.S3Bucket{}, errors.New("AccessDenied")
	}
	secret := func(name, version string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: name, ResourceVersion: version}, Data: map[string][]byte{
			infra.KeyAccessKeyID: []byte("AKIA-ONE"), infra.KeySecretAccessKey: []byte("guess-" + name + version), "AWS_REGION": []byte("r-" + version)}}
	}
	for i := range 60 { // the Secret rewritten and the region changed, every second, for the same bucket
		now = now.Add(time.Second)
		backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bucket", EndpointURL: fmt.Sprintf("https://s3.example.test/p%d", i)}
		_, _, _ = bucketReachFor(refuse, secret(fmt.Sprintf("s%d", i), fmt.Sprint(i)), backup, true)(context.Background(),
			infra.BackupLocation{Bucket: "bucket"})
	}
	if asked != 1 {
		t.Errorf("one access key and one bucket, sixty Secrets, regions and paths in a minute: the service was asked %d times, want 1", asked)
	}
}

// A Suite whose checks are cut again and again is asked again after a delay that doubles to five minutes, and a pass with no cut gives
// it back (lsn-security F1).
func TestACutPassDoublesTheDelayOfItsSuite(t *testing.T) {
	cuts.reset("ns/suite")
	defer cuts.reset("ns/suite")
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		5 * time.Minute, 5 * time.Minute}
	for i, w := range want {
		if got := cuts.next("ns/suite"); got != w {
			t.Errorf("cut pass %d: delay %v, want %v", i+1, got, w)
		}
	}
	for range 70 { // the shift must not overflow
		if got := cuts.next("ns/suite"); got != 5*time.Minute {
			t.Fatalf("after many cut passes the delay is %v, want the cap", got)
		}
	}
	cuts.reset("ns/suite")
	if got := cuts.next("ns/suite"); got != 5*time.Second {
		t.Errorf("after a pass with no cut: %v, want 5s", got)
	}
	if got := cuts.next("ns/other"); got != 5*time.Second {
		t.Errorf("another Suite starts from the short delay: %v", got)
	}
	cuts.reset("ns/other")
}

// A check that ends normally is finished once: another check that is under way stays counted (a second finish would release it).
func TestAFinishedCheckDoesNotReleaseAnother(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	ctx := context.Background()
	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "slow:6379/u", true, func(context.Context) error {
			close(inside)
			<-release
			return nil
		})
	}()
	<-inside
	(&infraStatus{}).externalCheck(ctx, "ns", "valkey", "fast:6379/u", true, func(context.Context) error { return nil })
	externalBackoff.mu.Lock()
	pending := externalBackoff.namespaces["ns"].pending
	externalBackoff.mu.Unlock()
	close(release)
	<-done
	if pending != 1 {
		t.Errorf("a check under way is counted %d times after another one finished, want 1", pending)
	}
}

// forgetGood ends the floor of the good answers, as a minute does, without moving the clock: the tests that ask again what a pass asked.
func forgetGood() {
	externalBackoff.mu.Lock()
	defer externalBackoff.mu.Unlock()
	for _, e := range externalBackoff.entries {
		e.goodAt, e.goodInputs = time.Time{}, ""
	}
}

// needNoRoom lets a check of a team start in a pass of a few milliseconds, for the tests of what a cut does (callRoomNeeded is what the
// operator needs).
func needNoRoom(t interface{ Cleanup(func()) }) {
	previous := callRoomNeeded
	callRoomNeeded = 0
	t.Cleanup(func() { callRoomNeeded = previous })
}

// A wait of the backups is never an answer: nothing is cached for it, so the next turn is a wait again, and never "the key opens the bucket"
// (lsn-security: a wait that was turned into a success and cached).
func TestAWaitOfTheBackupsIsNeverCachedAsAnAnswer(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	previous := checkedBuckets.now
	checkedBuckets.now = func() time.Time { return now } // the floor of the answers is the time of the test
	defer func() { checkedBuckets.now = previous }()
	asked := 0
	refuse := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { //nolint:unparam // a service that refuses every key
		asked++
		return infra.S3Bucket{}, errors.New("AccessDenied")
	}
	secret := func(version string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: version}, Data: map[string][]byte{
			infra.KeyAccessKeyID: []byte("AKIA-W"), infra.KeySecretAccessKey: []byte("x")}}
	}
	want := infra.BackupLocation{Bucket: "bkt"}
	backup := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}
	for i := range 2 { // two failures: the wait is two minutes, and the floor of the answer cache is over after one
		reach := bucketReachFor(refuse, secret(fmt.Sprint(i)), backup, true)
		reach(context.Background(), want) //nolint:errcheck // the answers are under test
		now = now.Add(61 * time.Second)
	}
	before := asked
	for i := range 3 {
		got, wait, err := bucketReachFor(refuse, secret(fmt.Sprint(10+i)), backup, true)(context.Background(), want)
		if err != nil || got != reachNoWaiting || wait <= 0 {
			t.Errorf("turn %d: %v after %v (err %v), want reachNoWaiting: a wait was served as an answer", i, got, wait, err)
		}
	}
	if asked != before {
		t.Errorf("the service was asked %d times during the wait", asked-before)
	}
}

// A panic of the call of the backups is charged and releases the turn, as the one of the storage is (lsn-security M07).
func TestAPanicAtTheBackupsIsChargedAndReleased(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	panics := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { panic("a bug") }
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-P"), infra.KeySecretAccessKey: []byte("x")}}
	func() {
		defer func() { _ = recover() }()
		_, _, _ = bucketReachFor(panics, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)(context.Background(),
			infra.BackupLocation{Bucket: "bkt"})
	}()
	externalBackoff.mu.Lock()
	failures, pending := len(externalBackoff.namespaces["ns"].failures), externalBackoff.namespaces["ns"].pending
	externalBackoff.mu.Unlock()
	if failures != 1 || pending != 0 {
		t.Errorf("a panic of the backups: %d failures charged and %d pending, want 1 and 0", failures, pending)
	}
}

// A check of a team does not start when the pass has less time than a check may take: the deadline would cut it, and a cut says nothing of
// its target (lsn-security MF2). It is asked again, and nothing is charged. What the platform wrote is not held to it.
func TestACheckOfATeamDoesNotStartWithLessTimeThanItNeeds(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	short := withProbeBudget(context.Background(), infra.CheckTimeout-time.Second)
	enough := withProbeBudget(context.Background(), infra.CheckTimeout+3*time.Second)
	started := 0
	call := func(context.Context) error { started++; return nil }
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		started++
		return infra.S3Bucket{Exists: true}, nil
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("x")}}

	exact := withProbeBudget(context.Background(), infra.CheckTimeout) // as long as a call may take: no margin for the scheduler
	if out, _ := (&infraStatus{}).externalCheck(exact, "ns", "valkey", "h:6379/u", true, call); out != outcomeCut || started != 0 {
		t.Errorf("a team's check with exactly the time of a call: %v, %d started: want it not started, for want of a margin", out, started)
	}
	st := &infraStatus{}
	if out, _ := st.externalCheck(short, "ns", "valkey", "h:6379/u", true, call); out != outcomeCut || st.cuts != 1 || started != 0 {
		t.Errorf("a team's check with too little time: %v, %d cuts, %d started: want a cut, and not started", out, st.cuts, started)
	}
	if out, _ := (&infraStatus{}).externalCheck(short, "ns", "valkey", "h:6379/u", false, call); out != outcomeOK || started != 1 {
		t.Errorf("a platform default with little time: %v, %d started: the platform's checks are not held to it", out, started)
	}
	started = 0
	if _, status := (storageProbe{inspect: inspect, target: target, bucket: "b", team: true, namespace: "ns"}).verdict(short); status != probeDeferred || started != 0 {
		t.Errorf("a team's bucket with too little time: %v, %d started", status, started)
	}
	if got, _, _ := bucketReachFor(inspect, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)(short,
		infra.BackupLocation{Bucket: "bkt"}); got != reachLater || started != 0 {
		t.Errorf("a team's backups with too little time: %v, %d started", got, started)
	}
	externalBackoff.mu.Lock()
	charged := len(externalBackoff.namespaces)
	externalBackoff.mu.Unlock()
	if charged != 0 {
		t.Errorf("a check that did not start left %d namespaces in the backoff", charged)
	}
	// With the time, they start.
	if out, _ := (&infraStatus{}).externalCheck(enough, "ns", "valkey", "h:6379/u", true, call); out != outcomeOK {
		t.Errorf("a team's check with the time: %v, want it asked", out)
	}
	if _, status := (storageProbe{inspect: inspect, target: target, bucket: "b", team: true, namespace: "ns"}).verdict(enough); status != probeDone {
		t.Errorf("a team's bucket with the time: %v, want it asked", status)
	}
}

// Past the namespace that holds the most keys goes first when there are too many in all, and not the oldest key of all (lsn-security M09).
func TestTheNamespaceThatHoldsTheMostKeysLosesTheOldest(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	add := func(ns string, n int) {
		for i := range n {
			now = now.Add(time.Millisecond)
			key := fmt.Sprintf("%s-%d", ns, i)
			b.begin(key, ns)
			b.finish(key, ns, callOK)
		}
	}
	add("small", 1) // the oldest key of all
	for i := range 15 {
		add(fmt.Sprintf("big-%d", i), namespaceEntries)
	}
	add("rest", backoffEntries-1-15*namespaceEntries)
	if len(b.entries) != backoffEntries {
		t.Fatalf("%d keys, want %d", len(b.entries), backoffEntries)
	}
	now = now.Add(time.Millisecond)
	b.begin("small-new", "small")
	if _, found := b.entries["small-0"]; !found {
		t.Error("the oldest key of all went, though its namespace holds one key: the namespace that holds the most must lose its own")
	}
	if _, found := b.entries["big-0-0"]; found {
		t.Error("the oldest key of the namespaces that hold the most was kept")
	}
}

// A namespace with nothing in its budget goes before one that holds failures of the hour, whatever their ages (lsn-security M10b).
func TestANamespaceWithAnEmptyBudgetGoesBeforeOneThatHoldsFailures(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	for i := range backoffEntries - 1 { // every one holds a failure of the hour, the oldest first
		now = now.Add(time.Millisecond)
		key, ns := fmt.Sprintf("k-%d", i), fmt.Sprintf("ns-%d", i)
		b.begin(key, ns)
		b.finish(key, ns, callFailed)
	}
	now = now.Add(time.Millisecond)
	b.begin("empty-key", "empty") // the newest, and with nothing in its budget
	b.finish("empty-key", "empty", callOK)
	now = now.Add(time.Millisecond)
	b.begin("new-key", "new")
	if _, found := b.namespaces["empty"]; found {
		t.Error("a namespace with an empty budget was kept, and one that holds a failure of the hour went in its place")
	}
	if n := b.namespaces["ns-0"]; n == nil || len(n.failures) != 1 {
		t.Error("the oldest namespace that holds a failure of the hour went before the one with an empty budget")
	}
}

// A key that is under way for another worker is a cut, which grows the delay of the Suite (lsn-security M11).
func TestAKeyThatIsUnderWayCountsAsACut(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	key := bucketKey("ns", "valkey", normalTarget("h:6379/u"))
	if _, state := externalBackoff.begin(key, "ns"); state != beginGo {
		t.Fatalf("begin: %v", state)
	}
	st := &infraStatus{}
	asked := false
	out, _ := st.externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, func(context.Context) error { asked = true; return nil })
	if out != outcomeCut || st.cuts != 1 || st.retry != 0 || asked {
		t.Errorf("a key under way: %v, %d cuts, retry %v, asked %v: want a cut, no short retry, and no call", out, st.cuts, st.retry, asked)
	}
}

// A success that arrives once the pass was stopped is neutral, as an error is: the answer cache discards the verdict, and the key must not
// earn the exemption for what is not kept (lsn-security S5).
func TestALateSuccessEarnsNothing(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	turn, _, state := beginS3("ns", "https://s3.example.test", "AKIA", "late")
	if state != beginGo {
		t.Fatalf("begin: %v", state)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	turn.end(stopped, nil, true)
	externalBackoff.mu.Lock()
	e := externalBackoff.entries[turn.key]
	earned, inflight := !e.okAt.IsZero(), e.inflight
	externalBackoff.mu.Unlock()
	if earned || inflight {
		t.Errorf("a late success: exemption earned %v, still under way %v: want neither", earned, inflight)
	}
}

// spentBy is the time that the checks of a namespace have taken, up to the clock of the backoff.
func spentBy(b *failureBackoff, namespace string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.namespaces[namespace]
	if n == nil {
		return 0
	}
	n.leak(b.now())
	return n.spent
}

// A namespace that has used the time of its checks has nothing asked until it has leaked: the call is not made, nothing is decided, it
// says when it is asked again, and no cut is counted (it has its own time). Another namespace is not touched (lsn-main: the probing time).
func TestANamespaceThatUsedItsProbingTimeIsDeferredAndNoOtherIs(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	externalBackoff.begin("burn", "greedy")
	externalBackoff.finishFor("burn", "greedy", callOK, probeBudget) // it used all of it
	calls := 0
	call := func(context.Context) error { calls++; return nil }

	st := &infraStatus{}
	out, text := st.externalCheck(context.Background(), "greedy", "valkey", "h:6379/u", true, call)
	if out != outcomeCut || text != "" || calls != 0 {
		t.Errorf("a namespace that used its time: %v %q, %d calls: want a deferral, and no call", out, text, calls)
	}
	if len(st.notReady) != 1 || !strings.Contains(st.notReady[0], "not asked again before this time; next check at") || st.cuts != 0 || st.retry < time.Minute {
		t.Errorf("the deferral says %v, %d cuts, retry %v: want a pending text with the time, no cut, and a retry of a minute or more",
			st.notReady, st.cuts, st.retry)
	}
	other := &infraStatus{}
	if out, _ := other.externalCheck(context.Background(), "honest", "valkey", "h:6379/u", true, call); out != outcomeOK || calls != 1 {
		t.Errorf("another namespace: %v, %d calls: it is not touched by the time that the first used", out, calls)
	}
	// It leaks: after the hour the namespace is asked again.
	now = now.Add(namespaceWindow + time.Second)
	if out, _ := (&infraStatus{}).externalCheck(context.Background(), "greedy", "valkey", "h:6379/u", true, call); out != outcomeOK {
		t.Errorf("a namespace an hour later: %v, want it asked again", out)
	}
}

// The time of a call is charged to the namespace whatever the call ends in, a cut and a panic included, and by the real clock of the call
// (lsn-main).
func TestTheTimeOfACallIsChargedWhateverItEndsIn(t *testing.T) {
	failFast(t, 30*time.Second)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now) // the clock of the backoff does not move: only the real time of the calls counts
	slow := func(c context.Context) error { <-c.Done(); return c.Err() }
	st := &infraStatus{}
	stopped, stop := context.WithTimeout(context.Background(), 30*time.Millisecond) // the reconcile is stopped
	defer stop()
	st.externalCheck(stopped, "ns", "valkey", "cut:6379/u", true, slow)
	if got := spentBy(externalBackoff, "ns"); got < 20*time.Millisecond {
		t.Errorf("a call that was cut was charged %v, want about its 30 ms", got)
	}
	before := spentBy(externalBackoff, "ns")
	func() {
		defer func() { _ = recover() }()
		st.externalCheck(context.Background(), "ns", "valkey", "panic:6379/u", true, func(context.Context) error {
			time.Sleep(20 * time.Millisecond)
			panic("a bug")
		})
	}()
	if got := spentBy(externalBackoff, "ns"); got-before < 15*time.Millisecond {
		t.Errorf("a call that panicked was charged %v, want about its 20 ms", got-before)
	}
}

// A namespace that has used its time is never the one that goes when there are too many namespaces; and when nothing may go, the
// newcomer is deferred and the table does not grow (lsn-main).
func TestANamespaceOverItsProbingTimeIsNotEvicted(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("burn", "greedy") // the oldest namespace
	b.finishFor("burn", "greedy", callOK, probeBudget)
	for i := range backoffEntries - 1 {
		now = now.Add(time.Millisecond)
		key, ns := fmt.Sprintf("k-%d", i), fmt.Sprintf("ns-%d", i)
		b.begin(key, ns)
		b.finish(key, ns, callOK)
	}
	now = now.Add(time.Millisecond)
	b.begin("new-key", "new")
	if n := b.namespaces["greedy"]; n == nil || n.spent < probeBudget/2 {
		t.Error("a namespace that had used its time was freed: it would start again with all of it")
	}
	if _, found := b.namespaces["ns-0"]; found {
		t.Error("the oldest namespace that was under its time was kept")
	}
	// Now every namespace has used its time: a new one is not taken in.
	for ns := range b.namespaces {
		b.namespaces[ns].spent, b.namespaces[ns].spentAt = probeBudget, now
	}
	_, state := b.begin("late-key", "late")
	if state != beginSpent || len(b.namespaces) > backoffEntries {
		t.Errorf("with every namespace over its time: %v, %d namespaces, want a deferral and at most %d", state, len(b.namespaces), backoffEntries)
	}
}

// A good answer is served for a minute to the same inputs and asked again after it; a changed input (the password, the user, the TLS
// settings, the endpoint) is another question, and a failure ends what was good (lsn-main).
func TestAGoodAnswerIsServedForAMinuteToTheSameInputsOnly(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	calls := 0
	var err error
	call := func(context.Context) error { calls++; return err }
	ask := func(inputs string) externalOutcome {
		out, _ := (&infraStatus{}).externalCheckWith(context.Background(), "ns", "valkey", "h:6379/u", inputs, true, call)
		return out
	}
	same := verdictInputs("h", "6379", "u", "password-1")
	if ask(same) != outcomeOK || calls != 1 {
		t.Fatalf("the first check: %d calls", calls)
	}
	now = now.Add(goodFloor - time.Second)
	if ask(same) != outcomeOK || calls != 1 {
		t.Errorf("the same inputs within the floor: %d calls, want it served", calls)
	}
	if ask(verdictInputs("h", "6379", "u", "password-2")) != outcomeOK || calls != 2 {
		t.Errorf("a changed password: %d calls, want it asked", calls)
	}
	if ask(same) != outcomeOK || calls != 3 {
		t.Errorf("the old inputs after another were asked: %d calls, want it asked again (the floor holds the last verdict only)", calls)
	}
	now = now.Add(goodFloor)
	if ask(same) != outcomeOK || calls != 4 {
		t.Errorf("the same inputs after the floor: %d calls, want it asked", calls)
	}
	// With no inputs the check is made every time.
	if out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, call); out != outcomeOK || calls != 5 {
		t.Errorf("a check with no inputs: %d calls, want it made every time", calls)
	}
	// A failure ends what was good: the same inputs are not served after it, they wait as a failed key does.
	ask(same)
	err = errTargetRefused
	if ask(verdictInputs("other")) != outcomeFailed {
		t.Error("a failure was not told")
	}
	err = nil
	before := calls
	if out := ask(same); out != outcomeFailed || calls != before {
		t.Errorf("the same inputs after a failure of the key: %v, %d calls, want it to wait, and not to be served as good", out, calls-before)
	}
}

// The backups of a namespace that used its probing time are deferred as a wait, and never asked (lsn-main).
func TestTheBackupsOfANamespaceThatUsedItsProbingTimeAreDeferred(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	externalBackoff.begin("burn", "ns")
	externalBackoff.finishFor("burn", "ns", callOK, probeBudget)
	asked := 0
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		asked++
		return infra.S3Bucket{Exists: true}, nil
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA"), infra.KeySecretAccessKey: []byte("x")}}
	got, wait, err := bucketReachFor(inspect, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)(context.Background(),
		infra.BackupLocation{Bucket: "bkt"})
	if err != nil || got != reachWaiting || wait < time.Minute || asked != 0 {
		t.Errorf("the backups of a namespace over its time: %v after %v (err %v), %d asked: want reachWaiting for a minute or more, and no call", got, wait, err, asked)
	}
}

// manyInFlight lets many checks of one namespace run together, for the tests of the budget that reserve them.
func manyInFlight(t testing.TB) {
	t.Helper()
	previous := namespaceInFlight
	namespaceInFlight = 1000
	t.Cleanup(func() { namespaceInFlight = previous })
}

// A key that failed waits only until its wait is over: failedBefore says so by the clock (lsn-security).
func TestAKeyFailedBeforeOnlyWhileItWaits(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("k", "ns")
	b.finish("k", "ns", callFailed)
	if !b.failedBefore("k") {
		t.Error("a key that failed a moment ago is not said to have failed")
	}
	now = now.Add(backoffFirst + time.Second)
	if b.failedBefore("k") {
		t.Error("a key whose wait is over is said to have failed: its wait is no wait")
	}
}

// One check of a namespace at a time: the others of it are asked again soon, and a namespace holds one worker of the four with its probes
// (lsn-security S5).
func TestOneCheckOfANamespaceRunsAtATime(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	if _, state := b.begin("one", "ns"); state != beginGo {
		t.Fatalf("the first check: %v", state)
	}
	if _, state := b.begin("two", "ns"); state != beginBusy {
		t.Errorf("a second check of the namespace while the first runs: %v, want it deferred", state)
	}
	if _, state := b.begin("other", "other-ns"); state != beginGo {
		t.Errorf("a check of another namespace: %v, want it asked", state)
	}
	b.finish("one", "ns", callOK)
	if _, state := b.begin("two", "ns"); state != beginGo {
		t.Errorf("the second check after the first: %v, want it asked", state)
	}
}

// A key that waits for its failures says so even when the pass has no time left, and does not flap to "ran out of time" (lsn-security nit).
func TestAWaitingKeySaysSoWhenThePassHasNoTime(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	failing := func(context.Context) error { return errTargetRefused }
	(&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, failing)
	short := withProbeBudget(context.Background(), callRoomNeeded-time.Second)
	st := &infraStatus{}
	out, text := st.externalCheck(short, "ns", "valkey", "h:6379/u", true, failing)
	if out != outcomeFailed || !strings.Contains(text, "next check at") || st.cuts != 0 {
		t.Errorf("a waiting key with no time left: %v %q, %d cuts, want its failure text and no cut", out, text, st.cuts)
	}
}

// A refusal that comes at the end of the time that the call was given is the answer of the service and is charged, in the storage and in the
// backups as in the other checks: the deadline of the pass does not make it free (lsn-security S4).
func TestATimeoutOfAnS3CallIsCharged(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	timeout := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) { //nolint:unparam // a service that does not answer
		return infra.S3Bucket{}, context.DeadlineExceeded
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	(storageProbe{inspect: timeout, target: target, bucket: "b", team: true, namespace: "ns"}).verdict(withProbeBudget(context.Background(), time.Minute))
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-T"), infra.KeySecretAccessKey: []byte("x")}}
	_, _, _ = bucketReachFor(timeout, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)(
		withProbeBudget(context.Background(), time.Minute), infra.BackupLocation{Bucket: "bkt"}) // the charge is under test
	externalBackoff.mu.Lock()
	failures := len(externalBackoff.namespaces["ns"].failures)
	externalBackoff.mu.Unlock()
	if failures != 2 {
		t.Errorf("%d timeouts charged, want 2 (the storage and the backups)", failures)
	}
}

// Only a team's probe is one try; what the platform wrote keeps the retries of the library (lsn-security S6). A team's probe is asked to
// give an S3 answer only when the platform lists no service.
func TestOnlyTheProbesOfATeamAreOneTry(t *testing.T) {
	resetBucketChecks()
	defer resetBucketChecks()
	var seen []infra.S3Target
	inspect := func(_ context.Context, t infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		seen = append(seen, t)
		return infra.S3Bucket{Exists: true}, nil
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	(storageProbe{inspect: inspect, target: target, bucket: "team", team: true, namespace: "ns", names: true}).verdict(context.Background())
	(storageProbe{inspect: inspect, target: target, bucket: "listed", team: true, namespace: "ns"}).verdict(context.Background())
	(storageProbe{inspect: inspect, target: target, bucket: "platform", namespace: "ns"}).verdict(context.Background())
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-O"), infra.KeySecretAccessKey: []byte("x")}}
	bucketReachFor(inspect, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://a"}, true)(context.Background(), infra.BackupLocation{Bucket: "a"})  //nolint:errcheck
	bucketReachFor(inspect, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b"}, false)(context.Background(), infra.BackupLocation{Bucket: "b"}) //nolint:errcheck
	want := []struct{ oneTry, requireS3 bool }{{true, true}, {true, false}, {false, false}, {true, false}, {false, false}}
	if len(seen) != len(want) {
		t.Fatalf("%d probes, want %d", len(seen), len(want))
	}
	for i, w := range want {
		if seen[i].OneTry != w.oneTry || seen[i].RequireS3 != w.requireS3 {
			t.Errorf("probe %d: one try %v, S3 answer required %v; want %v and %v", i, seen[i].OneTry, seen[i].RequireS3, w.oneTry, w.requireS3)
		}
	}
}

// A bucket that is not there is a failure that is charged and earns no exemption, with a list or not: a 404 that is free is a name oracle
// on a shared S3 service (lsn-security MF1, S3 of round 11).
func TestABucketThatIsNotThereIsCharged(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	missing := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		return infra.S3Bucket{}, nil
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	failures := func() int { // the buckets that are not there have a budget of their own, and the failures of the namespace stay empty
		externalBackoff.mu.Lock()
		defer externalBackoff.mu.Unlock()
		if n := externalBackoff.namespaces["ns"]; n != nil {
			if len(n.failures)+len(n.exempt) != 0 {
				t.Errorf("a bucket that is not there was counted in the failures of the namespace: %d", len(n.failures)+len(n.exempt))
			}
			return len(n.notThere)
		}
		return 0
	}
	(storageProbe{inspect: missing, target: target, bucket: "listed", team: true, namespace: "ns"}).verdict(context.Background())
	if failures() != 1 {
		t.Errorf("with a list a bucket that is not there was charged %d times, want 1", failures())
	}
	(storageProbe{inspect: missing, target: target, bucket: "open", team: true, namespace: "ns", names: true}).verdict(context.Background())
	if failures() != 2 {
		t.Errorf("with no list a bucket that is not there: %d charged in all, want 2", failures())
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-M"), infra.KeySecretAccessKey: []byte("x")}}
	_, _, _ = bucketReachFor(missing, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://gone"}, true)(context.Background(),
		infra.BackupLocation{Bucket: "gone"})
	if failures() != 3 {
		t.Errorf("a bucket of the backups that is not there: %d charged in all, want 3", failures())
	}
	key := bucketKey("ns", "s3", normalTarget(infra.EndpointLabel(target.Endpoint)+"/akia/open"))
	externalBackoff.mu.Lock()
	earned := !externalBackoff.entries[key].okAt.IsZero()
	externalBackoff.mu.Unlock()
	if earned {
		t.Error("a bucket that is not there earned the exemption")
	}
}

// failFast stops a test that hangs (a mutation of the keys can make a probe wait for ever) with a failure instead of the timeout of the package.
func failFast(t *testing.T, d time.Duration) {
	t.Helper()
	timer := time.AfterFunc(d, func() { panic(fmt.Sprintf("%s did not end in %v", t.Name(), d)) })
	t.Cleanup(func() { timer.Stop() })
}

// The deadline of the pass starts with the first check of a team, whatever it is: later checks of a pass that has used its time are cut,
// without a pass shorter than a check needs (lsn-security M1).
func TestTheDeadlineOfThePassStartsWithAnyFirstCheck(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	previous := callRoomNeeded
	callRoomNeeded = 20 * time.Millisecond
	defer func() { callRoomNeeded = previous }()
	ctx := withProbeBudget(context.Background(), 120*time.Millisecond)
	started, cut := 0, 0
	for i := range 6 {
		st := &infraStatus{}
		out, _ := st.externalCheck(ctx, "ns", "valkey", fmt.Sprintf("h%d:6379/u", i), true, func(context.Context) error {
			started++
			time.Sleep(40 * time.Millisecond)
			return nil
		})
		if out == outcomeCut {
			cut++
		}
	}
	if cut == 0 || started >= 6 {
		t.Errorf("six sequential checks of 40 ms in a pass of 120 ms: %d started, %d cut; want the later ones cut", started, cut)
	}
}

// One namespace holds at most one worker with its checks: while one runs, every other check of the namespace, of any key, is told at once
// that it is not asked (a cut) and does not wait for it; another namespace is not touched (lsn-main).
func TestOneNamespaceHoldsAtMostOneWorker(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	release := make(chan struct{})
	var inside, most atomic.Int32
	call := func(context.Context) error { //nolint:unparam // the call of a check that answers
		if n := inside.Add(1); n > most.Load() {
			most.Store(n)
		}
		<-release
		inside.Add(-1)
		return nil
	}
	results := make(chan externalOutcome, 8)
	var group sync.WaitGroup
	for i := range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", fmt.Sprintf("h%d:6379/u", i), true, call)
			results <- out
		}()
	}
	// Seven of the eight return while the first still runs: they do not wait for it.
	cuts := 0
	for range 7 {
		select {
		case out := <-results:
			if out == outcomeCut {
				cuts++
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a check of a namespace waited for the check of its own namespace: it holds a worker")
		}
	}
	// Another namespace is asked while the first still runs.
	if out, _ := (&infraStatus{}).externalCheck(context.Background(), "other", "valkey", "h:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
		t.Errorf("another namespace: %v, want it asked", out)
	}
	close(release)
	group.Wait()
	if cuts != 7 || most.Load() != 1 {
		t.Errorf("%d cut and %d at the same time, want 7 and 1", cuts, most.Load())
	}
}

// The same bucket asked by several Suites of one namespace at once is one call: the others are told at once that nothing was asked, and none
// of them waits for the call under way with its worker (lsn-security M2).
func TestTheSuitesThatAskTheSameBucketDoNotWaitForEachOther(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	release := make(chan struct{})
	var asked atomic.Int32
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		asked.Add(1)
		<-release
		return infra.S3Bucket{Exists: true}, nil
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	probe := storageProbe{inspect: inspect, target: target, bucket: "shared", team: true, namespace: "ns"}
	states := make(chan answerState, 4)
	var group sync.WaitGroup
	for range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			_, state, _ := checkedStorage.checkFor(context.Background(), true, "ns", "same-key", "1", probe.verdict)
			states <- state
		}()
	}
	none := 0
	for range 3 {
		select {
		case state := <-states:
			if state == answerNone {
				none++
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a Suite waited for the call of another Suite for the same bucket: it holds a worker")
		}
	}
	close(release)
	group.Wait()
	if none != 3 || asked.Load() != 1 {
		t.Errorf("%d told nothing was asked, %d calls: want 3 and 1", none, asked.Load())
	}
}

// The mark of a good answer is set with the release of the key, so that a failure of the same key by another worker cannot come between
// the two and leave the failure served as good (lsn-security S1).
func TestAGoodAnswerIsNotServedAfterAFailureOfTheKey(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("k", "ns")
	b.finishWith("k", "ns", callOK, 0, "inputs")
	if !b.good("k", "inputs") {
		t.Fatal("a good answer is not served")
	}
	now = now.Add(10 * time.Second) // inside the floor
	b.begin("k", "ns")
	b.finishWith("k", "ns", callFailed, 0, "")
	now = now.Add(10 * time.Second) // and the check is still inside it
	if b.good("k", "inputs") {
		t.Error("a failure of the key left the earlier good answer served")
	}
}

// A call that really runs out of its own time is a failure that is charged, in the checks, the storage and the backups: its timeout is an
// answer, and the deadline of the pass is not what ended it (lsn-security S2).
func TestACallThatRunsOutOfItsTimeIsCharged(t *testing.T) {
	failFast(t, 30*time.Second)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	previous := teamCallTimeout
	teamCallTimeout = 30 * time.Millisecond
	defer func() { teamCallTimeout = previous }()
	failures := func() int {
		externalBackoff.mu.Lock()
		defer externalBackoff.mu.Unlock()
		if n := externalBackoff.namespaces["ns"]; n != nil {
			return len(n.failures)
		}
		return 0
	}
	slow := func(c context.Context) error { <-c.Done(); return c.Err() }
	if out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, slow); out != outcomeFailed {
		t.Errorf("a check that ran out of its time: %v, want a failure", out)
	}
	if failures() != 1 {
		t.Errorf("the check: %d charged, want 1", failures())
	}
	hang := func(c context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		<-c.Done()
		return infra.S3Bucket{}, c.Err()
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	(storageProbe{inspect: hang, target: target, bucket: "b", team: true, namespace: "ns"}).verdict(context.Background())
	if failures() != 2 {
		t.Errorf("the storage: %d charged in all, want 2", failures())
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-H"), infra.KeySecretAccessKey: []byte("x")}}
	_, _, _ = bucketReachFor(hang, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)(context.Background(),
		infra.BackupLocation{Bucket: "bkt"})
	if failures() != 3 {
		t.Errorf("the backups: %d charged in all, want 3", failures())
	}
}

// The keys of the platform are shared by the Suites of every namespace: a caller that finds a call under way waits for its answer, and a
// Suite that is ready does not flip to not ready because another asked first (lsn-security F2). A key of a team is not waited for.
func TestACallerOfAKeyOfThePlatformWaitsForTheCallUnderWay(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	c := answersWith(&now)
	release, started := make(chan struct{}), make(chan struct{})
	go c.checkFor(context.Background(), false, "platform", "shared", "1", func(context.Context) (bool, probeStatus) {
		close(started)
		<-release
		return true, probeDone
	})
	<-started
	type result struct {
		ok    bool
		state answerState
	}
	var asked atomic.Int32
	got := make(chan result, 1)
	go func() {
		ok, state, _ := c.checkFor(context.Background(), false, "other-ns", "shared", "1", func(context.Context) (bool, probeStatus) {
			asked.Add(1)
			return false, probeDone
		})
		got <- result{ok, state}
	}()
	// The call is not over: a caller that waits has no answer yet, and one that was served from a cache, or that asked the service itself,
	// would have. The waiter is at the call before it is released: a late one would be served from the cache and prove nothing.
	waitForWaiters(t, c, 1)
	select {
	case r := <-got:
		t.Fatalf("the caller was given %+v while the call was under way: it did not wait for it", r)
	default:
	}
	close(release)
	select {
	case r := <-got:
		if !r.ok || r.state != answerFresh {
			t.Errorf("a Suite of another namespace on the platform storage got %v %v, want the answer of the call under way", r.ok, r.state)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the caller did not get an answer")
	}
	if asked.Load() != 0 {
		t.Errorf("the waiter asked the service itself %d times, want it to take the answer of the call under way", asked.Load())
	}
}

// Buckets that are not there have a budget of their own: four of them that a Suite asks for before they are made never defer the PostgreSQL,
// Valkey or OpenSearch checks of the namespace, are asked again within the wait of their keys (1 to 15 minutes), and are seen within minutes
// of being made (lsn-main, F3 of lsn-security).
func TestFourMissingBucketsNeverDeferTheOtherChecksOfTheNamespace(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	start := now
	madeAt := 5 * time.Minute
	asks := 0
	inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
		asks++
		return infra.S3Bucket{Exists: now.Sub(start) >= madeAt}, nil
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	seen := map[string]time.Duration{}
	for minute := 0; minute <= 60; minute++ {
		now = start.Add(time.Duration(minute) * time.Minute)
		for _, bucket := range []string{"docs", "drive", "messages", "backups"} {
			if _, found := seen[bucket]; found {
				continue
			}
			v, status := (storageProbe{inspect: inspect, target: target, bucket: bucket, team: true, namespace: "ns"}).verdict(context.Background())
			if status == probeDone && v.exists {
				seen[bucket] = now.Sub(start)
			}
		}
		// Whatever the buckets do, a check of PostgreSQL that was never asked is asked: the namespace is not deferred for it.
		out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "postgresql", fmt.Sprintf("pg%d:5432/u/db", minute), true,
			func(context.Context) error { return nil })
		if out != outcomeOK {
			t.Fatalf("minute %d: a check of PostgreSQL of the namespace was %v while its buckets were not there", minute, out)
		}
	}
	for _, bucket := range []string{"docs", "drive", "messages", "backups"} {
		at, found := seen[bucket]
		if !found || at > madeAt+15*time.Minute {
			t.Errorf("bucket %s was seen at %v (found %v), want within 15 minutes of its making", bucket, at, found)
		}
	}
	t.Logf("four buckets made at %v: seen at %v, %d requests in the hour", madeAt, seen, asks)
	if asks >= namespaceNotThere {
		t.Errorf("%d questions to the service for four buckets in an hour, the budget of those that are not there is %d", asks, namespaceNotThere)
	}
}

// A namespace that learned of as many buckets that are not there as it may in the hour has its S3 checks deferred, with a list or not, with
// no request, and its other checks are still asked: a namespace can learn only so many names an hour, whatever it makes up (lsn-security F3).
func TestTheBudgetOfTheBucketsThatAreNotThereDefersTheS3ChecksOnly(t *testing.T) {
	for _, names := range []bool{false, true} {
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		useClock(t, &now)
		resetBucketChecks()
		asks := 0
		inspect := func(context.Context, infra.S3Target, string, bool) (infra.S3Bucket, error) {
			asks++
			return infra.S3Bucket{}, nil // never there
		}
		target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
		for i := range namespaceNotThere { // as many names as it may learn of
			now = now.Add(time.Second)
			(storageProbe{inspect: inspect, target: target, bucket: fmt.Sprintf("made-up-%d", i), team: true, namespace: "ns", names: names}).verdict(context.Background())
		}
		before := asks
		var waited time.Duration
		now = now.Add(time.Second)
		_, status := (storageProbe{inspect: inspect, target: target, bucket: "one-more", team: true, namespace: "ns", names: names, waited: &waited}).verdict(context.Background())
		if status != probeDeferred || asks != before || waited < retryWait {
			t.Errorf("names=%v: the bucket after the budget: status %v, %d requests, waited %v; want it deferred with no request", names, status, asks-before, waited)
		}
		if out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, func(context.Context) error { return nil }); out != outcomeOK {
			t.Errorf("names=%v: a Valkey check of the namespace was %v with the S3 budget spent, want it asked", names, out)
		}
		now = now.Add(namespaceWindow)
		if _, status := (storageProbe{inspect: inspect, target: target, bucket: "later", team: true, namespace: "ns", names: names}).verdict(context.Background()); status != probeDone {
			t.Errorf("names=%v: a bucket an hour later: %v, want it asked", names, status)
		}
		resetBucketChecks()
	}
}

// A namespace that has learned of as many buckets that are not there as it may is never the one that goes when there are too many: it would
// start again with all of them (lsn-main, F3).
func TestANamespaceAtItsLimitOfMissingBucketsIsNotEvicted(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("seed", "guesser") // the oldest namespace
	b.finish("seed", "guesser", callOK)
	for range namespaceNotThere {
		b.namespaces["guesser"].notThere = append(b.namespaces["guesser"].notThere, now)
	}
	for i := range backoffEntries - 1 {
		now = now.Add(time.Millisecond)
		key, ns := fmt.Sprintf("k-%d", i), fmt.Sprintf("ns-%d", i)
		b.begin(key, ns)
		b.finish(key, ns, callFailed) // every one holds a failure too, so that none is preferred as an empty one
	}
	now = now.Add(time.Millisecond)
	b.begin("new-key", "new")
	if n := b.namespaces["guesser"]; n == nil || len(n.notThere) < namespaceNotThere {
		t.Error("a namespace at its limit of buckets that are not there was freed: it would start again with all of them")
	}
}

// A pass with a hair more than a call may take is not enough: the call needs a second more, for the scheduler (lsn-security).
func TestAPassWithLessThanTheMarginDoesNotStartACheckOfATeam(t *testing.T) {
	externalBackoff.forget()
	defer externalBackoff.forget()
	started := 0
	ctx := withProbeBudget(context.Background(), infra.CheckTimeout+500*time.Millisecond)
	out, _ := (&infraStatus{}).externalCheck(ctx, "ns", "valkey", "h:6379/u", true, func(context.Context) error { started++; return nil })
	if out != outcomeCut || started != 0 {
		t.Errorf("a pass with the time of a call and half a second: %v, %d started, want it not started", out, started)
	}
}

// A call of a team that outlives the pass deadline runs under its own timeout and is charged as a failure, not cut: in the checks, the
// storage and the backups. The time of the call is the 30 ms that it was given, and not the 20 ms of the pass (lsn-security).
func TestACallThatOutlivesThePassIsCharged(t *testing.T) {
	failFast(t, 20*time.Second)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	resetBucketChecks()
	defer resetBucketChecks()
	needNoRoom(t)
	previous := teamCallTimeout
	teamCallTimeout = 30 * time.Millisecond
	defer func() { teamCallTimeout = previous }()
	failures := func() int {
		externalBackoff.mu.Lock()
		defer externalBackoff.mu.Unlock()
		if n := externalBackoff.namespaces["ns"]; n != nil {
			return len(n.failures)
		}
		return 0
	}
	pass := func() context.Context { return withProbeBudget(context.Background(), 20*time.Millisecond) }
	var lasted time.Duration
	hold := func(c context.Context) error {
		started := time.Now()
		<-c.Done()
		lasted = time.Since(started)
		return c.Err()
	}
	if out, _ := (&infraStatus{}).externalCheck(pass(), "ns", "valkey", "h:6379/u", true, hold); out != outcomeFailed || failures() != 1 {
		t.Errorf("a check that outlives the pass: %v, %d charged, want a failure that is charged", out, failures())
	}
	if lasted < 25*time.Millisecond {
		t.Errorf("a check of a team was cut at %v: it runs under its own timeout of 30 ms, not under the pass of 20 ms", lasted)
	}
	hang := func(c context.Context, _ infra.S3Target, _ string, _ bool) (infra.S3Bucket, error) {
		started := time.Now()
		<-c.Done()
		lasted = time.Since(started)
		return infra.S3Bucket{}, c.Err()
	}
	target := infra.S3Target{Endpoint: "https://s3.example.test", AccessKeyID: "AKIA", SecretAccessKey: "x"}
	lasted = 0
	bctx, release := withinBudget(pass()) // the context that the storage verdict gets in a pass: it holds the deadline of the pass
	defer release()
	(storageProbe{inspect: hang, target: target, bucket: "b", team: true, namespace: "ns", parent: context.Background()}).verdict(bctx)
	if failures() != 2 || lasted < 25*time.Millisecond {
		t.Errorf("the storage: %d charged in all, %v of the call; want 2 and about 30 ms", failures(), lasted)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "s3", ResourceVersion: "1"}, Data: map[string][]byte{
		infra.KeyAccessKeyID: []byte("AKIA-O"), infra.KeySecretAccessKey: []byte("x")}}
	lasted = 0
	_, _, _ = bucketReachFor(hang, secret, lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bkt"}, true)(pass(), infra.BackupLocation{Bucket: "bkt"})
	if failures() != 3 || lasted < 25*time.Millisecond {
		t.Errorf("the backups: %d charged in all, %v of the call; want 3 and about 30 ms", failures(), lasted)
	}
}

// The time that a namespace has spent leaks at the rate of its budget an hour: after half an hour it has given back half of what it spent,
// and it is over its time for as long as it has more than the budget left (lsn-security).
func TestTheProbingTimeLeaksAtTheRateOfTheBudget(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	b := backoffAt(&now)
	b.begin("burn", "ns")
	b.finishFor("burn", "ns", callOK, 2*probeBudget) // twice its time
	over := func(after time.Duration) bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		n := b.namespaces["ns"]
		n.leak(now.Add(after))
		o, _ := n.over()
		return o
	}
	for _, after := range []time.Duration{time.Minute, 30 * time.Minute, 50 * time.Minute} {
		if !over(after) {
			t.Errorf("%v after it spent twice its time, the namespace is not over it: it leaks faster than its budget an hour", after)
		}
	}
	if over(61 * time.Minute) {
		t.Error("an hour after it spent twice its time, the namespace is still over it: it leaks slower than its budget an hour")
	}
}

// The digest of the inputs of a verdict is of the parts, not of their concatenation: two ways of cutting the same letters are two questions.
func TestTheDigestOfTheInputsKeepsTheirLimits(t *testing.T) {
	if verdictInputs("ab", "c") == verdictInputs("a", "bc") {
		t.Error("two ways of cutting the same letters gave the same digest")
	}
}
