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
)

// A call of a platform key that was cut says nothing of the service: the callers that waited for it ask it themselves, under their own
// time, and a Suite of another namespace does not flip to not ready for the time of the pass of the owner (lsn-security R1, follow-up 1).
func TestAWaiterOfACutCallAsksTheServiceItself(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	owner, stop := context.WithTimeout(context.Background(), 30*time.Millisecond) // a pass with little time left
	defer stop()
	started, release := make(chan struct{}), make(chan struct{})
	ownerDone := make(chan answerState, 1)
	go func() {
		_, state, _ := c.checkFor(owner, false, "team-a", "platform-key", "1", func(context.Context) (bool, probeStatus) {
			close(started)
			<-release // the service answers after the time of the owner
			return true, probeDone
		})
		ownerDone <- state
	}()
	<-started
	var asked atomic.Int32
	type result struct {
		ok    bool
		state answerState
	}
	got := make(chan result, 1)
	go func() {
		ok, state, _ := c.checkFor(context.Background(), false, "team-b", "platform-key", "1", func(context.Context) (bool, probeStatus) {
			asked.Add(1)
			return true, probeDone
		})
		got <- result{ok, state}
	}()
	waitForWaiters(t, c, 1) // the waiter is at the call under way: a late one would become the owner, and prove nothing
	<-owner.Done()          // the owner is cut
	close(release)
	if state := <-ownerDone; state != answerNone {
		t.Errorf("the owner of a call that was cut got %v, want answerNone", state)
	}
	select {
	case r := <-got:
		if !r.ok || r.state != answerFresh || asked.Load() != 1 {
			t.Errorf("the waiter got %+v after %d calls of its own, want the answer of its own call", r, asked.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter did not get an answer")
	}
}

// A waiter that finds the call under way deferred (its owner had no time) and has none itself either is told that nothing was asked. (The
// bound of the retries is held by TestAWaiterIsNotKeptByOwnersThatAreCutOneAfterTheOther.)
func TestAWaiterThatHasNoTimeItselfIsTold(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	started, release := make(chan struct{}), make(chan struct{})
	go c.checkFor(context.Background(), false, "a", "k", "1", func(context.Context) (bool, probeStatus) {
		close(started)
		<-release
		return false, probeDeferred // the owner had no time
	})
	<-started
	got := make(chan answerState, 1)
	go func() {
		_, state, _ := c.checkFor(context.Background(), false, "b", "k", "1", func(context.Context) (bool, probeStatus) { return false, probeDeferred })
		got <- state
	}()
	waitForWaiters(t, c, 1)
	close(release)
	select {
	case state := <-got:
		if state != answerNone {
			t.Errorf("a waiter that had no time itself got %v, want answerNone", state)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter did not get an answer")
	}
}

// A waiter whose own time is shorter than the call under way is given what was last known for the same Secret, whatever its age, and
// nothing for another Secret (follow-up 1).
func TestAWaiterWithLessTimeThanTheCallIsGivenTheLastAnswer(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	if ok, state, _ := c.checkFor(context.Background(), false, "a", "k", "1", func(context.Context) (bool, probeStatus) { return true, probeDone }); !ok || state != answerFresh {
		t.Fatalf("the first call: %v %v", ok, state)
	}
	now = now.Add(bucketCheckFloor + time.Second) // past the floor: the service is asked again
	started, release := make(chan struct{}), make(chan struct{})
	go c.checkFor(context.Background(), false, "a", "k", "1", func(context.Context) (bool, probeStatus) {
		close(started)
		<-release
		return true, probeDone
	})
	<-started
	defer close(release)
	short, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer stop()
	if ok, state, _ := c.checkFor(short, false, "b", "k", "1", func(context.Context) (bool, probeStatus) { return false, probeDone }); !ok || state != answerFresh {
		t.Errorf("a waiter with little time, the same Secret: %v %v, want the last answer", ok, state)
	}
	short, stopOther := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer stopOther()
	if _, state, _ := c.checkFor(short, false, "b", "k", "2", func(context.Context) (bool, probeStatus) { return false, probeDone }); state != answerNone {
		t.Errorf("a waiter with little time, another Secret: %v, want nothing", state)
	}
}

// A waiter asks the service for itself after a call that was cut at most flightRetries times, whatever the calls that it finds under way:
// here three owners in a row are cut, which a flight that is never taken away stands for. Without the bound the waiter would never leave.
func TestAWaiterIsNotKeptByOwnersThatAreCutOneAfterTheOther(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	cutFlight := &flight[bool]{done: make(chan struct{}), version: "1", status: probeDeferred}
	close(cutFlight.done)
	c.mu.Lock()
	c.inflight["k"] = cutFlight // an owner that was cut, and that every wake-up of the waiter finds again
	c.mu.Unlock()
	got := make(chan answerState, 1)
	go func() {
		_, state, _ := c.checkFor(context.Background(), false, "b", "k", "1", func(context.Context) (bool, probeStatus) { return true, probeDone })
		got <- state
	}()
	select {
	case state := <-got:
		if state != answerNone {
			t.Errorf("a waiter that found cut calls again and again got %v, want answerNone", state)
		}
	case <-time.After(2 * time.Second):
		c.mu.Lock()
		delete(c.inflight, "k") // let the waiter of the mutant go
		c.mu.Unlock()
		t.Fatal("the waiter went on waiting for calls that are cut: the retries are not bounded")
	}
}

// The last answer that a caller that was put off is given is not older than bucketCheckKeep: a cache that nobody writes to is not pruned,
// so an answer of five hours ago would be shown again and again (lsn-security, must-fix 1).
func TestTheLastAnswerIsNotOlderThanTheTimeThatAnswersAreKept(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := answersWith(&now)
	if ok, _, _ := c.check(context.Background(), "ns", "k", "1", func(context.Context) (bool, probeStatus) { return true, probeDone }); !ok {
		t.Fatal("the first call")
	}
	now = now.Add(bucketCheckKeep - time.Second)
	if ok, state, _ := c.lastKnown("k", "1"); !ok || state != answerFresh {
		t.Errorf("an answer kept for just under %v: %v %v, want it", bucketCheckKeep, ok, state)
	}
	now = now.Add(2 * time.Second)
	if _, state, _ := c.lastKnown("k", "1"); state != answerNone {
		t.Errorf("an answer older than %v: %v, want none", bucketCheckKeep, state)
	}
	now = now.Add(5 * time.Hour)
	if _, state, _ := c.lastKnown("k", "1"); state != answerNone {
		t.Errorf("an answer of five hours ago: %v, want none", state)
	}
}

// waitForWaiters waits until n callers are waiting for a call under way in c.
func waitForWaiters[T any](t *testing.T, c *answers[T], n int32) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); c.waiting.Load() < n; {
		if time.Now().After(deadline) {
			t.Fatalf("%d callers wait for the call under way, want %d", c.waiting.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}
