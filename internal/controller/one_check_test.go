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

// One check of a key of a team at a time, whatever the number of checks that the namespace may run together: the key itself is held.
func TestOneCheckOfAKeyOfATeamAtATime(t *testing.T) {
	failFast(t, 30*time.Second)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	useClock(t, &now)
	manyInFlight(t)
	release, started := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var refused error // nil: the check answers
	call := func(context.Context) error {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return refused
	}
	first := make(chan outcomeOf, 1)
	go func() {
		out, _ := (&infraStatus{}).externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, call)
		first <- outcomeOf{out}
	}()
	<-started
	st := &infraStatus{}
	out, _ := st.externalCheck(context.Background(), "ns", "valkey", "h:6379/u", true, call)
	if out != outcomeCut || calls.Load() != 1 || st.cuts != 1 {
		t.Errorf("a second check of the same key: %v, %d calls, %d cuts: want a cut and one call", out, calls.Load(), st.cuts)
	}
	close(release)
	if got := <-first; got.out != outcomeOK {
		t.Errorf("the first check: %v", got.out)
	}
}

type outcomeOf struct{ out externalOutcome }
