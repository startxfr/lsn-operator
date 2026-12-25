/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

// Adopted from zz_sec21_ewcut_test.go of lsn-security's R12 on 4c1b6cdb (its replay tree), unchanged but this line.
// lsn-security, R12 on 4c1b6cdb: lsn-main's Q4 on endpointChangedWarning. Every length of realm+platform from 2 to 255+253 (the
// bounds that client_stop_tag23_test.go uses): the Warning, cut by capNote, must never end with the order to remove clients without
// its guard (", at the address of your records, under the guard of identity.md"). Expected: FAIL on 4c1b6cdb inside a window.
// Fake names only.

import (
	"strings"
	"testing"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"k8s.io/client-go/tools/events"
)

func TestSec21EndpointChangedWarningNeverLosesItsGuardAtTheCut(t *testing.T) {
	const guard = ", at the address of your records, under the guard of identity.md"
	var bad []int
	tails := map[int]string{}
	for s := 2; s <= 255+253; s++ {
		r := min(255, s-1)
		p := s - r
		rec := events.NewFakeRecorder(1)
		(&SuiteReconciler{Recorder: rec}).warn(&lasuitev1alpha1.Suite{}, "IdentityEndpointChanged", endpointChangedWarning,
			strings.Repeat("r", r), strings.Repeat("p", p))
		note := strings.TrimPrefix(<-rec.Events, "Warning IdentityEndpointChanged ")
		if strings.Contains(note, "remove the clients") && !strings.HasSuffix(note, guard) {
			bad = append(bad, s)
			tails[s] = note[max(0, len(note)-120):]
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d lengths of realm+platform (%d..%d) end the cut Warning with an order to remove clients without its guard",
			len(bad), bad[0], bad[len(bad)-1])
		for _, s := range []int{bad[0], bad[len(bad)/2], bad[len(bad)-1]} {
			t.Logf("realm+platform %d bytes: ...%q", s, tails[s])
		}
	}
}
