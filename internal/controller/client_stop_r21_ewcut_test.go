/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

// Adopted from zz_sec21_ewcut_test.go of lsn-security's R12 on 4c1b6cdb (its replay tree). Re-aimed after the user's decision of
// 2026-12-26 (lsn-main's NIT on 7fb78708): the Warning gives no order to remove clients any more, so the guard that the cut must keep
// is now the residual and the new secret of step c; the loop over every length is unchanged.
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
	const guard = "nothing through a former URL"
	var bad []int
	tails := map[int]string{}
	for s := 2; s <= 255+253; s++ {
		r := min(255, s-1)
		p := s - r
		rec := events.NewFakeRecorder(1)
		(&SuiteReconciler{Recorder: rec}).warn(&lasuitev1alpha1.Suite{}, "IdentityEndpointChanged", endpointChangedWarning,
			strings.Repeat("r", r), strings.Repeat("p", p))
		note := strings.TrimPrefix(<-rec.Events, "Warning IdentityEndpointChanged ")
		if !strings.Contains(note, guard) || !strings.Contains(note, "a new secret when steps d and c") {
			bad = append(bad, s)
			tails[s] = note[max(0, len(note)-120):]
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d lengths of realm+platform (%d..%d) cut the residual or step c out of the Warning",
			len(bad), bad[0], bad[len(bad)-1])
		for _, s := range []int{bad[0], bad[len(bad)/2], bad[len(bad)-1]} {
			t.Logf("realm+platform %d bytes: ...%q", s, tails[s])
		}
	}
}
