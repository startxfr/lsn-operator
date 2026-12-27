/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestTheDriftOfAnAppClientIgnoresTheStopFlags (lsn-main's ruling on M3 of round 33): the fields that E' adds to a read client
// (BearerOnly, StateUnread) are not compared by ClientDrift, so the drift of the clients of the Suites, which sets an app client back
// to enabled, is what it was: a disabled app client is still a drift, and the two fields alone are none.
func TestTheDriftOfAnAppClientIgnoresTheStopFlags(t *testing.T) {
	want := keycloak.OIDCClient{ClientID: "fake-app", Enabled: true, Name: "fake-app", Attributes: map[string]string{}}
	got := want
	got.BearerOnly, got.StateUnread = true, true
	if drift := ClientDrift(got, want); len(drift) != 0 {
		t.Errorf("the stop flags are a drift: %v", drift)
	}
	got.Enabled = false
	if drift := ClientDrift(got, want); len(drift) != 1 || drift[0] != "enabled" {
		t.Errorf("a disabled app client: drift %v, want [enabled]", drift)
	}
}
