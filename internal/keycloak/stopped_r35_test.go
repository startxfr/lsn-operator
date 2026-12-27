/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

// B35-2 of lsn-main's verdict on 55de9219: E' through the real read. TestAStopIsReadFailClosed decodes a listedClient by hand; this
// spec reads the client of the operator through FindClient over HTTP, so that a FindClient that stops using listedClient.oidc (or
// drops StateUnread) is caught. Fake data only.
//
// Adopted from lsn-security's reviewer B (zz_revb35_findclient_stop_test.go: TestRevB35FindClientReadsAStopFailClosed). Adapted
// anchors: none; TestRevB35DuplicateAndCaseKeys (documentation, no verdict: B N2, v0.12) is not adopted.

import (
	"context"
	"errors"
	"testing"
)

// TestR35FindClientReadsAStopFailClosed is reviewer B's spec under the name of this round.
func TestR35FindClientReadsAStopFailClosed(t *testing.T) {
	full := map[string]any{"enabled": true, "serviceAccountsEnabled": true, "publicClient": false, "bearerOnly": false}
	for name, c := range map[string]struct {
		drop    string
		set     map[string]any
		stopped bool
		unread  bool
	}{
		"a working client":          {stopped: false},
		"no enabled":                {drop: "enabled", stopped: true, unread: true},
		"no serviceAccountsEnabled": {drop: "serviceAccountsEnabled", stopped: true, unread: true},
		"no publicClient":           {drop: "publicClient", stopped: true, unread: true},
		"no bearerOnly":             {drop: "bearerOnly", stopped: true, unread: true},
		"a null enabled":            {set: map[string]any{"enabled": nil}, stopped: true, unread: true},
		"bearer-only":               {set: map[string]any{"bearerOnly": true}, stopped: true},
		"public":                    {set: map[string]any{"publicClient": true}, stopped: true},
	} {
		k, a := start(t, AdminPassword{Username: "temp-admin", Password: "fake"})
		body := map[string]any{"id": "id-1", "clientId": "lsn-operator-dev", "attributes": map[string]any{ManagedAttribute: "dev"}}
		for key, v := range full {
			if key != c.drop {
				body[key] = v
			}
		}
		for key, v := range c.set {
			body[key] = v
		}
		k.clients["id-1"] = body
		got, err := a.FindClient(context.Background(), MasterRealm, "lsn-operator-dev")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Stopped() != c.stopped || got.StateUnread != c.unread {
			t.Errorf("%s: FindClient over HTTP: stopped %v unread %v, want %v %v", name, got.Stopped(), got.StateUnread, c.stopped,
				c.unread)
		}
	}
	// A field of the wrong type is no client at all: an error that is not ErrNotFound (no create follows).
	k, a := start(t, AdminPassword{Username: "temp-admin", Password: "fake"})
	k.clients["id-1"] = map[string]any{"id": "id-1", "clientId": "lsn-operator-dev", "attributes": map[string]any{}, "enabled": "true",
		"serviceAccountsEnabled": true, "publicClient": false, "bearerOnly": false}
	if _, err := a.FindClient(context.Background(), MasterRealm, "lsn-operator-dev"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("a string enabled: %v, want an error that is not ErrNotFound", err)
	}
}
