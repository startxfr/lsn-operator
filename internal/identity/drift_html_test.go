/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"slices"
	"testing"
)

// TestTheHTMLDisplayNameIsOwned holds M1 of lsn-main's review of a979a23f: an HTML display name set in Keycloak is a drift that the
// operator sets back to empty, so that a realm admin cannot grow the list of the realms with it.
func TestTheHTMLDisplayNameIsOwned(t *testing.T) {
	want := DesiredRealm("acme", "team/acme")
	got := want
	got.DisplayNameHTML = "<img src=\"data:...\">"
	if drift := RealmDrift(got, want); !slices.Contains(drift, "displayNameHtml") {
		t.Errorf("drift %v, want displayNameHtml", drift)
	}
}
