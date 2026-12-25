/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R12 on 4c1b6cdb (zz_reva21_ran_test.go), unchanged but this line.

import (
	"net/http"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevA21RanMeansTheRolesWereCopied (Q3): finishBootstrapStep says that it returns ran for a step "on an lsn-operator that Keycloak
// was asked about (its roles copied, then deleted)". On a Keycloak that the operator runs, a move from another client, the check of D3
// finds the tagged lsn-operator, and lsn-operator is gone by the lookup of the step in the same pass (another writer deleted it in
// between: a person doing the step by hand, or a platform of another cluster on that Keycloak). removeLegacyClient returns no error
// and no note on that NotFound, so ran is true: the pass says d3RanNote ("ran its step"), while no role was copied, and never says
// what goneLegacyNote says of that case (the realms of this platform from v0.5 lost their admin roles: give them back by hand).
func TestRevA21RanMeansTheRolesWereCopied(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	markedOperatorSecret(t, d, "fake-other", "fake-x", "")
	lookups := 0
	d.fake.Fail = func(op string) error {
		if op != "find client "+identity.LegacyOperatorClientID+" in realm "+keycloak.MasterRealm {
			return nil
		}
		lookups++
		if lookups >= 2 { // the check saw it; from the lookup of the step on, it is gone
			return &keycloak.Error{Op: op, Status: http.StatusNotFound, Message: "no such client"}
		}
		return nil
	}
	why, note := d.pass()
	if why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: %q %q", why, note)
	}
	if strings.Contains(note, d3RanNote) && !holdsRealm(heldRoles(t, d), "other-realm") {
		t.Errorf("the pass says that the step ran, with no role copied (lookups of lsn-operator: %d): %q", lookups, note)
	}
}
