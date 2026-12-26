/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 447957c4 (zz_reva27_q1b_test.go), as given unless said below.
// Adapted anchors: (1) foreignLegacyNote now takes the target too; the external pass of tag30Pass has no given Secret, so the
// spec passes bootstrapTarget{} (the external text). (2) On 8adb9a43 the external note has no strip at all: when the anchor
// "otherwise, after the strip of step d" is absent, the spec requires the binding external text ("strip nothing from
// lsn-operator here ... tell its owner") and no "after the strip of step d" anywhere, in place of the setup failure. (3) In
// TestRevA27TheUngatedWaitThenAGivenAdminRunsTheStep the wait now asks through the gate: the setup requires the gate (tag30Gate) in
// place of no "step d"; the mechanism after a given admin is read as given. (4) S3 of lsn-main's verdict on 2cf66ab0 + 35f05141: the wait asks for
// "an admin that you made in the Secret ..." in place of "an admin of the master realm is needed".

// Reviewer A (threat model of the text) of lsn-security's gate on 8b26bd37, second file: the foreign note on an external Keycloak.
// Fake data only (example.org, fake-* names).

import (
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// RA27-7 (Q1 a; new in this delta). foreignLegacyNote, the note of every pass under the mark of another Keycloak, is the same text on
// every target (it takes the mark only). Its doubt is scoped to a managed Keycloak: "on a Keycloak that the operator runs, if another
// platform may log in with a tagged lsn-operator here, or you cannot tell, ... stop there (step d); otherwise, after the strip of step d
// (remove from that lsn-operator the <realm>-realm roles of the realms that the records of this platform's Suites do not name), give
// ...". On an external Keycloak (a switch from a managed Keycloak, or a new URL), the reader takes "otherwise" and the fold now spells
// the strip out there with no condition: the roles of every realm that this platform's records do not name are removed from the
// lsn-operator of the customer's Keycloak, also while another cluster's platform, still on v0.5, logs in with it (its own realms), and
// with no "tell its owner". Step d, whose strip carries "(no other platform logs in with it)", is for a Keycloak that the operator runs
// only. On 2d669478 this "otherwise" went to the delete of the Secret with no strip. Expected: FAILS on 8b26bd37.
func TestRevA27TheForeignNoteOrdersNoUncheckedStripOnAnExternalKeycloak(t *testing.T) {
	why, note := tag30Pass(t, true, "foreign", tag30State{admins: true})
	if why != "" || !strings.Contains(note, foreignLegacyNote("url:https://old.example.org", bootstrapTarget{})) {
		t.Fatalf("setup: why %q, note %q", why, note)
	}
	i := strings.Index(note, "otherwise, after the strip of step d (remove from that "+identity.LegacyOperatorClientID)
	j := strings.Index(note, "give "+identity.OperatorClientID("<platform>")+" a new secret")
	if i < 0 {
		none := "strip nothing from " + identity.LegacyOperatorClientID + " here (it may be another platform's: tell its owner)"
		if !strings.Contains(note, none) || strings.Contains(note, "after the strip of step d") {
			t.Errorf("on an external Keycloak the foreign note neither orders the strip under a check nor says to strip nothing: %q",
				note)
		}
		return
	}
	if j < i {
		t.Fatalf("setup: %q", note)
	}
	strip := note[i:j]
	scoped := strings.Contains(strip, "operator runs") || strings.Contains(strip, "no other platform") ||
		strings.Contains(note, "on an external Keycloak") || strings.Contains(note, "on an external one")
	if !scoped {
		t.Errorf("on an external Keycloak the foreign note orders a strip of lsn-operator with no check of the other platforms that "+
			"log in with it and no word to its owner: %q", strip)
	}
}

// RA27-6, the mechanism. A Keycloak that the operator runs, no Secret of the client (deleted) and no Secret of the initial admin: the
// reason is the ungated "an admin of the master realm is needed"; a person who answers it with a bootstrap-admin Secret lets the next
// pass bootstrap, run the check of the client of v0.5, copy the realm roles of a tagged lsn-operator that another platform may use and
// delete it, with no text of step d on the way. PASSES on 8b26bd37 (the mechanism).
func TestRevA27TheUngatedWaitThenAGivenAdminRunsTheStep(t *testing.T) {
	d := newD3(t)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-platform-realm")
	if err := d.c.Delete(t.Context(), mustInitialAdmin(t, d)); err != nil {
		t.Fatal(err)
	}
	why, _ := d.pass()
	if !strings.Contains(why, "give an admin that you made in the Secret") || !strings.Contains(strings.ToLower(why), tag30Gate) {
		t.Fatalf("setup: %q", why)
	}
	d.give()
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if why != "" || !gone || !took {
		t.Errorf("the mechanism: why %q, lsn-operator gone %v, another platform's realm roles taken %v; note %.300q", why, gone, took,
			note)
	}
}

// RA27-7, the mechanism. On an external Keycloak, after the delete of the Secret of the client (step c under a foreign mark: the mark
// goes with the Secret), the new bootstrap and the passes after it neither copy the roles of a tagged lsn-operator nor delete it: no
// step of the operator follows there (the client of v0.5 goes by hand). The strip that the foreign note asks for serves no step of the
// operator on an external Keycloak; it only takes roles away from an lsn-operator that another platform may still use. PASSES on
// 8b26bd37 (the mechanism).
func TestRevA27OnAnExternalKeycloakNoStepFollowsTheDeleteOfTheSecret(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
	tg := testTarget() // no Secret of the client: step c deleted it
	whys, notes := passes(t, d, tg, 3)
	if whys[0] != "" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
		t.Fatalf("setup: no new bootstrap: %q %q", whys, notes)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil ||
		holdsRealm(heldRoles(t, d), "fake-other-cluster-realm") {
		t.Errorf("a step ran on an external Keycloak after the delete of the Secret: notes %q", notes)
	}
}
