/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R12 on 4c1b6cdb (zz_reva21_coord_test.go), but its first spec (kept FAIL for v0.12), with the doc anchors adapted where said.

// Reviewer A, the four questions of the coordinator on 4c1b6cdb (Q-A1 to Q-A4).

import (
	"strings"
	"testing"
)

// TestRevA21CoordACopyIntoAManagedKeycloakGivesEveryRealmOfTheCopiedClient is not adopted: it is the evidence of the premise of D3
// on a copy for v0.12, and stays FAIL by design (lsn-main's addendum 1 on 4c1b6cdb).

// TestRevA21CoordTheCopyBranchSaysWhatTheCheckDoesOnAManagedKeycloak (Q-A1, text): on a Keycloak that the operator runs, the copy
// branch must either do the by-hand step of the copied lsn-operator before the delete of the Secret, or say that the check of the
// operator then copies every <realm>-realm role of it. 3fbec79a had the by-hand step first and no delete of the Secret.
func TestRevA21CoordTheCopyBranchSaysWhatTheCheckDoesOnAManagedKeycloak(t *testing.T) {
	text := docText(t)
	branch := between(t, text, "- **A copy** (", "- **Another Keycloak** (")
	byHand := strings.Index(branch, "**The client of `v0.5` by hand**")
	newBootstrap := strings.Index(branch, "**A new bootstrap**")
	if newBootstrap >= 0 && byHand > newBootstrap && !strings.Contains(branch, "operator runs") {
		t.Errorf("the copy branch deletes the Secret (a new bootstrap) before the by-hand step of the copied lsn-operator, with no "+
			"word of what the check of a Keycloak that the operator runs does then: %q", branch)
	}
}

// TestRevA21CoordStep2SendsTheFormerOfACopyToItsFirstSteps (Q-A3): "No new kid on the former URL: another Keycloak, or the former one
// of a copy, under the guard below" goes to the guard, where the former admin is typed, with no "after the first steps of a copy".
func TestRevA21CoordStep2SendsTheFormerOfACopyToItsFirstSteps(t *testing.T) {
	text := docText(t)
	s := between(t, text, "No new `kid` on the former URL:", "Keep that test key until")
	if !strings.Contains(s, "password") && !strings.Contains(s, "first steps") && !strings.Contains(s, "**A copy**") {
		t.Errorf("step 2 sends the former one of a copy to the guard with no step of a copy first: %q", s)
	}
}

// TestRevA21CoordTheGuardReadsTheRecordsAndTheAddressBeforeThePassword (Q-A3): the guard types the former admin first ("log in at the
// former address"), then checks that the address bar "still" shows the former host, then the keys, then the records of the databases.
// With one database, the former admins are users of the live database: the check that needs no password (the records) and the address
// of the login page come after the password is typed.
func TestRevA21CoordTheGuardReadsTheRecordsAndTheAddressBeforeThePassword(t *testing.T) {
	text := docText(t)
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written through the new URL") // anchor: "A former URL" (NIT of lsn-main's verdict on 4c1b6cdb)
	login := strings.Index(guard, "log in at the former address")
	records := strings.Index(guard, "different databases")
	if login < 0 || records < 0 || records > login {
		t.Errorf("the guard types the former admin (at %d) before it reads the records of the databases (at %d): %q", login, records,
			guard)
	}
	if strings.Contains(guard, "and check that the address bar still shows") {
		t.Errorf("the guard checks the address bar after the login only (\"still\"), not on the page where the password is typed")
	}
}

// TestRevA21CoordNoRecordOfTheDatabasesIsADoubt (Q-A4): the head of the section says "With no record of the former Keycloak, it is a
// doubt (3 below)", and a doubt keeps the mark. The guard says "With one database, or no record of it: stop, it is the same Keycloak",
// and the branch of the same Keycloak removes the annotation, so that the operator retires its admins while a former server, which
// no record places, keeps lsn-operator-<platform> and lsn-operator with their secrets.
func TestRevA21CoordNoRecordOfTheDatabasesIsADoubt(t *testing.T) {
	if text := docText(t); strings.Contains(text, "With one database, or no record of it: stop, it is the same Keycloak.") {
		t.Error("the guard calls no record of the databases the same Keycloak, whose branch removes the mark; the head of the " +
			"section calls no record a doubt")
	}
}

// TestRevA21CoordTheSwitchDeleteNamesTheGuard (Q-A4): the switch of To stop the operator says "there, delete lsn-operator-<platform>
// only once a platform of the same name is ruled out, and never on the same server": no guard, no address from the records, no
// database.
func TestRevA21CoordTheSwitchDeleteNamesTheGuard(t *testing.T) {
	text := docText(t)
	s := between(t, text, "Once the platform names the new Keycloak, tell the same server from another one or a copy",
		"On an external Keycloak whose step of the client of `v0.5` is still to do, the way out")
	if !strings.Contains(s, "guard") {
		t.Errorf("the switch deletes lsn-operator-<platform> on the former Keycloak with no guard: %q", s)
	}
}
