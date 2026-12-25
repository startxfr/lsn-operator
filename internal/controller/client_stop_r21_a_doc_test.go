/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R12 on 4c1b6cdb (zz_reva21_doc_test.go), with the doc anchors adapted to the wording of the fold where said, and a guard before a slice.

// Reviewer A (threat model) of the gate on 4c1b6cdb: the text that a person follows in identity.md, "The step of v0.5 on a former
// Keycloak", EndpointChanged, and the operator texts that send a person there. Each spec FAILS on 4c1b6cdb.

import (
	"fmt"
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestRevA21TheWarningNeverShowsTheDeleteWithoutItsGuard: capNote cuts the Warning IdentityEndpointChanged at 1024 bytes. A realm is up
// to 255 bytes and a platform name up to 253 (both ASCII by their patterns). With the longest names, the cut falls before the delete;
// with a realm and a platform of 368 to 433 bytes together, "remove the clients of this Suite in this realm of the former one" shows,
// and "at the address of your records, under the guard of identity.md" is cut, in part or in whole.
func TestRevA21TheWarningNeverShowsTheDeleteWithoutItsGuard(t *testing.T) {
	var bad []string
	for total := 2; total <= 255+253; total++ {
		realm := min(255, total-1)
		platform := total - realm
		rec := events.NewFakeRecorder(1)
		(&SuiteReconciler{Recorder: rec}).warn(&lasuitev1alpha1.Suite{}, "IdentityEndpointChanged", endpointChangedWarning,
			strings.Repeat("r", realm), strings.Repeat("p", platform))
		note := <-rec.Events
		if strings.Contains(note, "remove the clients of this Suite") && !strings.HasSuffix(note, "under the guard of identity.md") {
			bad = append(bad, fmt.Sprintf("%d+%d", realm, platform))
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d lengths of realm+platform show the delete with its guard cut, from %s to %s", len(bad), bad[0], bad[len(bad)-1])
	}
}

// TestRevA21TheGuardRunsTheStepsOfACopyFirst (S-B, Q1 and Q2): after a copy the former admins are admins of the live Keycloak, so the
// copy branch changes their passwords on the new Keycloak before any clean-up through the former URL. The guard then logs in at the
// former address with "its own admin from your records", but neither the guard nor EndpointChanged (nor its Warning) says to do the
// steps of a copy first. EndpointChanged covers every platform, not only those of v0.5, and its copy case goes straight to the guard:
// the former admin, still valid on the live server, is typed at an address that a former host name or proxy may now give to someone
// else, and the copied admins and clients stay valid on the live server.
func TestRevA21TheGuardRunsTheStepsOfACopyFirst(t *testing.T) {
	text := docText(t)
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written through the new URL") // anchor: "A former URL" (NIT of lsn-main's verdict on 4c1b6cdb)
	endpoint := between(t, text, "Tell the case as in **The step of `v0.5` on a former Keycloak**", "- a `SuitePlatform` that is gone")
	firstSteps := func(s string) bool {
		return strings.Contains(s, "password") || strings.Contains(s, "steps of a copy") || strings.Contains(s, "the first steps of **A copy**")
	}
	if !firstSteps(guard) {
		t.Errorf("the guard logs in at the former address with the former admin, with no step of a copy first: %q", guard)
	}
	if !firstSteps(endpoint) {
		t.Errorf("EndpointChanged, for the former one of a copy, goes to the guard with no step of a copy first: %q", endpoint)
	}
	if !firstSteps(endpointChangedWarning) {
		t.Errorf("the Warning IdentityEndpointChanged sends the copy case to the guard with no step of a copy first")
	}
}

// TestRevA21NoKidInCommonNeverOverridesTheRecordsOfACopy (MUST 11, the other direction): a copy whose keys were rotated since (on
// either side) prints no kid in common. Step 1 then says "another Keycloak", and the head of the branch of another Keycloak takes "both
// URLs print a kid and none in common" alone, while its other key test needs "your records show no copy". A person with the records of
// a copy goes to the clean-up of another Keycloak and skips the first steps of a copy (S-B).
func TestRevA21NoKidInCommonNeverOverridesTheRecordsOfACopy(t *testing.T) {
	text := docText(t)
	head := between(t, text, "- **Another Keycloak** (", "always under the guard above)")
	// Anchor adapted: the second key test of the head now starts with ". Also no new `kid` at 2" (H1 of lsn-main's verdict on
	// 4c1b6cdb).
	k := strings.Index(head, ". Also no new `kid` at 2")
	if k < 0 { // a guard before the slice (lsn-security's interim on d11615fd)
		t.Fatalf("no second key test in the head of another Keycloak: %q", head)
	}
	first := head[:k]
	if !strings.Contains(first, "records") {
		t.Errorf("the branch of another Keycloak takes no kid in common alone, whatever the records of a copy: %q", first)
	}
	step1 := between(t, text, "1. read the public keys of the master realm on each URL", "2. add a passive test key")
	// Anchor adapted: "Both URLs print a `kid` and none in common, and your records show no copy:" (H1 of lsn-main's verdict on
	// 4c1b6cdb).
	verdict := between(t, step1, "Both URLs print a `kid` and none in common,", "Some or all in common")
	if !strings.Contains(verdict, "records") && !strings.Contains(verdict, "copy") {
		t.Errorf("step 1 says another Keycloak on the keys alone, whatever the records of a copy: %q", verdict)
	}
}

// TestRevA21TheGuardStopsOnAReplicationThatRuns (Q2, a delete that reaches the live data): a migration by logical replication (or a
// managed migration service) leaves a replication from the former database to the new one running until someone stops it. The guard
// asks only for "records that show that the two use different databases": two databases with a running replication pass it, and a
// delete of lsn-operator-<platform> (or of the clients of a Suite) through the former server replicates to the live database. The text
// names replication only to define a copy.
func TestRevA21TheGuardStopsOnAReplicationThatRuns(t *testing.T) {
	text := docText(t)
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written through the new URL") // anchor: "A former URL" (NIT of lsn-main's verdict on 4c1b6cdb)
	if !strings.Contains(guard, "replicat") {
		t.Errorf("the guard passes two databases with a replication that runs between them: %q", guard)
	}
}

// TestRevA21TheForeignNoteNamesTheDatabaseOfTheGuard (addendum 1, Q1): foreignLegacyNote gives the conditions of the delete of
// lsn-operator-<platform> on the former Keycloak: "once that address is shown not to reach this Keycloak and no platform of the same
// name uses it there". A former instance on the same database (its own cache: its console does not list the test key) meets both, and
// is the same Keycloak: the delete there deletes the live client. The commit message folds the database rule of addendum 1 into the
// guard of identity.md, not into this note.
func TestRevA21TheForeignNoteNamesTheDatabaseOfTheGuard(t *testing.T) {
	note := foreignLegacyNote("url:https://old.example.org")
	if !strings.Contains(note, "database") && !strings.Contains(note, "guard") {
		t.Errorf("the foreign note deletes on the key test and the name alone, never the database: %q", note)
	}
}

// TestRevA21AnotherServerOnTheSameDatabaseIsTheSameKeycloak (addendum 1): "A former server that uses the same database as the new one
// is the same Keycloak", yet the section still defines "Another Keycloak is another server or another database", and the switch of To
// stop the operator says "never on the same server": a former instance on the same database is another server by both.
func TestRevA21AnotherServerOnTheSameDatabaseIsTheSameKeycloak(t *testing.T) {
	text := docText(t)
	for _, bad := range []string{
		"Another Keycloak is another server or another database,",
		"only once a platform of the same name is ruled out, and never on the same server.",
	} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q, while a former server on the same database is the same Keycloak", bad)
		}
	}
}

// TestRevA21ARestoredDatabaseIsNotTheSameKeycloakByItself (MUST 11): "On its own database, kept or restored, it is the same Keycloak"
// reaches "the same Keycloak" with no records: a database restored on another server is a copy by the records rule, whose former
// database still holds lsn-operator and lsn-operator-<platform> with their secrets.
func TestRevA21ARestoredDatabaseIsNotTheSameKeycloakByItself(t *testing.T) {
	if text := docText(t); strings.Contains(text, "On its own database, kept or restored, it is the same Keycloak") {
		t.Error("a Keycloak resource made again on a restored database is the same Keycloak with no record of a copy")
	}
}

// TestRevA21NoSwitchInTheRecordsIsNotProofOfAForeignMark (SHOULD 4, Q1 second half): a managed mark is the UID of the Keycloak
// resource, which changes when the resource is made again, and the spec of the platform under change control does not change then.
// "If your records show no switch at all, the mark is not of this platform" names a restored Secret and a writer only, and removes the
// mark; a mark that the audit log shows written by the operator proves a switch that the records miss.
func TestRevA21NoSwitchInTheRecordsIsNotProofOfAForeignMark(t *testing.T) {
	text := docText(t)
	// Anchors adapted: "If your records cover the platform since `v0.5` and show no switch" (S9 of lsn-main's verdict on 4c1b6cdb), and
	// "Another Keycloak is one with another database" (N-4 of its addendum 1).
	s := between(t, text, "If your records cover the platform since `v0.5` and show no switch", "Another Keycloak is")
	if !strings.Contains(s, "made again") && !strings.Contains(s, "doubt") {
		t.Errorf("no switch in the records removes the mark, with no word of a Keycloak resource made again or of a doubt: %q", s)
	}
}

// TestRevA21TheConsoleReadOfTheGuardShowsPassiveKeys (Q2, not proven on a real console): the guard reads "Realm settings, Keys" and
// decides on the absence of the kid of a passive key. The Keys list of the admin console has a filter of its own (active, passive,
// disabled keys); if its default shows the active keys only, a passive test key is never listed and the guard passes on an address
// that reaches the new Keycloak. A negative check needs the view that would show the key.
func TestRevA21TheConsoleReadOfTheGuardShowsPassiveKeys(t *testing.T) {
	text := docText(t)
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written through the new URL") // anchor: "A former URL" (NIT of lsn-main's verdict on 4c1b6cdb)
	if !strings.Contains(guard, "assive keys") && !strings.Contains(guard, "Providers") {
		t.Errorf("the guard reads the keys list with no filter named, and decides on an absence: %q", guard)
	}
}
