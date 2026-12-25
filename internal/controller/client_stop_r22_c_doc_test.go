/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on d11615fd (zz_revc22_doc_test.go), with the anchors adapted where said, and "Scratch specs, not for the commit." taken out of its header.

// Reviewer C (secrets, manual commands, test strength) of the gate on d11615fd: what the manual forms of identity.md that the commit
// added do as written (curl 7.76.1, jq 1.6, bash 5.1, zsh 5.8, run against a local https server on 127.0.0.1 only, fake kids).

import (
	"strings"
	"testing"
)

// TestRevC22ANewlineInAKidStillSplitsIt (NIT): `jq -r` prints a kid that holds a newline as two lines, and `cat -vet` ends each line
// with `$`: "fake-kid-nl\nfake-kid-new" printed "fake-kid-nl$" and "fake-kid-new$", two kids that each end with `$` (shown on
// 127.0.0.1). The text says that `cat -vet` "ends each `kid` with `$` and shows its control bytes": true for a tab (^I) and ESC (^[),
// not for a newline. `jq '.keys[].kid | strings'` (no -r) prints each kid as one JSON string, a newline as \n (shown).
func TestRevC22ANewlineInAKidStillSplitsIt(t *testing.T) {
	span, text := revc21KeyRead(t)
	raw := strings.Contains(span, "jq -r ")
	claims := strings.Contains(text, "`cat -vet` ends each `kid` with `$`")
	if raw && claims {
		t.Errorf("jq -r splits a kid with a newline into two lines, each ended with $ by cat -vet: %q", span)
	}
}

// TestRevC22TheGuardsPasswordStepNamesTheStdinForms (NIT): step 3 of the guard, and step 1 of A copy ("as in the guard"), have a
// person put a new admin password in a Secret "(`adminSecretRef` from stdin, or the bootstrap-admin Secret)", with no pointer to the
// forms that keep it out of argv, the shell history, xtrace and a kuberc default (A refused client, A new bootstrap). A person who
// improvises writes `--from-literal=password=...` or `kubectl apply`/`edit`, which the rest of identity.md forbids.
func TestRevC22TheGuardsPasswordStepNamesTheStdinForms(t *testing.T) {
	text := docText(t)
	step := between(t, text, "3. whatever your records say: if the master realm of the new Keycloak has a user", "4. on the login page")
	if !strings.Contains(step, "**A refused client**") && !strings.Contains(step, "**A new bootstrap**") {
		t.Errorf("the password step of the guard names no stdin form: %q", step)
	}
}

// TestRevC22ThePositiveReadCanPassInThePassiveView (Q2, SHOULD, the console part not proven: no Keycloak here): the guard offers "the
// filter on the passive keys, or every key" for the same view in both consoles. The certs endpoint publishes every enabled key,
// active and passive, so the kids that the former URL printed at 1 are mostly active keys; in the passive view the former console
// lists none of them unless that server has a passive key of its own, and the positive read fails: stop, a doubt. As written, one
// of the two views it offers is a dead end in the common case (the Keys list of the admin console of Keycloak filters Active,
// Passive or Disabled keys, from memory: if it has no view of every key, it is the only view that lists the test key), which
// invites a person to skip the positive read.
func TestRevC22ThePositiveReadCanPassInThePassiveView(t *testing.T) {
	text := docText(t)
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written through the new URL")
	// Adapted to the form chosen (S3 of lsn-main's verdict and addendum 1 on d11615fd): every read in the default view (`Active keys`,
	// which lists every key in 26.0.0), the Passive keys filter only in addition for read 3; the positive read never in that view.
	positive := between(t, guard, "2. a positive read:", "3. then the former console")
	if strings.Contains(positive, "assive") || !strings.Contains(guard, "`Active keys`") ||
		!strings.Contains(guard, "never use it for the positive read") {
		t.Errorf("the positive read looks for a kid printed at 1 (an active key) in a view that may list the passive keys only: %q",
			guard)
	}
}

// TestRevC22TheCopyStepsSpareThePlatformsThatUseTheNewKeycloak (Q1, SHOULD): on a new Keycloak that other platforms use (of this
// cluster or another), copy step 5 "regenerate the secrets of its other confidential clients" of master takes in their
// lsn-operator-<platform>: a regenerate is unauthorized_client, which the operator never makes again (clientWorks, C6): those
// platforms stop, with no word to their owners, until each does the way out (delete its Secret with an admin). Step 1 changes or
// deletes the admins of master "that the platform does not use now", which may be the adminSecretRef of another platform: its next
// bootstrap has no admin. Only this platform's admin is stored first. The steps name no owner of a platform that uses the new Keycloak.
func TestRevC22TheCopyStepsSpareThePlatformsThatUseTheNewKeycloak(t *testing.T) {
	text := docText(t)
	cp := between(t, text, "- **A copy** (your records show a copy", "- **Another Keycloak**")
	// Anchor adapted: "1. change the passwords of the admins of the master realm" (MUST B of lsn-main's verdict on d11615fd).
	step1 := between(t, cp, "1. change the passwords of the admins of the master realm", "2. the copied `lsn-operator` there")
	step5 := between(t, cp, "5. in master:", "Then, on the new Keycloak, the steps of the same Keycloak above")
	if !strings.Contains(step1, "owner") && !strings.Contains(step1, "other platform") {
		t.Errorf("step 1 changes or deletes admins of master that other platforms may hold in their adminSecretRef: %q", step1)
	}
	if strings.Contains(step5, "regenerate the secrets of its other confidential clients") && !strings.Contains(step5, "tell") &&
		!strings.Contains(step5, "lsn-operator-<platform>") {
		t.Errorf("step 5 regenerates the lsn-operator-<platform> of the platforms that use the new Keycloak (a stop), with no word to "+
			"their owners and no way out: %q", step5)
	}
}

// TestRevC22TheManagedResourcesAreKeptWhileTheyMayHoldTheLiveDatabase (Q5, SHOULD): "once the clean-up is done, or in doubt, delete
// them or keep them offline, unless the external URL is its own Route": an external Keycloak that runs on the database of the
// managed one (the reverse of the case that the section names: a former server on the same database is the same Keycloak) is
// no Route, so "in doubt, delete" deletes (or stops) the live database. The sentence needs the database rule of the guard.
func TestRevC22TheManagedResourcesAreKeptWhileTheyMayHoldTheLiveDatabase(t *testing.T) {
	text := docText(t)
	s := between(t, text, "After a switch from a managed Keycloak to an external one, the Keycloak resource", "The realms of the Suites")
	if strings.Contains(s, "in doubt, delete them") && !strings.Contains(s, "database of the external") &&
		!strings.Contains(s, "same database") && !strings.Contains(s, "its database is") {
		t.Errorf("in doubt, the managed Keycloak and its database go, with no check that the external one does not run on it: %q", s)
	}
}

// TestRevC22TheGoneClausesCarryThePointerOfACopy (NIT): the brief and H2 put "after a copy, first the admin passwords of the new
// Keycloak" in every text that sends a person to the former Keycloak; goneLegacyClauses (the gone note, and the note of D3 with
// ran or found) sends there with the database rule only.
func TestRevC22TheGoneClausesCarryThePointerOfACopy(t *testing.T) {
	if !strings.Contains(goneLegacyClauses, "after a copy, first the admin passwords of the new Keycloak") {
		t.Errorf("goneLegacyClauses: %q", goneLegacyClauses)
	}
}
