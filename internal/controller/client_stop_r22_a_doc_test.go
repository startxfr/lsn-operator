/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on d11615fd (zz_reva22_doc_test.go), with the anchors adapted to the wording of the fold where said.

// Reviewer A (threat model) of lsn-security's gate on d11615fd: the text that a person follows in identity.md, "The step of v0.5 on a
// former Keycloak", EndpointChanged, the switch paragraph, "Shared Keycloaks", and the operator texts that send a person there. Each
// spec of this file FAILS on d11615fd. Fake data only.

import (
	"strings"
	"testing"
)

// TestRevA22TheManagedKeycloakLeftAfterASwitchGoesOnlyUnderTheGuard (Q5): "After a switch from a managed Keycloak to an external one,
// the Keycloak resource, its Route and its database keep running: once the clean-up is done, or in doubt, delete them or keep them
// offline, unless the external URL is its own Route". Three ways to delete the live server or its data:
//   - in doubt, delete: doubt (3) says the opposite ("delete nothing ..., since it may be the live server");
//   - "its database": a managed Keycloak of case 3 (external PostgreSQL) or case 2 (an existing CNPG cluster) moved to an external
//     Keycloak on that same database is a documented move; the database is then the live one, and no record of the databases (step 1
//     of the guard) is asked before its delete;
//   - "its own Route": the paragraph itself says "the external URL may be a route to the same Keycloak resource"; a second Route, an
//     Ingress, a load balancer or a proxy to its Service is not "its own Route", so the exception tests a host name (the intent), never
//     the test key (the effect).
func TestRevA22TheManagedKeycloakLeftAfterASwitchGoesOnlyUnderTheGuard(t *testing.T) {
	text := docText(t)
	s6 := between(t, text, "After a switch from a managed Keycloak to an external one, the Keycloak resource",
		"The realms of the Suites and their clients do not tell")
	if strings.Contains(s6, "in doubt, delete") {
		t.Errorf("a doubt deletes the managed Keycloak and its database, which may be the live server or the live data: %q", s6)
	}
	if !strings.Contains(s6, "different database") && !strings.Contains(s6, "guard") {
		t.Errorf("its database is deleted with no record that the external Keycloak uses another database: %q", s6)
	}
	if !strings.Contains(s6, "test key") && !strings.Contains(s6, "new key") && !strings.Contains(s6, "guard") {
		t.Errorf("the exception is the host name of its own Route, never the key that shows what an address reaches: %q", s6)
	}
	// A managed Keycloak that another platform uses as its external Keycloak (through its Route: keycloakShared compares the admin
	// endpoints, the internal Service of one and the Route of the other) is the live server of that platform.
	if !strings.Contains(s6, "other platform") && !strings.Contains(s6, "owner") {
		t.Errorf("the managed Keycloak is deleted with no word of another platform that may use it through its Route: %q", s6)
	}
}

// TestRevA22TheCopyStepsOnASharedKeycloakTellTheOtherOwners (Q1): on a new Keycloak that other platforms use too (of this cluster or
// another: a shared Keycloak copied to a new server, then several platforms switched to it), step 1 of A copy changes the passwords of
// the admins of master "or delete[s] those that the platform does not use now", and step 5 regenerates "the secrets of its other
// confidential clients" of master, among which the lsn-operator-<q> of every other platform that uses it. The admins of their
// adminSecretRef stop working, and their own clients get unauthorized_client (which the operator never realigns: clientWorks), with no
// word to their owners; step 2 and step 4 tell the owners, steps 1 and 5 do not. Step 3 of the guard changes the password of the
// user of the former admin's name on the new Keycloak, the same way.
func TestRevA22TheCopyStepsOnASharedKeycloakTellTheOtherOwners(t *testing.T) {
	text := docText(t)
	cp := between(t, text, "- **A copy** (your records show a copy", "- **Another Keycloak**")
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written")
	for name, s := range map[string]string{
		"step 1 of A copy":    between(t, cp, "1. change the passwords of the admins", "2. the copied `lsn-operator` there"), // anchor: "the admins" (MUST B of lsn-main's verdict on d11615fd)
		"step 5 of A copy":    between(t, cp, "5. in master:", "Then, on the new Keycloak, the steps of the same Keycloak above"),
		"step 3 of the guard": between(t, guard, "3. whatever your records say:", "4. on the login page"),
	} {
		// "at the choice of their owner" (the realm keys, step 5) is not a word to the owners of other platforms.
		if !strings.Contains(s, "tell") && !strings.Contains(s, "other platform") {
			t.Errorf("%s changes what the other platforms of a shared Keycloak log in with, with no word to their owners: %q", name, s)
		}
	}
}

// TestRevA22ThePositiveReadCanPassInEveryViewThatTheGuardOffers (Q2): the guard reads "Keys list, with the filter on the passive keys,
// or every key", and its positive read asks the former console to list "a kid that the former URL printed at 1". The certs of step 1
// are mostly the active keys (rsa-generated, rsa-enc-generated); with the filter on the passive keys, the positive read passes only on a
// former server that kept a passive key, so the first of the two views offered is a dead end: a stop under a doubt for ever, or a
// person who learns to skip the positive read.
func TestRevA22ThePositiveReadCanPassInEveryViewThatTheGuardOffers(t *testing.T) {
	text := docText(t)
	view := between(t, text, "Then log in at the former address with its own admin", "If the control or the positive read fails")
	positive := between(t, view, "2. a positive read:", "3. then the former console")
	// Adapted to the form chosen (S3 of lsn-main's verdict and addendum 1 on d11615fd): every read in the default view of Keys list,
	// the Passive keys filter only in addition for read 3; the positive read never runs in the view of the passive keys.
	if strings.Contains(positive, "assive") || !strings.Contains(view, "default filter") ||
		!strings.Contains(view, "never use it for the positive read") {
		t.Errorf("the positive read asks, in the view of the passive keys, for a kid of the certs, which are the active keys: %q", view)
	}
}

// TestRevA22ARedirectToTheNewURLKeepsAnotherKeycloakOpen (Q3): "If it prints the same path on the new URL (a rename), the former URL
// reaches the live server: never delete anything through it, and your records decide between the same Keycloak and a copy." A former
// host name that now redirects to the new server, while the former server (another database, not a copy) still runs at another
// address, is neither: the rule offers no third way, step 1 and step 2 print no kid through the redirect (a doubt), and "a rename" reads
// as the same server. A person with records of no copy takes "the same Keycloak", removes the mark, and never cleans up the former
// server, which keeps lsn-operator (create-realm, the admin roles of the realms of v0.5) and lsn-operator-<platform> with their secrets.
func TestRevA22ARedirectToTheNewURLKeepsAnotherKeycloakOpen(t *testing.T) {
	text := docText(t)
	rule := between(t, text, "If it prints the same path on the new URL", "Both URLs print a `kid` and none in common")
	if !strings.Contains(rule, "another Keycloak") && !strings.Contains(rule, "address that your records give") &&
		!strings.Contains(rule, "moved") {
		t.Errorf("a redirect to the new URL leaves the same Keycloak or a copy only, never a former server that runs elsewhere: %q", rule)
	}
}

// TestRevA22TheFormerCopyNeverKeepsWhatSignsForTheLiveRealms (c): A copy says that a copy carries "the private keys of every realm, the
// sessions, and the other confidential clients of master and of the realms of the Suites, with their secrets", then its steps rotate
// those of master only, and "The keys of the realms of the platform are a residual, rotated at the choice of their owner". The former
// copy (or its database, its disks, its backups) keeps running with the private keys of the live realms and the secrets of their
// confidential clients (serviceaccount-messages can manage the users of a realm): whoever holds it signs tokens that the live realms
// accept, or logs in as those clients there. Neither the steps nor the clean-up of the former one ask to rotate them on the live server,
// or to delete those realms (or the copy) on the former one, nor does the residual say that it lasts as long as the former copy keeps
// them.
func TestRevA22TheFormerCopyNeverKeepsWhatSignsForTheLiveRealms(t *testing.T) {
	text := docText(t)
	cp := between(t, text, "- **A copy** (your records show a copy", "- **Another Keycloak**")
	steps := between(t, cp, "First, on the new Keycloak, before any clean-up through the former URL", "Then, on the new Keycloak, the steps")
	if !strings.Contains(steps, "clients of the realms") && !strings.Contains(steps, "of the realms of the Suites") {
		t.Errorf("the steps of a copy never act on the confidential clients of the realms of the Suites that it says the copy carries: %q",
			steps)
	}
	residual := between(t, cp, "The keys of the realms of the platform are a residual", "Then, on the new Keycloak, the steps")
	if !strings.Contains(residual, "former") {
		t.Errorf("the residual of the realm keys never says that the former copy can sign for the live realms while it keeps them: %q",
			residual)
	}
}

// TestRevA22TheGoneClausesPointToTheFirstStepsOfACopy (NIT): N-2 says that goneLegacyClauses carries the short guard "like the foreign
// note and the foreign clause", and H2 puts the pointer "after a copy, first the admin passwords of the new Keycloak" in step 2,
// EndpointChanged, the foreign note, the foreign clause and the Warning. goneLegacyClauses sends a person to the former Keycloak of a
// platform that switched while still on v0.5 (a former that may be the source of a copy) with the database rule but no such pointer.
func TestRevA22TheGoneClausesPointToTheFirstStepsOfACopy(t *testing.T) {
	const ptr = "after a copy, first the admin passwords of the new Keycloak"
	if !strings.Contains(goneLegacyClauses, ptr) {
		t.Errorf("goneLegacyClauses sends a person to the former Keycloak with no %q: %q", ptr, goneLegacyClauses)
	}
}

// TestRevA22TheStepOnAManagedCopyComesBeforeAnyAdminThere (ruled D3 residual on copies, the order of the text): the switch paragraph,
// step 3 of A copy, the S3 sentence of step 4 of the clean-up of another Keycloak, and the bullet of Shared Keycloaks name the delete
// of the Secret as what lets the check of D3 copy every <realm>-realm role of a tagged copied lsn-operator. The check runs at the first
// pass where an admin is about to go with no mark, so the first bootstrap after a switch to a managed copy runs it with no delete of
// the Secret at all, once an admin works there (the given admin that the operator's own hint asks for: "give an admin of the master
// realm in the Secret ... (identity.md, A new bootstrap)"). TestRevA22TheFirstBootstrapOnAManagedCopyRunsTheStepWithNoSecretDelete
// shows it in the code. The step by hand must come before any admin of the new managed Keycloak that the operator can use, not only
// before the delete of the Secret.
func TestRevA22TheStepOnAManagedCopyComesBeforeAnyAdminThere(t *testing.T) {
	text := docText(t)
	// Anchor adapted: "do step 2 of **A copy** before the platform names the copy" (S2 of lsn-main's verdict on d11615fd).
	sw := between(t, text, "do step 2 of **A copy** before the platform names the copy", "then delete the Secret")
	if !strings.Contains(sw, "admin") && !strings.Contains(sw, "bootstrap") {
		t.Errorf("the switch paragraph puts the step by hand before the delete of the Secret only, not before the first bootstrap "+
			"there: %q", sw)
	}
	nb := between(t, text, "- **A new bootstrap.**", "Never with the password in `--from-literal`")
	if !strings.Contains(nb, "copy") {
		t.Errorf("A new bootstrap, where the hint of the operator sends a person after a switch, never says that on a managed copy "+
			"the given admin lets the check of D3 copy every role of a tagged copied lsn-operator: %q", nb[:200])
	}
}
