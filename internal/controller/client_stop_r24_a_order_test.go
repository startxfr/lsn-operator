/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 7fb78708 (zz_reva24_order_test.go), as given.

// Reviewer A (threat model) of lsn-security's gate on 7fb78708: the code paths behind the order a, b, d, c, e of "The step of v0.5 on
// a former Keycloak" on a Keycloak that the operator runs, and the triggers of the check of D3 that step d must gate. These specs PASS
// on 7fb78708: they show the mechanism. Fake data only (example.org, fake-* names).

import (
	"context"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revA24Copy is a platform that switched to a Keycloak that the operator runs, whose database is a copy of another Keycloak: its
// Secret comes from the former Keycloak (bootstrapped there, its initial admin retired there) with the mark given, and the copy carries
// the tagged lsn-operator of the former server with the roles of a realm of another platform there.
func revA24Copy(t *testing.T, mark string, initialWorks bool) *d3 {
	t.Helper()
	d := newD3(t)
	d.initial, d.plain = !initialWorks, !initialWorks // a wrong password in the copied master realm, unless it works
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", mark)
	s := mustCreds(t, d)
	s.Annotations[annotationBootstrapped] = "kc-former-uid"
	s.Annotations[annotationAdminRetired] = "kc-former-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-platform-realm")
	return d
}

// TestRevA24StepBBeforeDLeavesTheAdminThatDForbids (Q-A6, the mark of another Keycloak): step b, on a Keycloak that the operator runs,
// puts the admin's new password in the bootstrap-admin Secret. While the mark of another Keycloak is there, the check of D3 does not run
// (the mark holds it), so b alone copies nothing. But b leaves a working given admin that step d, decided after it, forbids on a copy in
// doubt; the mark is the only guard left, and once it goes by any other way than c (a writer of the Secret, a restore), the very next
// pass runs the check with the admin of b: every <realm>-realm role of the copied lsn-operator goes to lsn-operator-dev, and
// lsn-operator is deleted.
func TestRevA24StepBBeforeDLeavesTheAdminThatDForbids(t *testing.T) {
	d := revA24Copy(t, "url:https://old.example.org", false)
	if why, _ := d.pass(); why == "" {
		t.Fatal("setup: an admin worked before step b")
	}
	d.give() // step b as written for a Keycloak that the operator runs: the new password in the bootstrap-admin Secret
	why, note := d.pass()
	if why != "" {
		t.Fatalf("no bootstrap with the admin of b: %q", why)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatalf("the mark of another Keycloak did not hold the check: %.300q", note)
	}
	if !d.given() {
		t.Fatal("setup: the admin of b is not kept while the mark is there")
	}
	// Step d decides "you cannot tell": give the operator no admin, keep the mark. The admin of b is already there. The mark then goes
	// without c (whoever may write the Secret may write that annotation, identity.md).
	s := mustCreds(t, d)
	delete(s.Annotations, annotationLegacyPending)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	_, note = d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if !gone || !took {
		t.Errorf("the mechanism: lsn-operator gone %v, the other platform's realm roles taken %v; note %.300q", gone, took, note)
	}
	t.Logf("once the mark goes, the admin of step b runs the check of D3 at once: lsn-operator gone %v, roles taken %v", gone, took)
}

// TestRevA24StepBWithNoMarkRunsTheCheckBeforeD (Q-A6, no mark: every switch is sent through the section, and "these residuals come
// with no mark too"): no admin works on the copy yet; a person reads b as giving the admin it names in the bootstrap-admin Secret, and
// the next pass runs the check of D3 before step d is read.
func TestRevA24StepBWithNoMarkRunsTheCheckBeforeD(t *testing.T) {
	d := revA24Copy(t, "", false)
	if why, _ := d.pass(); why == "" || !strings.Contains(why, "A new bootstrap") {
		t.Fatalf("setup: no request for an admin: %q", why)
	}
	d.give() // step b
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if why != "" || !gone || !took {
		t.Errorf("the mechanism: why %q, lsn-operator gone %v, the other platform's realm roles taken %v; note %.300q", why, gone,
			took, note)
	}
}

// TestRevA24AWorkingInitialAdminOnACopyRunsTheCheckWithNoAdminGiven (Q3): no mark, no admin given, and the initial admin of the
// Keycloak resource logs in to the copied master realm (its Secret matches a copied user that was not retired there). The pass that
// follows the switch bootstraps with the initial admin and, before it retires it, runs the check of D3: every <realm>-realm role of the
// copied lsn-operator goes to lsn-operator-dev, and lsn-operator is deleted. "Give the operator no admin" does not gate it.
func TestRevA24AWorkingInitialAdminOnACopyRunsTheCheckWithNoAdminGiven(t *testing.T) {
	d := revA24Copy(t, "", true)
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if d.given() {
		t.Fatal("setup: an admin was given")
	}
	if why != "" || !gone || !took {
		t.Errorf("the mechanism: why %q, lsn-operator gone %v, the other platform's realm roles taken %v; note %.300q", why, gone,
			took, note)
	}
	t.Logf("with no admin given, the switch pass ran the check of D3: gone %v, taken %v; logins %v", gone, took, d.logins)
}
