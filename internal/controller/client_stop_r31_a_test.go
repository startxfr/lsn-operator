/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 55ee97a5 (zz_reva31_test.go), as given unless said below.
// Adapted anchors (fold of lsn-main's verdict on 55ee97a5):
//   - RA31-1, RA31-4: the exception "unless another platform names that same Secret" is gone (M2b, moot with P1: a namespace of
//     another platform ends the pass); RA31-1 now checks that no copy is left and that each copy of the lever waits for the
//     decision of the owner of that Keycloak; RA31-4 keeps "dry run" and "GitOps".
//   - RA31-2: the keep of step d is M1's "If not, or you cannot tell: never disable that user"; M1's words of the residual,
//     "the operator uses them at its next pass and runs the step", join the list of what says so.
//   - Round 31 (lsn-main's verdict on 11809675): RA31-2 reads M1's new keep ("If not, or you cannot tell (no attribute shown, ...):
//     never disable that user"); RA31-6 reads "remove it", which B1 puts after the gate and the strip of step d; RA31-7 reads M1's
//     check with the name temp-admin.
//   - RA31-5: the branches are M4's "a revocation is lifted only by whoever made it, or on their word" (invalid_request, roles);
//     the check reads "whoever made it" as the owner of the revocation.
//   - RA31-7: the check is M1's "disable it only if it carries `is_temporary_admin`; otherwise never disable it".

// Reviewer A (threat model of the text) of lsn-security's gate on 55ee97a5. Doc specs read identity.md as the reader does (blanks
// folded, tag23Doc); code specs read the texts of real passes (tag30Pass, newD3). Fake data only (example.org, fake-*).

import (
	"context"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// RA31-1 (class 1). externalNextPass, and its three copies in identity.md: "delete this platform's Secret <adminSecretRef> first
// (...), unless another platform names that same Secret (then tell its owner first); ...". Read literally, "then tell its owner
// first" is the first step of a sequence whose next step is the delete that the clause is about: the reader tells the owner of the
// other platform, then deletes the Secret that platform logs in with. A tell is not their word (S8 changed "tell their owners first"
// to "get their owners' word first" for the same reason). The exception must end the delete: never delete it, keep it, or only
// with their word. Expected: FAILS on 55ee97a5.
func TestRevA31AnotherPlatformsAdminSecretIsNeverDeletedOnATell(t *testing.T) {
	const unless = "unless another platform names that same secret"
	const decides = "only once that owner decides that the step may run there"
	if c := strings.Count(strings.ToLower(tag23Doc(t)), unless); c != 0 {
		t.Errorf("identity.md has %d copies of the exception, want 0 (M2b)", c)
	}
	for _, c := range []struct{ where, text string }{{"externalNextPass", externalNextPass}, {"newcomerTail", newcomerTail},
		{"legacyNextPass", legacyNextPass}} {
		low := strings.ToLower(c.text)
		if strings.Contains(low, unless) || !strings.Contains(low, decides) {
			t.Errorf("%s: the lever does not wait for the decision of the owner of that Keycloak: %q", c.where, c.text)
		}
	}
	if c := strings.Count(strings.Join(strings.Fields(tag23Doc(t)), " "), decides); c < 3 {
		t.Errorf("identity.md has %d copies of the lever with the owner's decision, want 3", c)
	}
}

// RA31-2 (class 4). Step d, "Giving the operator no admin means: ... the initial admin of <name>-keycloak-initial-admin disabled
// there ... For that initial admin, check in the master realm that it is that user (...); if a person or another platform may use it,
// or you cannot tell, keep it, tell its owner and stop." The stop is the reader's: the operator still holds that Secret, and the
// mechanism below shows that, with that admin enabled, the next pass runs the step of the client of v0.5 (every <realm>-realm role of
// the tagged lsn-operator copied, then deleted), which is what d's doubt forbids. Read literally, the new sentence lets the operator
// act before d. The text must at least say so (the operator then runs the step at its next pass: a residual, with no lever in this
// guide), or give a lever. Expected: FAILS on 55ee97a5.
func TestRevA31UnderTheDoubtOfDAKeptInitialAdminIsNamedAsAnAdminOfTheOperator(t *testing.T) {
	d := between(t, tag23Doc(t), "- **d.** On a Keycloak that the operator runs, before b and c.", "- **b.**")
	const keep = "If not, or you cannot tell (no attribute shown, another name, an initial admin made before Keycloak 26): never disable that user"
	i := strings.Index(d, keep)
	if i < 0 {
		t.Fatalf("setup: no keep of the initial admin in step d: %q", d)
	}
	said := false
	for _, w := range []string{"the operator still", "the operator then uses it", "the operator keeps that admin",
		"runs the step at its next pass", "still holds it", "the operator uses them at its next pass and runs the step"} {
		said = said || strings.Contains(d, w)
	}
	if !said {
		t.Errorf("step d: a kept initial admin stays an admin of the operator, which runs the step of v0.5 at its next pass; the "+
			"sentence ends on the reader's stop: %q", d[i:i+len(keep)+1])
	}
}

// RA31-2, the mechanism. On a Keycloak that the operator runs, with a tagged lsn-operator that holds another cluster's realm roles:
// (a) the initial admin kept enabled at the first pass; (b) the mark of this Keycloak kept (step d) and the initial admin, retired
// before, enabled again by a person and kept. In both, the next pass copies those roles and deletes lsn-operator with the initial
// admin. PASSES on 55ee97a5 (the mechanism).
func TestRevA31AKeptInitialAdminRunsTheStepAtTheNextPass(t *testing.T) {
	for _, recorded := range []bool{false, true} {
		d := newD3(t)
		if recorded {
			if why, _ := d.pass(); why != "" {
				t.Fatalf("setup: %q", why)
			}
			s := mustCreds(t, d)
			if s.Annotations[annotationAdminRetired] == "" {
				t.Fatalf("setup: the initial admin is not recorded as retired: %v", s.Annotations)
			}
			s.Annotations[annotationLegacyPending] = managedTarget(d.sp, d.kc).marker // step d: keep the mark
			if err := d.c.Update(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			d.initial = false // a person enabled it again, and uses it: kept
		}
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
		why, note := d.pass()
		gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		took := holdsRealm(heldRoles(t, d), "fake-other-cluster-realm")
		if !gone || !took {
			t.Errorf("recorded %v: the kept initial admin did not run the step: gone %v, took %v; why %q, note %.300q", recorded,
				gone, took, why, note)
		}
		t.Logf("recorded %v: lsn-operator gone %v, the other cluster's roles taken %v; note %.200q", recorded, gone, took, note)
	}
}

// RA31-3 (S6 / MUST B, "a client"). A client refused as gone or disabled may be disabled by an admin of Keycloak on purpose: on a
// Keycloak that the operator runs, once its initial admin is retired, the disable holds, and a new bootstrap (bootstrap() writes
// Enabled: true) undoes it. From its second pass on, refusedClientOrder says the doubt of a revocation that stops. The first refused
// pass, and its pointer, do not: on a Keycloak that the operator runs it says "read identity.md, A new bootstrap, before you give an
// admin", and with no admin Secret the new wait text then asks "give an admin that you made in the Secret ..." with no doubt of a
// revocation; A new bootstrap itself says "If you did not delete or disable the client, ask who did." with no stop. On an external
// Keycloak whose adminSecretRef Secret is gone (the lever of MUST A), the same pass points to A refused client before the restore of
// that admin. Expected: FAILS on 55ee97a5 (code, "no admin" in both kinds; doc, A new bootstrap).
func TestRevA31TheFirstRefusedPassStopsOnARevocationLikeTheSecond(t *testing.T) {
	const stop = "if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there"
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for _, name := range []string{"no admin", "a refused admin", "invalid_client, again"} {
				why, _ := tag30Pass(t, external, mark, tag30States[name])
				low := strings.ToLower(strings.Join(strings.Fields(why), " "))
				if !strings.Contains(low, "refused as gone or disabled") {
					t.Fatalf("setup: %s, external %v, mark %q: not a refused client: %q", name, external, mark, why)
				}
				if !strings.Contains(low, stop) {
					t.Errorf("%s, external %v, mark %q: a refused client with no doubt of a revocation: %q", name, external, mark, why)
				}
			}
		}
	}
	nb := between(t, tag23Doc(t), "- **A new bootstrap.**", "- **A client of `v0.5` that waits.**")
	const ask = "If you did not delete or disable the client, ask who did."
	if strings.Contains(nb, ask) {
		t.Errorf("A new bootstrap: the way out for a deleted or disabled client asks who did, with no stop on a revocation: %q", ask)
	}
}

// RA31-4 (MUST A in To stop). To stop says, for an external Keycloak, "delete this platform's Secret `<adminSecretRef>` instead (as
// above)", and later "delete the `adminSecretRef` Secret too once the stop is done". Neither carries the conditions of the lever
// (dry run; never when another platform names that same Secret; out of GitOps first); "as above" has two readings in that bullet, the
// nearest being the delete of the stdin form of A refused client, with no dry run and no exception. Expected: FAILS on 55ee97a5.
func TestRevA31ToStopCarriesTheConditionsOfItsDeleteOfTheAdminSecret(t *testing.T) {
	text := tag23Doc(t)
	stop := between(t, text, "To stop the operator, in this order:", "A platform still on `v0.5` logs in with the client")
	for _, del := range []string{"delete this platform's Secret `<adminSecretRef>` instead", "delete the `adminSecretRef` Secret too"} {
		i := strings.Index(stop, del)
		if i < 0 {
			t.Fatalf("setup: no %q in To stop", del)
		}
		end := strings.Index(stop[i:], ". ")
		if end < 0 {
			end = len(stop) - i
		}
		s := stop[i : i+end]
		for _, w := range []string{"dry run", "GitOps"} {
			if !strings.Contains(s, w) {
				t.Errorf("To stop: %q has no %q: %q", del, w, s)
			}
		}
	}
}

// RA31-5 (MUST B, "a service-account user", "a client"). The invalid_request paragraph keeps a possible revocation ("Otherwise, if it
// may be a revocation, or you cannot tell, keep it disabled, tell the owner and stop there"), but its first branch, "After a
// revocation: ... first the way out (delete the Secret, give an admin ...), and only then enable the user", undoes a revocation that
// the reader knows of, with no word of its owner; the roles paragraph says "after a revocation, the way out (under its gate, above)
// comes before you give the roles". The bearer-only paragraph keeps its own "after a revocation, first the way out" in its "if not"
// branch, where it can no longer be reached. Expected: FAILS on 55ee97a5.
func TestRevA31AKnownRevocationIsNotUndoneWithoutItsOwner(t *testing.T) {
	text := tag23Doc(t)
	for _, c := range []struct{ from, to string }{
		{"If it may be a revocation (or a stop), or you cannot tell, keep it disabled", "this way: on a Keycloak that the operator runs"},
		{"For a client that someone else deleted, ask who did first:", "The manual step:"},
	} {
		s := between(t, text, c.from, c.to)
		if !strings.Contains(s, "owner") || !strings.Contains(s, "a revocation is lifted only by whoever made it, or on their word") {
			t.Errorf("a branch that undoes a known revocation names no owner: %q", s)
		}
	}
}

// RA31-6 (class 4, the new sentence of S5). On a Keycloak that the operator runs, an untagged client of the same name: "it is left
// alone: ask who made it; if a person or another platform may use it, or you cannot tell, keep it and tell its owner (the platform
// waits); otherwise remove it". While it is there the bootstrap stops before the step of the client of v0.5; once it is removed, the
// next pass makes the client and runs the step with the admin that works (the mechanism below). The text has no gate of step d before
// "remove it". Expected: FAILS on 55ee97a5 (the gate); the mechanism holds.
func TestRevA31TheRemoveOfAnUntaggedClientWaitsForStepD(t *testing.T) {
	ctx := context.Background()
	d := newD3(t)
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Enabled: true,
		Secret: "fake-untagged", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
	why, _ := d.pass()
	low := strings.ToLower(strings.Join(strings.Fields(why), " "))
	i := strings.Index(low, "remove it")
	if i < 0 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatalf("setup: why %q", why)
	}
	if g := strings.Index(low, tag30Gate); g < 0 || g > i {
		t.Errorf("an untagged client: \"remove it\" with no gate of step d on a Keycloak that the operator runs: %q", why)
	}
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if err := d.fake.DeleteClient(ctx, keycloak.MasterRealm, c.ID); err != nil {
		t.Fatal(err)
	}
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-cluster-realm")
	t.Logf("the mechanism: removed, the next pass: lsn-operator gone %v, the other cluster's roles taken %v; why %q, note %.200q",
		gone, took, why, note)
	if !gone || !took {
		t.Errorf("the mechanism: gone %v, took %v", gone, took)
	}
}

// RA31-7 (S3, "disable that admin" checked in the master realm). To stop, on a Keycloak that the operator runs: "any bootstrap-admin
// Secret (delete it, and disable or delete that admin in Keycloak), and the initial admin (disable it in any case: a retired one shows
// no note)". Whoever may write Secrets may change the name in either Secret: "in any case" disables the user that the Secret names,
// a person's or another platform's admin included, with no check in the master realm and no keep, which step d, the note of a refused
// initial admin and the code now have. Expected: FAILS on 55ee97a5.
func TestRevA31ToStopChecksTheAdminThatItDisables(t *testing.T) {
	stop := between(t, tag23Doc(t), "To stop the operator, in this order:", "Check the effect.")
	run := between(t, stop, "on a Keycloak that it runs:", "then regenerate the secret of the client")
	checked := strings.Contains(run, "disable it only if it carries `is_temporary_admin` and is named `temp-admin`; otherwise never disable it")
	if !checked || strings.Contains(run, "disable it in any case") {
		t.Errorf("To stop disables the admins that the Secrets name with no check of who they are: %q", run)
	}
}
