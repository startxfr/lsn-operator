/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 2cf66ab0 + 35f05141 (zz_reva29_q1_test.go), as given unless said below.
// Adapted, per addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141: RA29-1 (The console for a first install) and RA29-4 (the doubts of the switch) are on
// lsn-main's v0.12 list (skipped, named); RA29-2 reads the keep in the S6 wording; RA29-3 runs without its skip and counts the binding
// words of MUST A in To stop.

// Reviewer A (threat model of the text) of lsn-security's gate on 2cf66ab0. Doc specs read identity.md and getting-started.md as the
// reader does (blanks folded); code specs read the texts of real passes (tag30Pass, newD3). Fake data only (example.org, fake-*).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// RA29-1 (Q1: The console and getting-started path B). The fold asked for the stop "if no admin works" under the doubt of d only, and
// outside it the bootstrap-admin route kept with its residual named. On 2cf66ab0, The console (a subsection of "The initial admin of
// a managed Keycloak", so about a Keycloak that the operator runs) offers bootstrap-admin only, says that this guide has no supported
// step to stop every node there, then stops "On a Keycloak that the operator runs, if no admin works" with no scope of the doubt; it
// no longer names "the console of an admin that works", which step d still points to it for. A first install (path B: no mark, no
// other platform) has its initial admin disabled at the first pass (TestTheInitialAdminIsDisabledOnceTheClientWorks), so no admin of
// the reader works: The console stops that reader, and getting-started still says "add one to the realm `acme` in the Keycloak
// console first" with no route and no plain word that path B cannot do it with this guide. Accepted fixes: the stop scoped to the
// doubt, a route that works outside it, or a plain statement that path B has no supported way to an admin of the console (v0.12).
// Expected: FAILS on 2cf66ab0.
func TestRevA29TheConsoleLeavesAFirstInstallARouteOrSaysPlainlyThatItHasNone(t *testing.T) {
	t.Skip("on lsn-main's v0.12 follow-up list (addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141)")
	text := tag23Doc(t)
	console := between(t, text, "- **The console.**", "- **A new bootstrap.**")
	stops := 0
	for _, s := range strings.SplitAfter(console, ". ") {
		if !strings.Contains(s, "if no admin works") {
			continue
		}
		stops++
		scoped := false
		for _, w := range []string{"under the doubt of d", "while another platform", "while a platform other than this one",
			"or you cannot tell"} {
			scoped = scoped || strings.Contains(strings.ToLower(s), w)
		}
		if !scoped {
			t.Errorf("The console: the stop holds outside the doubt of d too (a first install: no mark, no other platform): %q", s)
		}
	}
	t.Logf("The console: %d stop(s) on no admin", stops)
	plain := func(s string) bool {
		for _, w := range []string{"no supported way", "cannot make an admin", "cannot add a user", "no user can be added",
			"no admin for the console"} {
			if strings.Contains(s, w) {
				return true
			}
		}
		return false
	}
	onlyUnsupported := strings.Contains(console, "this guide has no supported step to stop every node there") &&
		!strings.Contains(console, "an admin that works")
	if onlyUnsupported && !plain(console) {
		t.Errorf("The console: on a Keycloak that the operator runs, its only route (bootstrap-admin, every node stopped) has no " +
			"supported step, and no plain word says that a first install has no admin for the console until v0.12")
	}
	d := between(t, text, "- **d.** On a Keycloak that the operator runs, before b and c.", "- **b.**")
	if strings.Contains(d, "through the console of an admin that works (**The console**)") &&
		!strings.Contains(console, "an admin that works") {
		t.Errorf("step d points to **The console** for the console of an admin that works, which The console no longer describes")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "getting-started.md"))
	if err != nil {
		t.Fatal(err)
	}
	gs := strings.Join(strings.Fields(string(raw)), " ")
	needs := strings.Contains(gs, "On path B the operator creates no user: add one to the realm `acme` in the Keycloak console first")
	none := strings.Contains(gs, "this guide has no supported step to stop every node there")
	if needs && none && !strings.Contains(gs, "an admin that works") && !plain(gs) {
		t.Errorf("getting-started.md, path B (a Keycloak that the operator runs): the reader must add a user in the console, the " +
			"only route to an admin of the console has no supported step there, and nothing says plainly that path B cannot be " +
			"finished with this guide (no user, so no sign-in at step 7)")
	}
}

// RA29-0 (Q1: the bearer-only paragraph, SHOULD 7 of the fold: "the gate before both branches"). On 447957c4 the doubt of d came after
// "After a revocation:" and said "never delete this Secret, and give the operator no admin (step d)". On 2cf66ab0 the doubt branch
// covers both cases and reads "never delete this Secret, give the operator no admin (step d), set `bearerOnly=false` only", with no
// word of a revocation. The same block says that a bearer-only change you did not make "may be a revocation by an admin of Keycloak,
// after a leaked secret for instance", and that the client kept its secret (Keycloak answers 400 invalid_client): bearerOnly=false
// makes it confidential again with that kept secret, so the secret that was revoked (perhaps leaked) logs in again, with create-realm
// and the admin roles of the realms of the Suites, and under the doubt no way out ever replaces it. The doubt branch needs the keep of
// the other paragraphs ("if it may be a revocation, or you cannot tell, keep it as it is and tell the owner"), or the regenerate of
// To rotate ("regenerate it in Keycloak and keep this Secret"). Expected: FAILS on 2cf66ab0.
func TestRevA29UnderTheDoubtABearerOnlyRevocationIsNotUndone(t *testing.T) {
	text := tag23Doc(t)
	// Adapted (M3 of lsn-main's verdict on 6270e979): the paragraph after it now opens on the durable revocation.
	para := between(t, text, "A bearer-only client that kept a secret gets 400 `invalid_client`", "To revoke a platform's access durably")
	if !strings.Contains(text, "it may be a revocation by an admin of Keycloak, after a leaked secret for instance") {
		t.Fatal("setup: the doc no longer says that a bearer-only change may be a revocation")
	}
	n := 0
	for _, s := range strings.SplitAfter(para, ". ") {
		if !strings.Contains(s, "or you cannot tell, or while step d") {
			continue
		}
		n++
		if strings.Contains(s, "`bearerOnly=false`") && !strings.Contains(s, "revocation") && !strings.Contains(s, "regenerate") {
			t.Errorf("under the doubt of d the bearer-only paragraph sets bearerOnly=false whatever the cause, which brings back the "+
				"kept secret of a revocation: %q", s)
		}
	}
	if n == 0 {
		t.Fatalf("setup: no doubt branch in %q", para)
	}
}

// RA29-0, the mechanism. Under the doubt (a foreign mark, no admin given), a client that Keycloak refused and that logs in again once
// the refusal is lifted in Keycloak (bearerOnly=false) works with the secret that it kept: the pass is ready, and neither the Secret
// nor Keycloak gets a new secret (only the way out rotates, and the doubt forbids it). PASSES on 2cf66ab0 (the mechanism).
func TestRevA29ARefusalLiftedInKeycloakKeepsTheOldSecret(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "url:https://old.example.org" // the doubt: a mark of another Keycloak
	if err := d.c.Update(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	old := string(mustCreds(t, d).Data[keyClientSecret])
	d.initial = true // the initial admin was disabled by the first pass: Keycloak refuses it as disabled
	d.blip = true    // the client refused in Keycloak (made bearer-only by an admin, for instance)
	if why, _ := d.pass(); why == "" {
		t.Fatal("setup: the refused client works")
	}
	d.blip = false // bearerOnly=false: the refusal lifted in Keycloak, nothing else done
	why, note := d.pass()
	now := string(mustCreds(t, d).Data[keyClientSecret])
	inKeycloak := mustClient(t, d.fake, "lsn-operator-dev").Secret
	if why != "" || now != old || inKeycloak != old {
		t.Errorf("the mechanism: why %q, the Secret kept its secret %v, Keycloak kept it %v; note %.200q", why, now == old,
			inKeycloak == old, note)
	}
}

// RA29-2 (Q1: the new "if it may be a revocation, or you cannot tell, keep it as it is and tell the owner" of refusedClientOrder). On
// an external Keycloak the order reads "...; if it may be a revocation, or you cannot tell, keep it as it is and tell the owner; then
// delete the Secret <ns>/<name>-keycloak-operator-client first, for a new random secret, with the admin of the Secret ... working":
// "then" makes the delete the next step after the keep, for the reader in doubt too. That delete, with the admin of adminSecretRef
// (which the hint of the same message asks to restore), makes the client again with a new random secret: it undoes the revocation that
// the clause keeps. The keep needs its own end ("and stop there") or the delete its own condition ("if not"). On a Keycloak that the
// operator runs the next clause is the gate, whose "otherwise" answers the other platform, not the revocation (logged only).
// Expected: FAILS on 2cf66ab0 (external, every mark).
func TestRevA29AKeptRevocationIsNotThenUndoneByTheDelete(t *testing.T) {
	const keep = "keep it as it is, tell the owner" // adapted: the S6 wording
	for _, external := range []bool{true, false} {
		for _, mark := range []string{"", "foreign", "own"} {
			why, _ := tag30Pass(t, external, mark, tag30States["invalid_client, again"])
			low := strings.ToLower(strings.Join(strings.Fields(why), " "))
			i := strings.Index(low, keep)
			if i < 0 {
				t.Fatalf("setup: external %v, mark %q: no keep in %q", external, mark, why)
			}
			rest := low[i+len(keep):]
			j := strings.Index(rest, "delete it first")
			// Adapted (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141): the external delete no longer starts with "then".
			if k := strings.Index(rest, "delete the secret lasuite-dev/dev-keycloak-operator-client"); j < 0 || (k >= 0 && k < j) {
				j = k
			}
			if j < 0 {
				t.Fatalf("setup: external %v, mark %q: no delete after the keep in %q", external, mark, why)
			}
			gap := rest[:j]
			if !external {
				t.Logf("managed, mark %q: between the keep and the delete: %q", mark, gap)
				continue
			}
			ended := false
			for _, w := range []string{"stop there", "if not", "no revocation", "not a revocation", "otherwise"} {
				ended = ended || strings.Contains(gap, w)
			}
			if !ended {
				t.Errorf("external, mark %q: the keep of a revocation runs on into the delete that undoes it (%q): %q", mark, gap, why)
			}
		}
	}
}

// RA29-3 (Q1: legacyNextPass on an external Keycloak). The note says "to prevent it, stop the operator first (identity.md, To stop the
// operator), then tell the owner of that Keycloak". The first step of To stop on an external Keycloak is "the admin of its
// `adminSecretRef`: disable it, or change its password in Keycloak", with no word of another platform or a person that uses it, while
// step b says "Never change an admin that another platform or a person uses or may use, or when you cannot tell: tell its owner." On
// a Keycloak that several clusters share, that admin may be theirs too: the note has the reader change the owner's admin before the
// owner hears of it. A stop that touches only this platform's own object exists (the mechanism below: without the adminSecretRef
// Secret in the cluster, the next pass runs no step). Expected: FAILS on 2cf66ab0.
func TestRevA29TheStopOfTheNextPassDoesNotChangeTheOwnersAdminBeforeTellingThem(t *testing.T) {
	// Adapted (MUST A of lsn-main's verdict on 2cf66ab0 + 35f05141): legacyNextPass no longer sends the reader to To stop first; the To stop of an external
	// Keycloak is read all the same, and its binding words ("only when no other platform or person logs in with it") count.
	text := tag23Doc(t)
	b := between(t, text, "- **b.** If the admin", "- **c.**")
	if !strings.Contains(b, "Never change an admin that another platform or a person uses or may use, or when you cannot tell: tell "+
		"its owner.") {
		t.Fatalf("setup: step b changed: %q", b)
	}
	stop := between(t, text, "To stop the operator, in this order:", "Check the effect.")
	ext := between(t, stop, "on an external Keycloak the admin of its `adminSecretRef`", ";")
	if !strings.Contains(ext, "unless another platform or a person") && !strings.Contains(ext, "tell its owner") &&
		!strings.Contains(ext, "only when no other platform or person logs in with it") {
		t.Errorf("the next-pass note sends the reader on an external Keycloak to To stop first, whose first step changes the owner's "+
			"admin with no check of who else uses it, which step b forbids without its owner: %q", ext)
	}
}

// RA29-3, the mechanism. On an external Keycloak with the mark of this Keycloak and a tagged lsn-operator that holds another cluster's
// realm roles, the next pass copies those roles and deletes it with the admin of adminSecretRef; with that Secret deleted in the
// cluster (this platform's own object), the next passes run no step, and nothing in Keycloak was changed by the reader. PASSES on
// 2cf66ab0 (the mechanism).
func TestRevA29OnAnExternalKeycloakNoAdminSecretMeansNoStepAtTheNextPass(t *testing.T) {
	for _, keep := range []bool{true, false} {
		d := newD3(t)
		withKeycloak26(d)
		tg := testTarget()
		whys, _ := passes(t, d, tg, 1)
		if whys[0] != "" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
			t.Fatalf("setup: no bootstrap: %q", whys)
		}
		s := mustCreds(t, d)
		if s.Annotations == nil {
			s.Annotations = map[string]string{}
		}
		s.Annotations[annotationLegacyPending] = tg.marker
		if err := d.c.Update(t.Context(), s); err != nil {
			t.Fatal(err)
		}
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
		if !keep {
			if err := d.c.Delete(t.Context(), mustInitialAdmin(t, d)); err != nil {
				t.Fatal(err)
			}
		}
		whys, notes := passes(t, d, tg, 2)
		gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		took := holdsRealm(heldRoles(t, d), "fake-other-cluster-realm")
		if gone != keep || took != keep {
			t.Errorf("the adminSecretRef Secret there %v: lsn-operator gone %v, the other cluster's realm roles taken %v; whys %q, "+
				"notes %.400q", keep, gone, took, whys, notes)
		}
		t.Logf("the adminSecretRef Secret there %v: note %.300q", keep, notes[0])
	}
}

// RA29-4 (Q1, NIT: the switch paragraph's "none of the doubts above"). The new list of the doubts names "a platform still on `v0.5`"
// whole, while the doubt above it is narrower (a platform still on v0.5 switched to a copy, while another platform may log in with that
// lsn-operator, or you cannot tell), and the branch that the list opens goes on to describe the switch of a platform still on v0.5 ("a
// platform still on `v0.5` keeps that Secret: its move, proven on the new Keycloak, writes a random secret anyway"). Read as written,
// no platform still on v0.5 may ever switch, and the branch speaks of a case that its own condition excludes. It fails closed; the
// list item needs the scope of its doubt. Expected: FAILS on 2cf66ab0.
func TestRevA29TheListOfTheDoubtsOfTheSwitchKeepsTheirScope(t *testing.T) {
	t.Skip("on lsn-main's v0.12 follow-up list (addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141)")
	text := tag23Doc(t)
	sw := between(t, text, "At a switch of Keycloak", "On an external Keycloak whose step of the client of `v0.5` is still to do")
	list := between(t, sw, "when none of the doubts above holds (", ")")
	rest := sw[strings.Index(sw, list)+len(list):]
	if strings.Contains(list, "a platform still on `v0.5`") && !strings.Contains(list, "a platform still on `v0.5` switched to a copy") &&
		strings.Contains(rest, "a platform still on `v0.5` keeps that Secret") {
		t.Errorf("the switch: the list bars every platform still on v0.5, and its branch then describes the switch of one: %q", list)
	}
	if !strings.Contains(list, "a platform still on `v0.5`") {
		t.Logf("the list no longer names a platform still on v0.5: %q", list)
	}
}
