/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R11 on 3fbec79a (zz_reva20_doc_test.go), with the doc anchors adapted to the wording of the fold where said.

// Reviewer A (threat model) of the gate on 3fbec79a: MUST 11(b) in identity.md, "The step of v0.5 on a former Keycloak", and the
// EndpointChanged paragraph that follows it. Each spec FAILS on 3fbec79a.

import (
	"strings"
	"testing"
)

// TestRevA20NoKidInCommonCountsOnlyTwoKeySets (Q2, a false "another"): step 1 decides "another Keycloak" from "no kid in common", and
// the branch of another Keycloak then deletes lsn-operator-<platform> through the former URL. Its curl has --proto-redir, which acts
// only with -L, and no -L: a former URL that answers with a redirect (a host or a path renamed on the same server, the old one sending
// to the new one) prints the 3xx body and exits 0 (-f fails on 400 and over only), so the read holds no key at all, and "no kid in
// common" holds; a 200 page of a proxy, or a stale key set of a cache after a full rotation, reads the same way. Nothing says that each
// read must give a key set, and the doubt names only "one that does not answer".
func TestRevA20NoKidInCommonCountsOnlyTwoKeySets(t *testing.T) {
	text := docText(t)
	step1 := between(t, text, "1. read the public keys of the master realm on each URL", "2. add a passive test key") // anchor adapted: step 2 now starts so
	follows := strings.Contains(step1, " -L ") || strings.Contains(step1, " --location ")
	redirectShown := strings.Contains(step1, "--max-redirs 0") || strings.Contains(step1, "%{http_code}") ||
		strings.Contains(step1, "%{redirect_url}")
	emptyIsDoubt := strings.Contains(step1, "redirect") && strings.Contains(step1, "doubt") ||
		strings.Contains(step1, "at least one `kid`") || strings.Contains(step1, "no key set")
	if strings.Contains(step1, "--proto-redir") && !follows {
		t.Errorf("--proto-redir without -L does nothing: a redirect is printed with exit status 0, not followed: %q", step1)
	}
	// Re-anchored (T8 of lsn-main's addendum 1 on 4c1b6cdb): the sentence "No `kid` in common: another Keycloak." is gone, and the
	// verdict of step 1 is now "Both URLs print a `kid` and none in common".
	if strings.Contains(step1, "Both URLs print a `kid` and none in common") && !redirectShown && !emptyIsDoubt {
		t.Errorf("step 1 calls a read with no key at all (a redirect, a page, an empty answer) another Keycloak: %q", step1)
	}
}

// TestRevA20ADeleteThroughTheFormerURLNeedsAProofThere (MUST 11(b) (a), Q1 and Q2): the branches are told by different tests (the key
// written through the new URL for the same Keycloak, the records of a copy, no kid in common for another) and none of them is checked
// at the URL that the delete goes through, right before it. A former host name repointed or proxied to the new server after a copy
// shows the new key (same) while the records show a copy: the copy branch sends the clean-up of "another Keycloak" to the former URL,
// that is the live server, whose admin is the copied one, and step 4 deletes the live lsn-operator-<platform>. The text never says
// that a URL where the new key shows is never cleaned up, nor which branch wins.
func TestRevA20ADeleteThroughTheFormerURLNeedsAProofThere(t *testing.T) {
	text := docText(t)
	copyBranch := between(t, text, "- **A copy** (", "- **Another Keycloak**")
	other := between(t, text, "- **Another Keycloak** (both URLs print a `kid`" /* anchor adapted */, "The clean-up of another Keycloak applies with no mark too")
	mentionsProbe := func(s string) bool {
		return strings.Contains(s, "new key") || strings.Contains(s, "new `kid`") || strings.Contains(s, "the key written through")
	}
	if !mentionsProbe(copyBranch) {
		t.Errorf("the copy branch does not rule out a former URL where the key written through the new URL shows (the live server): %q",
			copyBranch)
	}
	if !mentionsProbe(other) {
		t.Errorf("the clean-up of another Keycloak deletes through the former URL with no check, at that URL and before the delete, "+
			"that the key written through the new URL does not show there: %q", other[:300])
	}
	endpoint := between(t, text, "Tell the case as in **The step of `v0.5` on a former Keycloak**", "- a `SuitePlatform` that is gone")
	if !mentionsProbe(endpoint) && strings.Contains(endpoint, "remove the clients of this Suite in that realm of the former one") {
		t.Errorf("EndpointChanged removes the clients of a live Suite through the former URL on the same test: %q", endpoint)
	}
}

// TestRevA20ASwitchToOrFromAManagedKeycloakIsNotAlwaysAnother (the coordinator's item): "A switch from a managed Keycloak to an
// external one, or back, is always another Keycloak" sends a person to the branch of another Keycloak, which deletes
// lsn-operator-<platform> on the former one. The switch to external leaves the managed Keycloak running, with its Route or Ingress
// (TestRevA20TheManagedKeycloakStaysAfterASwitchToExternal), and the external URL may be that very host; the switch back may run a
// managed Keycloak on the database of the external one (case 3). Both are the same data on a live server.
func TestRevA20ASwitchToOrFromAManagedKeycloakIsNotAlwaysAnother(t *testing.T) {
	text := docText(t)
	if strings.Contains(text, "A switch from a managed Keycloak to an external one, or back, is always another Keycloak.") {
		t.Error("a switch to or from a managed Keycloak is called always another Keycloak, while the managed one stays running and " +
			"may be the external URL, or share its database")
	}
}

// TestRevA20TheCopyBranchSaysTheFormerAdminIsThisOne (MUST 11(b) (b)): a copy carries the master realm, its admins and their passwords
// too. The clean-up of the former one of a copy goes "through its own admin from your records": that admin is an admin of this Keycloak
// as well, typed at the former URL, which a former owner or its proxy controls. The text says "never give the admin of this Keycloak
// to another URL" and never says that after a copy the former admin is one, nor to change the admin passwords on the new Keycloak.
func TestRevA20TheCopyBranchSaysTheFormerAdminIsThisOne(t *testing.T) {
	text := docText(t)
	copyBranch := between(t, text, "- **A copy** (", "- **Another Keycloak**")
	if !strings.Contains(copyBranch, "admin") || !strings.Contains(copyBranch, "password") {
		t.Errorf("the copy branch does not say that the copied admins of the master realm are admins of this Keycloak: %q", copyBranch)
	}
}
