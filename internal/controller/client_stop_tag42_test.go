/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// N2 of lsn-main's addendum 1 on 447957c4: the binding paragraphs of identity.md, whole, each by its digest.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
)

// tag42Paragraphs are the binding paragraphs of identity.md outside the section of the step (TestRevC26TheStepSectionIsWhole), as
// tag23Doc folds them: from start to end, end excluded, with the SHA-256 of that text. Any edit of one of them needs a person to
// read that paragraph whole again, then a new digest here; the digests were taken after the fold of lsn-main's addendum 1 on
// 447957c4, once each paragraph was read whole.
var tag42Paragraphs = map[string]struct{ start, end, digest string }{
	"the Shared Keycloaks list": {
		start:  "Shared Keycloaks and the client of `v0.5`, until `v0.13`:",
		end:    "**The client of `v0.5` by hand**.",
		digest: "4d31704701e2908e5207671e543ee1bf986f8936d066b5ecb5e5544838f4baed",
	},
	"the switch paragraph": {
		start:  "At a switch of Keycloak",
		end:    "On an external Keycloak whose step of the client of `v0.5` is still to do, the way out also drops its mark",
		digest: "35b2b942c43a888d1ac9e3a92074bb5df338313df995805791820f7efaae5e2e",
	},
	"Cleaning up by hand": {
		start:  "### Cleaning up by hand",
		end:    "## Keycloak over HTTPS inside the cluster (OpenShift)",
		digest: "430c60717acfd84e26c46fb7ed166b61e4aba0e6ff6fe43377ade2f8090a83e1",
	},
	"the realmManagement None steps": {
		start:  "**On a platform that no longer manages the realms**",
		end:    "**A Suite that left the managed identity before `v0.12`**",
		digest: "7c0ebfb443834169b6c32374a768066bcc7b3bf60459ad2fc736d9fd80ad5883",
	},
}

// TestTheBindingParagraphsAreWhole: each binding paragraph, whole, by its digest (N2 of lsn-main's addendum 1 on 447957c4).
func TestTheBindingParagraphsAreWhole(t *testing.T) {
	doc := tag23Doc(t)
	for name, p := range tag42Paragraphs {
		sum := sha256.Sum256([]byte(between(t, doc, p.start, p.end)))
		if got := hex.EncodeToString(sum[:]); got != p.digest {
			t.Errorf("%s changed (digest %s): read it whole, then update its digest", name, got)
		}
	}
}

// TestTheWaitForTheInitialAdminIsWhole (W1 of lsn-security's round on 447957c4, which survived the matrix): the wait for the initial
// admin, in a new bootstrap and in a move, ends with the gate of step d and the ask, word for word, in every mark state of a Keycloak
// that the operator runs, and with the ask alone on an external one: nothing comes after the ask.
func TestTheWaitForTheInitialAdminIsWhole(t *testing.T) {
	gate := func(keep string) string {
		// S3 of lsn-main's verdict on 2cf66ab0 + 35f05141: the Keycloak operator writes it; the ask is a bootstrap-admin Secret.
		return "waiting for the initial admin of Keycloak (Secret dev-keycloak-initial-admin, which the Keycloak operator writes: " +
			"never write it by hand): if it does not come, on a Keycloak that the operator runs, while another platform may log in " +
			"with a tagged lsn-operator here, or you cannot tell: " + keep + "do not delete the Secret " +
			"lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former " +
			"Keycloak, step d); otherwise, after the strip of step d, give an admin that you made in the Secret " +
			"dev-keycloak-bootstrap-admin (identity.md, A new bootstrap)"
	}
	for _, state := range []string{"a new bootstrap, no admin", "a move with no admin Secret"} {
		for mark, keep := range map[string]string{"": "", "own": "keep the mark, ", "foreign": "keep the mark, "} {
			why, _ := tag30Pass(t, false, mark, tag30States[state])
			if !strings.HasSuffix(why, gate(keep)) {
				t.Errorf("%s, managed, mark %q: the wait is not the gate and the ask, whole, at the end: %q", state, mark, why)
			}
		}
		why, _ := tag30Pass(t, true, "", tag30States[state])
		if strings.Contains(why, "waiting for") && !strings.HasSuffix(why, "): an admin of the master realm is needed") {
			t.Errorf("%s, external: something follows the ask: %q", state, why)
		}
	}
}

// TestTheNewcomerNotesAtTheLongestNamesKeepAMargin (lsn-main's ruling on 2cf66ab0: newcomerTail gives the external sentence of the
// failure notes): both notes of a newcomer (after a delete of this pass, after a delete of another writer), at the longest platform
// name and a five-digit count of roles not taken over, in the ready message of IdentityReady, whole, with 128 bytes to spare, and
// ending with the tail.
func TestTheNewcomerNotesAtTheLongestNamesKeepAMargin(t *testing.T) {
	own := identity.OperatorClientID(dnsName253())
	fail := errors.New("fake: no answer")
	notes := map[string]string{
		// MUST A of lsn-main's verdict on 2cf66ab0 + 35f05141: the failure notes, with their longer external branch, too.
		"legacyNote":                legacyNote(context.Background(), own, fail),
		"a 404 then a failed check": legacyStepErrNote(context.Background(), own, false, &legacyGoneUnchecked{err: fail}),
		"a failed check":            legacyStepErrNote(context.Background(), own, true, fail),
		"the same id":               legacyStepErrNote(context.Background(), own, false, &legacyStillListed{}),
		"no verdict":                legacyStepErrNote(context.Background(), own, false, &legacyNoVerdict{err: fail}),
	}
	for name, note := range notes {
		msg := "Keycloak is ready; the lsn-operator client works" + withNote(note)
		t.Logf("%s: %d of %d bytes, margin %d", name, len(msg), maxConditionMessage, maxConditionMessage-len(msg))
		if !strings.HasSuffix(note, legacyNextPass) || len(msg) > maxConditionMessage-128 || capCondition(msg) != msg {
			t.Errorf("%s: %d bytes, or not whole, or not ending with the next pass: %q", name, len(msg), msg)
		}
	}
	for name, ran := range map[string]bool{"a delete of this pass": true, "a delete of another writer": false} {
		note := legacyStepErrNote(context.Background(), own, ran, &legacyNewcomer{outside: 99999})
		msg := "Keycloak is ready; the lsn-operator client works" + withNote(note)
		t.Logf("%s: %d of %d bytes, margin %d", name, len(msg), maxConditionMessage, maxConditionMessage-len(msg))
		if !strings.HasSuffix(note, newcomerTail) || len(msg) > maxConditionMessage-128 || capCondition(msg) != msg {
			t.Errorf("%s: %d bytes, or not whole, or not ending with the tail: %q", name, len(msg), msg)
		}
	}
}
