/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Specs of lsn-main's verdict on 2cf66ab0 + 35f05141 (S1, S6, S7, S9). Fake data only (example.org, fake-* names).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// tag44SuitePrefix is the prefix that a Suite puts before the reason of its platform at the longest platform name ("SuitePlatform
// <name> is degraded: " and what the platform condition adds), as lsn-main measured it in its verdict on 2cf66ab0 + 35f05141.
const tag44SuitePrefix = 298

// tag44Safety are the safety clauses that must survive the cut of the copy of a reason in a Suite (lsn-main's S1 ruling on
// 2cf66ab0 + 35f05141): the gate whole, every doubt of a revocation that stops, every "never in --from-literal", the rule on the
// copy of a secret, and the stop for a platform of the same name. Each is matched case folded; its end is what is measured.
var tag44Safety = map[string]*regexp.Regexp{
	"the gate": regexp.MustCompile(`on a keycloak that the operator runs, while another platform may log in with a tagged ` +
		`lsn-operator here, or you cannot tell: .*?step d\); otherwise, after the strip of step d, `),
	"the doubt of a revocation": regexp.MustCompile(`if it may be a revocation, or you cannot tell, keep it [^;]*?tell the owner ` +
		`and stop there`),
	"never in --from-literal":     regexp.MustCompile(`never in --from-literal`),
	"the copy of a secret":        regexp.MustCompile(`never copy a secret between keycloak and the secret, in either direction`),
	"a platform of the same name": regexp.MustCompile(`stop, and tell the owners of both`),
}

// tag44Longest are the reasons at the longest names (a platform of 253 bytes, a namespace of 63), on a Keycloak that the operator
// runs and on an external one, in each mark state.
func tag44Longest(t *testing.T) map[string]string {
	t.Helper()
	ns := strings.Repeat("n", 63)
	out := map[string]string{}
	for _, external := range []string{"", "fake-admin-ref"} {
		for _, mark := range []string{"", "this", "url:https://old.example.org"} {
			at := " (external " + external + ", mark " + mark + ")"
			out["unauthorized_client"+at] = revb25UnauthorizedWhy(t, dnsName253(), ns, external, mark)
			out["the first refused pass"+at] = revb26Pass(t, dnsName253(), ns, external, mark,
				revb26Login(http.StatusUnauthorized, "invalid_client"), false, true)
			out["the second refused pass"+at] = revb26Pass(t, dnsName253(), ns, external, mark,
				revb26Login(http.StatusUnauthorized, "invalid_client"), true, true)
			out["invalid_request"+at] = revb26Pass(t, dnsName253(), ns, external, mark,
				revb26Login(http.StatusUnauthorized, "invalid_request"), false, true)
			out["a bearer-only client that kept its secret"+at] = revb26Pass(t, dnsName253(), ns, external, mark,
				revb26Login(http.StatusBadRequest, "invalid_client"), false, true)
		}
	}
	return out
}

// TestTheSafetyClausesSurviveTheCopyInASuite (S1 of lsn-main's verdict on 2cf66ab0 + 35f05141, and its ruling (b)): in the copy of a
// reason in a Suite (the prefix included), at the longest names, every safety clause ends at least tag30Margin bytes before the cap;
// only informational tails may fall past it. The reason itself, in the condition of the platform, stays whole.
func TestTheSafetyClausesSurviveTheCopyInASuite(t *testing.T) {
	limit := maxConditionMessage - tag30Margin
	found := map[string]int{}
	for name, why := range tag44Longest(t) {
		if capCondition(why) != why {
			t.Errorf("%s: the condition of the platform is cut: %d bytes", name, len(why))
		}
		low := strings.ToLower(why)
		for clause, re := range tag44Safety {
			for _, m := range re.FindAllStringIndex(low, -1) {
				found[clause]++
				if end := tag44SuitePrefix + m[1]; end > limit {
					t.Errorf("%s: %s ends at %d in the copy of a Suite, past %d", name, clause, end, limit)
				}
			}
		}
	}
	for clause := range tag44Safety {
		if found[clause] == 0 {
			t.Errorf("setup: %s is in none of the reasons", clause)
		}
	}
	t.Logf("safety clauses measured: %v", found)
}

// TestKeycloakRefusalIsATable (S9 of lsn-main's verdict on 2cf66ab0 + 35f05141): the refusal in Keycloak's own words, row by row.
func TestKeycloakRefusalIsATable(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"a 401 invalid_request":           {revb26Login(http.StatusUnauthorized, "invalid_request"), true},
		"a 400 invalid_client":            {revb26Login(http.StatusBadRequest, "invalid_client"), true},
		"a 400 invalid_request":           {revb26Login(http.StatusBadRequest, "invalid_request"), true},
		"a 401 access_denied":             {revb26Login(http.StatusUnauthorized, "access_denied"), false},
		"a 401 invalid_grant":             {revb26Login(http.StatusUnauthorized, "invalid_grant"), false},
		"a 400 unsupported_grant_type":    {revb26Login(http.StatusBadRequest, "unsupported_grant_type"), false},
		"a 401 temporarily_unavailable":   {revb26Login(http.StatusUnauthorized, "temporarily_unavailable"), false},
		"a 401 server_error":              {revb26Login(http.StatusUnauthorized, "server_error"), false},
		"a 401 with no code":              {revb26Login(http.StatusUnauthorized, ""), false},
		"a 502 invalid_request":           {revb26Login(http.StatusBadGateway, "invalid_request"), false},
		"a 503 server_error":              {revb26Login(http.StatusServiceUnavailable, "server_error"), false},
		"no answer":                       {keycloak.TransportError("log in", context.DeadlineExceeded), false},
		"an error that is not Keycloak's": {errors.New("fake: not a Keycloak error"), false},
		"a 401 of the Admin API":          {&keycloak.Error{Op: "get realm", Status: http.StatusUnauthorized, LoginError: "invalid_request"}, false},
	} {
		if got := keycloakRefusal(c.err); got != c.want {
			t.Errorf("%s: keycloakRefusal = %v, want %v", name, got, c.want)
		}
	}
}

// TestNoAskFollowsTellTheOwnerInTheSameBranch (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141): in every text of every state of the
// matrix, on both kinds of Keycloak and in each mark state, a "tell the owner" (or "tell its owner") clause, singular, ends its branch: no ask
// comes after it before the next branch ("stop there; if not:", "; otherwise", "; if not", or the end of the sentence).
func TestNoAskFollowsTellTheOwnerInTheSameBranch(t *testing.T) {
	// The singular clause of a doubt ("tell the owner", "tell its owner"); "tell the owners" ends the clauses of shared clients and of a
	// platform of the same name, whose next item may be another sentence of the reason.
	tell := regexp.MustCompile(`tell (the|its) owner\b`)
	branch := regexp.MustCompile(`stop there; if not: |; otherwise|; if not|otherwise, |\. `)
	checked := 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				why, note, more := tag30PassAll(t, external, mark, st)
				for _, text := range append([]string{why, note}, more...) {
					low := strings.ToLower(strings.Join(strings.Fields(text), " "))
					for _, m := range tell.FindAllStringIndex(low, -1) {
						checked++
						rest := low[m[1]:]
						if b := branch.FindStringIndex(rest); b != nil {
							rest = rest[:b[0]]
						}
						for _, ask := range tag30Asks {
							if strings.Contains(rest, ask) {
								t.Errorf("%s, external %v, mark %q: %q comes after a tell-the-owner clause in the same branch: %q",
									name, external, mark, ask, text)
							}
						}
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Error("setup: no tell-the-owner clause in the matrix")
	}
}

// TestTheGuideSaysTheDoubtOfAnUnusedGivenSecret (S7 of lsn-main's verdict on 2cf66ab0 + 35f05141): both places of identity.md that
// say what the note of an unused given Secret asks give the doubt of step d, as the note does.
func TestTheGuideSaysTheDoubtOfAnUnusedGivenSecret(t *testing.T) {
	const doubt = "on a Keycloak that the operator runs, while another platform may log in with a tagged `lsn-operator` there, or you " +
		"cannot tell, it says to delete it now (step d of **The step of `v0.5` on a former Keycloak**), and else asks you to check " +
		"that client by hand first."
	text := tag23Doc(t)
	if n := strings.Count(text, doubt); n != 2 {
		t.Errorf("the doubt of an unused given Secret is in identity.md %d times, want 2 (the check, A new bootstrap)", n)
	}
	for _, old := range []string{"gone; otherwise it asks you to check that client by hand first.",
		"gone, and otherwise asks you to check that client by hand first."} {
		if strings.Contains(text, old) {
			t.Errorf("identity.md still says it with no doubt of step d: %q", old)
		}
	}
}

// tag44Texts is the digest of every text of the operator in every state of the matrix (tag30States), on a Keycloak that the operator
// runs and on an external one, in each mark state: the why, the note, IdentityReady as written and each event, blanks folded, keyed by
// "state|kind|mark|text". The texts are the rendered ones, the identity constants folded in.
func tag44Texts(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, external := range []bool{false, true} {
		kind := "managed"
		if external {
			kind = "external"
		}
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				why, note, more := tag30PassAll(t, external, mark, st)
				// IdentityReady as the reconciler writes it (finishKeycloak, reconcileExternalKeycloak), not the message that
				// tag30PassAll builds (point 1 of addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141); then the events.
				texts := map[string]string{"why": why, "note": note, "IdentityReady": revc29Reconcile(t, external, mark, st)}
				for i, m := range more[1:] {
					texts[fmt.Sprintf("event %d", i)] = m
				}
				for what, text := range texts {
					if text == "" {
						continue
					}
					sum := sha256.Sum256([]byte(strings.Join(strings.Fields(text), " ")))
					out[name+"|"+kind+"|"+mark+"|"+what] = hex.EncodeToString(sum[:])
				}
			}
		}
	}
	return out
}

// TestEveryOperatorTextOfTheMatrixIsWhole (S9 of lsn-main's verdict on 2cf66ab0 + 35f05141): every text of the operator in every
// state of the matrix, by its digest. A change of any of them needs a person to read that text whole again, then to write its new
// digest in tag44TextDigests (client_stop_tag44_texts_test.go); the gate-before-ask check of the matrix stays for the meaning.
func TestEveryOperatorTextOfTheMatrixIsWhole(t *testing.T) {
	got := tag44Texts(t)
	for key, sum := range got {
		want, ok := tag44TextDigests[key]
		switch {
		case !ok:
			t.Errorf("a new text, not in tag44TextDigests (read it, then add it): %q: %q", key, sum)
		case want != sum:
			t.Errorf("the text %q changed (digest %s): read it whole, then update its digest", key, sum)
		}
	}
	for key := range tag44TextDigests {
		if _, ok := got[key]; !ok {
			t.Errorf("the text %q is gone (update tag44TextDigests)", key)
		}
	}
}
