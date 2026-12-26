/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 447957c4 (zz_revc27b_test.go), as given unless said below.

// Reviewer C of lsn-security's gate on 8b26bd37 (Q3): measures of the effect matrix of the commit. Fake data only.

import (
	"net/http"
	"strings"
	"testing"
)

// TestRevC27TheMatrixCountsTheGateItselfAsAnAsk (Q3, a measure): on a Keycloak that the operator runs, the gate says "do not delete
// the Secret lasuite-dev/dev-keycloak-operator-client", which holds the ask "delete the secret lasuite-dev/..." of tag30Asks. The
// matrix counts that as the first ask of the text, so a text whose only ask is the gate counts as "asked" and passes; the same text
// with its gate dropped holds no ask, and passes too. Here, for each managed cell, the asks are read with every gate cut out: the
// cells whose only ask is the gate are logged. It fails if there is none (the measure no longer holds).
func TestRevC27TheMatrixCountsTheGateItselfAsAnAsk(t *testing.T) {
	gateOnly, outside := 0, 0
	for _, mark := range []string{"", "foreign", "own"} {
		for name, st := range tag30States {
			why, note := tag30Pass(t, false, mark, st)
			for kind, text := range map[string]string{"why": why, "note": note} {
				low := strings.ToLower(strings.Join(strings.Fields(text), " "))
				for _, keep := range []string{"keep the mark, ", ""} {
					low = strings.ReplaceAll(low, strings.ToLower(stepDGate(bootstrapTarget{givenSecret: "x"}, markedCreds(
						map[bool]string{true: "m", false: ""}[keep != ""]), "lasuite-dev/dev-keycloak-operator-client")), "")
				}
				whole, cut := false, false
				for _, ask := range tag30Asks {
					whole = whole || strings.Contains(strings.ToLower(strings.Join(strings.Fields(text), " ")), ask)
					cut = cut || strings.Contains(low, ask)
				}
				switch {
				case whole && !cut:
					gateOnly++
					t.Logf("mark %q, %s, %s: its only ask is the gate", mark, name, kind)
				case cut:
					outside++
				}
			}
		}
	}
	t.Logf("managed texts with an ask outside the gate: %d; with the gate as their only ask: %d", outside, gateOnly)
	if gateOnly == 0 {
		t.Errorf("no managed text has the gate as its only ask: the measure no longer holds")
	}
}

// TestRevC27TheFirstRefusedPassAtTheLongestNamesWithAForeignMark (Q2, Q3, a measure): the first refused pass, every admin refused, at
// the longest names (platform 253 bytes, namespace 63) with a foreign mark: two gates, the clause of the foreign mark that names the
// Secret, the two refused Secrets and the hint. TestTheLongestFirstRefusedPassFitsTheCap measures it with the mark of this target
// only, and TestTheGateAtTheLongestNamesWithAForeignMark reads unauthorized_client and the second refused pass. It logs the length as
// setIdentity writes it, and fails if the cap cuts it.
func TestRevC27TheFirstRefusedPassAtTheLongestNamesWithAForeignMark(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	why := revb26Pass(t, name, ns, "", "url:https://old.example.org/"+strings.Repeat("p", 200),
		revb26Login(http.StatusUnauthorized, "invalid_client"), false, true)
	t.Logf("the first refused pass, longest names, a foreign mark: %d of %d bytes", len(why), maxConditionMessage)
	if strings.HasSuffix(why, "…") || !strings.HasSuffix(why, "ADR-0025)") || strings.Count(why, "keep the mark, do not delete the Secret") != 2 {
		t.Errorf("the first refused pass at the longest names: %q", why[max(0, len(why)-300):])
	}
}
