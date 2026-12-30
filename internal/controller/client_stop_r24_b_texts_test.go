/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 7fb78708 (zz_revb24_texts_test.go); the foreign note is the one of
// the target of each case since lsn-main's verdict on 8b26bd37 (foreignLegacyNote(mark, t)).

// Reviewer B of the gate on 7fb78708, Q5: the bounds of the new texts, and the reach of the negative spec. Fake data only.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// Q5: the Warning IdentityEndpointChanged at every realm length that the API takes (1 to 255, the pattern of spec.identity.realm) and
// a platform of 1, 63 or 253 bytes fits the 1024 bytes of a note whole. Expected: PASS.
func TestRevB24TheEndpointChangedWarningAtEveryLength(t *testing.T) {
	longest := 0
	for _, p := range []int{1, 63, 253} {
		for l := 1; l <= 255; l++ {
			full := fmt.Sprintf(endpointChangedWarning, strings.Repeat("r", l), strings.Repeat("p", p))
			longest = max(longest, len(full))
			if capNote(full) != full {
				t.Fatalf("realm %d, platform %d: %d bytes, cut by capNote", l, p, len(full))
			}
		}
	}
	t.Logf("longest EndpointChanged Warning %d bytes of %d", longest, eventNoteMax)
}

// revb24Managed is a managed target of a platform of the longest name, in a namespace of the longest name.
func revb24Managed() (*lasuitev1alpha1.SuitePlatform, bootstrapTarget) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("p", 253), UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: strings.Repeat("n", 63)}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	return sp, managedTarget(sp, kc)
}

// Q5 (B-F6): in every pass of a move that keeps a mark of another Keycloak (the step does not run: found and ran stay false), the
// foreign note comes whole in the message of IdentityReady: an external Keycloak at a URL of 2048 bytes, and a managed one of the
// longest names. Expected: PASS (the margins are logged).
func TestRevB24TheForeignNoteOfEveryMovePassUnderTheCap(t *testing.T) {
	const mark = "url:https://old.example.org"
	url := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	ext := externalTarget(keycloak.Config{URL: url}, strings.Repeat("s", 253))
	sp, mgd := revb24Managed()
	for _, tc := range []struct {
		name   string
		t      bootstrapTarget
		prefix string
	}{
		{"external", ext, "external Keycloak " + url + ": the lsn-operator client works"},
		{"managed", mgd, "Keycloak " + identity.KeycloakName(sp.Name) + " is ready; the lsn-operator client works"},
	} {
		for _, gone := range []bool{false, true} {
			for _, isLegacy := range []bool{false, true} {
				legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
				if !isLegacy {
					legacy.ClientID = strings.Repeat("x", 300)
				}
				note := joinNotes(foreignLegacyNote(mark, tc.t), "the admin of the Secret "+strings.Repeat("g", 253)+" is refused by Keycloak: fix or delete it")
				note = moveNotes(tc.t, legacy, note, moveFacts{keptForeign: true, gone: gone, isLegacy: isLegacy})
				msg := capCondition(tc.prefix + withNote(note))
				i := strings.Index(msg, foreignLegacyNote(mark, tc.t))
				t.Logf("%s gone %v legacy %v: foreign note ends at %d of %d", tc.name, gone, isLegacy, i+len(foreignLegacyNote(mark, tc.t)), maxConditionMessage)
				if i < 0 {
					t.Errorf("%s gone %v legacy %v: the foreign note is cut", tc.name, gone, isLegacy)
				}
			}
		}
	}
}

// Q5: the reason of a refused client with a mark of another Keycloak, at the longest names: the order to delete the Secret and give an
// admin comes with its gate (legacyClauseOf: "give no admin while another platform may log in ...") whole, under the cap of a condition.
// Expected: PASS.
func TestRevB24TheForeignClauseOfARefusedClientUnderTheCap(t *testing.T) {
	sp, mgd := revb24Managed()
	creds := markedCreds("url:https://old.example.org")
	creds.Namespace, creds.Name = sp.Spec.Namespace, identity.OperatorClientSecretName(sp.Name)
	own := keycloak.ClientCredentials{ClientID: strings.Repeat("o", 300)}
	clause := legacyClauseOf(mgd, creds, false)
	named := legacyClauseOf(mgd, creds, true)
	refused := "the admin of the Secret " + capText(mgd.givenSecret) + " is refused by Keycloak; the admin of the Secret " +
		capText(mgd.adminSecret) + " is refused by Keycloak: " + mgd.hint()
	second := capCondition(refusedClientOrder(sp, mgd, creds, own) + refused)
	first := capCondition("the client " + capText(own.ClientID) + " is refused as gone or disabled, or half made: read identity.md, " +
		"A new bootstrap, before you give an admin" + named + "; " + refused)
	t.Logf("second refused pass %d bytes, first %d bytes (cap %d)", len(second), len(first), maxConditionMessage)
	if !strings.Contains(second, clause) || !strings.Contains(first, named) {
		t.Errorf("the gate of a refused client is cut: second %v, first %v", strings.Contains(second, clause), strings.Contains(first, named))
	}
}

// Q5: the condition IdentityLeftovers and the kept-elsewhere text at their bounds (999 Suites of the longest names, 32 entries of each
// kind, the most dropped entries): no cap applies there, and the API takes 32768 bytes. Expected: PASS (measured).
func TestRevB24TheLeftoversTextsAtTheirBounds(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	for i := range 32 {
		reason := residualRecordMismatch
		if i%2 == 1 {
			reason = residualEndpointChanged
		}
		sp.Status.IdentityResiduals = append(sp.Status.IdentityResiduals, lasuitev1alpha1.IdentityResidual{Realm: fmt.Sprint(i), Reason: reason})
	}
	msg := identityLeftoversText(t, sp)
	s := &lasuitev1alpha1.Suite{}
	kept := make([]string, 0, 64)
	for i := range 64 {
		kept = append(kept, fmt.Sprintf("%02d", i)+strings.Repeat("c", 253)+" in realm "+strings.Repeat("r", 255))
	}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients " + cappedNames(kept) + " are kept: the Secrets that the " +
			"Suite gives use them; they are revoked when the Suite is deleted"}}
	keptElsewhere(s, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("p", 253)}})
	t.Logf("IdentityLeftovers %d bytes; ClientsKept elsewhere %d bytes", len(msg), len(s.Status.Conditions[0].Message))
	if len(msg) > 32768 || len(s.Status.Conditions[0].Message) > 32768 {
		t.Error("over the 32768 bytes of a condition message")
	}
}

// Q1/Q5 (the mark goes only through step c): the note of a move that keeps a mark of another Keycloak tells a person "once you remove
// that mark", the hand removal that the guide no longer gives (the annotate command is gone; step c drops the mark, under step d).
// On a Keycloak that the operator runs it then describes the check of D3 with none of the gate of d. Expected: FAIL on 7fb78708.
func TestRevB24NoNoteSendsAPersonToRemoveTheMarkByHand(t *testing.T) {
	_, mgd := revb24Managed()
	for name, n := range map[string]string{
		"external": keptForeignNote(testTarget(), false),
		"managed":  keptForeignNote(mgd, false),
	} {
		if strings.Contains(n, "remove that mark") || strings.Contains(n, "remove the mark") {
			t.Errorf("keptForeignNote (%s) sends a person to remove the mark: %q", name, n)
		}
	}
}

// Q1/Q5 (reach of the negative spec): the API documentation of status.identityResiduals (kubectl explain, docs/reference/api.md, the
// CRD) still tells the cluster admin to revoke by hand the clients of every entry, those of a record of another Keycloak included,
// and to "check before acting" on EndpointChanged. Expected: FAIL on 7fb78708 (outside the delta, inside the decision).
func TestRevB24TheAPIDocOfTheResidualsGivesNoStepOnAnotherKeycloak(t *testing.T) {
	for _, p := range []string{
		filepath.Join("..", "..", "api", "v1alpha1", "suiteplatform_types.go"),
		filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suiteplatforms.yaml"),
		filepath.Join("..", "..", "docs", "reference", "api.md"),
	} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(strings.NewReplacer("//", " ", "<br />", " ").Replace(string(raw))), " ")
		// Adapted (N3 of round 4 of decision I): the doc now opens on what Suites left, deleted ones and live ones.
		i := strings.Index(text, "IdentityResiduals is what Suites left in the Keycloak of this platform")
		if i < 0 {
			t.Fatalf("%s: no doc of identityResiduals", p)
		}
		doc := text[i:min(len(text), i+900)]
		if strings.Contains(doc, "named another Keycloak") && strings.Contains(doc, "revokes those clients by hand") ||
			strings.Contains(doc, "check before acting") {
			t.Errorf("%s: %.700q", p, doc)
		}
	}
}

// Q5 (reach of the negative spec, measured): the banned phrases of TestNoTextTellsAPersonToActOnAFormerKeycloak, and the order phrases
// that this commit removed from the code, over the code texts that that spec does not run: no hit is expected but the two above.
// Expected: FAIL on 7fb78708 only for keptForeignNote ("remove that mark").
func TestRevB24TheBannedPhrasesOverTheTextsThatTheNegativeSpecMisses(t *testing.T) {
	banned := []string{"under the guard", "at the address that your records give for it", "clean the former one up", "delete it there",
		"test key", "the former one of a copy", "Delete its database", "delete them, or keep them offline",
		"regenerate the secrets of the other confidential clients", "the other first steps of **A copy**",
		// removed from the code by 7fb78708
		"clean that up by hand", "clean that one up", "remove the clients of this Suite", "at the address of your records",
		"shown not to reach", "not to share its database", "to revoke by hand", "check before acting", "remove that mark",
		"remove the annotation", "delete its database"}
	_, mgd := revb24Managed()
	creds := markedCreds("url:https://old.example.org")
	own := markedCreds(mgd.marker)
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	texts := map[string]string{
		"keptForeignNote external":         keptForeignNote(testTarget(), false),
		"keptForeignNote managed":          keptForeignNote(mgd, false),
		"keptForeignNote gone":             keptForeignNote(mgd, true),
		"goneLegacyNote":                   goneLegacyNote(legacy),
		"otherLegacyNote":                  otherLegacyNote,
		"otherLegacyNoteFor managed":       otherLegacyNoteFor(mgd),
		"d3RanNote":                        d3RanNote,
		"sharedLegacyNote":                 sharedLegacyNote,
		"stepRanNote":                      stepRanNote("lsn-operator-dev"),
		"legacyClauseOf managed foreign":   legacyClauseOf(mgd, creds, true),
		"legacyClauseOf managed own":       legacyClauseOf(mgd, own, true),
		"legacyClauseOf external own":      legacyClauseOf(testTarget(), markedCreds(testTarget().marker), true),
		"refusedClientOrder managed":       refusedClientOrder(sp, mgd, creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}),
		"refusedClientOrder external":      refusedClientOrder(sp, testTarget(), creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}),
		"hint managed":                     mgd.hint(),
		"hint external":                    testTarget().hint(),
		"legacyRefusedWhy invalid_request": legacyRefusedWhy(legacy, loginCodeWhy(legacy.ClientID, "invalid_request")),
	}
	for _, f := range []string{"onboarding.md", "upgrading.md"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", f))
		if err != nil {
			t.Fatal(err)
		}
		texts[f] = string(raw)
	}
	for name, text := range texts {
		folded := strings.Join(strings.Fields(text), " ")
		for _, b := range banned {
			if strings.HasSuffix(name, ".md") && b == "under the guard" {
				continue // upgrading.md: the guard of the egress checks, another subject
			}
			if strings.Contains(folded, b) {
				t.Errorf("%s holds %q", name, b)
			}
		}
	}
}
