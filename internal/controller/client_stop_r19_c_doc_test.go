/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R11 on 6d5953e3 (revc_tag19_doc_test.go), renamed and adapted where said.

// Reviewer C of the gate on 6d5953e3 (scratch spec, not for the commit): what the tell-apart test of "The step of v0.5 on a former
// Keycloak" proves. The realm id, the users and the database are data: a copy of the former Keycloak (a realm export imported on the
// new one, or its database restored from a backup under a new Keycloak) carries the same realm ids and users, while the former one
// keeps running. Read as "the same Keycloak", it keeps lsn-operator-<platform> (and lsn-operator, deleted only on the new one) on a
// live Keycloak that nothing watches.

import (
	"strings"
	"testing"
)

// Adapted (lsn-main's verdict on 3fbec79a, MUST 11): the check passed on any word such as "copy" or "export" in the text, and so could
// not catch a key test that overrides the records of a copy. It now pins each sentence that keeps the records over the keys.
func TestR19CTheSameKeycloakTestRulesOutACopy(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "A marker names a URL or a resource, not the data behind it, so first tell which case it is,")
	j := strings.Index(text, "- **The same Keycloak**")
	k := strings.Index(text, "The clean-up of another Keycloak applies with no mark too")
	if i < 0 || j < i || k < j {
		t.Fatal("no tell-apart text")
	}
	tell, branches := text[i:j], text[j:k]
	// Anchor adapted: "no database restored on another server or replicated there, then cut off" (NIT R3 of lsn-main's verdict on
	// d11615fd).
	for _, want := range []string{
		"The new `kid` there shows that the former URL reaches the new Keycloak now, not that the former server is gone.",
		"It is the same Keycloak only when your records show no copy (no export and import, no database restored " +
			"on another server or replicated there, then cut off) and no former host name or proxy moved to the new " +
			"server.",
		"Otherwise it is a copy, whatever the keys show: the former server, if it runs or its database or disks are kept, is at " +
			"the address that your records give for it.",
	} {
		if !strings.Contains(tell, want) {
			t.Errorf("no %q in the tell-apart text", want)
		}
	}
	for _, want := range []string{
		"- **The same Keycloak** (the new key shows on the former URL, and your records show no copy and no former host name or " +
			"proxy moved to the new server:",
		"- **A copy** (your records show a copy, or you cannot rule one out:",
	} {
		if !strings.Contains(branches, want) {
			t.Errorf("no %q in the branches", want)
		}
	}
	if strings.Contains(text, "the new `kid` there shows the same Keycloak") {
		t.Error("the key test alone still says the same Keycloak")
	}
}
