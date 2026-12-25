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

func TestR19CTheSameKeycloakTestRulesOutACopy(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "A marker names a URL or a resource, not the data behind it, so first tell which case it is,")
	j := strings.Index(text, "- **The same Keycloak**")
	if i < 0 || j < i {
		t.Fatal("no tell-apart text")
	}
	tell := text[i:j]
	if !strings.Contains(tell, "The same keys prove nothing, since a copy carries them") { // the test of 5f2f8020 and after
		t.Fatalf("the tell-apart text changed: %q", tell)
	}
	copyWords := []string{"copy", "export", "import", "restored", "backup", "still answers"}
	for _, w := range copyWords {
		if strings.Contains(tell, w) {
			return
		}
	}
	t.Errorf("the tell-apart text takes the same realm id (or the same users, or the same database) for the same Keycloak, with no "+
		"word on a copy of the former one that still runs (an export imported on the new one, a database restored under a new "+
		"Keycloak): %q", tell)
}
