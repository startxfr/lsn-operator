/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 85ea908a (zz_reva23_doc2_test.go): its one spec that survives the user's decision of 2026-12-26,
// with its anchor adapted. The other doc specs of zz_reva23_doc_test.go and zz_reva23_doc2_test.go pin the removed procedure.

import (
	"strings"
	"testing"
)

// TestRevA23CleaningUpARealmOfAnotherKeycloakKeepsTheLiveSecrets (S5's new pointer, (d)): Cleaning up by hand now takes a realm of
// another Keycloak, `EndpointChanged` included, which "names a realm that a live Suite still uses on the Keycloak of the new URL". Its
// list and steps also delete "in the namespace, the Secrets <suite>-<client>-oidc": for EndpointChanged those are the live Secrets of
// the Suite on the new Keycloak. Step 1 stops on them ("an app names one of the Secrets above"), a stop that holds the clean-up of the
// former realm for ever and that a person learns to skip; past it, step 4 deletes the live Secrets (the apps fail until the operator
// writes them again). The new sentence says nothing of which part applies.
func TestRevA23CleaningUpARealmOfAnotherKeycloakKeepsTheLiveSecrets(t *testing.T) {
	text := docText(t)
	// Anchor adapted: "A realm recorded for another Keycloak" (the user's decision of 2026-12-26).
	s := between(t, text, "A realm recorded for another Keycloak (`RecordMismatch`, `EndpointChanged`)", "- the realm that the operator made:")
	if !strings.Contains(s, "Secret") {
		t.Errorf("a realm of another Keycloak is cleaned up with the Secrets of the namespace, which serve the new Keycloak: %q", s)
	}
}
