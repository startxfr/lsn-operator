/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 7fb78708 (zz_revc24_doc_test.go), with the anchor of the realms of this
// platform in TestRevC24TheRotationOfASuiteClientSparesTheTeamsSecret adapted.

// Reviewer C (secrets, manual commands, test strength) of lsn-security's gate on 7fb78708: the manual commands of the simplified
// section. Each spec reads identity.md only; the expected result is in its comment.

import (
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/release"
)

// TestRevC24TheRotationOfASuiteClientSparesTheTeamsSecret (Q4): the rotation offered "in the realms of this platform" says, for each
// client of a Suite, "Regenerate its secret in Keycloak, then delete `<suite>-<app>-oidc`". For Grist the team writes its own Secret
// under that very name (connectionOnly reads infra.SecretName(suite, grist, oidc)), and a client that the team reuses is revoked once
// its Secret "holds another secret" (Revocation, kept clients): a Regenerate there breaks the team's app and makes the operator revoke
// the client. The bullet gives no read of the controller of the Secret (as step 2 and 4 of Cleaning up by hand do), no exception for
// a kept client, no `KUBERC=off command` form with a dry run, and does not name `<suite>-messages-identity-sync`, the Secret of
// `serviceaccount-messages`. Expected: FAIL on 7fb78708 (SHOULD).
func TestRevC24TheRotationOfASuiteClientSparesTheTeamsSecret(t *testing.T) {
	if got := infra.SecretName("fake", release.AppGrist, "oidc"); got != "fake-grist-oidc" {
		t.Fatalf("control: the Grist Secret of a team is %q", got)
	}
	bullet := between(t, tag23Doc(t), "- in the realms that the records of this platform's Suites name", "- for every other admin, client or realm")
	t.Logf("bullet: %q", bullet)
	checks := map[string]bool{
		"the controller of the Secret is read before its delete": strings.Contains(bullet, "controller"),
		"a client that the team reuses (kept) is left to the team": strings.Contains(bullet, "reuse") ||
			strings.Contains(bullet, "kept"),
		"the delete has its KUBERC=off command form and a dry run": strings.Contains(bullet, "KUBERC=off command kubectl") &&
			strings.Contains(bullet, "--dry-run=server"),
		"the Secret of serviceaccount-messages is named": strings.Contains(bullet, "identity-sync"),
	}
	for what, ok := range checks {
		if !ok {
			t.Errorf("the rotation of the clients of a Suite: %s: no", what)
		}
	}
}

// TestRevC24TheEventIsReadInItsOwnNamespace (manual command): the doc says the event is in the namespace default, and reads it with
// -A, which also lists events of that reason that anyone who may create events in a namespace of a team wrote, with any text.
// Expected: FAIL on 7fb78708 (NIT).
func TestRevC24TheEventIsReadInItsOwnNamespace(t *testing.T) {
	text := tag23Doc(t)
	if !strings.Contains(text, "so the event is in the namespace `default`") {
		t.Fatal("control: no namespace default")
	}
	if strings.Contains(text, "kubectl get events -A --field-selector reason=LegacyClientStepRan") {
		t.Error("the event of the step is read in every namespace (-A), not in default with involvedObject.kind=SuitePlatform")
	}
}

// TestRevC24StepCSaysHowToReadTheClientID (manual command): step c says "Never delete it while it names `lsn-operator`" with no
// pointer to the safe read of the client id (jsonpath of .data.clientId, KUBERC=off command), which the switch paragraph gives; a
// person who reads the Secret another way (-o yaml) prints its clientSecret. Expected: FAIL on 7fb78708 (NIT).
func TestRevC24StepCSaysHowToReadTheClientID(t *testing.T) {
	c := between(t, tag23Doc(t), "- **c.** Give `lsn-operator-<platform>` a new secret", "- **e.**")
	if !strings.Contains(c, "client id") && !strings.Contains(c, "clientId") {
		t.Errorf("step c bans the delete while the Secret names lsn-operator, and gives no read of its client id: %q", c)
	}
}
