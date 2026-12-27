/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on d11615fd (zz_reva22_copy_test.go), unchanged but this line.

// Reviewer A of lsn-security's gate on d11615fd: the code behind TestRevA22TheStepOnAManagedCopyComesBeforeAnyAdminThere. This spec
// PASSES on d11615fd: it shows the mechanism, which the texts attribute to the delete of the Secret only. Fake data only.

import (
	"context"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevA22TheFirstBootstrapOnAManagedCopyRunsTheStepWithNoSecretDelete: a platform switches to a Keycloak that the operator runs,
// whose database is a copy of another Keycloak. Its Secret comes from the former Keycloak (bootstrapped there, its initial admin
// retired there, no mark) and is never deleted. The copy carries the tagged lsn-operator of the former server with the roles of a realm
// of another platform there. The initial admin of the new Keycloak does not log in to the copied master realm, so the operator asks for
// a given admin (its hint names A new bootstrap, and no copy). Once a person gives one, the same pass bootstraps, and the check of D3
// copies the roles of the other platform's realm to lsn-operator-dev and deletes lsn-operator: no delete of the Secret was needed.
// Adapted (W, M3 of lsn-main's verdict on 6270e979): the bootstrap puts a new secret in the Secret, so "never deleted" is read from a
// label set before the passes (a Secret made again would not have it), and the secret is new.
func TestRevA22TheFirstBootstrapOnAManagedCopyRunsTheStepWithNoSecretDelete(t *testing.T) {
	d := newD3(t)
	d.initial, d.plain = true, true // the initial admin of the new Keycloak is refused (a wrong password in the copied master)
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", "")
	s := mustCreds(t, d)
	s.Annotations[annotationBootstrapped] = "kc-former-uid"
	s.Annotations[annotationAdminRetired] = "kc-former-uid"
	if s.Labels == nil {
		s.Labels = map[string]string{}
	}
	s.Labels["fake-never-deleted"] = "true"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-platform-realm")

	why, _ := d.pass()
	if why == "" || !strings.Contains(why, "A new bootstrap") {
		t.Fatalf("setup: no request for a given admin: %q", why)
	}
	if strings.Contains(why, "copy") {
		t.Logf("the hint names a copy: %q", why)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatal("setup: lsn-operator went before any admin worked")
	}

	d.give()
	why, note := d.pass()
	if why != "" {
		t.Fatalf("no bootstrap with the given admin: %q %q", why, note)
	}
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	kept := mustCreds(t, d).Labels["fake-never-deleted"] == "true" && string(mustCreds(t, d).Data[keyClientSecret]) != "fake-own"
	if !gone || !took || !kept {
		t.Errorf("the first bootstrap on the managed copy: lsn-operator gone %v, the other platform's realm roles taken %v, the Secret "+
			"never deleted %v; note %q", gone, took, kept, note)
	}
	t.Logf("note of the pass: %q", note)
}
