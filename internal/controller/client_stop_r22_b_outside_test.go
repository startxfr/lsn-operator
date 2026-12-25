/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on d11615fd (zz_revb22_outside_test.go), unchanged but this line.

// Reviewer B (RBAC and failure modes) of the gate on d11615fd: deleted when lsn-operator held roles outside the list. Fake data only.

import (
	"context"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// H4 ii, ran = deleted: outside a move, the check of D3 finds a tagged lsn-operator that also holds a role of master-realm (outside the
// list that the operator takes over); the step deletes it and counts that role. The pass says both that it ran and the count.
// Expected: PASS on d11615fd (kills the mutant whose deleted is false on the branch with roles outside the list).
func TestRevB22AStepWithARoleOutsideTheListSaysItRan(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired) // an admin is about to go again: the check runs
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	old := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.fake.AddClientRoles(ctx, keycloak.MasterRealm, user, keycloak.MasterRealmClient, "view-users"); err != nil {
		t.Fatal(err)
	}
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	if why != "" || !gone || !strings.Contains(note, "1 of its roles were not taken over") {
		t.Fatalf("setup: why %q, lsn-operator deleted %v, note %q", why, gone, note)
	}
	if !strings.Contains(note, stepRanNote("lsn-operator-dev")) {
		t.Errorf("the step deleted lsn-operator (with a role outside the list), and the pass never says that it ran: %q", note)
	}
}
