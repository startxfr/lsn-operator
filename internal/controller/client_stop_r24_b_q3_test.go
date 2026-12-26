/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 7fb78708 (zz_revb24_q3_test.go), with the anchor of step d in TestRevB24TheGateOfD3NamesTheInitialAdmin adapted.

// Reviewer B of the gate on 7fb78708, Q3: with no mark, on a Keycloak that the operator runs, the check of D3 runs with the initial
// admin, with no admin given by a person. Fake data only.

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// Q3 (code): a managed Keycloak whose data holds a tagged lsn-operator with the roles of acme-realm and of other-realm (a realm of
// another platform: a copy). The initial admin of <name>-keycloak-initial-admin logs in there (the copy kept it enabled). A person
// does step c only (the delete of the Secret of the client of the operator, which leaves no mark) and gives NO admin: the next pass
// bootstraps with the initial admin, the check of D3 finds lsn-operator, copies every <realm>-realm role that it holds to
// lsn-operator-dev, other-realm included, and deletes it. The control: an initial admin that does not log in stops it all.
// Expected: PASS on 7fb78708 (it shows that "give the operator no admin" does not stop the check while the initial admin works).
func TestRevB24TheCheckOfD3RunsWithTheInitialAdminAndNoGivenAdmin(t *testing.T) {
	for _, initialWorks := range []bool{true, false} {
		name := "initial admin works"
		if !initialWorks {
			name = "initial admin refused (control)"
		}
		t.Run(name, func(t *testing.T) {
			d := newD3(t)
			ctx := context.Background()
			if why, _ := d.pass(); why != "" {
				t.Fatalf("first bootstrap: %q", why)
			}
			// The data of a copy: a tagged lsn-operator with the realms of this platform and of another one; the initial admin enabled.
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm", "other-realm")
			if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
				t.Fatal(err)
			}
			d.initial, d.plain = !initialWorks, true
			// Step c, and no admin given: no Secret <name>-keycloak-bootstrap-admin is ever made.
			if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
				Name: identity.OperatorClientSecretName("dev")}}); err != nil {
				t.Fatal(err)
			}
			given := &corev1.Secret{}
			if err := d.c.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")}, given); err == nil {
				t.Fatal("setup: a given admin exists")
			}
			why, note := d.pass()
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			t.Logf("why %.200q; note %.300q; lsn-operator deleted %v", why, note, gone)
			if !initialWorks {
				if gone || why == "" {
					t.Errorf("control: an initial admin that does not log in still ran the step (deleted %v, why %q)", gone, why)
				}
				return
			}
			roles := heldRoles(t, d)
			if !gone || !holdsRealm(roles, "other-realm") || !strings.Contains(note, stepRanNote("lsn-operator-dev")) {
				t.Errorf("the check of D3 did not run with the initial admin alone: deleted %v, roles %v", gone, roles)
			}
		})
	}
}

// Q3 (text): step d and the gate of A new bootstrap and of the switch say "give the operator no admin"; on a Keycloak that the operator
// runs, the check also runs with the initial admin of <name>-keycloak-initial-admin when it logs in (the spec above). The gate names
// neither that admin nor a way to keep it from logging in, and the Shared Keycloaks bullet says that step d "gives the operator no
// admin". Expected: FAIL on 7fb78708 (SHOULD).
func TestRevB24TheGateOfD3NamesTheInitialAdmin(t *testing.T) {
	text := tag23Doc(t)
	stepD := between(t, text, "- **d.** On a Keycloak that the operator runs, before b and c.", "- **b.** ")
	bullet := between(t, text, "- On a copy of another Keycloak, the copied `lsn-operator`", "**The client of `v0.5` by hand**. In this order.")
	for name, s := range map[string]string{"step d": stepD, "Shared Keycloaks, the copy bullet": bullet} {
		if !strings.Contains(s, "initial admin") {
			t.Errorf("%s does not name the initial admin, with which the check of D3 runs without any admin given: %.400q", name, s)
		}
	}
}
