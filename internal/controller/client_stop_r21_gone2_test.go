/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

// Adopted from zz_sec21_gone2_test.go of lsn-security's R12 on 4c1b6cdb (its replay tree), unchanged but this line.
// lsn-security, R12 on 4c1b6cdb: S-A measured by its effect. The gone verdict of the second login of giveLegacyRoles (lookup not
// found, then invalid_client), and an lsn-operator made again RIGHT AFTER that login (another cluster's v0.5, tagged, with the roles
// of its realm), with no dependence on a second lookup: on an external Keycloak, the client must still be there at the end, with no
// role copied from it and no mark. Expected: FAIL on 3fbec79a (mark set, the step copies and deletes), PASS on 4c1b6cdb. Fake data
// only (example.org, "fake" values).

import (
	"context"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// sec21Vanishing removes lsn-operator at the first lookup of an admin; it never makes it again itself.
type sec21Vanishing struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
}

func (a sec21Vanishing) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.lookups++
		if *a.lookups == 1 {
			a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// sec21Reappear is the login of lsn-operator: once the first lookup removed it, the refused login makes it again behind it.
type sec21Reappear struct {
	keycloak26
	lookups *int
	made    *bool
}

func (a sec21Reappear) Login(ctx context.Context) error {
	err := a.keycloak26.Login(ctx)
	if err != nil && *a.lookups >= 1 && !*a.made && a.creds.ClientID == identity.LegacyOperatorClientID {
		*a.made = true
		_, _ = a.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake-other-cluster", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
		grantRoles(a.f, identity.LegacyOperatorClientID, "fake-oc-realm")
	}
	return err
}

func TestSec21GoneVerdictOfTheSecondLoginActsOnNoClientThatAppearsAfterIt(t *testing.T) {
	d := newD3(t)
	lookups, made := 0, false
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return sec21Reappear{keycloak26: keycloak26{Admin: d.fake, f: d.fake, creds: cc}, lookups: &lookups, made: &made}, nil
		}
		a, err := inner(cfg, creds)
		return sec21Vanishing{Admin: a, f: d.fake, lookups: &lookups}, err
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget())
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: why %q err %v", why, err)
	}
	if !made {
		t.Fatalf("setup: the refused second login never came (lookups %d)", lookups)
	}
	there := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
	copied := holdsRealm(heldRoles(t, d), "fake-oc-realm")
	mark := d.annotations()[annotationLegacyPending]
	t.Logf("lookups %d, mark %q, the lsn-operator made after the verdict still there %v, its roles copied %v, note %.200q",
		lookups, mark, there, copied, note)
	if !there || copied || mark != "" {
		t.Errorf("gone verdict of the second login: the client made after it there=%v copied=%v, mark %q", there, copied, mark)
	}
}
