/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestBootstrap(t *testing.T) {
	ctx := context.Background()
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "generated"}

	// A new Keycloak: the client is created with its roles and scope.
	f := keycloak.NewFake()
	if why, _, _ := bootstrap(ctx, f, &own, "dev", "give an admin", "", "", nil); why != "" {
		t.Fatal(why)
	}
	c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if c == nil || !c.Managed() || !c.ServiceAccountsEnabled || c.Public || c.Secret != "generated" ||
		c.StandardFlowEnabled || c.DirectAccessGrantsEnabled || c.Owner() != "dev" {
		t.Fatalf("client %+v", c)
	}
	user := "user-" + c.ID
	if !slices.Equal(f.RealmRoles(keycloak.MasterRealm, user), []string{"create-realm"}) ||
		!slices.Equal(f.DefaultScopes(keycloak.MasterRealm, c.ID), []string{keycloak.AdminScope}) {
		t.Errorf("roles %v, scopes %v", f.RealmRoles(keycloak.MasterRealm, user), f.DefaultScopes(keycloak.MasterRealm, c.ID))
	}

	// Again, with a rotated secret: the client is realigned, not created twice.
	if why, _, _ := bootstrap(ctx, f, &keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "rotated"}, "dev", "give an admin", "", "", nil); why != "" {
		t.Fatal(why)
	}
	if c2 := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c2.ID != c.ID || c2.Secret != "rotated" {
		t.Errorf("after rotation %+v", c2)
	}

	// A client of the same name that the operator did not create is left alone.
	f = keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Secret: "theirs"}); err != nil {
		t.Fatal(err)
	}
	why, _, _ := bootstrap(ctx, f, &own, "dev", "give an admin", "", "", nil)
	if !strings.Contains(why, "that the operator did not create") {
		t.Errorf("foreign client: %q", why)
	}
	if f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret != "theirs" {
		t.Error("the foreign client was changed")
	}

	// A client of that name that another owner tagged is left alone.
	f = keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Secret: "theirs",
		Attributes: map[string]string{keycloak.ManagedAttribute: "other"}}); err != nil {
		t.Fatal(err)
	}
	if why, _, _ := bootstrap(ctx, f, &own, "dev", "give an admin", "", "", nil); !strings.Contains(why, "belongs to other") {
		t.Errorf("client of another owner: %q", why)
	}
	if f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret != "theirs" {
		t.Error("the client of another owner was changed")
	}

	// A Keycloak without the kc-admin-api scope (the community Keycloak 26.6) does not
	// ask for it: the bootstrap goes on without it.
	f = keycloak.NewFake()
	f.AddRealm(keycloak.MasterRealm, []string{"create-realm"}, nil)
	if why, _, _ := bootstrap(ctx, f, &own, "dev", "give an admin", "", "", nil); why != "" {
		t.Fatalf("without kc-admin-api: %q", why)
	}
	if why := adminAPIProven(ctx, f); why != "" {
		t.Errorf("adminAPIProven: %q", why)
	}
	f.Err = &keycloak.Error{Op: "read realm", Status: 401}
	if why := adminAPIProven(ctx, f); !strings.Contains(why, "the Admin API refuses it") {
		t.Errorf("adminAPIProven with 401: %q", why)
	}

	// The initial admin no longer works.
	f = keycloak.NewFake()
	f.Err = &keycloak.Error{Op: "log in to the master realm", Status: 401}
	if why, _, _ := bootstrap(ctx, f, &own, "dev", "give an admin", "", "", nil); !strings.Contains(why, "cannot log in: give an admin") {
		t.Errorf("refused admin: %q", why)
	}
}
