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
	own := keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "generated"}

	// A new Keycloak: the client is created with its roles and scope.
	f := keycloak.NewFake()
	if why := bootstrap(ctx, f, own); why != "" {
		t.Fatal(why)
	}
	c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator")
	if c == nil || !c.Managed() || !c.ServiceAccountsEnabled || c.Public || c.Secret != "generated" ||
		c.StandardFlowEnabled || c.DirectAccessGrantsEnabled {
		t.Fatalf("client %+v", c)
	}
	user := "user-" + c.ID
	if !slices.Equal(f.RealmRoles(keycloak.MasterRealm, user), []string{"create-realm"}) ||
		!slices.Equal(f.DefaultScopes(keycloak.MasterRealm, c.ID), []string{keycloak.AdminScope}) {
		t.Errorf("roles %v, scopes %v", f.RealmRoles(keycloak.MasterRealm, user), f.DefaultScopes(keycloak.MasterRealm, c.ID))
	}

	// Again, with a rotated secret: the client is realigned, not created twice.
	if why := bootstrap(ctx, f, keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "rotated"}); why != "" {
		t.Fatal(why)
	}
	if c2 := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator"); c2.ID != c.ID || c2.Secret != "rotated" {
		t.Errorf("after rotation %+v", c2)
	}

	// A client of the same name that the operator did not create is left alone.
	f = keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator", Secret: "theirs"}); err != nil {
		t.Fatal(err)
	}
	why := bootstrap(ctx, f, own)
	if !strings.Contains(why, "that the operator did not create") {
		t.Errorf("foreign client: %q", why)
	}
	if f.ClientByClientID(keycloak.MasterRealm, "lsn-operator").Secret != "theirs" {
		t.Error("the foreign client was changed")
	}

	// The initial admin no longer works.
	f = keycloak.NewFake()
	f.Err = &keycloak.Error{Op: "log in to the master realm", Status: 401}
	if why := bootstrap(ctx, f, own); !strings.Contains(why, "the initial admin of Keycloak cannot log in") {
		t.Errorf("refused admin: %q", why)
	}
}
