/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer C (test strength) on e7df48ba: specs that kill mutants of the new move from v0.5 that the commit's own specs let live.
// Fake data only.

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// blindAdmin is an admin of the master realm that may not view its clients: every lookup of a clientId answers an empty list, which
// the client reads as a 404 (FindClient), master-realm included.
type blindAdmin struct{ keycloak.Admin }

func (b blindAdmin) FindClient(_ context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	return nil, &keycloak.Error{Op: "find client " + clientID + " in realm " + realm, Status: 404, Message: "no such client"}
}

// TestR18AnInvalidClientSeenByABlindAdminNeverMoves: the client of v0.5 is refused as gone or disabled (invalid_client: here it
// is there and disabled, a stop), and the admin that works may not view the clients of master. "Gone" is the lookup that answers
// NotFound with master-realm listed (masterClient); an empty view is no verdict: no client is made, nothing moves.
func TestR18AnInvalidClientSeenByABlindAdminNeverMoves(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
	c.Enabled = false // the stop of identity.md, or another Keycloak's client
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c); err != nil {
		t.Fatal(err)
	}
	v05Secret(t, d, "shared")
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return blindAdmin{Admin: a}, nil
		}
		return a, err
	}
	why, _ := d.pass()
	if why == "" || !strings.Contains(why, "gives no verdict") ||
		string(mustCreds(t, d).Data[keyClientID]) != identity.LegacyOperatorClientID ||
		d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Errorf("a lookup that cannot see the clients of master moved the platform, or made its client: why %q, client made %v", why,
			d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil)
	}
}

// TestR18TheV05ReasonsKeepTheClientIDSafe: the clientId of the Secret is written by whoever may write the Secret. The reasons of a
// move that waits (unauthorized_client, and no verdict) name it bounded and without a control, format or line-separator character.
func TestR18TheV05ReasonsKeepTheClientIDSafe(t *testing.T) {
	weird := "lsn-operator\u202e\u2028\x1b[2K" + strings.Repeat("x", 3000)
	d := newD3(t)
	withKeycloak26(d)
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: weird, Enabled: true,
		Secret: "fake-other", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	v05Secret(t, d, "fake-mine")
	s := mustCreds(t, d)
	s.Data[keyClientID] = []byte(weird)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	why, _ := d.pass()
	if !strings.Contains(why, "unauthorized_client") || strings.ContainsAny(why, "\u202e\u2028\x1b") || len(why) > 1200 {
		t.Errorf("the reason of unauthorized_client: %d bytes, %q", len(why), why[:min(len(why), 200)])
	}
	if r := legacyRefusedWhy(keycloak.ClientCredentials{ClientID: weird}, "no answer "+weird); strings.ContainsAny(r, "\u202e\u2028\x1b") ||
		len(r) > 1200 {
		t.Errorf("the reason of no verdict: %d bytes", len(r))
	}
}

// TestR18AnEmptyMarkerNeverOwnsTheMarkInTheTexts: a target that names no Keycloak never takes a mark for its own in the texts of a
// refused client either (TestAnEmptyMarkerNeverActs checks legacyPendingHere and foreignLegacy only): the clause says that the step
// was recorded for another Keycloak, never that the operator checks it again.
func TestR18AnEmptyMarkerNeverOwnsTheMarkInTheTexts(t *testing.T) {
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "dev-keycloak-operator-client",
		Annotations: map[string]string{annotationLegacyPending: "kc-uid"}}}
	for name, tg := range map[string]bootstrapTarget{
		"managed":  {givenSecret: "dev-keycloak-bootstrap-admin", marker: ""},
		"external": {adminSecret: "kc-admin", marker: ""},
	} {
		if c := legacyClause(tg, creds); !strings.Contains(c, "was recorded for another Keycloak") || strings.Contains(c, "checks it again") {
			t.Errorf("%s: an empty marker takes the mark for its own: %q", name, c)
		}
	}
}
