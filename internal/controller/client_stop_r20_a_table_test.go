/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R11 on 3fbec79a (zz_reva20_table_test.go), lint only (no condition changed).

// Reviewer A (threat model) of the gate on 3fbec79a: the whole table of the move off the client of v0.5 (MUST 10b). Test data:
// example.org hosts and fake placeholders only.

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

type revA20Login string

const (
	revA20Works          revA20Login = "works"
	revA20Gone           revA20Login = "refused then gone"
	revA20Found          revA20Login = "refused then found"
	revA20InvalidRequest revA20Login = "invalid_request"
	revA20NoVerdict      revA20Login = "no verdict"
)

// revA20Legacy answers the login of the client of the Secret with err (nil: it logs in).
type revA20Legacy struct {
	keycloak.Admin
	err error
}

func (a revA20Legacy) Login(ctx context.Context) error {
	if a.err != nil {
		return a.err
	}
	return a.Admin.Login(ctx)
}

func (a revA20Legacy) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if a.err != nil {
		return nil, a.err
	}
	return a.Admin.GetRealm(ctx, name)
}

func revA20LoginErr(l revA20Login) error {
	switch l {
	case revA20Gone, revA20Found:
		return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}
	case revA20InvalidRequest:
		return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_request",
			LoginError: "invalid_request"}
	case revA20NoVerdict:
		return keycloak.TransportError("log in", context.DeadlineExceeded)
	}
	return nil
}

// TestRevA20TheMoveTableRunsTheStepOnlyWithAProof: every client id of the Secret (exactly lsn-operator, another, with a newline,
// empty), every answer to its login, every mark (absent, equal, foreign), on an external and on a managed target, over three passes.
// External: the roles of the tagged lsn-operator are copied only for lsn-operator with a login proven, and it is deleted only then and
// with no foreign mark; a Secret that does not name lsn-operator never keeps an equal mark. Managed: the D3 check decides once the
// move is done (ruled on e7df48ba), never with a foreign mark, and nothing happens while the move waits.
//
//nolint:gocyclo // one table, one assertion block per cell
func TestRevA20TheMoveTableRunsTheStepOnlyWithAProof(t *testing.T) {
	ids := []string{identity.LegacyOperatorClientID, "lsn-operator-other", identity.LegacyOperatorClientID + "\n", ""}
	logins := []revA20Login{revA20Works, revA20Gone, revA20Found, revA20InvalidRequest, revA20NoVerdict}
	for _, managed := range []bool{false, true} {
		for _, id := range ids {
			for _, login := range logins {
				for _, markCase := range []string{"absent", "equal", "foreign"} {
					label := fmt.Sprintf("managed=%v id=%q login=%s mark=%s", managed, id, login, markCase)
					t.Run(label, func(t *testing.T) {
						d := newD3(t)
						ctx := context.Background()
						isLegacy := id == identity.LegacyOperatorClientID
						tagged := !isLegacy || login != revA20Gone // lint: De Morgan, the same condition
						if tagged {
							legacyClientOfV05(t, d)
							grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
						}
						secret := "shared"
						if !isLegacy {
							secret = "fake-x"
							if login != revA20Gone {
								if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: id,
									Enabled: login != revA20Found, Secret: secret, ServiceAccountsEnabled: true}); err != nil {
									t.Logf("the fake does not make %q: %v", id, err)
								}
							}
						} else if login == revA20Found {
							c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
							c.Enabled = false
							if err := d.fake.UpdateClient(ctx, keycloak.MasterRealm, c); err != nil {
								t.Fatal(err)
							}
						}
						tg := testTarget()
						if managed {
							tg = managedTarget(d.sp, d.kc)
						}
						foreign := "url:https://old.example.org"
						mark := map[string]string{"absent": "", "equal": tg.marker, "foreign": foreign}[markCase]
						inner := d.r.NewKeycloakAdmin
						d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
							if cc, ok := creds.(keycloak.ClientCredentials); ok {
								if cc.ClientID == id && cc.Secret == secret {
									return revA20Legacy{Admin: d.fake, err: revA20LoginErr(login)}, nil
								}
								return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
							}
							return inner(cfg, creds)
						}
						markedOperatorSecret(t, d, id, secret, mark)
						whys, notes := passes(t, d, tg, 3)
						s := mustCreds(t, d)
						moved := string(s.Data[keyClientID]) == "lsn-operator-dev"
						after := s.Annotations[annotationLegacyPending]
						deleted := tagged && d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
						copied := tagged && ownHolds(t, d, "acme-realm")
						retired := d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin")
						waits := login == revA20Found || login == revA20InvalidRequest || login == revA20NoVerdict
						proven := isLegacy && login == revA20Works
						t.Logf("moved=%v mark=%q deleted=%v copied=%v retired=%v why0=%.90q note0=%.90q", moved, after, deleted, copied,
							retired, whys[0], notes[0])
						if waits {
							if moved || deleted || copied || retired || after != mark {
								t.Errorf("a move that waits acted: moved=%v deleted=%v copied=%v retired=%v mark %q -> %q", moved,
									deleted, copied, retired, mark, after)
							}
							return
						}
						if !moved {
							t.Fatalf("no move: %q %q", whys, notes)
						}
						if markCase == "foreign" {
							if after != foreign || deleted || retired {
								t.Errorf("a foreign mark: kept %q, lsn-operator deleted %v, admin retired %v", after, deleted, retired)
							}
						}
						if !isLegacy && after == tg.marker {
							t.Errorf("an equal mark survives on a Secret that named %q", id)
						}
						if managed {
							return // the D3 check decides once the move is done, whatever the client id (ruled on e7df48ba)
						}
						if copied && !proven || deleted && (!proven || markCase == "foreign") { // lint: De Morgan
							t.Errorf("the step of v0.5 acted with no proof: copied=%v deleted=%v", copied, deleted)
						}
						if proven && markCase != "foreign" && (!deleted || !copied) { // lint: De Morgan
							t.Errorf("control: a proven move did not run the step: copied=%v deleted=%v", copied, deleted)
						}
					})
				}
			}
		}
	}
}
