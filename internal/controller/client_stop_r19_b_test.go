/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's R11 on 6d5953e3 (revb_tag19_test.go), renamed.

// Reviewer B (RBAC and failure modes) of the gate on 6d5953e3: the answers of each Keycloak call of the move off the client of
// v0.5 that the commit's specs do not cover (the second lookup of the gone path, the record of the move, the non-refused answers of
// clientWorks), capProof, and the races of one pass. Fake data only (example.org, "fake" placeholders).

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revB19Admin answers the n-th lookup (1-based, counted per clientId over the pass) with fault, or as the admin it wraps.
type revB19Admin struct {
	keycloak.Admin
	fault  func(clientID string, n int) error
	counts map[string]int
}

func (a revB19Admin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	a.counts[clientID]++
	if a.fault != nil {
		if err := a.fault(clientID, a.counts[clientID]); err != nil {
			return nil, err
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// revB19Faults wraps the admins of d with the fault, and returns the lookup counts.
func revB19Faults(d *d3, fault func(clientID string, n int) error) map[string]int {
	counts := map[string]int{}
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return revB19Admin{Admin: a, fault: fault, counts: counts}, nil
		}
		return a, err
	}
	return counts
}

type revB19Effect struct {
	err                        error
	why, note                  string
	clientID, mark             string
	ownMade, copied, oldThere  bool
	initialDisabled, givenKept bool
}

func revB19Measure(t *testing.T, d *d3, err error, why, note string) revB19Effect {
	t.Helper()
	s := mustCreds(t, d)
	e := revB19Effect{err: err, why: why, note: note, clientID: string(s.Data[keyClientID]),
		mark:            s.Annotations[annotationLegacyPending],
		ownMade:         d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil,
		oldThere:        d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil,
		initialDisabled: d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"),
		givenKept:       d.given(),
	}
	if e.ownMade {
		e.copied = holdsRealm(heldRoles(t, d), "acme-realm")
	}
	return e
}

func revB19Err(status int) error {
	return &keycloak.Error{Op: "find client", Status: status, Message: "fake"}
}

// TestR19BTheSecondLookupOfAGoneMoveFailsClosed: Keycloak refuses lsn-operator (invalid_client), the lookup of legacyGone answers
// NotFound with its master-realm control, and the lookup of giveLegacyRoles in the same pass gives no verdict (403, 401 of the Admin
// API, an unconfirmed 404, 503, no answer, an empty list without the control). Nothing may move on that: the Secret stays on lsn-operator
// with no mark, no role is copied, lsn-operator stays, no admin is retired, the given Secret stays; the pass says why. Two set-ups:
// lsn-operator absent; and lsn-operator there and disabled (a stop) with a first lookup that missed it (a stale replica).
//
//nolint:gocyclo // one table of 24 cells with one assertion each (adopted from reviewer B)
func TestR19BTheSecondLookupOfAGoneMoveFailsClosed(t *testing.T) {
	second := map[string]func(clientID string, n int) error{
		"403": func(id string, n int) error {
			return revB19When(id == identity.LegacyOperatorClientID && n == 2, revB19Err(403))
		},
		"401 of the Admin API": func(id string, n int) error {
			return revB19When(id == identity.LegacyOperatorClientID && n == 2, revB19Err(401))
		},
		"503": func(id string, n int) error {
			return revB19When(id == identity.LegacyOperatorClientID && n == 2, revB19Err(503))
		},
		"404 of a proxy": func(id string, n int) error {
			return revB19When(id == identity.LegacyOperatorClientID && n == 2, &keycloak.Error{Op: "find", Status: 404, Unconfirmed: true})
		},
		"no answer": func(id string, n int) error {
			return revB19When(id == identity.LegacyOperatorClientID && n == 2, keycloak.TransportError("find", context.DeadlineExceeded))
		},
		"empty without control": func(id string, n int) error {
			return revB19When(id == keycloak.MasterRealmClient && n == 2, revB19Err(404))
		},
	}
	for _, managed := range []bool{true, false} {
		for _, there := range []bool{false, true} {
			for name, fault := range second {
				d := newD3(t)
				withKeycloak26(d)
				if there {
					legacyClientOfV05(t, d)
					grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
					c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
					c.Enabled = false
					if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c); err != nil {
						t.Fatal(err)
					}
					inner := fault
					fault = func(id string, n int) error {
						if id == identity.LegacyOperatorClientID && n == 1 { // the stale first lookup: an empty list
							return revB19Err(404)
						}
						if id == keycloak.MasterRealmClient && n == 2 && name == "empty without control" {
							return revB19Err(404)
						}
						if id == identity.LegacyOperatorClientID && n == 2 && name == "empty without control" {
							return revB19Err(404)
						}
						return inner(id, n)
					}
				}
				operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
				tg := testTarget()
				if managed {
					tg = managedTarget(d.sp, d.kc)
					d.give()
				}
				revB19Faults(d, fault)
				why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
				e := revB19Measure(t, d, err, why, note)
				label := map[bool]string{true: "managed", false: "external"}[managed] + map[bool]string{true: ", lsn-operator disabled", false: ", lsn-operator absent"}[there] + ", second lookup " + name
				t.Logf("%-60s err=%v moved=%v mark=%q own=%v copied=%v old=%v retired=%v given=%v: %.120s", label, err != nil,
					e.clientID != identity.LegacyOperatorClientID, e.mark, e.ownMade, e.copied, e.oldThere, e.initialDisabled, e.givenKept, why)
				if err != nil || why == "" || e.clientID != identity.LegacyOperatorClientID || e.mark != "" || e.copied ||
					there && !e.oldThere || e.initialDisabled || managed && !e.givenKept {
					t.Errorf("%s: moved on a second lookup with no verdict: %+v", label, e)
				}
			}
		}
	}
}

func revB19When(cond bool, err error) error {
	if cond {
		return err
	}
	return nil
}

// TestR19BAFailedRecordOfTheMoveActsOnNothing: the patch that records the move (markBootstrapped) fails with an error of the
// Kubernetes API. The pass ends with that error, and nothing that follows the record runs: the Secret stays on lsn-operator with no
// mark, lsn-operator stays, no admin is retired, the given Secret stays. The next pass, with the API back, moves (control).
func TestR19BAFailedRecordOfTheMoveActsOnNothing(t *testing.T) {
	for _, managed := range []bool{true, false} {
		for _, there := range []bool{true, false} { // there: lsn-operator logs in; else gone (invalid_client, not found)
			d := newD3(t)
			withKeycloak26(d)
			if there {
				legacyClientOfV05(t, d)
				grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			}
			operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
			tg := testTarget()
			if managed {
				tg = managedTarget(d.sp, d.kc)
				d.give()
			}
			d.failPatches = 1
			why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			e := revB19Measure(t, d, err, why, note)
			label := map[bool]string{true: "managed", false: "external"}[managed] + map[bool]string{true: ", lsn-operator logs in", false: ", gone"}[there]
			if err == nil || e.clientID != identity.LegacyOperatorClientID || e.mark != "" || there && !e.oldThere ||
				e.initialDisabled || managed && !e.givenKept {
				t.Errorf("%s: a failed record acted: %+v", label, e)
			}
			why, note, err = d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			e = revB19Measure(t, d, err, why, note)
			if err != nil || why != "" || e.clientID != "lsn-operator-dev" || e.oldThere || e.mark != "" || there != e.copied {
				t.Errorf("%s: the next pass does not move: %+v", label, e)
			}
		}
	}
}

// TestR19BNoRefusedAnswerOfTheOwnClientRemakesIt: every answer of the login of the own client that is not Keycloak's invalid_client
// (errRefused) ends the pass with a reason: no admin logs in, the Secret is not written, the client is not realigned. The clause of the
// mark is appended to each reason (SHOULD-B), and the reason never reads as a sentinel of logsIn.
func TestR19BNoRefusedAnswerOfTheOwnClientRemakesIt(t *testing.T) {
	login := func(status int, code string) error {
		return &keycloak.Error{Op: "log in to the master realm", Status: status, Login: true, Message: code, LoginError: code}
	}
	answers := map[string]error{
		"invalid_request":         login(401, "invalid_request"),
		"invalid_grant":           login(401, "invalid_grant"),
		"a 401 without a body":    &keycloak.Error{Op: "log in", Status: 401, Login: true},
		"400 invalid_client":      login(400, "invalid_client"),
		"403 of the token":        &keycloak.Error{Op: "log in", Status: 403, Login: true},
		"404 of the token":        &keycloak.Error{Op: "log in", Status: 404, Login: true},
		"503 of the token":        &keycloak.Error{Op: "log in", Status: 503, Login: true},
		"no answer":               keycloak.TransportError("log in", context.DeadlineExceeded),
		"unauthorized_client":     login(401, "unauthorized_client"),
		"a 401 with a long error": login(401, strings.Repeat("x", 300)),
	}
	for _, managed := range []bool{true, false} {
		for _, mark := range []string{"", "this", "url:https://old.example.org"} {
			for name, answer := range answers {
				d := newD3(t)
				ctx := context.Background()
				tg := testTarget()
				if managed {
					tg = managedTarget(d.sp, d.kc)
					d.give()
				}
				if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
					Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
					Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
					t.Fatal(err)
				}
				operatorSecret(t, d, "lsn-operator-dev", "fake")
				s := mustCreds(t, d)
				s.Annotations = map[string]string{annotationBootstrapped: tg.marker}
				if mark == "this" {
					s.Annotations[annotationLegacyPending] = tg.marker
				} else if mark != "" {
					s.Annotations[annotationLegacyPending] = mark
				}
				if err := d.c.Update(ctx, s); err != nil {
					t.Fatal(err)
				}
				version := mustCreds(t, d).ResourceVersion
				inner := d.r.NewKeycloakAdmin
				d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
					if _, ok := creds.(keycloak.ClientCredentials); ok {
						return refusing{Admin: d.fake, refuse: func() bool { return true }, err: answer}, nil
					}
					return inner(cfg, creds)
				}
				why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
				label := map[bool]string{true: "managed", false: "external"}[managed] + ", mark " + mark + ", " + name
				if err != nil || why == "" || why == errRefused || why == errWrongSecret {
					t.Errorf("%s: err %v why %q", label, err, why)
					continue
				}
				if len(d.logins) != 0 || mustCreds(t, d).ResourceVersion != version || managed && !d.given() ||
					mustClient(t, d.fake, "lsn-operator-dev").Secret != "fake" {
					t.Errorf("%s: admins %v, Secret written %v, given kept %v, client realigned %v", label, d.logins,
						mustCreds(t, d).ResourceVersion != version, d.given(), mustClient(t, d.fake, "lsn-operator-dev").Secret != "fake")
				}
				if said := strings.Contains(why, "the step of the client lsn-operator of the operator v0.5"); said != (mark != "") {
					t.Errorf("%s: the clause of the mark said %v: %q", label, said, why)
				}
				if len(why) > maxConditionMessage {
					t.Errorf("%s: %d bytes", label, len(why))
				}
			}
		}
	}
}

// TestR19BCapProofBounds: capProof keeps its bound of maxProof bytes whatever the proof (ASCII words, runes of several bytes with no
// space, invalid bytes that grow under SafeText), never cuts a rune or a word, keeps a proof of exactly maxProof bytes whole, and does
// not drop the proof to nothing on a leading space. The whole reason of no verdict stays under 1200 bytes, its client id at its bound.
func TestR19BCapProofBounds(t *testing.T) {
	for name, proof := range map[string]string{
		"words":                  strings.Repeat("word ", 400),
		"two-byte runes":         strings.Repeat("é", 700),
		"three-byte runes":       strings.Repeat("€", 700),
		"invalid bytes grow":     strings.Repeat("\xffa", 500),
		"controls and words":     strings.Repeat("\x1b[2K word ", 200),
		"one space at the start": " " + strings.Repeat("x", 900),
	} {
		got := capProof(proof)
		if len(got) > maxProof || !utf8.ValidString(got) || strings.ContainsFunc(got, unsafeRuneForTest) {
			t.Errorf("%s: %d bytes, valid %v", name, len(got), utf8.ValidString(got))
		}
		if !strings.HasSuffix(got, "…") {
			t.Errorf("%s: not cut: %d bytes", name, len(got))
		}
		if len(got) < maxProof/2 {
			t.Errorf("%s: the cut leaves %d bytes", name, len(got))
		}
	}
	if got := strings.TrimSuffix(capProof(strings.Repeat("word ", 400)), "…"); !strings.HasSuffix(got, "word") {
		t.Errorf("a cut mid-word: %q", got[max(0, len(got)-20):])
	}
	exact := strings.Repeat("abcd ", maxProof/5)
	if len(exact) != maxProof || capProof(exact) != exact {
		t.Errorf("a proof of exactly %d bytes is cut: %d", maxProof, len(capProof(exact)))
	}
	id := strings.Repeat("€", 1000)
	for _, tail := range []string{strings.Repeat("€", 2000), strings.Repeat("€ ", 1000), strings.Repeat("x ", 1000)} {
		why := legacyRefusedWhy(keycloak.ClientCredentials{ClientID: id}, "the "+capText(id)+" client cannot log in: "+tail)
		if len(why) > 1200 {
			t.Errorf("the reason of no verdict is %d bytes", len(why))
		}
		t.Logf("a long reason of no verdict: %d bytes", len(why))
	}
}

func unsafeRuneForTest(r rune) bool {
	return r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' || r == '\u202e' || r == '\u200b'
}

// TestR19BAGoneMoveLogsInWithTheClientOfV05Once: the move reuses the proof of the pass (lsn-main's nit on e7df48ba): in a move where
// Keycloak refuses lsn-operator as gone and its lookups do not find it, the credentials of the Secret are tried once, and the move
// goes on with no second login (giveLegacyRoles takes "gone" from the pass).
func TestR19BAGoneMoveLogsInWithTheClientOfV05Once(t *testing.T) {
	for _, managed := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
		tg := testTarget()
		if managed {
			tg = managedTarget(d.sp, d.kc)
		}
		logins := 0
		inner := d.r.NewKeycloakAdmin
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok && cc.ClientID == identity.LegacyOperatorClientID {
				logins++
			}
			return inner(cfg, creds)
		}
		why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
		if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("managed %v: no move: %q %v", managed, why, err)
		}
		if logins != 1 {
			t.Errorf("managed %v: the client of v0.5 was tried %d times in the pass of a gone move", managed, logins)
		}
	}
}
