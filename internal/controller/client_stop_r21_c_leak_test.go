/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R12 on 4c1b6cdb (zz_revc21_leak_test.go), with revc21Check folded into revc20Check (T7 of lsn-main's addendum 1).

// Reviewer C (secrets) of the gate on 4c1b6cdb: the new paths of the fold (d3RanNote, otherLegacyNoteFor on a managed Keycloak,
// keptForeignNote with lsn-operator gone, the gone verdict of the second login, the conflict log of setLegacyPending) fed with fake
// secrets, a hostile client id and a mark with user information. The check also looks for the base64 and decimal-byte forms of each
// secret and for a whole Secret object: a log line that carries the Secret (zap prints it through String(), Data as decimal bytes)
// slipped past the raw-text check of revc20Check (mutant M5): that check is now in revc20Check (T7). Fake data only.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestRevC21NoSecretInTheNewPathsOfTheFold(t *testing.T) {
	t.Run("managed: a hostile client id that logs in, a tagged lsn-operator there: d3RanNote", func(t *testing.T) {
		d := newD3(t)
		withKeycloak26(d)
		c := revc20New(t, d)
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: revc20HostileID,
			Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		markedOperatorSecret(t, d, revc20HostileID, revc20LegacySecret, "")
		texts := revc20Passes(t, d, c, managedTarget(d.sp, d.kc), 2)
		if !strings.Contains(strings.Join(texts, " "), d3RanNote) {
			t.Errorf("no d3RanNote: %q", texts)
		}
		revc20Check(t, "d3RanNote", c, texts, revc20OwnInKeycloak(d))
	})
	t.Run("managed: a hostile client id that logs in, no lsn-operator: otherLegacyNoteFor", func(t *testing.T) {
		d := newD3(t)
		withKeycloak26(d)
		c := revc20New(t, d)
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: revc20HostileID,
			Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		markedOperatorSecret(t, d, revc20HostileID, revc20LegacySecret, "")
		tg := managedTarget(d.sp, d.kc)
		texts := revc20Passes(t, d, c, tg, 2)
		if !strings.Contains(strings.Join(texts, " "), otherLegacyNoteFor(tg)) {
			t.Errorf("no otherLegacyNoteFor: %q", texts)
		}
		revc20Check(t, "otherLegacyNoteFor", c, texts, revc20OwnInKeycloak(d))
	})
	t.Run("external: a foreign mark with user information, lsn-operator gone: keptForeignNote(gone)", func(t *testing.T) {
		d := newD3(t)
		withKeycloak26(d)
		c := revc20New(t, d)
		markedOperatorSecret(t, d, identity.LegacyOperatorClientID, revc20LegacySecret, revc20ForeignMark)
		tg := testTarget()
		texts := revc20Passes(t, d, c, tg, 2)
		if !strings.Contains(strings.Join(texts, " "), keptForeignNote(tg, true)) {
			t.Errorf("no keptForeignNote(gone): %q", texts)
		}
		if got := d.annotations()[annotationLegacyPending]; got != revc20ForeignMark {
			t.Errorf("the foreign mark changed")
		}
		revc20Check(t, "keptForeign gone", c, texts, revc20OwnInKeycloak(d))
	})
	t.Run("external: the gone verdict of the second login (S-A)", func(t *testing.T) {
		d := newD3(t)
		c := revc20New(t, d)
		lookups, deletes := 0, 0
		inner := d.r.NewKeycloakAdmin
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
			}
			a, err := inner(cfg, creds)
			return revB20Vanishing{Admin: a, f: d.fake, lookups: &lookups, deletes: &deletes}, err
		}
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
			ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		v05Secret(t, d, revc20LegacySecret)
		texts := revc20Passes(t, d, c, testTarget(), 1)
		if !strings.Contains(strings.Join(texts, " "), "is not on this Keycloak") || deletes != 0 || lookups > 1 {
			t.Errorf("S-A: deletes %d lookups %d texts %q", deletes, lookups, texts)
		}
		revc20Check(t, "S-A", c, texts, revc20OwnInKeycloak(d))
	})
	for _, value := range []string{revc20ForeignMark, ""} {
		t.Run(fmt.Sprintf("setLegacyPending %t: a conflict is logged with no part of the Secret", value != ""), func(t *testing.T) {
			d := newD3(t)
			c := revc20New(t, d)
			markedOperatorSecret(t, d, "lsn-operator-dev", revc20OwnSecret, "")
			stale := mustCreds(t, d)
			fresh := mustCreds(t, d)
			fresh.Labels["fake-touch"] = "1"
			if err := d.c.Update(context.Background(), fresh); err != nil {
				t.Fatal(err)
			}
			err := d.r.setLegacyPending(c.ctx, stale, value)
			if err == nil {
				t.Fatal("no conflict")
			}
			c.mu.Lock()
			logged := c.logs.String()
			c.mu.Unlock()
			if !strings.Contains(logged, "changed during the pass") {
				t.Errorf("no conflict log: %q", logged)
			}
			revc20Check(t, "conflict log", c, []string{err.Error()}, revc20OwnSecret)
		})
	}
	// The conflict of the record of the move (markBootstrapped), as TestRevC20AConflictOfTheMoveLeavesNoTraceOfItsSecret sets it up,
	// with the check that also sees a whole Secret object in the log.
	t.Run("markBootstrapped: a conflict of the move is logged with no part of the Secret", func(t *testing.T) {
		d := newD3(t)
		c := revc20New(t, d)
		markedOperatorSecret(t, d, identity.LegacyOperatorClientID, revc20LegacySecret, "")
		stale := mustCreds(t, d)
		fresh := mustCreds(t, d)
		fresh.Labels["fake-touch"] = "1"
		if err := d.c.Update(context.Background(), fresh); err != nil {
			t.Fatal(err)
		}
		err := d.r.markBootstrapped(c.ctx, stale, keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: revc20OwnSecret},
			testTarget().marker, false, setLegacyMark)
		if err == nil {
			t.Fatal("no conflict")
		}
		revc20Check(t, "markBootstrapped conflict", c, []string{err.Error()}, revc20OwnSecret)
	})
}
