/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 7fb78708 (zz_reva24_q5_test.go), as given.

// Reviewer A of lsn-security's gate on 7fb78708, Q5 (brief): a delete of lsn-operator that answered, then a check after it that fails.
// Fake data only.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revA24BlindAfterDelete deletes lsn-operator, then answers the next lookup of lsn-operator with a 500, once.
type revA24BlindAfterDelete struct {
	keycloak.Admin
	f     *keycloak.Fake
	blind *bool
}

func (a revA24BlindAfterDelete) DeleteClient(ctx context.Context, realm, id string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	err := a.Admin.DeleteClient(ctx, realm, id)
	if err == nil && c != nil && c.ID == id {
		*a.blind = true
	}
	return err
}

func (a revA24BlindAfterDelete) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if *a.blind && clientID == identity.LegacyOperatorClientID {
		*a.blind = false
		return nil, &keycloak.Error{Op: "find client", Status: http.StatusInternalServerError, Message: "fake server error"}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestRevA24ADeleteWhoseCheckFailsSaysBoth (Q5): the step deleted lsn-operator, and the lookup after the delete failed. ran is true (the
// event is sent, once), and the note of the pass then says both "then deleted that client, in this pass" and "is not deleted yet".
// Expected: the assertion of the contradiction FAILS on 7fb78708 (it is reported, graded NIT).
func TestRevA24ADeleteWhoseCheckFailsSaysBoth(t *testing.T) {
	d := revb23StepSetup(t)
	blind := false
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return revA24BlindAfterDelete{Admin: a, f: d.fake, blind: &blind}, nil
		}
		return a, err
	}
	rec := events.NewFakeRecorder(16)
	d.r.Recorder = rec
	why, note := d.pass()
	if why != "" || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: why %q, note %.300q", why, note)
	}
	n := 0
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "LegacyClientStepRan") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("events LegacyClientStepRan: %d, want 1", n)
	}
	if strings.Contains(note, "then deleted that client, in this pass") && strings.Contains(note, "is not deleted yet") {
		t.Errorf("the note says the delete and \"not deleted yet\" together: %.600q", note)
	}
}
