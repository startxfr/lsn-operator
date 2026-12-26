/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 85ea908a (zz_reva23_code_test.go), with its two text specs adapted to the simplified Warning and foreign note.

// Reviewer A (threat model) of lsn-security's gate on 85ea908a: the operator texts that send a person to identity.md, and the event
// LegacyClientStepRan (Q3). Each spec of this file FAILS on 85ea908a. Fake data only (example.org, "fake" values).

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevA23TheEndpointWarningNamesStepCAndTheResidual, renamed from TestRevA23TheEndpointWarningCarriesTheRedirectRule (lsn-main's
// NIT on 7fb78708; its text spec is adapted below). Its first form (MUST C in the operator text): EndpointChanged in identity.md now says that "a
// redirect from the former URL to the new one counts only with records of one server renamed". The Warning IdentityEndpointChanged,
// which sends a person there, still says "Same Keycloak only if the new key shows on the former URL and your records show no copy, no
// moved host or proxy: do nothing but drop EndpointChanged". A browser or a curl that follows a redirect shows the new key on the
// former URL; a new Keycloak behind a redirect (records of another server, no copy) or a copy whose records are missing reads as Same:
// the entry goes, and the former server keeps its clients. The Warning has 22 bytes left at the longest names: "no moved host, proxy or
// redirect" fits.
func TestRevA23TheEndpointWarningNamesStepCAndTheResidual(t *testing.T) {
	// Adapted to the user's decision of 2026-12-26 (no tell-apart, no redirect rule left): the Warning names step c, the new secret,
	// and "nothing through a former URL" (lsn-main's ruling on this spec).
	for _, want := range []string{"new secret", "nothing through a former URL"} {
		if !strings.Contains(endpointChangedWarning, want) {
			t.Errorf("the Warning IdentityEndpointChanged has no %q: %q", want, endpointChangedWarning)
		}
	}
}

// TestRevA23TheForeignNoteGivesTheLiveClientANewSecret (S1 in the operator text): with a mark of another Keycloak, the Secret was not
// deleted at the switch, so lsn-operator-<platform> of this Keycloak has the secret that the former Keycloak (its database, its admins,
// its backups) also holds: create-realm and the admin roles of the realms of the Suites on the live server. identity.md now says to
// give it a new secret "whatever the case, under a doubt too". The note of every pass with that mark (foreignLegacyNote) ends with
// "then remove the annotation": a person who follows the note removes the annotation, keeps the Secret, and the live client keeps the
// secret of the former Keycloak.
func TestRevA23TheForeignNoteGivesTheLiveClientANewSecret(t *testing.T) {
	n := foreignLegacyNote("url:https://old.example.org", tag32Managed())
	if !strings.Contains(n, "new secret") {
		t.Errorf("the foreign note never gives the live client a new secret: %q", n)
	}
	// Added (lsn-main's ruling on this spec, the user's decision of 2026-12-26): nothing through a former URL.
	if !strings.Contains(n, "nothing through a former URL") {
		t.Errorf("the foreign note does not say nothing through a former URL: %q", n)
	}
}

// revA23FailAfterDelete fails the patches of the Secret of the client of the operator once lsn-operator is gone from the fake Keycloak,
// after skip of them.
type revA23FailAfterDelete struct {
	client.Client
	f      *keycloak.Fake
	skip   int
	failed *int
}

func (c *revA23FailAfterDelete) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	if sec, ok := obj.(*corev1.Secret); ok && sec.Name == identity.OperatorClientSecretName("dev") &&
		c.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		if c.skip > 0 {
			c.skip--
		} else {
			*c.failed++
			return errors.New("fake API failure after the delete of lsn-operator")
		}
	}
	return c.Client.Patch(ctx, obj, p, opts...)
}

func revA23StepRan(rec *events.FakeRecorder) bool {
	found := false
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.HasPrefix(e, "Normal LegacyClientStepRan ") {
			found = true
		}
	}
	return found
}

// TestRevA23AStepWhoseClearFailsSaysItInAnEvent (Q3, N-4): the step deleted lsn-operator, then the clear of its mark fails (an API
// error: the first write after the delete, the likeliest one to fail). finishBootstrapStep returns before step.ran is set, so
// finishBootstrap records no LegacyClientStepRan, the error drops the condition, and the next pass finds lsn-operator gone and says
// nothing of a step that ran: the roles copied and lsn-operator deleted are said nowhere.
func TestRevA23AStepWhoseClearFailsSaysItInAnEvent(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	rec := events.NewFakeRecorder(8)
	d.r.Recorder = rec
	failed := 0
	d.r.Client = &revA23FailAfterDelete{Client: d.c, f: d.fake, failed: &failed}
	_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
	if err == nil || failed == 0 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("the clear did not fail after the delete: err %v, failed %d", err, failed)
	}
	if !revA23StepRan(rec) {
		t.Errorf("lsn-operator was deleted and its roles copied, the clear failed, and no event says that the step ran (err %v)", err)
	}
}

// TestRevA23AMoveThatFailsAfterItsStepSaysIt (Q3): in the pass of a move from lsn-operator on a Keycloak that the operator runs, the
// step runs (the move writes the mark of this target, then finishBootstrapStep deletes lsn-operator), then a later write of the pass
// fails (the record of the retired initial admin). moveOperatorClient calls finishBootstrapStep directly: no event, and the caller drops
// the note with the error (reconcileManagedIdentity returns on err). The move, the copied roles and the delete are said nowhere.
func TestRevA23AMoveThatFailsAfterItsStepSaysIt(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	rec := events.NewFakeRecorder(8)
	d.r.Recorder = rec
	failed := 0
	d.r.Client = &revA23FailAfterDelete{Client: d.c, f: d.fake, skip: 1, failed: &failed} // the clear goes, the next write fails
	_, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	if err == nil || failed == 0 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("no write failed after the step of the move: err %v, failed %d", err, failed)
	}
	if !revA23StepRan(rec) {
		t.Errorf("the move deleted lsn-operator, a later write failed, and no event says that the step ran (err %v)", err)
	}
}
