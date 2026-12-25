/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 85ea908a (zz_reva23_n4_test.go), unchanged but this line.

// Reviewer A of lsn-security's gate on 85ea908a: a spec that PASSES on 85ea908a and pins N-4 ("also when a later write of the pass
// fails"), which no spec of the commit pins: the mutant `if step.ran && err == nil {` in finishBootstrap survives the commit's specs.

import (
	"context"
	"testing"

	"k8s.io/client-go/tools/events"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevA23ALaterFailedWriteAfterTheStepStillSaysIt (N-4): outside a move, the step deletes lsn-operator and clears its mark, then the
// record of the retired initial admin fails: the event LegacyClientStepRan is there all the same.
func TestRevA23ALaterFailedWriteAfterTheStepStillSaysIt(t *testing.T) {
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
	d.r.Client = &revA23FailAfterDelete{Client: d.c, f: d.fake, skip: 1, failed: &failed} // the clear goes, the next write fails
	_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
	if err == nil || failed == 0 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("no write failed after the step: err %v, failed %d", err, failed)
	}
	if !revA23StepRan(rec) {
		t.Errorf("the step ran, a later write failed, and no event says it (err %v)", err)
	}
}
