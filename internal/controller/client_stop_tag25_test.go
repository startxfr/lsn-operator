/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on d11615fd (MUST A, B, C, S1-S8 and the nits). Fake data only (example.org, "fake" values).

// TestTheRecordReplacedWarningKeepsItsGuard (S5): the Warning IdentityRecordReplaced puts the place and the guard before the order,
// and fits capNote with the longest names (a realm of 255 bytes, so many realms that the list is cut, a platform of 253).
func TestTheRecordReplacedWarningKeepsItsGuard(t *testing.T) {
	if want := "realms %s were recorded on another Keycloak than that of SuitePlatform %s now, and are in its " +
		"status.identityResiduals: their clients there are a residual for the owner of that Keycloak, nothing through a former URL " +
		"(identity.md, Cleaning up by hand)"; recordReplacedWarning != want {
		t.Errorf("recordReplacedWarning: %q", recordReplacedWarning)
	}
	names := make([]string, 0, 999)
	for i := range 999 {
		names = append(names, fmt.Sprintf("%03d", i)+strings.Repeat("r", 252))
	}
	full := fmt.Sprintf(recordReplacedWarning, cappedNames(names), strings.Repeat("p", 253))
	if len(full) > eventNoteMax {
		t.Errorf("the Warning with the longest names is %d bytes, over %d", len(full), eventNoteMax)
	}
	rec := events.NewFakeRecorder(1)
	(&SuiteReconciler{Recorder: rec}).warn(&lasuitev1alpha1.Suite{}, "IdentityRecordReplaced", recordReplacedWarning,
		cappedNames(names), strings.Repeat("p", 253))
	if note := <-rec.Events; !strings.HasSuffix(note, "a residual for the owner of that Keycloak, nothing through a former URL "+
		"(identity.md, Cleaning up by hand)") {
		t.Errorf("the cut Warning: ...%q", note[max(0, len(note)-120):])
	}
}

// lockSecond injects a mark of another Keycloak right before the second patch of the Secret of the client (S7).
type lockSecond struct {
	client.Client
	d       *d3
	patches *int
}

func (c lockSecond) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	if sec, ok := obj.(*corev1.Secret); ok && sec.Name == identity.OperatorClientSecretName("dev") {
		*c.patches++
		if *c.patches == 2 {
			cur := &corev1.Secret{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(sec), cur); err != nil {
				return err
			}
			cur.Annotations[annotationLegacyPending] = "url:https://other.example.org"
			if err := c.Update(ctx, cur); err != nil {
				return err
			}
		}
	}
	return c.Client.Patch(ctx, obj, p, opts...)
}

// TestTheSecondClearIsUnderTheLockToo (S7, REQUIRED): after a conflict, clearOwnMark writes again under the lock with the fresh
// resourceVersion: a mark of another Keycloak written right before that second write gives a conflict, and stays.
func TestTheSecondClearIsUnderTheLockToo(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	patches := 0
	d.r.Client = lockSecond{Client: d.c, d: d, patches: &patches}
	err := d.r.clearOwnMark(context.Background(), stale, tg)
	if patches != 2 || !apierrors.IsConflict(err) || d.annotations()[annotationLegacyPending] != "url:https://other.example.org" {
		t.Errorf("a mark written before the second clear: patches %d, err %v, mark %q", patches, err,
			d.annotations()[annotationLegacyPending])
	}
}

// failingReader fails every read.
type failingReader struct{}

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("fake read failure")
}

func (failingReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("fake read failure")
}

// TestTheClearGivesTheConflictBackWhenTheReadFails (R2's nit): a re-read that fails leaves the mark, and the conflict goes back to
// the pass, logged once with the words of a conflict.
func TestTheClearGivesTheConflictBackWhenTheReadFails(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	d.r.APIReader = failingReader{}
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
	err := d.r.clearOwnMark(ctx, stale, tg)
	mu.Lock()
	defer mu.Unlock()
	if !apierrors.IsConflict(err) || d.annotations()[annotationLegacyPending] != tg.marker ||
		strings.Count(logs.String(), "the next pass reads it again") != 1 {
		t.Errorf("a re-read that fails: err %v, mark %q, logs %q", err, d.annotations()[annotationLegacyPending], logs.String())
	}
}

// TestARecoveredClearSaysSoInTheLog (R2's nit): when clearOwnMark clears the mark on a fresh read, the log says so, never "the next
// pass reads it again".
func TestARecoveredClearSaysSoInTheLog(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
	if err := d.r.clearOwnMark(ctx, stale, tg); err != nil {
		t.Fatalf("the recovered clear: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "its mark is cleared on a fresh read") || strings.Contains(logs.String(), "the next pass") {
		t.Errorf("the log of a recovered clear: %q", logs.String())
	}
}

// TestARecordOfASecretWithNoDataNeverPanics (S8): a Secret of the client whose data a writer of Secrets emptied is written again,
// with no panic.
func TestARecordOfASecretWithNoDataNeverPanics(t *testing.T) {
	d := newD3(t)
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", "")
	s := mustCreds(t, d)
	s.Data = nil
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	creds := mustCreds(t, d)
	creds.Data = nil
	if err := d.r.markBootstrapped(context.Background(), creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
		Secret: "fake-new"}, testTarget().marker, false, keepLegacyMark); err != nil {
		t.Fatalf("the record of a Secret with no data: %v", err)
	}
	if got := mustCreds(t, d); string(got.Data[keyClientID]) != "lsn-operator-dev" || string(got.Data[keyClientSecret]) != "fake-new" {
		t.Errorf("the record: %v", got.Data)
	}
}

// notFoundDelete answers 404 to the delete of lsn-operator, as when another writer deleted it first, and removes it.
type notFoundDelete struct {
	keycloak.Admin
	f *keycloak.Fake
}

func (a notFoundDelete) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		return &keycloak.Error{Op: "delete client", Status: http.StatusNotFound, Message: "fake not found"}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestADeleteThatFindsNothingDeletedNothing (R2's nit): a 404 at the delete of lsn-operator means another writer deleted it: this call
// deleted nothing.
func TestADeleteThatFindsNothingDeletedNothing(t *testing.T) {
	d := newD3(t)
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, Secret: "fake-own", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	_, shared, deleted, err := d.r.removeLegacyClient(context.Background(), d.sp, notFoundDelete{Admin: d.fake, f: d.fake},
		"lsn-operator-dev")
	if err != nil || shared || deleted || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Errorf("a 404 at the delete: shared %v deleted %v err %v", shared, deleted, err)
	}
}

// TestASharedStepNeverSaysItRan (R2's nit): on a Keycloak that another platform of the cluster uses, the step asks nothing and deletes
// nothing: the pass never says that it ran.
func TestASharedStepNeverSaysItRan(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	s.Annotations[annotationLegacyPending] = managedTarget(d.sp, d.kc).marker
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
	other.Spec.Namespace = "lasuite-other"
	other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d.sp),
		RealmManagement: lasuitev1alpha1.RealmManagementManaged}
	if err := d.c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	why, note := d.pass()
	if why != "" || !strings.Contains(note, sharedLegacyNote) {
		t.Fatalf("no shared step: %q %q", why, note)
	}
	if strings.Contains(note, stepRanNote("lsn-operator-dev")) || d.fake.ClientByClientID(keycloak.MasterRealm,
		identity.LegacyOperatorClientID) == nil {
		t.Errorf("a shared step: note %q", note)
	}
}

// TestTheForeignNoteComesFirst (R1's nit): the note of a mark of another Keycloak comes before the texts of a refused admin, so that
// no cap of the message of IdentityReady cuts it.
func TestTheForeignNoteComesFirst(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", "url:https://old.example.org")
	note, _, err := d.r.finishBootstrapStep(context.Background(), d.sp, tg, mustCreds(t, d), keycloak.ClientCredentials{
		ClientID: "lsn-operator-dev", Secret: "fake-own"}, "fake-skipped-text")
	if err != nil || !strings.HasPrefix(note, foreignLegacyNote("url:https://old.example.org", tg)) ||
		!strings.Contains(note, "fake-skipped-text") {
		t.Errorf("the foreign note: err %v, note %.300q", err, note)
	}
}

// TestAStepOfD3SaysItInAnEvent (N-4 of lsn-main's addendum 1 on d11615fd): outside a move, a step that ran says it in an event of the
// platform too, which a later error of the pass does not drop.
func TestAStepOfD3SaysItInAnEvent(t *testing.T) {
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
	if why, _ := d.pass(); why != "" {
		t.Fatalf("the pass of the step: %q", why)
	}
	found := false
	for len(rec.Events) > 0 {
		if e := <-rec.Events; e == "Normal LegacyClientStepRan "+stepRanNote("lsn-operator-dev") {
			found = true
		}
	}
	if !found || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Errorf("no event of the step that ran")
	}
}

// TestAForeignMarkAtTheClearIsLoggedAsAConflict (mutant C50-other-mark-log): after a conflict at the clear, a re-read that finds a mark
// of another Keycloak leaves it, gives the conflict back, and logs it once with the words of a conflict.
func TestAForeignMarkAtTheClearIsLoggedAsAConflict(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations[annotationLegacyPending] = "url:https://other.example.org"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
	err := d.r.clearOwnMark(ctx, stale, tg)
	mu.Lock()
	defer mu.Unlock()
	if !apierrors.IsConflict(err) || d.annotations()[annotationLegacyPending] != "url:https://other.example.org" ||
		strings.Count(logs.String(), "the next pass reads it again") != 1 {
		t.Errorf("a foreign mark at the clear: err %v, mark %q, logs %q", err, d.annotations()[annotationLegacyPending], logs.String())
	}
}
