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

// TestTheFormerManagedKeycloakIsKeptInDoubt (MUST A): the managed Keycloak left after a switch is read through its Route or Ingress;
// anything in front of it that the external URL reaches is the live server; it goes only under the guard, and in doubt it is kept,
// its database never deleted.
func TestTheFormerManagedKeycloakIsKeptInDoubt(t *testing.T) {
	text := tag23Doc(t)
	s := between(t, text, "The address to read for a managed Keycloak", "The realms of the Suites and their clients do not tell")
	for _, want := range []string{
		"its Route (its Ingress on Kubernetes), not its Service.",
		"If the test key of 2 shows through that address, or the external URL reaches that Keycloak in any way (its Route or " +
			"Ingress, a second Route, or a proxy, a WAF, a CDN or a gateway in front of them), it is the live server: keep it.",
		"Otherwise, once the clean-up is done and the guard has passed for that address and its database, delete them, or keep " +
			"them offline.",
		"In doubt, keep them, as a residual of the doubt (3): take them offline only after the test key, read through that " +
			"address, does not show there (scale the Keycloak resource to zero, or remove its Route or Ingress), and never delete " +
			"its database.",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"in doubt, delete", "In doubt, delete", "unless the external URL is its own Route"} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q", bad)
		}
	}
}

// TestNothingOfAnotherPlatformIsChangedWithoutItsOwner (MUST B): the steps of a copy, the guard and the clean-up of another Keycloak
// never change the admin, the client or the stop of another platform behind its owner's back.
func TestNothingOfAnotherPlatformIsChangedWithoutItsOwner(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"1. change the passwords of the admins of the master realm, and delete only those that no platform of any cluster and no " +
			"person uses now. For an admin that a platform uses, its Secret gets the new password first: for this platform, as in " +
			"the guard; for another platform, tell its owner, who changes it in its own Secret first;",
		"5. in master: add active generated keys (`rsa-generated`, `rsa-enc-generated`, `hmac-generated`, `aes-generated`) and " +
			"delete the copied key providers, but keep the passive test key until the clean-up is done; sign out its sessions; " +
			"regenerate the secrets of the other confidential clients that no platform uses. For the `lsn-operator-<p>` of another " +
			"platform on this Keycloak, tell its owner, who gives it a new secret through its own way out (**A new bootstrap**); " +
			"never regenerate `lsn-operator` while a platform still on `v0.5` logs in with it (that is a stop: **To stop the " +
			"operator**).",
		"3. whatever your records say: if the master realm of the new Keycloak has a user with the former admin's " +
			"name, and that user is the admin that this platform's operator uses (its `adminSecretRef`; on a Keycloak " +
			"that the operator runs, the initial admin `<name>-keycloak-initial-admin` while it is not retired, or a " +
			"bootstrap-admin Secret that waits; never a bootstrap-admin Secret on an external Keycloak), put the new " +
			"password in that Secret (from stdin, as in **A refused client** or **A new bootstrap**) and change it in " +
			"Keycloak, then check a login with it, all before step 3 of **A copy**. If another platform uses that " +
			"user, tell its owner, who does the same in its own Secret. Any other user of that name: change it in " +
			"Keycloak only;",
		"and change the password of that admin (or delete that admin), unless another platform still on the former Keycloak logs " +
			"in with that admin: then keep it, and tell its owners. The delete of its Secret revokes nothing.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"(or delete those that the platform does not use now)", "regenerate the secrets of its other " +
		"confidential clients"} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q", bad)
		}
	}
}

// TestARedirectIsTheSameKeycloakOnlyWithRecordsOfARename (MUST C): a redirect from the former URL to the new one never makes the same
// Keycloak by itself: the records decide, a copy behind it is a copy, a new Keycloak behind it is another one, no record is a doubt.
func TestARedirectIsTheSameKeycloakOnlyWithRecordsOfARename(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"If it prints the same path on the new URL, the former host now sends there: never delete anything " +
			"through it. The former server may still run behind it. It is the same Keycloak only when your records " +
			"show one server renamed (the same server and the same database); a copy behind a redirect is **A copy**, " +
			"a new Keycloak behind one is **Another Keycloak**, and with no record of it, a doubt (3). Take the " +
			"former server at the address that your records give for it, under the guard. If the address of your " +
			"records is the redirecting name itself, guard step 4 stops: a doubt (3).",
		"(a redirect to the new URL counts only with records of one server renamed)",
		"a redirect from the former URL to the new one counts only with records of one server renamed; a former server on the " +
			"same database is the same Keycloak too",
		"to read where any redirect with a `Location` points (note its host and path only: it may carry user " +
			"information or a token), under the same rules:",
		"'<former-url>/realms/master/protocol/openid-connect/certs' | command cat -vet`",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"(a rename), the former URL reaches the live server", "and your records decide between the same " +
		"Keycloak and a copy. Both"} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q", bad)
		}
	}
}

// TestTheTag25DocSentences (S1, S2, S5, S6 and the nits of lsn-main's verdict on d11615fd).
func TestTheTag25DocSentences(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// S1.
		"with a mark of another Keycloak, `lsn-operator-<platform>` of this Keycloak has the secret of the former one;",
		"Whatever the case, under a doubt too, give `lsn-operator-<platform>` of this Keycloak a new secret before any login at a " +
			"former address: note the mark (the names only), then delete the Secret with an admin that works (**A new " +
			"bootstrap**); on a Keycloak that the operator runs, after step 2 of **A copy** on any `lsn-operator` there.",
		// S2.
		"On a Keycloak that the operator runs, do step 2 of **A copy** before the platform names the copy: a switch makes the " +
			"next pass a bootstrap, whose check runs the step of the client of `v0.5`;",
		// S5.
		"an entry `EndpointChanged` or `RecordMismatch`, or a delete that a note of the operator names",
		"A realm of another Keycloak (`RecordMismatch`, `EndpointChanged`) is cleaned up at the address that your records give for " +
			"that Keycloak, under the guard of **The step of `v0.5` on a former Keycloak**, never through an address where the " +
			"test key of the new Keycloak shows:",
		// S6.
		"or another database that its owner showed (another server on the same database is the same Keycloak)",
		"its owner shuts it down or proves that it is another server on another database.",
		// The nits of R3.
		"or a Keycloak resource made again on its own database kept in place;",
		"or a database restored on another server or replicated there, then cut off (no replication running),",
		"When only its database or disks are kept, delete them under the guard, or keep them offline: they hold " +
			"`lsn-operator-<platform>`, `lsn-operator` and the admins with their secrets.",
		"an admin that you made (**The console**), never the initial admin, which is not retired while a mark is there",
		"A browser proxy (a PAC file, a TLS-inspecting proxy) or a CA added to the browser is a doubt (3).",
		"| command jq -r '.keys[].kid | strings' | command cat -vet`",
		"before any command on a Secret, check the current context with `KUBERC=off command kubectl config current-context`, or " +
			"name it with `--context`",
		// The nits of R1.
		"an empty file, or a misspelled field (only a `kuberc:` warning), leaves the policy out: check that kubectl prints no " +
			"`kuberc:` line;",
		"`impersonation` included when the copied client holds it, a residual as the others of this list",
		"after a copy, the delete of the Secret at step 3 of **A copy** has already removed it",
		// S3 and S4.
		"Keys list with its default filter (named `Active keys` in Keycloak 26.0.0, where it lists every key; the control read " +
			"proves that the view shows the passive test key). The `Passive keys` filter hides the former server's active keys: " +
			"never use it for the positive read; read it in addition for read 3 if you like:",
		"and run the read of 1 on the address you log in at, right before; the positive read below uses a `kid` that this read " +
			"printed, and \"the former host\" in 4 is the host of that address.",
		"on a Keycloak that the operator runs, do step 2 of **A copy** before the platform names the copy (a switch makes the next " +
			"pass a bootstrap, whose check copies every `<realm>-realm` role of a tagged `lsn-operator` and deletes it, and so does " +
			"the delete of the Secret below); then switch the platform, then delete the Secret",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// TestTheRecordReplacedWarningKeepsItsGuard (S5): the Warning IdentityRecordReplaced puts the place and the guard before the order,
// and fits capNote with the longest names (a realm of 255 bytes, so many realms that the list is cut, a platform of 253).
func TestTheRecordReplacedWarningKeepsItsGuard(t *testing.T) {
	if want := "realms %s were recorded on another Keycloak than that of SuitePlatform %s now, and are in its " +
		"status.identityResiduals: at the address of your records, under the guard of identity.md, remove the clients of this " +
		"Suite there by hand"; recordReplacedWarning != want {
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
	if note := <-rec.Events; !strings.HasSuffix(note, "under the guard of identity.md, remove the clients of this Suite there by hand") {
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
	if err != nil || !strings.HasPrefix(note, foreignLegacyNote("url:https://old.example.org")) ||
		!strings.Contains(note, "fake-skipped-text") {
		t.Errorf("the foreign note: err %v, note %.300q", err, note)
	}
}

// TestTheTag25AddendumSentences (lsn-main's addendum 1 on d11615fd): the sentences that the specs of the reviewers do not pin.
func TestTheTag25AddendumSentences(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// S2, in A new bootstrap, where the hint of the operator sends a person.
		"- **A new bootstrap.** On a Keycloak that the operator runs, after a copy, step 2 of **A copy** comes before any admin is " +
			"given (the first bootstrap with an admin runs the check of the client of `v0.5`).",
		// MUST A.
		"Keep them while another platform, of this cluster or another, uses that Keycloak (its Route or Ingress as its external " +
			"URL), and tell their owners. Delete its database only when your records show that the external Keycloak runs on another " +
			"database (guard step 1); never in doubt.",
		// MUST C.
		"(note its host and path only: it may carry user information or a token)",
		"If the address of your records is the redirecting name itself, guard step 4 stops: a doubt (3).",
		// N-6.
		"a 3xx with no `Location` is not followed, and curl prints its body;",
		"a `kid` that holds a newline prints as two lines, which only adds kids (the safe direction);",
		// N-7.
		"(a mark of another Keycloak shows it; no mark does not prove that it was)",
		// N-1.
		"as long as the former copy, its database or its backups keep those realms, whoever holds them signs tokens that the live " +
			"realms accept, and logs in there as those clients.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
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
