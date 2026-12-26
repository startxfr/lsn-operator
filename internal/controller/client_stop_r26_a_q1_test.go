/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 2d669478 (zz_reva26_q1_test.go), with three setups adapted to the fold:
// the sentence of S-B in TestRevA26ToRotateUnderTheDoubtLeavesAWayToCutTheSecret, the newcomer text of S2 in
// TestRevA26ATaggedNewcomerIsCopiedAndDeletedAtTheNextPass, and "; otherwise" in TestRevA26TheForeignNoteKeepsTheStripOfDInItsOtherwise.
// Adapted again (lsn-main's verdict on 2cf66ab0 + 35f05141): RA26-5 reads the hint with the stdin clause first (S1); RA26-9 reads the
// S2 sentence.

// Reviewer A (threat model of the text) of lsn-security's gate on 2d669478. Doc specs read identity.md (and getting-started.md);
// code-path specs show the mechanism behind a text. Fake data only (example.org, fake-* names).

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// RA26-1 (Q1 a). The copy residual bullet, as RH2 rewrote it, says "disable its former initial admin here (on a Keycloak that the
// operator runs, the user of <name>-keycloak-initial-admin; never a password changed in Keycloak only); change or disable the admins
// that your team gave it, unless another platform or a person uses them, or you cannot tell: tell its owner". On 5442041a the
// "unless ... tell its owner" covered both ("change their passwords ... or disable them here, unless ..."); now it follows the second
// clause only, so the disable of the former initial admin has no owner check. The bullet also covers a copy that is an external
// Keycloak (its parenthesis names the managed case only), whose master realm "is its owner's: offer this to that owner, who decides"
// (the master bullet of the same list): there the copied initial admin is a user of the customer's master realm, which a person or
// another platform may use (adminSecretRef included). Expected: FAILS on 2d669478.
func TestRevA26TheCopyResidualAsksTheOwnerBeforeItDisablesTheInitialAdmin(t *testing.T) {
	sec := tag26Section(t)
	if !strings.Contains(sec, "on an external Keycloak, master is its owner's: offer this to that owner, who decides") {
		t.Fatal("setup: the master bullet no longer gives an external master realm to its owner")
	}
	bullet := between(t, sec, "- After a copy of a Keycloak that this platform's operator ran",
		"- A former managed Keycloak after a switch")
	i := strings.Index(bullet, "disable its former initial admin here")
	if i < 0 {
		t.Fatalf("setup: %q", bullet)
	}
	clause := bullet[i:]
	j := strings.Index(clause, "; change or disable the admins that your team gave it")
	if j < 0 {
		t.Fatalf("setup: %q", bullet)
	}
	clause = clause[:j]
	if !strings.Contains(clause, "unless") && !strings.Contains(clause, "its owner") {
		t.Errorf("the copy residual disables the former initial admin with no owner check (on an external copy, a user of the "+
			"customer's master realm): %q", clause)
	}
}

// RA26-2 (Q1 e; misleading on a safety point). "To rotate", under the doubt of d, now says "Then neither regenerate the client nor
// delete this Secret.", with no other way. A rotation is also the answer to a client secret that may have leaked (create-realm and the
// admin roles of the realms of the Suites). "To stop the operator", a few lines below, regenerates the secret in Keycloak and keeps the
// Secret, which is safe under the doubt (TestRevA26ARegenerateUnderTheDoubtCopiesAndDeletesNothing): the two texts contradict each
// other, and a person who reads "To rotate" leaves a leaked secret valid for as long as the doubt lasts. Expected: FAILS on 2d669478.
func TestRevA26ToRotateUnderTheDoubtLeavesAWayToCutTheSecret(t *testing.T) {
	text := tag23Doc(t)
	rot := between(t, text, "To rotate the secret of the client, the operator running on:", "To stop the operator, in this order:")
	// Adapted: the sentence of S-B (lsn-main's addendum 1 on 2d669478) replaces the one that this spec found.
	if !strings.Contains(rot, "Then do not rotate; to cut a secret that may have leaked, regenerate it in Keycloak and keep this "+
		"Secret (**To stop the operator**).") {
		t.Fatalf("setup: %q", rot)
	}
	stop := between(t, text, "To stop the operator, in this order:", "Check the effect.")
	if !strings.Contains(stop, "then regenerate the secret of the client in Keycloak") {
		t.Fatalf("setup: %q", stop)
	}
	doubt := between(t, rot, "To rotate", "Otherwise,")
	if !strings.Contains(doubt, "To stop the operator") && !strings.Contains(doubt, "leak") {
		t.Errorf("under the doubt of d, To rotate forbids the regenerate and gives no way to cut a secret that may have leaked "+
			"(To stop the operator regenerates it, keeping the Secret): %q", doubt)
	}
}

// RA26-2, the mechanism. Under the doubt of d, in its worst case (an admin still works for the operator: the retire forgotten, the
// initial admin enabled) and with a tagged lsn-operator that holds the roles of a realm of another platform, a regenerate of the secret
// of lsn-operator-dev in Keycloak (the Secret kept) makes the operator log in with no admin, copy nothing and delete nothing over three
// passes: Keycloak answers unauthorized_client, which is never made again. PASSES on 2d669478 (it shows the mechanism).
func TestRevA26ARegenerateUnderTheDoubtCopiesAndDeletesNothing(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-platform-realm")
	changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" })
	d.logins = nil
	for i := range 3 {
		if why, _ := d.pass(); !strings.Contains(why, "(unauthorized_client)") {
			t.Fatalf("pass %d: why %q", i+1, why)
		}
	}
	kept := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	secret := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret
	if !kept || took || len(d.logins) != 0 || secret != "fake-regenerated" {
		t.Errorf("a regenerate under the doubt: lsn-operator kept %v, the other platform's roles taken %v, admin logins %v, "+
			"the regenerated secret kept %v", kept, took, d.logins, secret == "fake-regenerated")
	}
}

// RA26-3, the mechanism (Q1 c, Q2). After a delete of lsn-operator, the check lists another lsn-operator under another id (S1): the
// note says "the mark stays ... and the next pass looks again", and the doc "the event comes, and the mark and the admins stay". The
// newcomer is the proof of another writer of lsn-operator on this Keycloak (a v0.5 operator of another cluster, a person), which is the
// doubt of step d. The mark of this target is what makes the next pass run the step: when the newcomer is tagged, that pass copies its
// roles (here a realm that the other writer made with it) to lsn-operator-dev and deletes it, before any person reads the note. The
// code calls this "fail closed until a pass finds none"; it fails closed for the admins only. PASSES on 2d669478 (the mechanism).
func TestRevA26ATaggedNewcomerIsCopiedAndDeletedAtTheNextPass(t *testing.T) {
	d := revb23StepSetup(t)
	done := false
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin {
		return revb25Reappears{Admin: a, f: d.fake, tagged: true, done: &done}
	})
	rec := tag29Recorder(d)
	_, note1 := d.pass()
	if !done || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatalf("setup: no newcomer (done %v)", done)
	}
	if !strings.Contains(note1, "another client lsn-operator appeared since, under another id") ||
		!strings.Contains(note1, "the next pass copies its roles and deletes it") { // adapted: S2 of lsn-main's verdict on 2d669478
		t.Fatalf("setup: note %q", note1)
	}
	e1, o1 := revb24Drain(rec)
	// The other writer makes a realm with its lsn-operator before the next pass.
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
	_, note2 := d.pass()
	e2, o2 := revb24Drain(rec)
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-cluster-realm")
	t.Logf("pass 1: events %d/%d, note %.200q", e1, o1, note1)
	t.Logf("pass 2: events %d/%d, newcomer deleted %v, its realm roles taken %v, note %.200q", e2, o2, gone, took, note2)
	if !gone || !took {
		t.Errorf("the mechanism: the newcomer deleted %v, its realm roles taken by lsn-operator-dev %v", gone, took)
	}
}

// RA26-3 (Q1 c; misleading on a safety point). The newcomer texts announce the next pass, which acts on that newcomer (above), and
// never name step d: the code notes of the newcomer (after a 2xx and after a 404) and the doc sentence. Expected: FAILS on 2d669478.
func TestRevA26TheNewcomerTextsGiveStepDBeforeTheNextPassActs(t *testing.T) {
	ctx := context.Background()
	texts := map[string]string{
		"note after a 2xx": legacyStepErrNote(ctx, "lsn-operator-dev", true, &legacyNewcomer{}),
		"note after a 404": legacyStepErrNote(ctx, "lsn-operator-dev", false, &legacyNewcomer{}),
		"doc": between(t, tag23Doc(t), "listed under another id, another `lsn-operator` appeared since",
			"A delete with no verdict"),
	}
	for name, text := range texts {
		if !strings.Contains(text, "step d") && !strings.Contains(text, "no admin") {
			t.Errorf("%s: another writer of lsn-operator is said, and the next pass is announced with no gate of step d: %q", name,
				text)
		}
	}
}

// RA26-4 (Q1 c, low; the class of RA25-4). foreignLegacyNote, the note of every pass under the mark of another Keycloak, now stops in
// doubt (RH4); its "otherwise" goes straight to step c ("give lsn-operator-<platform> a new secret by the delete of the Secret"), with
// no strip of step d ("Otherwise, before any admin works for the operator: remove from that lsn-operator the <realm>-realm roles of
// the realms that the records of this platform's Suites do not name"). Expected: FAILS on 2d669478.
func TestRevA26TheForeignNoteKeepsTheStripOfDInItsOtherwise(t *testing.T) {
	d := between(t, tag26Section(t), "- **d.**", "- **b.**")
	if !strings.Contains(d, "Otherwise, before any admin works for the operator: remove from that `lsn-operator` the "+
		"`<realm>-realm` roles of the realms that the records of this platform's Suites do not name") {
		t.Fatalf("setup: d has no strip: %q", d)
	}
	note := foreignLegacyNote("url:https://old.example.org", tag32Managed())
	i := strings.Index(note, "; otherwise") // adapted: "; otherwise, after the strip of step d (...)"
	j := strings.Index(note, "by the delete of the Secret")
	if i < 0 || j < i {
		t.Fatalf("setup: %q", note)
	}
	if seg := note[i:j]; !strings.Contains(seg, "do not name") && !strings.Contains(seg, "remove from") {
		t.Errorf("the otherwise of the foreign note skips the strip of step d before the delete of the Secret: %q", seg)
	}
}

// RA26-4, the mechanism. On a copy with the mark of another Keycloak, a person follows the otherwise of the foreign note (no platform
// logs in with lsn-operator, so no doubt): c, the delete of the Secret with an admin given in the same step. The next pass runs the
// check of D3 and copies every <realm>-realm role of the copied lsn-operator, the realm of a platform of the former server included, to
// lsn-operator-dev. PASSES on 2d669478 (the mechanism; the strip of d would have kept that realm out).
func TestRevA26TheForeignNoteOtherwiseCopiesEveryRealmRole(t *testing.T) {
	d := revA24Copy(t, "url:https://old.example.org", false)
	if why, _ := d.pass(); why == "" {
		t.Fatal("setup: an admin worked on the copy")
	}
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if why != "" || !gone || !took {
		t.Errorf("the mechanism: why %q, lsn-operator gone %v, the former platform's realm roles taken %v; note %.300q", why, gone,
			took, note)
	}
}

// revA26StepNote is the note of a pass under the mark of this target (a step that failed, a move left half way), after step d was
// followed for a doubt (no bootstrap-admin Secret, the initial admin disabled), with a tagged lsn-operator that holds the roles of a
// realm of another platform.
func revA26StepNote(t *testing.T) (*d3, string) {
	t.Helper()
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-platform-realm")
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	d.initial = true
	why, note := d.pass()
	if why != "" {
		t.Fatalf("why %q", why)
	}
	return d, note
}

// RA26-5 (Q1 c, NIT). Under the mark of this target, the note of every pass asks for an admin ("unless the admins were revoked on
// purpose, give an admin of the master realm in the Secret dev-keycloak-bootstrap-admin ..."), with no gate of step d: the fold put
// "after step d above" before that hint in the refused branch only. An admin given there runs the step at the next pass (below).
// Expected: FAILS on 2d669478.
func TestRevA26TheStepNoteUnderThisMarkAsksForAnAdminWithNoGate(t *testing.T) {
	_, note := revA26StepNote(t)
	// Adapted (S1 of lsn-main's verdict on 2cf66ab0 + 35f05141): the stdin clause comes before the name of the Secret.
	ask := strings.Index(note, "give an admin of the master realm, its password from stdin and never in --from-literal, in the "+
		"Secret dev-keycloak-bootstrap-admin")
	if ask < 0 {
		t.Fatalf("setup: %q", note)
	}
	if g := strings.Index(note, "step d"); g < 0 || g > ask {
		t.Errorf("the note asks for an admin under the mark of this target with no gate of step d: %q", note)
	}
}

// RA26-5, the mechanism: the admin that the note asks for runs the step at the next pass. PASSES on 2d669478.
func TestRevA26TheAdminThatTheStepNoteAsksForRunsTheStep(t *testing.T) {
	d, _ := revA26StepNote(t)
	d.give()
	d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if !gone || !took {
		t.Errorf("the mechanism: lsn-operator gone %v, the other platform's realm roles taken %v", gone, took)
	}
}

// revA26ReasonOf is the reason of a pass whose recorded client gets loginErr from Keycloak, on a Keycloak that the operator runs.
func revA26ReasonOf(t *testing.T, loginErr error) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
		Annotations: map[string]string{annotationBootstrapped: target.marker}},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID("dev")), keyClientSecret: []byte("fake")}}).Build()
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return refusing{Admin: f, refuse: func() bool { return true }, err: loginErr}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// RA26-6 (Q1 e, NIT). On a Keycloak that the operator runs, every other reason of clientWorks now starts with the gate and
// "otherwise, follow identity.md, A refused client:", a no answer (a 503) and a 401 of something in front of Keycloak included. The guide
// says of those: "the next pass asks again by itself; if it lasts, check Keycloak and what stands in front of it". The reason sends a
// transient to the way out (a delete of the Secret and an admin password through etcd). Expected: FAILS on 2d669478.
func TestRevA26ANoAnswerIsNotSentToTheWayOut(t *testing.T) {
	if !strings.Contains(tag23Doc(t), "No verdict (a login or a lookup with no answer, another 401 than `invalid_request`): the next "+
		"pass asks again by itself") {
		t.Fatal("setup: the guide no longer says what a no verdict is")
	}
	for name, e := range map[string]error{
		"503": &keycloak.Error{Op: "log in to the master realm", Status: http.StatusServiceUnavailable, Login: true},
		"a 401 of a gateway": &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized,
			Login: true},
	} {
		why := revA26ReasonOf(t, e)
		if strings.Contains(why, "follow identity.md, A refused client: ") {
			t.Errorf("%s: a reason with no verdict is sent to the way out of A refused client: %q", name, why)
		}
	}
}

// RA26-7 (Q1 e, NIT). S7 aligned The console (an admin of your own through the console of an admin that works; bootstrap-admin only
// when no admin works, with every node of Keycloak stopped); getting-started.md still says "make a permanent admin for the console with
// the Keycloak command bootstrap-admin before you rely on it" (and bootstrap-admin makes a temporary one). Expected: FAILS on 2d669478.
func TestRevA26GettingStartedAgreesWithTheConsole(t *testing.T) {
	// Adapted to the SHOULD-high of lsn-main's verdict on 8b26bd37: The console keeps the released route and names the residual of
	// the stopped nodes; getting-started.md restores its released sentence and points to that residual.
	// Adapted again (lsn-main's addendum 1 on 447957c4): the residual is its binding sentence, in The console and getting-started.md.
	const residual = "this guide has no supported step to stop every node there: that route is a residual for v0.12."
	if !strings.Contains(tag23Doc(t), residual) {
		t.Fatal("setup: The console no longer names the residual of the stopped nodes")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "getting-started.md"))
	if err != nil {
		t.Fatal(err)
	}
	gs := strings.Join(strings.Fields(string(raw)), " ")
	if !strings.Contains(gs, residual) || strings.Contains(gs, "only when no admin works") {
		t.Errorf("getting-started.md sends every reader to bootstrap-admin, which identity.md now limits to no admin working and " +
			"every node of Keycloak stopped")
	}
}

// RA26-8 (Q1 e, NIT), the mechanism. S7 asks for "every node of Keycloak stopped" before bootstrap-admin on a Keycloak that the
// operator runs; the operator renders that Keycloak with one instance at least (and the API takes no 0), and the guide gives no step
// that stops it. PASSES on 2d669478 (the mechanism).
func TestRevA26TheOperatorKeepsOneNodeOfItsKeycloak(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	kc := identity.Keycloak(sp, identity.DBConnection{}, identity.IngressTrust{}, identity.KeycloakTLS{})
	n, found, err := unstructured.NestedInt64(kc.Object, "spec", "instances")
	if err != nil || !found || n < 1 {
		t.Errorf("instances %d found %v err %v", n, found, err)
	}
	t.Logf("a SuitePlatform with no instances renders a Keycloak with %d instance(s)", n)
}

// RA26-9 (Q1 d, NIT). The answer to the note of an initial admin refused "but not as a disabled account" is "Put its new password in
// the Secret <name>-keycloak-initial-admin, or accept the note"; RH2 added the disable for the doubt of d only. Outside that doubt,
// "accept the note" keeps, as an accepted state, an initial admin enabled with a password changed in Keycloak only (the rule of RH2 is
// disable, never change), when a disable in Keycloak would be recorded at the next pass. Expected: FAILS on 2d669478.
func TestRevA26AnInitialAdminChangedInKeycloakOnlyIsDisabledNotAccepted(t *testing.T) {
	// Adapted (N1 of lsn-main's addendum 1 on 447957c4): the answer is the disable, and the Secret is never written by hand.
	// Adapted again (S2 of lsn-main's verdict on 2cf66ab0 + 35f05141): the answer names the initial admin of this Keycloak.
	s := between(t, tag23Doc(t), "`IdentityReady` is `False` with a reason. Disable the initial admin of this Keycloak",
		"The record is on the Secret")
	head := s
	if strings.Contains(tag23Doc(t), "Put its new password in the Secret `<name>-keycloak-initial-admin`") {
		t.Errorf("the guide writes the Secret of the initial admin by hand again: %q", s)
	}
	if strings.Contains(head, "or accept the note") && !strings.Contains(head, "disable") {
		t.Errorf("outside the doubt of d, the guide accepts an initial admin changed in Keycloak only, enabled: %q", s)
	}
}
