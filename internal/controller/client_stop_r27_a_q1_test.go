/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 447957c4 (zz_reva27_q1_test.go), as given unless said below.
// Adapted anchors (N1 of lsn-main's addendum 1: the Secret of the initial admin is never written by hand):
// - TestRevA27ARefusedInitialAdminAtTheCheckOffersTheDisable: the setup reads the N1 sentence of identity.md ("Disable it in
//   Keycloak (with an admin that you made: **The console**); the operator then records it as retired;") in place of "Put its new
//   password in the Secret ...", and the note "disable that admin in Keycloak" in place of "restore the initial admin in
//   the Secret ..."; the spec also requires that neither the doc nor the note offers that restore.
// - TestRevA27TheInitialAdminStdinFormDoesNotDeleteTheKeycloakOperatorSecret: with the pointer gone, the setup requires its
//   absence, then the check of a rule that keeps the Secret runs as given.
// - TestRevA27NoAdminWorksHasOneRuleOnAManagedKeycloak (lsn-main's ruling on 2cf66ab0, agreed with lsn-security): its setup pinned
//   the unscoped stop in both blocks. Step d keeps that setup; The console must hold the stop under the doubt of step d, and the spec
//   fails if the unscoped stop is still there. The 4 conflict checks stay as given.
// - lsn-main's verdict on 2cf66ab0 + 35f05141: RA27-2 reads the S2 sentence ("Disable the initial admin of this Keycloak: check in the master realm
//   that it is that user ...") in the doc and in the note; RA27-3 reads "the way out: delete the Secret" case folded (after the doubt
//   of a revocation, an external Keycloak gives it in lower case); RA27-6 reads the S3 wait ("give an admin that you made in the
//   Secret ...") in place of "an admin of the master realm is needed".

// Reviewer A (threat model of the text) of lsn-security's gate on 8b26bd37. Doc specs read identity.md and getting-started.md;
// code-path specs show the mechanism behind a text. Fake data only (example.org, fake-* names).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// RA27-1 (Q1 e). The fold adds, in step d and in The console, "On a Keycloak that the operator runs, if no admin works, keep the mark,
// give no admin, tell the owners and stop." with no scope of the doubt, while the same two blocks keep "the `bootstrap-admin` command of
// Keycloak only when no admin works" (and d is about a Keycloak that the operator runs only). Both rules apply to the same state (a
// Keycloak that the operator runs, no admin that works): one sends the reader to bootstrap-admin, the other stops. getting-started.md
// (a managed Keycloak, no switch, no mark) now sends every reader to "the Keycloak command `bootstrap-admin` only when no admin works,
// as **The console** of that section says", and The console stops that very reader; A new bootstrap still says that "the temporary
// admin of `bootstrap-admin` ... does the job" on a Keycloak that the operator runs. Expected: FAILS on 8b26bd37.
func TestRevA27NoAdminWorksHasOneRuleOnAManagedKeycloak(t *testing.T) {
	text := tag23Doc(t)
	const stop = "On a Keycloak that the operator runs, if no admin works, keep the mark, give no admin, tell the owners and stop."
	blocks := map[string]string{
		"step d":      between(t, text, "- **d.** On a Keycloak that the operator runs, before b and c.", "- **b.**"),
		"The console": between(t, text, "- **The console.**", "- **A new bootstrap.**"),
	}
	const scoped = "Under the doubt of step d of **The step of `v0.5` on a former Keycloak**, on a Keycloak that the operator runs, if " +
		"no admin works, keep the mark, give no admin, tell the owners and stop."
	if !strings.Contains(blocks["step d"], stop) {
		t.Fatalf("setup: step d no longer has the stop of S3: %q", blocks["step d"])
	}
	if c := blocks["The console"]; !strings.Contains(c, scoped) || strings.Contains(c, stop) {
		t.Errorf("The console: the stop is not said under the doubt of step d only: %q", c)
	}
	for name, b := range blocks {
		for _, allow := range []string{"`bootstrap-admin` command of Keycloak only when no admin works",
			"the Keycloak command `bootstrap-admin` only when no admin works"} {
			if strings.Contains(b, allow) {
				t.Errorf("%s: %q and %q both hold on a Keycloak that the operator runs (no scope of the doubt on either)", name,
					allow, stop)
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "getting-started.md"))
	if err != nil {
		t.Fatal(err)
	}
	gs := strings.Join(strings.Fields(string(raw)), " ")
	if strings.Contains(gs, "`dev-keycloak-initial-admin` in `lasuite-dev`") &&
		strings.Contains(gs, "the Keycloak command `bootstrap-admin` only when no admin works, as **The console** of that section says") {
		t.Errorf("getting-started.md (a Keycloak that the operator runs) sends the reader to bootstrap-admin when no admin works, " +
			"which The console forbids there")
	}
	nb := between(t, text, "- **A new bootstrap.**", "It never disables that admin: it is yours.")
	if strings.Contains(nb, "On a Keycloak that the operator runs, give an admin of the master realm in a Secret") &&
		strings.Contains(nb, "The temporary admin of `bootstrap-admin`, with another user name than the initial one, does the job") {
		t.Errorf("A new bootstrap: the temporary admin of bootstrap-admin is the admin to give on a Keycloak that the operator runs, " +
			"while The console stops when no admin works there")
	}
}

// RA27-2 (Q1 d; RA26-9 folded in the doc only). An initial admin whose password was changed in Keycloak, at the check of the client of
// v0.5 (no mark; a given Secret there that the operator did not use, so the check tries the initial admin only, and the text is in the
// note of that given Secret): the note of the operator says "unless step d ..., restore the initial admin in the Secret ...
// (its password from stdin ...); or check by hand that the client lsn-operator ... is gone". identity.md says for that very case "Put
// its new password in the Secret ... or disable it in Keycloak; never while step d ...: there, disable that admin in Keycloak instead".
// The code never offers the disable: its other way, a check by hand, keeps an initial admin enabled with a password changed in
// Keycloak only (what RA26-9 removed from the doc), and under the doubt of d it does not say that this admin must be disabled (step
// d: "the initial admin of `<name>-keycloak-initial-admin` disabled there"). Expected: FAILS on 8b26bd37.
func TestRevA27ARefusedInitialAdminAtTheCheckOffersTheDisable(t *testing.T) {
	doc := tag23Doc(t)
	if !strings.Contains(doc, "Disable the initial admin of this Keycloak: check in the master realm that it is that user") ||
		strings.Contains(doc, "Put its new password in the Secret `<name>-keycloak-initial-admin`") {
		t.Fatal("setup: identity.md no longer offers the disable, or offers the restore again")
	}
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired) // the retire is still to do
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	d.initial, d.plain = true, true // its password was changed in Keycloak: a wrong password, the account enabled
	d.give()                        // a given Secret that the operator did not use: the check tries the initial admin only
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "disable the initial admin of this Keycloak") || strings.Contains(note, "restore the initial") {
		t.Fatalf("setup: why %q, note %q", why, note)
	}
	if !strings.Contains(note, "disable it in Keycloak") && !strings.Contains(note, "disable that admin in Keycloak") &&
		!strings.Contains(note, "disable the initial admin of this Keycloak") {
		t.Errorf("the note of a changed initial admin never offers its disable (identity.md does); its other way keeps it enabled "+
			"with a password changed in Keycloak only: %q", note)
	}
}

// RA27-3 (Q1 a, a corner that fails open; the sentence is the MUST's, its shape predates it). The reason of unauthorized_client says
// "With a platform of the same name on this Keycloak, the way out moves the refusal to the other one: stop, and tell the owners of
// both; ...", then "If you did not change the client or its secret, ask who did (it may be a stop)." and the way out. identity.md says
// "First rule out a platform of the same name on this Keycloak." The reason has neither "rule out" nor "or you cannot tell": a person
// who cannot tell whether another cluster's platform of the same name logs in with lsn-operator-<name> reads no stop, and the way out
// (a new random secret for that shared client) cuts the other platform: on an external Keycloak no gate comes before it, and on a
// managed one the gate of d is about lsn-operator, not about this client. Expected: FAILS on 8b26bd37.
func TestRevA27APlatformOfTheSameNameThatYouCannotRuleOutStops(t *testing.T) {
	if !strings.Contains(tag23Doc(t), "First rule out a platform of the same name on this Keycloak.") {
		t.Fatal("setup: the doc no longer says to rule it out first")
	}
	for name, external := range map[string]string{"managed": "", "external": "fake-admin-ref"} {
		why := revb25UnauthorizedWhy(t, "dev", "lasuite-dev", external, "")
		clause := between(t, why, "the way out moves the refusal to the other one", "If you did not change the client or its secret")
		if !strings.Contains(strings.ToLower(why), "the way out: delete the secret lasuite-dev/dev-keycloak-operator-client") {
			t.Fatalf("setup %s: %q", name, why)
		}
		if !strings.Contains(clause, "or you cannot tell") && !strings.Contains(why, "rule out a platform of the same name") {
			t.Errorf("%s: the stop for a platform of the same name holds only when one is known, never when you cannot tell: %q",
				name, clause)
		}
	}
}

// RA27-4 (Q1 e, NIT). Every doc gate now goes on "Otherwise, after the strip of step d, ..." (RA26-4). The gate before it is scoped to
// "a Keycloak that the operator runs", so a reader on an external Keycloak takes the "Otherwise" branch, and step d says "On a Keycloak
// that the operator runs, before b and c": the strip that the branch waits for is not defined there (on an external Keycloak the client
// of v0.5 goes by hand, from its role grant on). The code says it on a Keycloak that the operator runs only (stepDGate returns "" on an
// external one). Expected: FAILS on 8b26bd37 (6 places).
func TestRevA27TheStripOfDIsNotAskedOnAnExternalKeycloak(t *testing.T) {
	text := tag23Doc(t)
	low := strings.ToLower(text)
	n, unscoped := 0, 0
	for i := 0; ; {
		j := strings.Index(low[i:], "otherwise, after the strip of step d")
		if j < 0 {
			break
		}
		at := i + j
		n++
		next := low[at+len("otherwise, after the strip of step d"):]
		if !strings.HasPrefix(next, " (on a keycloak that the operator runs") && !strings.HasPrefix(next, " on a keycloak that the operator runs") {
			unscoped++
			t.Logf("unscoped: %q", text[max(0, at-120):min(len(text), at+80)])
		}
		i = at + 1
	}
	if n < 6 {
		t.Fatalf("setup: %d gates with the strip", n)
	}
	if unscoped != 0 {
		t.Errorf("%d of %d \"otherwise, after the strip of step d\" are read on an external Keycloak too, where step d does not apply",
			unscoped, n)
	}
}

// RA27-5 (Q1 e; a manual procedure; the effect on the Keycloak operator is not verified). The fold gives the password of the initial
// admin a stdin form by pointer: identity.md "Put its new password in the Secret `<name>-keycloak-initial-admin` (its password from
// stdin, as in **A new bootstrap**)", and the note of the operator "(its password from stdin, as for the other admin Secrets:
// identity.md, A new bootstrap)". The form of A new bootstrap is a create of a Secret that the reader makes, after "Delete a Secret of
// that name first if one is there (...): an AlreadyExists is never a reason for an apply or an edit". The Secret of the initial admin
// is there (its password was changed in Keycloak, the Secret was not) and is the Keycloak operator's (identity.InitialAdminSecretName:
// "the Secret where the Keycloak operator writes the initial admin"): followed to the letter, the pointer deletes and re-creates
// another component's Secret (its labels, annotations and owner reference gone, the Keycloak operator free to write it again in
// between). No form for that Secret is given. Expected: FAILS on 8b26bd37.
func TestRevA27TheInitialAdminStdinFormDoesNotDeleteTheKeycloakOperatorSecret(t *testing.T) {
	text := tag23Doc(t)
	nb := between(t, text, "- **A new bootstrap.**", "It never disables that admin: it is yours.")
	if !strings.Contains(nb, "Delete a Secret of that name first if one is there") ||
		!strings.Contains(nb, "an AlreadyExists is never a reason for an apply or an edit") {
		t.Fatalf("setup: the form of A new bootstrap changed: %q", nb)
	}
	if strings.Contains(text, "Put its new password in the Secret `<name>-keycloak-initial-admin`") {
		t.Fatal("setup: the pointer is back")
	}
	// A form of its own for that Secret (it holds no `kubectl ... <name>-keycloak-initial-admin` command), or a rule that keeps it.
	ownForm := strings.Contains(text, "secret generic <name>-keycloak-initial-admin") ||
		strings.Contains(text, "never delete the Secret `<name>-keycloak-initial-admin`") ||
		strings.Contains(text, "do not delete the Secret `<name>-keycloak-initial-admin`")
	if !ownForm {
		t.Errorf("the stdin form of the initial admin points to A new bootstrap, whose form deletes the Secret of that name first: " +
			"followed for `<name>-keycloak-initial-admin`, it deletes and re-creates the Keycloak operator's Secret")
	}
}

// RA27-6 (Q1 c, Q3: a phrase variant outside adminAsk). After a switch to a new Keycloak resource (a new marker, so no client is recorded
// for it) with a foreign mark, while the Secret of the initial admin is not there (the Keycloak operator has not written it yet, or it
// was deleted, for instance by the form of RA27-5), the reason is "waiting for the initial admin of Keycloak (Secret ...): an admin of
// the master realm is needed": an ask for an admin, with no gate of step d and no clause of the mark. It holds none of the words of the
// tripwire ("bootstrap-admin", "delete the Secret", "give an admin") nor of the matrix (tag30Asks), and no state of tag30States has no
// record of the client. A bootstrap-admin Secret given on that ask bootstraps the client before d decides. Expected: FAILS on 8b26bd37.
func TestRevA27TheWaitForTheInitialAdminAsksThroughTheGate(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid-new")
	target := managedTarget(sp, kc)
	// The Secret of the client survived the switch: recorded for the former Keycloak resource, with its mark.
	ann := map[string]string{annotationBootstrapped: "kc-uid-old", annotationLegacyPending: "kc-uid-old"}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID("dev")), keyClientSecret: []byte("fake")}}}
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(why, "give an admin that you made in the Secret") {
		t.Fatalf("setup: %q", why)
	}
	if !strings.Contains(strings.ToLower(why), tag30Gate) {
		t.Errorf("a managed target with a foreign mark asks for an admin with no gate of step d: %q", why)
	}
}
