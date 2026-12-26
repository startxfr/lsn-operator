/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 7fb78708 (zz_reva24_doc_test.go), with revA24Steps (the order a, d, b, c, e)
// and the anchor of the realms of this platform in TestRevA24TheSuiteClientWayOutSparesTheTeamsSecret adapted.

// Reviewer A (threat model) of lsn-security's gate on 7fb78708: the texts that a person follows in "The step of v0.5 on a former
// Keycloak" and the texts that point there. Each spec FAILS on 7fb78708 unless said otherwise. Fake data only.

import (
	"context"
	"regexp"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	corev1 "k8s.io/api/core/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// revA24KC is a Keycloak resource of the platform, by its UID only.
func revA24KC() *unstructured.Unstructured {
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	return kc
}

func revA24Steps(t *testing.T) (b, d string) {
	t.Helper()
	sec := tag26Section(t)
	return between(t, sec, "- **b.** ", "- **c.** "), between(t, sec, "- **d.** ", "- **b.** ")
}

// TestRevA24OnAManagedKeycloakStepBWaitsForD (Q-A6): on a Keycloak that the operator runs, step b writes an admin in the bootstrap-admin
// Secret, which is an admin given; step d, after it, says to give the operator no admin on a copy in doubt. Either d comes before b, or
// b says that on such a Keycloak its Secret waits until d allows an admin.
func TestRevA24OnAManagedKeycloakStepBWaitsForD(t *testing.T) {
	sec := tag26Section(t)
	b, _ := revA24Steps(t)
	dFirst := strings.Index(sec, "- **d.** ") < strings.Index(sec, "- **b.** ")
	waits := regexp.MustCompile(`\b(step d|once d|after d|until d|d allows)\b`).MatchString(b)
	if !dFirst && !waits {
		t.Errorf("step b gives an admin in the bootstrap-admin Secret before step d decides whether any admin may be given: %q", b)
	}
}

// TestRevA24StepBNamesTheSecretOfTheInitialAdmin (Q2): on a Keycloak that the operator runs, the admin that the operator uses while a
// mark is there may be the initial admin (kept enabled), in <name>-keycloak-initial-admin; step b names only the bootstrap-admin Secret.
// A person who changes the initial admin's password in Keycloak and puts it in a bootstrap-admin Secret leaves the initial admin
// enabled for good (its Secret is stale, so the operator can never retire it, and counts a refused login at every pass).
func TestRevA24StepBNamesTheSecretOfTheInitialAdmin(t *testing.T) {
	b, _ := revA24Steps(t)
	if !strings.Contains(b, "<name>-keycloak-initial-admin") {
		t.Errorf("step b does not name the Secret of the initial admin: %q", b)
	}
}

// TestRevA24TheGateOfDNamesTheInitialAdmin (Q3): the check of D3 also runs at the pass that follows a switch with the initial admin,
// when it logs in to a copy (TestRevA24AWorkingInitialAdminOnACopyRunsTheCheckWithNoAdminGiven). "Give the operator no admin" does not
// cover it: step d and the switch paragraph name the initial admin (check that it does not log in to the copy, or disable it, before the
// platform names the copy).
func TestRevA24TheGateOfDNamesTheInitialAdmin(t *testing.T) {
	text := tag23Doc(t)
	_, d := revA24Steps(t)
	for name, s := range map[string]string{
		"step d":     d,
		"the switch": between(t, text, "At a switch of Keycloak", "nothing through a former URL."),
	} {
		if !strings.Contains(s, "initial admin") {
			t.Errorf("%s: the gate of D3 does not name the initial admin, which runs the check by itself: %.400q", name, s)
		}
	}
}

// TestRevA24StepDSendsToAByHandStepThatComesAfterC: step d says "Otherwise check it by hand first (The client of v0.5 by hand)", before
// c; that procedure begins with "First the new bootstrap", which is step c (the delete of the Secret and an admin). A person who
// follows it in its order does c first, and the check of D3 then copies every role of lsn-operator, impersonation included, before any
// check by hand.
func TestRevA24StepDSendsToAByHandStepThatComesAfterC(t *testing.T) {
	text := tag23Doc(t)
	_, d := revA24Steps(t)
	byHand := between(t, text, "**The client of `v0.5` by hand**. In this order.", "**The step of `v0.5` on a former Keycloak**.")
	if strings.Contains(d, "check it by hand first (**The client of `v0.5` by hand**)") && strings.Contains(byHand, "First the new bootstrap") {
		t.Errorf("step d sends, before c, to a procedure that begins with the new bootstrap (c): %.200q", byHand)
	}
}

// TestRevA24TheSuiteClientWayOutSparesTheTeamsSecret (Q4): the rotation in the realms of this platform deletes <suite>-<app>-oidc
// with no check of its controller, no dry run and no KUBERC form, and names no exception for a client that a team reuses. For Grist the
// team's own Secret has that very name (<suite>-grist-oidc, identity.md, Grist); and a regenerated secret makes the team's Secret hold
// another secret, so the operator revokes the reused client at its next check.
func TestRevA24TheSuiteClientWayOutSparesTheTeamsSecret(t *testing.T) {
	way := between(t, tag26Section(t), "- in the realms that the records of this platform's Suites name", "- for every other admin")
	for _, want := range []string{"reuses", "controller", "--dry-run=server", "KUBERC=off command kubectl"} {
		if !strings.Contains(way, want) {
			t.Errorf("the way out of a Suite client lacks %q: %q", want, way)
		}
	}
}

// TestRevA24TheKeptForeignNoteSaysStepC (NIT): the note of a move that keeps the mark of another Keycloak still says "once you remove
// that mark"; the guide no longer has a step that removes it (TestTheMarkGoesOnlyThroughStepC): the mark goes through step c.
func TestRevA24TheKeptForeignNoteSaysStepC(t *testing.T) {
	for _, tg := range []bootstrapTarget{testTarget(), managedTarget(&lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}},
		revA24KC())} {
		if n := keptForeignNote(tg, false); strings.Contains(n, "remove that mark") {
			t.Errorf("keptForeignNote: %q", n)
		}
	}
}

// TestRevA24TheWarningsOfARecordOfAnotherKeycloakSayResidual: a deleted Suite whose record names another Keycloak gets the Warnings
// IdentityLeftInKeycloak (a followed realm) and IdentityNotChecked (a realm that only the spec names), with the reason that
// cleanUpIdentity gives (suite_identity_delete.go:101). Both say "revoke ... by hand (identity.md)" for realms on another Keycloak, and
// neither says that it is a residual for its owner, nothing through a former URL. The commit's negative spec does not read them.
func TestRevA24TheWarningsOfARecordOfAnotherKeycloakSayResidual(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	rec := events.NewFakeRecorder(16)
	r := &SuiteReconciler{Client: c, Recorder: rec}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-ns"}}
	look := realmLook{fromSpec: map[string]bool{"fake-spec-realm": true}, verified: map[string]bool{}}
	why := "they were recorded on another Keycloak than the one of the platform now" // suite_identity_delete.go:101
	if err := r.leaveOrLook(context.Background(), s, sp, look, []string{"fake-held-realm", "fake-spec-realm"},
		residualRecordMismatch, why); err != nil {
		t.Fatal(err)
	}
	n := 0
	for len(rec.Events) > 0 {
		e := <-rec.Events
		n++
		if !strings.Contains(e, "nothing through a former URL") {
			t.Errorf("a Warning on realms of another Keycloak with no residual and no \"nothing through a former URL\": %q", e)
		}
	}
	if n != 2 {
		t.Errorf("setup: %d Warnings, want 2", n)
	}
}
