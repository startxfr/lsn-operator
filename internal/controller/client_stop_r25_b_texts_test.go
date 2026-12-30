/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 5442041a (zz_revb25_texts_test.go), as given.

// Reviewer B of the gate on 5442041a: specs that kill the survivors M11c, M11d (the banned phrases in the branches of
// IdentityLeftovers that the whole pin does not reach) and N6, N7 (the Warnings of residuals on this Keycloak lose their revoke).
// Fake data only.

import (
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// revb25Warnings are the Warnings of leaveOrLook for one realm that the record holds and one that only the spec names, for reason.
func revb25Warnings(t *testing.T, reason, why string) []string {
	t.Helper()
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
	if err := r.leaveOrLook(context.Background(), s, sp, look, []string{"fake-held-realm", "fake-spec-realm"}, reason, why); err != nil {
		t.Fatal(err)
	}
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	if len(out) != 2 {
		t.Fatalf("setup: %d Warnings, want 2", len(out))
	}
	return out
}

// N6, N7: on the Keycloak that the platform names now (an unreachable Keycloak at the end of the wait, a platform that no longer
// manages the realms, a refusal of Keycloak), the Warnings of a deleted Suite keep "revoke ... by hand", never the residual of
// another Keycloak. Expected: PASS on 5442041a; FAIL under N6 (IdentityNotChecked) and N7 (IdentityLeftInKeycloak).
func TestRevB25TheWarningsOfThisKeycloakKeepTheirRevoke(t *testing.T) {
	for reason, why := range map[string]string{
		residualUnreachable: "the namespace is being deleted and Keycloak cannot be reached",
		residualNotManaged:  "the platform no longer manages the realms",
	} {
		// Adapted (S2 of round 4 of decision I): the Warning of a look asks the owner of the realm, which may be another team's, and
		// never names an act there; the entry of a followed realm keeps its revoke.
		for _, w := range revb25Warnings(t, reason, why) {
			act := "revoke"
			if strings.HasPrefix(w, "Warning IdentityNotChecked ") {
				act = "ask the owner of each realm"
			}
			if !strings.Contains(w, act) || strings.Contains(w, residualElsewhere) {
				t.Errorf("%s: a Warning of this Keycloak without its act (%s): %q", reason, act, w)
			}
		}
	}
	// The release with entries Forbidden (cleanUpIdentity's own leaveResiduals).
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"}}
	rec := events.NewFakeRecorder(4)
	r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build(),
		Recorder: rec}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-ns"}}
	if err := r.leaveResiduals(context.Background(), s, sp, []residual{{"fake-realm", residualForbidden}},
		"Keycloak refused to clean them up"); err != nil {
		t.Fatal(err)
	}
	if w := <-rec.Events; !strings.Contains(w, "revoke them by hand") || strings.Contains(w, residualElsewhere) {
		t.Errorf("Forbidden: %q", w)
	}
}

// M11c, M11d (P4 of lsn-main's verdict on 7fb78708: the banned phrases over every Warning): IdentityLeftovers in every branch (Suites
// named, entries of deleted Suites, EndpointChanged, dropped entries) and keptElsewhere, case folded. The whole pin of the commit
// covers one combination only. Expected: PASS on 5442041a; FAIL under M11c and M11d.
func TestRevB25TheBannedPhrasesOverEveryBranchOfTheLeftovers(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-ns"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "dev"}}}
	suite.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app are kept: the Secrets that the Suite gives use " +
			"them; they are revoked when the Suite is deleted", LastTransitionTime: metav1.Now()}}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite).Build()}
	stored := sp.DeepCopy()
	stored.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Realm: "a", Reason: residualRecordMismatch},
		{Realm: "b", Reason: residualEndpointChanged}, {Realm: "c", Reason: residualForbidden}}
	stored.Status.IdentityResidualsDropped = 3
	if err := r.setIdentityLeftovers(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	var msg string
	for _, c := range stored.Status.Conditions {
		if c.Type == lasuitev1alpha1.ConditionIdentityLeftovers {
			msg = c.Message
		}
	}
	for _, part := range []string{"still have clients in realms that they left", "deleted Suites left clients", "entries EndpointChanged",
		"were dropped"} {
		if !strings.Contains(msg, part) {
			t.Fatalf("setup: not every branch: no %q in %q", part, msg)
		}
	}
	keptElsewhere(suite, sp)
	texts := map[string]string{"IdentityLeftovers": msg, "keptElsewhere": suite.Status.Conditions[0].Message}
	for name, text := range texts {
		folded := strings.ToLower(strings.Join(strings.Fields(text), " "))
		if i := slices.IndexFunc(formerKeycloakBanned, func(b string) bool { return strings.Contains(folded, b) }); i >= 0 {
			t.Errorf("%s holds %q: %q", name, formerKeycloakBanned[i], text)
		}
	}
}
