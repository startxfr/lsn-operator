/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 2d669478 (zz_revb26b_test.go), adapted to lsn-main's verdict on 2d669478: the
// gate now opens the reasons of the Admin API, so their verbs are read after it (the spec asserts that the gate is the prefix and
// cuts exactly it, R2 N6 of lsn-main's verdict on 8b26bd37), and its continuation holds the strip of step d.
// Adapted again (lsn-main's verdict on 2cf66ab0 + 35f05141): the first refused pass reads the hint with the stdin clause first (S1).

// Reviewer B (code, RBAC and failure modes) of the gate on 2d669478, second file. Fake data only (example.org, "fake" values).

import (
	"context"
	"net/http"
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

// Q1 (c) / Q2 (the hint of a refused client, first refused pass): a recorded client that Keycloak refuses as gone (invalid_client),
// no admin that works. The second pass puts the gate of step d first and "after step d above" before the hint; the FIRST refused
// pass gives the same hint ("give an admin of the master realm in the Secret dev-keycloak-bootstrap-admin") with no gate of step d,
// whatever the mark. Following it runs the step of the client of v0.5 at the next pass: the client is made again with the given
// admin, the check of D3 finds the tagged lsn-operator (another platform may log in with it), copies its roles and deletes it.
// Expected: FAIL on 2d669478 (no gate in the first refused pass); the mechanism is logged.
func TestRevB26TheFirstRefusedPassGivesTheGateBeforeItsHint(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("bootstrap: %q", why)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	first, _ := d.pass()
	// Adapted (S1 of lsn-main's verdict on 2cf66ab0 + 35f05141): the stdin clause comes before the name of the Secret.
	if !strings.Contains(first, "give an admin of the master realm, its password from stdin and never in --from-literal, in the "+
		"Secret dev-keycloak-bootstrap-admin") {
		t.Fatalf("setup: first refused pass %q", first)
	}
	gate := strings.Index(first, "step d); otherwise, after the strip of step d, ")
	hint := strings.Index(first, "give an admin of the master realm,")
	// What a person who follows the hint gets.
	d.give()
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	t.Logf("first refused pass: %q", first)
	// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): under the record, the given admin makes nothing, so there may
	// be no lsn-operator-dev whose roles to read.
	copied := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil && holdsRealm(heldRoles(t, d), "acme-realm")
	t.Logf("after the admin given: why %q, lsn-operator deleted %v, its roles copied %v, note %.240q", why, gone, copied, note)
	if gate < 0 || gate > hint {
		t.Errorf("the first refused pass asks for an admin on a Keycloak that the operator runs with no gate of step d before it "+
			"(gate %d, hint %d); following it, the next pass deleted the tagged lsn-operator: %v", gate, hint, gone)
	}
}

// revb26RealmErr logs in, and answers the read of a realm with err (the check of the Admin API in clientWorks).
type revb26RealmErr struct {
	keycloak.Admin
	err error
}

func (a revb26RealmErr) Login(context.Context) error { return nil }

func (a revb26RealmErr) GetRealm(context.Context, string) (*keycloak.Realm, error) { return nil, a.err }

// Q2 (the adminAPIReady branch of clientWorks, `why + legacyClause` with no gate): on a Keycloak that the operator runs, no reason of
// that branch orders a delete (of the Secret or of anything) unless the gate of step d comes before it, in every mark state. It holds on
// 2d669478 (those reasons order nothing); it pins the branch, so that an order added there without the gate fails (mutant G12).
// Expected: PASS.
func TestRevB26NoReasonOfTheAdminAPICheckOrdersADeleteWithoutTheGate(t *testing.T) {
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
	tg := managedTarget(sp, kc)
	for _, mark := range []string{"", tg.marker, "url:https://old.example.org"} {
		for name, err := range map[string]error{
			"a 503":      &keycloak.Error{Op: "get realm", Status: http.StatusServiceUnavailable},
			"a 500":      &keycloak.Error{Op: "get realm", Status: http.StatusInternalServerError, Message: "fake"},
			"a 401 page": &keycloak.Error{Op: "get realm", Status: http.StatusUnauthorized},
			"no answer":  keycloak.TransportError("get realm", context.DeadlineExceeded),
			"a refused login": &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true,
				LoginError: "invalid_grant"},
		} {
			creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
				Annotations: map[string]string{annotationBootstrapped: tg.marker}},
				Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake")}}
			if mark != "" {
				creds.Annotations[annotationLegacyPending] = mark
			}
			r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, creds).Build(), Scheme: scheme}
			e := err
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return revb26RealmErr{Admin: keycloak.NewFake(), err: e}, nil
			}
			why, werr := r.clientWorks(context.Background(), sp, tg, creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
				Secret: "fake"})
			if werr != nil || why == "" || why == errRefused {
				t.Fatalf("setup %s, mark %q: why %q, err %v", name, mark, why, werr)
			}
			// The clause of the mark is the text of legacyClauseOf, checked elsewhere (its foreign branch says "the delete drops its
			// mark" and gates itself with "give no admin while ..."): the rest of the reason is scanned.
			clause := legacyClause(tg, creds)
			if !strings.HasSuffix(why, clause) {
				t.Fatalf("setup %s, mark %q: no clause of the mark at the end: %q", name, mark, why)
			}
			body := strings.TrimSuffix(why, clause)
			// Adapted to lsn-main's verdict on 2d669478: the gate now opens this reason, and its own "do not delete the Secret" is
			// the gate, not an order; the verbs are read after it.
			// The gate is the prefix of the reason, and exactly the gate is cut (R2 N6 of lsn-main's verdict on 8b26bd37).
			head := stepDGate(tg, creds, sp.Spec.Namespace+"/"+identity.OperatorClientSecretName(sp.Name))
			head = strings.ToUpper(head[:1]) + head[1:]
			if !strings.HasPrefix(body, head) {
				t.Fatalf("%s, mark %q: the reason does not open with the gate: %q", name, mark, body)
			}
			// The reading of reviewer B, as given (lsn-main's addendum 1 on 447957c4): only the exact gate, the prefix, is replaced by
			// its end; nothing before the gate is skipped.
			body = "step d); otherwise, " + strings.TrimPrefix(body, head)
			lower := strings.ToLower(body)
			gate := strings.Index(body, "step d); otherwise, ")
			for _, verb := range []string{"delete", "regenerate", "give an admin", "restore"} {
				if i := strings.Index(lower, verb); i >= 0 && (gate < 0 || gate > i) {
					t.Errorf("%s, mark %q: %q with no gate of step d before it: %q", name, mark, verb, body)
				}
			}
		}
	}
}

// Q2 (the "after step d above" replace): on an external Keycloak, the order of a refused client has no gate of step d, so its hint
// must not say "after step d above" (mutant A2, the replace on every target, survives the commit's specs). Expected: PASS.
func TestRevB26AnExternalRefusedOrderSaysNoStepDAbove(t *testing.T) {
	for _, mark := range []string{"", "this", "url:https://old.example.org"} {
		why := revb26Pass(t, "dev", "lasuite-dev", "dev-admin", mark, revb26Login(http.StatusUnauthorized, "invalid_client"), true, true)
		// Adapted (F4 and RA32-2 of lsn-main's verdict on 11809675): with the mark of this target the restore is a statement after
		// the stop of the mark; and the keep of F4, whose binding words name step d for an initial admin, is left out of the check.
		want := "restore the admin of the master realm in the Secret dev-admin"
		if mark == "this" {
			want = "the admin of the Secret dev-admin is refused by Keycloak"
		}
		if !strings.Contains(why, "stays refused") || !strings.Contains(why, want) {
			t.Fatalf("setup, mark %q: %q", mark, why)
		}
		if strings.Contains(strings.Replace(why, refusedRevocationStop(bootstrapTarget{}), "", 1), "step d") {
			t.Errorf("external, mark %q: a step d that the order does not give: %q", mark, why)
		}
	}
}
