/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security (round 34), file zz_revb34_answers_test.go. Adapted anchors: none.
// Reviewer B of lsn-security, round 33 (the fold of lsn-main's round-32 verdict): case (iii) of refusedPassWhy over the 20 real answers
// of the token endpoint of lsn-security's B33 matrix. Fake data only (example.org hosts, httptest on 127.0.0.1, fake-* values).

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb34Neither runs bootstrapOperatorClient on an external Keycloak whose Secret carries the mark of this target and neither the record
// nor client-refused; the admin of adminSecretRef logs in through the real client of internal/keycloak to adminURL (no Secret when
// adminData is nil). It returns the reason as setIdentity writes it.
func revb34Neither(t *testing.T, adminData map[string][]byte, adminURL string) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns, ref := "fake-dev", "lasuite-fake-dev", "fake-admin-ref"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, ref)
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
		Annotations: map[string]string{annotationLegacyPending: target.marker}},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}}}
	if adminData != nil {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: ref}, Data: adminData})
	}
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if ap, ok := cr.(keycloak.AdminPassword); ok {
			return keycloak.New(keycloak.Config{URL: adminURL, Timeout: 5 * time.Second}, ap)
		}
		return revb27Admin{Admin: f, loginErr: invalidClient()}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return capCondition(why)
}

// TestRevB34CaseIIIOnEveryAnswer (QB1, case (iii)): each of the 20 real answers of the token endpoint, on an external Keycloak with the
// mark of this target, the client neither recorded nor refused: the clause of the mark once, with the lever of F1 and the decision of
// the owner of that Keycloak; no ask of revb32Asks before the clause, and none after its stop (either form: the statement then the
// clause, or the clause then "; otherwise, " and the statement).
func TestRevB34CaseIIIOnEveryAnswer(t *testing.T) {
	for name, c := range revb33Cases() {
		t.Run(name, func(t *testing.T) {
			why := revb34Neither(t, c.admin, revb33Server(t, c))
			i := strings.Index(why, "the step of the client lsn-operator of the operator v0.5 is still to do")
			j := strings.Index(why, legacyDeleteOnceStop)
			if i < 0 || j < i || strings.Count(why, legacyDeleteOnceStop) != 1 {
				t.Fatalf("not the clause of the mark once with its stop: %q", why)
			}
			for part, text := range map[string]string{"before the clause": why[:i], "after the stop": why[j+len(legacyDeleteOnceStop):]} {
				low := revb27Fold(text)
				for _, ask := range revb32Asks {
					if strings.Contains(low, ask) {
						t.Errorf("%q %s of the mark: %q", ask, part, text)
					}
				}
			}
			if name == "refused, 401 invalid_grant" || name == "Secret not found" || name == "no answer" {
				t.Logf("%s: %s", name, why)
			}
		})
	}
}
