/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 55ee97a5 (zz_revb31_ext_test.go), as given unless said below.
// Adapted anchor, by lsn-main's S1 ruling on 55ee97a5: the setup check reads "the roles of lsn-operator: find the client " (the
// copyRoles lookup path; tightened by lsn-security) for "of the role mappings", which the 512-byte bound of the error chain
// (e1b6a9a5) cuts off at the longest names; the assertion on the whole externalNextPass is unchanged.
// Added: the check that the URL is capped (S1), which mutant C47-S1 of the fold showed missing.

// Reviewer B, round 31 (55ee97a5, Q2 lengths): the failure note of an external Keycloak as reconcileExternalKeycloak writes it, at the
// longest URL that the CRD takes and the longest answer that the step of v0.5 can carry. Fake data only (example.org, fake-* names).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevB31TheExternalFailureNoteOfTheLongestAnswerAsWritten (Q2, MUST A's externalNextPass at the longest names): an external
// Keycloak at a URL of 2048 bytes (the CRD's maxLength), a platform of 253 bytes, the mark of this Keycloak; the tagged lsn-operator of
// v0.5 holds roles of a client "<...>-realm" whose lookup gets a 500 with the longest text (copyRoles wraps it: "find the client %s of
// the role mappings: %w", then removeLegacyClient: "give %s the roles of lsn-operator: %w"). rolesWhy's default branch keeps that text
// whole, so legacyNote, then legacyNextPass with externalNextPass, come after it. The note must end whole in IdentityReady as the
// reconciler writes it: its last clauses are the lever of MUST A (the GitOps clause, the stdin form to give the Secret back, "then tell
// the owner of that Keycloak, who decides"). TestRevB29TheFailureNotesAtTheLongestNames measures "an answer" with one wrap only.
// Expected on 55ee97a5: FAIL (the end of externalNextPass is cut).
func TestRevB31TheExternalFailureNoteOfTheLongestAnswerAsWritten(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns := dnsName253(), strings.Repeat("n", 63)
	url := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: url,
		RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
	target := externalTarget(keycloak.Config{URL: identity.AdminEndpoint(sp)}, "fake-admin-ref")
	own := identity.OperatorClientID(name)
	objs := []client.Object{sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
			Annotations: map[string]string{annotationBootstrapped: target.marker, annotationLegacyPending: target.marker}},
			Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "fake-admin-ref"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}},
	}
	ctx := context.Background()
	f := keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: name}}); err != nil {
		t.Fatal(err)
	}
	legacyID, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
	if err != nil {
		t.Fatal(err)
	}
	sa, err := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, legacyID)
	if err != nil {
		t.Fatal(err)
	}
	realmClient := strings.Repeat("x", 300) + "-realm" // a clientId of Keycloak's answer; capText writes 256 bytes of it
	if err := f.AddClientRoles(ctx, keycloak.MasterRealm, sa, realmClient, "manage-realm"); err != nil {
		t.Fatal(err)
	}
	answer := &keycloak.Error{Op: strings.Repeat("o", 1024), Status: http.StatusInternalServerError, Message: strings.Repeat("m", 256)}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return revb27Admin{Admin: f, findErr: answer, findOnly: realmClient}, nil
	}
	if _, err := r.reconcileExternalKeycloak(ctx, sp); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "the roles of lsn-operator: find the client ") {
		t.Fatalf("setup: not the note of the step with the lookup's answer: %+v", c)
	}
	t.Logf("IdentityReady: %d of %d bytes; ends with %q", len(c.Message), maxConditionMessage, c.Message[max(0, len(c.Message)-120):])
	// Added (S1 of lsn-main's verdict on 55ee97a5, mutant C47-S1 survived without it): the URL is written capped, never whole.
	if strings.Contains(c.Message, url) || !strings.Contains(c.Message, capText(url)) {
		t.Errorf("the URL of 2048 bytes is not capped in IdentityReady")
	}
	if !strings.HasSuffix(c.Message, externalNextPass) {
		lost := ""
		for i := range externalNextPass {
			if strings.HasSuffix(strings.TrimSuffix(c.Message, "…"), externalNextPass[:len(externalNextPass)-i]) {
				lost = externalNextPass[len(externalNextPass)-i:]
				break
			}
		}
		t.Errorf("the note is cut: externalNextPass loses %d bytes: %q", len(lost), lost)
	}
}
