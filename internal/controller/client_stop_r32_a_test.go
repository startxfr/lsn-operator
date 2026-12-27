/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 11809675 (zz_reva32_test.go), as given unless said below.

// Reviewer A (the texts, Q1) of lsn-security's gate on 11809675 (range 55ee97a5..11809675). Code specs read the texts of real
// passes (tag30Pass, bootstrap, Reconcile); fake data only (example.org, fake-* names). Each one is expected to FAIL on 11809675.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// RA32-1 (class 4, M5). On a Keycloak that the operator runs, the text of an untagged client of the same name reads "...; on a
// Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: keep it
// and give the operator no admin (identity.md, ..., step d); otherwise remove it". Step d has two halves: the doubt (stop), and,
// "Otherwise, before any admin works for the operator", the strip of the <realm>-realm roles of the realms that the records of this
// platform's Suites do not name. Every other gate of step d (stepDGate) ends "otherwise, after the strip of step d, "; untaggedGate
// has the doubt only. bootstrap() runs with an admin that works, so once the reader removes the client, the next pass makes it and
// runs the step with that admin, before the strip: every <realm>-realm role of the tagged lsn-operator is copied
// (TestRevA31TheRemoveOfAnUntaggedClientWaitsForStepD shows the roles of fake-other-cluster-realm taken). Expected: FAILS on
// 11809675 (managed); the external text keeps no gate.
func TestRevA32TheRemoveOfAnUntaggedClientComesAfterTheStripOfStepD(t *testing.T) {
	for _, external := range []bool{false, true} {
		tg := tag32Managed()
		if external {
			tg = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
		}
		f := keycloak.NewFake()
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
			Enabled: true, Secret: "fake", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		why, _, _ := bootstrap(context.Background(), f, &keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake"},
			"dev", tg.hint(), untaggedGate(tg), "", nil)
		low := strings.ToLower(why)
		rm := strings.Index(low, "remove it")
		if rm < 0 || !strings.Contains(low, "did not create") {
			t.Fatalf("setup, external %v: %q", external, why)
		}
		g := strings.Index(low, tag30Gate)
		if external {
			if g >= 0 {
				t.Errorf("external: a gate of step d: %q", why)
			}
			continue
		}
		if g < 0 || g > rm || !strings.Contains(low[g:rm], "after the strip of step d") {
			t.Errorf("managed: \"remove it\" with no strip of step d before it (the next pass runs the step with the admin that "+
				"works): %q", why)
		}
	}
}

// RA32-2 (M2 on the refused passes; class 1 by M2's own reasoning, for lsn-main to rule). After MUST A's lever (this platform's
// Secret <adminSecretRef> deleted, its give-back "only once that owner decides that the step may run there"), the same external
// Keycloak with the mark of this target whose client is then refused gives, after legacyDeleteOnceStop, "; otherwise, waiting for
// the admin of the external Keycloak (Secret ...): an admin of the master realm is needed" (no admin Secret), or "; otherwise, the
// admin of the Secret ... is refused by Keycloak: ...; if not: restore the admin of the master realm in the Secret ..." (refused).
// The "otherwise" is the reader's own judgement that no other platform may log in with lsn-operator; with the Secret of the client
// kept, the admin given back makes the next pass bootstrap with it and run the step (the mark is kept), the same effect for which M2a
// (pendingWhy) and M2b (externalNextPass) give the admin back only on the decision of the owner of that Keycloak. Expected: FAILS
// on 11809675 ("no admin", "a refused admin", "invalid_client, again").
func TestRevA32AfterTheLeverARefusedPassGivesTheAdminBackOnlyOnTheOwnersDecision(t *testing.T) {
	const decides = "only once the owner of that keycloak decides"
	stop := strings.ToLower(legacyDeleteOnceStop)
	for _, name := range []string{"no admin", "a refused admin", "invalid_client, again", "an admin login with no answer"} {
		why, _ := tag30Pass(t, true, "own", tag30States[name])
		low := strings.ToLower(strings.Join(strings.Fields(why), " "))
		i := strings.Index(low, stop)
		if i < 0 {
			t.Fatalf("setup, %s: no stop of the mark: %q", name, why)
		}
		after := low[i+len(stop):]
		for _, ask := range []string{"an admin of the master realm is needed", "restore the admin"} {
			if strings.Contains(after, ask) && !strings.Contains(after, decides) {
				t.Errorf("%s: after the stop of the mark, %q on the reader's judgement, not on the decision of the owner of that "+
					"Keycloak (pendingWhy, externalNextPass): %q", name, ask, why[len(why)-len(after):])
			}
		}
	}
}

// RA32-3 (the dropped exception of externalNextPass relies on P1). 078cc5ea ends the pass on NamespaceConflict before checkIdentity,
// and setState writes Available, Progressing and Degraded only: IdentityReady keeps the text of the last identity pass. A platform
// whose external Keycloak note carried the lever ("delete this platform's Secret <adminSecretRef> first", without the exception of
// another platform since M2b) keeps that order after its namespace is labelled for another platform (a relabel, or the label race
// of P1b), where that Secret may now be the other platform's: a literal reader deletes it. Expected: FAILS on 11809675.
func TestRevA32AConflictLeavesNoLeverOnTheTakenNamespace(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme, networkingv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	const ns, name = "lasuite-fake-shared", "fake-a"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: "https://kc.example.org",
		RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
	target := externalTarget(keycloak.Config{URL: identity.AdminEndpoint(sp)}, "fake-admin-ref")
	own := identity.OperatorClientID(name)
	nsObj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: map[string]string{lasuitev1alpha1.LabelPlatform: name}}}
	objs := []client.Object{sp, nsObj,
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
	if err := f.AddClientRoles(ctx, keycloak.MasterRealm, sa, "fake-realm-realm", "manage-realm"); err != nil {
		t.Fatal(err)
	}
	answer := &keycloak.Error{Op: "find client", Status: http.StatusInternalServerError, Message: "fake"}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes),
		Providers: allProviders}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return revb27Admin{Admin: f, findErr: answer, findOnly: "fake-realm-realm"}, nil
	}
	req := reconcile.Request{NamespacedName: client.ObjectKey{Name: name}}
	const lever = "delete this platform's Secret <adminSecretRef> first"
	identityReady := func() *metav1.Condition {
		got := &lasuitev1alpha1.SuitePlatform{}
		if err := cl.Get(ctx, req.NamespacedName, got); err != nil {
			t.Fatal(err)
		}
		return meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if c := identityReady(); c == nil || !strings.Contains(c.Message, lever) {
		t.Fatalf("setup: IdentityReady does not carry the lever: %+v", c)
	}
	// The namespace is now labelled for another platform (a relabel by a person, or the other side of the label race).
	if err := cl.Get(ctx, client.ObjectKey{Name: ns}, nsObj); err != nil {
		t.Fatal(err)
	}
	nsObj.Labels[lasuitev1alpha1.LabelPlatform] = "fake-b"
	if err := cl.Update(ctx, nsObj); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	if c := meta.FindStatusCondition(got.Status.Conditions, lasuitev1alpha1.ConditionDegraded); c == nil ||
		c.Reason != lasuitev1alpha1.ReasonNamespaceConflict {
		t.Fatalf("setup: no NamespaceConflict: %+v", got.Status.Conditions)
	}
	for _, c := range got.Status.Conditions {
		if strings.Contains(c.Message, lever) {
			t.Errorf("after NamespaceConflict, %s still orders the delete of a Secret of the taken namespace: %.300q", c.Type,
				c.Message[max(0, strings.Index(c.Message, lever)-60):])
		}
	}
}
