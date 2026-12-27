/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer A (the texts) of its gate on 46671af9 (the fold 514aebfa of lsn-main's verdict on 11809675), read-
// only tree of reviewer A, file zz_reva33_test.go; RA33-1 of its addendum to lsn-main's
// round-32 verdict. Fake data only (example.org, fake-* names). Adapted anchor: the setup check of
// TestRevA33ARefusedPassWithAnAdminAPI401KeepsF1AndF4 no longer wants the ask of the 401 on an external Keycloak with this target's
// mark, where the fix (refusedPassWhy, afterMark) keeps the statement only.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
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

// reva33Admin401 is the Admin API's 401 to a lookup of the clients of the master realm, after a login of the admin that works (a
// gateway's 401, or a token that the Admin API does not take): the 401 of bootstrap().
func reva33Admin401() error {
	return &keycloak.Error{Op: "find client", Status: http.StatusUnauthorized}
}

// RA33-1 (F1 and F4 not applied to the third text of a refused pass). A client refused as gone or disabled (invalid_client) whose
// admin logs in, but whose lookup of the clients of the master realm gets a 401, ends in bootstrapWith: bootstrap() returns "the admin
// of the master realm cannot log in: <hint>: ...", and bootstrapOperatorClient returns it as is, in the first refused pass and in
// every pass after it. That text carries neither the keep of F4 ("an admin that the operator holds enables it again ...": the client
// may be a revocation, and the text does not even say that it is refused) nor, on an external Keycloak with the mark of this target,
// the lever of F1 (the hint asks "restore the admin of the master realm in the Secret ..." on the reader's own judgement, with no
// legacyDeleteOnceStop and no decision of the owner of that Keycloak). Expected: FAILS on 46671af9.
func TestRevA33ARefusedPassWithAnAdminAPI401KeepsF1AndF4(t *testing.T) {
	states := map[string]tag30State{
		"first refused pass":  {clientErr: invalidClient(), admins: true, findErr: reva33Admin401()},
		"second refused pass": {clientErr: invalidClient(), admins: true, findErr: reva33Admin401(), refused: true},
	}
	for name, st := range states {
		for _, external := range []bool{false, true} {
			for _, mark := range []string{"", "foreign", "own"} {
				why, _ := tag30Pass(t, external, mark, st)
				text := strings.Join(strings.Fields(why), " ")
				// Adapted (the record gate and E, M3 of lsn-main's verdict on 6270e979): a refused pass with an admin that logs in
				// writes nothing and never reaches bootstrap() and its 401; it gives the text of the gate, whose keep of F4 now says that
				// the operator never enables a disabled client.
				if !strings.Contains(text, refusedGateWhy) {
					t.Fatalf("setup, %s, external %v, mark %q: not the text of the record gate: %q", name, external, mark, why)
				}
				if !strings.Contains(text, "the operator never enables") {
					t.Errorf("%s, external %v, mark %q: a client refused as gone or disabled, and an ask for an admin with no keep of F4 "+
						"(an admin that the operator holds enables it again): %.400q", name, external, mark, why)
				}
				if external && mark == "own" && (!strings.Contains(text, "delete this platform's Secret <adminSecretRef>") ||
					!strings.Contains(text, "only once the owner of that Keycloak decides")) {
					t.Errorf("%s, external, the mark of this target: \"restore the admin\" with no lever of F1 and no decision of the owner "+
						"of that Keycloak: %.400q", name, why)
				}
			}
		}
	}
}

// RA33-1, reached. An external Keycloak with the mark of this target; lsn-operator-dev was disabled in Keycloak by someone (it may be
// a revocation); the admin of adminSecretRef logs in and the Admin API answers 401 (pass 1). A reader who follows the text: with the
// lever of F1, this platform's Secret of adminSecretRef goes; without it (46671af9), "if not: restore the admin of the master realm in
// the Secret ...": the admin works again. The next pass must neither enable the disabled client again (class 2) nor delete
// lsn-operator (class 1, another platform may log in with it). Expected: FAILS on 46671af9 (both).
func TestRevA33AReaderOfTheAdminAPI401TextRunsTheStep(t *testing.T) {
	ctx := context.Background()
	r, sp, target, f, c := r3External(t)
	own := f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID("dev"))
	revoked := *own
	revoked.Enabled = false
	if err := f.UpdateClient(ctx, keycloak.MasterRealm, revoked); err != nil {
		t.Fatal(err)
	}
	down := true
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := cr.(keycloak.ClientCredentials); ok {
			if kc := f.ClientByClientID(keycloak.MasterRealm, cc.ClientID); kc == nil || !kc.Enabled {
				return refusing{Admin: f, refuse: func() bool { return true }, err: invalidClient()}, nil
			}
			return f, nil
		}
		if down {
			return tag30FindErr{Admin: f, err: reva33Admin401()}, nil
		}
		return f, nil
	}
	why, note, err := r.bootstrapOperatorClient(ctx, sp, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pass 1: why %q; note %q", why, note)
	// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the refused pass gives the text of the gate, never bootstrap()'s
	// 401; the reader follows its lever as before.
	if !strings.Contains(why, refusedGateWhy) && !strings.Contains(why, "cannot log in") {
		t.Fatalf("setup: neither the gate nor the 401 of bootstrap(): %q", why)
	}
	if strings.Contains(why, "delete this platform's Secret <adminSecretRef>") {
		// The reader follows the lever (the fixed text).
		if err := c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "fake-admin-ref"}}); err != nil {
			t.Fatal(err)
		}
	} else if !strings.Contains(why, "if not: restore the admin of the master realm in the Secret fake-admin-ref") {
		t.Fatalf("setup: neither the lever nor the restore: %q", why)
	}
	// The literal reader of 46671af9 restores the admin; the Admin API takes it now (or the gateway's 401 ends by itself).
	down = false
	why, note, err = r.bootstrapOperatorClient(ctx, sp, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pass 2: why %q; note %.300q", why, note)
	if kc := f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID("dev")); kc != nil && kc.Enabled {
		t.Errorf("REACHED (class 2): the client disabled in Keycloak, maybe a revocation, is enabled again by the admin that the text " +
			"had the reader restore")
	}
	if f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("REACHED (class 1): lsn-operator, which another platform may log in with, deleted by the step with the admin that " +
			"the text had the reader restore on the reader's own judgement")
	}
}

// Check (expected PASS): the lever of F1 ("delete this platform's Secret <adminSecretRef> if it is there") rides in IdentityReady,
// in the reason of a refused pass and in the note of pendingWhy; after the namespace is labelled for another platform, no condition of
// the platform still carries it (P1b removes IdentityReady on NamespaceConflict), since that Secret may then be the other platform's.
func TestRevA33TheLeverOfF1LeavesWithANamespaceConflict(t *testing.T) {
	for _, state := range []string{"a refused pass (reason)", "pendingWhy (note)"} {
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
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).Build()
		r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes),
			Providers: allProviders}
		noAnswer := keycloak.TransportError("log in", context.DeadlineExceeded)
		r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			if _, ok := cr.(keycloak.AdminPassword); ok {
				return refusing{Admin: f, refuse: func() bool { return true }, err: noAnswer}, nil
			}
			if state == "a refused pass (reason)" {
				return refusing{Admin: f, refuse: func() bool { return true }, err: invalidClient()}, nil
			}
			return f, nil
		}
		req := reconcile.Request{NamespacedName: client.ObjectKey{Name: name}}
		const lever = "delete this platform's Secret <adminSecretRef> if it is there"
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatal(err)
		}
		got := &lasuitev1alpha1.SuitePlatform{}
		if err := cl.Get(ctx, req.NamespacedName, got); err != nil {
			t.Fatal(err)
		}
		carried := false
		for _, c := range got.Status.Conditions {
			carried = carried || strings.Contains(c.Message, lever)
		}
		if !carried {
			t.Fatalf("setup, %s: no condition carries the lever of F1: %+v", state, got.Status.Conditions)
		}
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
		got = &lasuitev1alpha1.SuitePlatform{}
		if err := cl.Get(ctx, req.NamespacedName, got); err != nil {
			t.Fatal(err)
		}
		for _, c := range got.Status.Conditions {
			if strings.Contains(c.Message, lever) {
				t.Errorf("%s: after the namespace is labelled for another platform, %s still orders the delete of a Secret there: %.300q",
					state, c.Type, c.Message)
			}
		}
	}
}
