/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// refusing is an Admin that Keycloak refuses (401), as the initial admin once disabled, or the client of the operator once
// deleted.
type refusing struct {
	keycloak.Admin
	refuse func() bool
	// err is what Keycloak answers; a plain refusal when it is nil.
	err error
}

// disabledAccount is what Keycloak answers to the password grant of a disabled account.
func disabledAccount() error {
	return &keycloak.Error{Op: "log in to the master realm", Status: 401, Message: "the account is disabled (invalid_grant)",
		Disabled: true, Login: true, LoginError: "invalid_grant"}
}

// wrongPassword is what Keycloak 26 answers to the password grant of a wrong password: 401 invalid_grant.
func wrongPassword() error {
	return &keycloak.Error{Op: "log in to the master realm", Status: 401, Message: "the credentials are refused (invalid_grant)",
		Login: true, LoginError: "invalid_grant"}
}

func (r refusing) refusal(op string) error {
	if r.err != nil {
		return r.err
	}
	// Keycloak 26's refusal of a secret: a 401 of the token endpoint whose body says unauthorized_client.
	return &keycloak.Error{Op: op, Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client",
		LoginError: "unauthorized_client"}
}

func (r refusing) Login(ctx context.Context) error {
	if r.refuse() {
		return r.refusal("log in")
	}
	return r.Admin.Login(ctx)
}

func (r refusing) FindClient(ctx context.Context, realm, id string) (*keycloak.OIDCClient, error) {
	if r.refuse() {
		return nil, r.refusal("find client")
	}
	return r.Admin.FindClient(ctx, realm, id)
}

// d3 is a platform with a managed Keycloak, as the reconcile of the identity sees it.
type d3 struct {
	t       *testing.T
	r       *SuitePlatformReconciler
	sp      *lasuitev1alpha1.SuitePlatform
	kc      *unstructured.Unstructured
	c       client.Client
	fake    *keycloak.Fake
	initial bool // the initial admin is refused by Keycloak
	plain   bool // ... as a wrong password, not as a disabled account
	blip    bool // the client of the operator is refused for a moment, though it exists
	own     bool // the client of the operator is refused by Keycloak
	logins  []string
	// failPatches is the number of patches of Secrets that fail with an API error, before they work again; passPatches the number
	// that go through before those failures start (the patch of W comes first: S-7 of lsn-main's verdict on 55de9219).
	failPatches, passPatches int
}

func newD3(t *testing.T) *d3 {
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
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "temp-admin")
	f.AddUser(keycloak.MasterRealm, "boot-admin")
	d := &d3{t: t, sp: sp, kc: kc, fake: f}
	d.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.InitialAdminSecretName("dev")},
		Data:       map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")}}).
		WithInterceptorFuncs(interceptor.Funcs{Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object,
			p client.Patch, opts ...client.PatchOption) error {
			if d.passPatches > 0 {
				d.passPatches--
			} else if d.failPatches > 0 {
				d.failPatches--
				return errors.New("the API server is not answering")
			}
			return cl.Patch(ctx, obj, p, opts...)
		}}).Build()
	c := d.c
	d.r = &SuitePlatformReconciler{Client: c, Scheme: scheme}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		switch cr := creds.(type) {
		case keycloak.AdminPassword:
			d.logins = append(d.logins, cr.Username)
			why := disabledAccount()
			if d.plain {
				why = wrongPassword()
			}
			return refusing{Admin: f, refuse: func() bool { return d.initial && cr.Username == "temp-admin" }, err: why}, nil
		default:
			// The client of the operator is refused until a bootstrap makes it again: gone, or disabled for a moment, which Keycloak 26
			// answers with invalid_client.
			return refusing{Admin: f, refuse: func() bool {
				return d.blip || d.own && f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil
			}, err: &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true,
				Message: "invalid_client", LoginError: "invalid_client"}}, nil
		}
	}
	return d
}

func (d *d3) pass() (string, string) {
	d.t.Helper()
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
	if err != nil {
		d.t.Fatal(err)
	}
	return why, note
}

func (d *d3) annotations() map[string]string {
	d.t.Helper()
	s := &corev1.Secret{}
	if err := d.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev")}, s); err != nil {
		d.t.Fatal(err)
	}
	return s.Annotations
}

func (d *d3) give() {
	d.t.Helper()
	if err := d.c.Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev"), UID: "given-1"},
		Data:       map[string][]byte{"username": []byte("boot-admin"), "password": []byte("given")}}); err != nil {
		d.t.Fatal(err)
	}
}

func (d *d3) given() bool {
	err := d.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev",
		Name: identity.BootstrapAdminSecretName("dev")}, &corev1.Secret{})
	return !apierrors.IsNotFound(err)
}

// TestTheInitialAdminIsDisabledOnceTheClientWorks checks D3 (ADR-0025): the initial admin of the master realm of a Keycloak
// that the operator runs is disabled as soon as the client of the operator works, in the pass that bootstraps it.
func TestTheInitialAdminIsDisabledOnceTheClientWorks(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatal(why)
	}
	if !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the initial admin is still enabled")
	}
	a := d.annotations()
	if a[annotationBootstrapped] != "kc-uid" || a[annotationAdminRetired] != "kc-uid" {
		t.Errorf("annotations %v", a)
	}
	// Later passes do not use the initial admin again.
	d.logins = nil
	d.pass()
	if len(d.logins) != 0 {
		t.Errorf("the initial admin logged in again: %v", d.logins)
	}
}

// TestAKeycloakBootstrappedBeforeGetsItsInitialAdminDisabled checks the upgrade: a platform that was bootstrapped by an operator
// before v0.11 has no record that its initial admin is retired, and the next pass disables it (or finds it already unusable).
func TestAKeycloakBootstrappedBeforeGetsItsInitialAdminDisabled(t *testing.T) {
	for _, refused := range []bool{false, true} {
		d := newD3(t)
		d.pass()
		// Forget the retirement, as the Secret of an operator before v0.11 has none.
		s := &corev1.Secret{}
		key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
		if err := d.c.Get(context.Background(), key, s); err != nil {
			t.Fatal(err)
		}
		delete(s.Annotations, annotationAdminRetired)
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		d.initial = refused
		// One that this pass disables is retired in silence. One that Keycloak says is disabled is recorded; no admin is left to check
		// that the client of v0.5 is gone, and the note says so, once (lsn-main's nit on 2fbec518).
		why, note := d.pass()
		if why != "" || !refused && note != "" || refused && !strings.Contains(note, "the initial admin of Keycloak is disabled already") {
			t.Fatalf("refused %v: why %q, note %q", refused, why, note)
		}
		if got := d.annotations()[annotationAdminRetired]; got != "kc-uid" {
			t.Errorf("refused %v: annotation %q", refused, got)
		}
	}
}

// TestAGivenAdminBootstrapsAgainAndIsDeleted checks the way back: the client of the operator is gone, the initial admin is
// disabled, a person gives an admin in the Secret of the platform, the operator bootstraps with it, deletes the Secret and
// does not touch the initial admin again. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the given admin works after
// the way out, the delete of the Secret of the client; before it, the pass writes nothing and the given Secret waits.
func TestAGivenAdminBootstrapsAgainAndIsDeleted(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.initial, d.own = true, true // the initial admin is disabled and the client of the operator is gone
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	why, _ := d.pass()
	if !strings.Contains(why, "bootstrap-admin") {
		t.Fatalf("without a given admin: %q, want the Secret to give named", why)
	}
	d.give()
	if why, _ := d.pass(); !strings.Contains(why, refusedGateWhy) || !d.given() {
		t.Fatalf("with a given admin, under the record: %q, given %v", why, d.given())
	}
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.logins = nil
	if why, _ := d.pass(); why != "" {
		t.Fatalf("with a given admin: %q", why)
	}
	if d.given() {
		t.Error("the Secret of the given admin was not deleted")
	}
	if len(d.logins) == 0 || d.logins[0] != "boot-admin" {
		t.Errorf("the admin that logged in: %v, want boot-admin first", d.logins)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "boot-admin") {
		t.Error("the given admin was disabled: it is the person's")
	}
}

// TestTheAdminOfAnotherKeycloakIsNeverDisabled checks that a Keycloak of the customer keeps its admin: only the initial admin
// of a Keycloak that the operator runs is retired.
func TestTheAdminOfAnotherKeycloakIsNeverDisabled(t *testing.T) {
	d := newD3(t)
	target := managedTarget(d.sp, d.kc)
	target.retireAdmin, target.givenSecret = false, ""
	if why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, target); err != nil || why != "" {
		t.Fatalf("why %q, error %v", why, err)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the admin of a Keycloak of the customer was disabled")
	}
	if d.annotations()[annotationAdminRetired] != "" {
		t.Errorf("a retirement was recorded: %v", d.annotations())
	}
}

// TestAMissingInitialAdminSecretIsSaidAtEveryPass checks that a Keycloak bootstrapped before, whose initial admin Secret is gone,
// says in the note of IdentityReady that the initial admin cannot be checked, at every pass, and records nothing (lsn-security,
// lsn-main).
func TestAMissingInitialAdminSecretIsSaidAtEveryPass(t *testing.T) {
	d := newD3(t)
	d.pass()
	s := &corev1.Secret{}
	key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
	if err := d.c.Get(context.Background(), key, s); err != nil {
		t.Fatal(err)
	}
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.InitialAdminSecretName("dev")}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		// S3 of lsn-main's verdict on 2cf66ab0 + 35f05141: never write it by hand, the checks, a residual at every pass.
		if _, note := d.pass(); !strings.Contains(note, "was not found: never write it by hand; check in the master realm that the "+
			"initial admin is disabled") || !strings.Contains(note, "this note stays at every pass (a residual)") {
			t.Errorf("note %q", note)
		}
	}
	if d.annotations()[annotationAdminRetired] != "" {
		t.Error("a retirement was recorded without a check")
	}
}

// TestACrashBetweenTheStepsLeavesAWorkingClient checks the order (lsn-main): the client is recorded before the initial admin is
// disabled, and the disable is recorded last, so that an API error between two steps leaves a state that the next pass finishes,
// never a disabled admin with no record that the client works.
//
// Adapted (S-7 of lsn-main's verdict on 55de9219): the first patch of a bootstrap is now the store of the new secret (W), so the
// failing patch is shifted past it: failures 1 fails the record of the client, failures 2 the record of the retirement, and the state
// that each leaves is checked.
func TestACrashBetweenTheStepsLeavesAWorkingClient(t *testing.T) {
	for _, failures := range []int{1, 2} {
		d := newD3(t)
		d.passPatches, d.failPatches = failures, 1
		// After the patch of W, the first patch records the client; the second records the retirement.
		_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
		if err == nil || d.passPatches != 0 || d.failPatches != 0 {
			t.Fatalf("%d: the failing patch was not reached or not reported: %v", failures, err)
		}
		d.passPatches, d.failPatches = 0, 0
		recorded := d.annotations()[annotationBootstrapped] != ""
		if failures == 1 && (recorded || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin")) {
			t.Errorf("the initial admin was disabled, or the client recorded, though the record of the client failed: %v",
				d.annotations())
		}
		if failures == 2 && (!recorded || d.annotations()[annotationAdminRetired] != "") {
			t.Errorf("2: the record of the retirement did not fail after the record of the client: %v", d.annotations())
		}
		// The next pass finishes: the client works and the initial admin ends disabled and recorded.
		if why, _ := d.pass(); why != "" {
			t.Fatalf("%d: next pass: %q", failures, why)
		}
		if !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationAdminRetired] != "kc-uid" {
			t.Errorf("%d: not finished: annotations %v", failures, d.annotations())
		}
		// And the operator's client still works without the initial admin.
		d.initial = true
		if why, _ := d.pass(); why != "" {
			t.Errorf("%d: after the retirement: %q", failures, why)
		}
	}
}

// TestTheLegacyClientGoesBeforeTheInitialAdmin checks the move from the shared client of v0.5 (lsn-main): its deletion needs an
// admin, so it is done while the initial admin still works, and the initial admin is disabled after.
func TestTheLegacyClientGoesBeforeTheInitialAdmin(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	// The Secret of the operator holds the legacy client, as an operator before v0.6 left it.
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	if why, _ := d.pass(); why != "" {
		t.Fatalf("the move: %q", why)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Error("the client of v0.5 is still there")
	}
	if !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the initial admin is still enabled")
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
		t.Error("the client of the platform was not made")
	}
}

// TestTheLegacyClientGoesEvenWithoutTheInitialAdminSecret checks that the move deletes the client of v0.5 with the admin that was
// given, in the same pass, although the initial admin cannot be retired (its Secret is gone): nothing waits for the retirement.
func TestTheLegacyClientGoesEvenWithoutTheInitialAdminSecret(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.InitialAdminSecretName("dev")}}); err != nil {
		t.Fatal(err)
	}
	d.give()
	d.pass()
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Error("the client of v0.5 is still there")
	}
}

// TestATypoInTheGivenSecretDoesNotHideTheInitialAdmin checks that an admin that a person gave and that Keycloak refuses is not
// the end: the initial admin is tried, and when both are refused the message names both Secrets.
func TestATypoInTheGivenSecretDoesNotHideTheInitialAdmin(t *testing.T) {
	d := newD3(t)
	d.give()
	// The given admin is refused (a typo in its password); the initial admin works.
	refuse := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if p, ok := creds.(keycloak.AdminPassword); ok && p.Username == "boot-admin" {
			return refusing{Admin: d.fake, refuse: func() bool { return true }}, nil
		}
		return refuse(cfg, creds)
	}
	if why, _ := d.pass(); why != "" {
		t.Fatalf("with a typo in the given Secret and a working initial admin: %q", why)
	}
	// Both refused: the message names the two Secrets.
	d2 := newD3(t)
	d2.give()
	d2.initial = true
	d2.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d2.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return refusing{Admin: d2.fake, refuse: func() bool { return true }}, nil
	}
	why, _ := d2.pass()
	for _, name := range []string{identity.BootstrapAdminSecretName("dev"), identity.InitialAdminSecretName("dev")} {
		if !strings.Contains(why, name) {
			t.Errorf("the message does not name %s: %q", name, why)
		}
	}
}

// TestTheClientMustWorkBeforeTheInitialAdminGoes checks that the initial admin is not disabled while the Admin API refuses the
// client of the operator (lsn-main): a token alone proves nothing. A client that the Admin API refuses is not taken for a good
// one, and the initial admin stays enabled while it does not work. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): it
// is recorded as refused and nothing is written to it (no bootstrap again); the record stays, and the gate says so.
func TestTheClientMustWorkBeforeTheInitialAdminGoes(t *testing.T) {
	d := newD3(t)
	d.pass()
	s := &corev1.Secret{}
	key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
	if err := d.c.Get(context.Background(), key, s); err != nil {
		t.Fatal(err)
	}
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, own := creds.(keycloak.ClientCredentials); own {
			return adminAPIRefused{Admin: d.fake}, nil
		}
		return refusing{Admin: d.fake, refuse: func() bool { return false }}, nil
	}
	why, _ := d.pass()
	if !strings.Contains(why, "is refused as gone or disabled, or half made") || !strings.Contains(why, refusedGateWhy) {
		t.Errorf("why %q", why)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationAdminRetired] != "" {
		t.Error("the initial admin was disabled while the Admin API refuses the client")
	}
	if d.annotations()[annotationClientRefused] != "kc-uid" {
		t.Errorf("a client that the Admin API refuses is not recorded as refused: %v", d.annotations())
	}
	// The same guard where the pass finishes a client that it has just made: nothing is disabled either.
	creds := &corev1.Secret{}
	if err := d.c.Get(context.Background(), key, creds); err != nil {
		t.Fatal(err)
	}
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: string(creds.Data[keyClientSecret])}
	note, err := d.r.retireInitialAdmin(context.Background(), d.sp, managedTarget(d.sp, d.kc), creds, own, "", false)
	if err != nil || !strings.Contains(note, "not disabled yet") || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Errorf("retire with a client that the Admin API refuses: note %q err %v", note, err)
	}
}

// adminAPIRefused is an Admin whose token works and whose API calls answer 401, as a client without its scopes.
type adminAPIRefused struct{ keycloak.Admin }

func (adminAPIRefused) GetRealm(context.Context, string) (*keycloak.Realm, error) {
	return nil, &keycloak.Error{Op: "get realm", Status: http.StatusUnauthorized, JSONBody: true,
		KeycloakError: "HTTP 401 Unauthorized"} // Keycloak's own 401
}

// TestOnlyAManagedKeycloakRetiresAnAdmin checks that a Keycloak of the customer has no retirement and no given Secret.
func TestOnlyAManagedKeycloakRetiresAnAdmin(t *testing.T) {
	ext := externalTarget(keycloak.Config{URL: "https://auth.example.com"}, "admin-secret")
	if ext.retireAdmin || ext.givenSecret != "" {
		t.Errorf("the external target retires an admin or takes a given one: %+v", ext)
	}
	d := newD3(t)
	if m := managedTarget(d.sp, d.kc); !m.retireAdmin || m.givenSecret == "" {
		t.Errorf("the managed target does not retire the initial admin: %+v", m)
	}
}

// TestAnInitialAdminRefusedButNotDisabledIsNotRetired checks that only "Account disabled" retires the initial admin (lsn-main F2):
// a wrong password or a lockout is also a refusal, and says nothing about whether the account is disabled. It is a note at
// every pass, and nothing is recorded.
func TestAnInitialAdminRefusedButNotDisabledIsNotRetired(t *testing.T) {
	d := newD3(t)
	d.pass()
	s := &corev1.Secret{}
	key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
	if err := d.c.Get(context.Background(), key, s); err != nil {
		t.Fatal(err)
	}
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	d.initial, d.plain = true, true
	for range 2 {
		why, note := d.pass()
		if why != "" || !strings.Contains(note, "not as a disabled account") {
			t.Errorf("why %q note %q", why, note)
		}
		if d.annotations()[annotationAdminRetired] != "" {
			t.Error("a retirement was recorded for an admin that is not known to be disabled")
		}
	}
}

// TestADisableThatFailsIsRetried checks that the retirement is recorded after the disable, never before (lsn-security): a
// failing DisableUser leaves the admin enabled, with nothing recorded, and the next pass disables it.
func TestADisableThatFailsIsRetried(t *testing.T) {
	d := newD3(t)
	failing := true
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return failDisable{Admin: d.fake, fail: func() bool { return failing }}, nil
	}
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "not disabled yet") {
		t.Errorf("why %q note %q", why, note)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationAdminRetired] != "" {
		t.Errorf("the retirement was recorded, or the admin disabled, after a failed disable: %v", d.annotations())
	}
	failing = false
	if why, note := d.pass(); why != "" || note != "" {
		t.Errorf("next pass: why %q note %q", why, note)
	}
	if !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationAdminRetired] != "kc-uid" {
		t.Errorf("the next pass did not retire it: %v", d.annotations())
	}
}

// failDisable is an Admin whose DisableUser fails while fail says so.
type failDisable struct {
	keycloak.Admin
	fail func() bool
}

func (f failDisable) DisableUser(ctx context.Context, realm, user string) error {
	if f.fail() {
		return &keycloak.Error{Op: "disable user", Status: 500, Message: "injected"}
	}
	return f.Admin.DisableUser(ctx, realm, user)
}

// TestAGivenSecretThatNothingNeedsIsSaid checks that an admin credential left in the Secret of the platform namespace while the
// client works is a note at every pass, not a silent credential of the master realm.
func TestAGivenSecretThatNothingNeedsIsSaid(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.give()
	for range 2 {
		if _, note := d.pass(); !strings.Contains(note, identity.BootstrapAdminSecretName("dev")) {
			t.Errorf("note %q", note)
		}
	}
	if !d.given() {
		t.Error("the Secret that nothing used was deleted: it is the person's")
	}
}

// TestAnAdminThatLogsInButIsNotFoundIsNotRetired checks that a login that works and a user that the search does not find (an
// initial admin that logs in by e-mail) is a note, not a retirement: nothing was disabled.
func TestAnAdminThatLogsInButIsNotFoundIsNotRetired(t *testing.T) {
	d := newD3(t)
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return notFoundOnDisable{Admin: d.fake}, nil
	}
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "not found by that user name") || d.annotations()[annotationAdminRetired] != "" {
		t.Errorf("why %q note %q annotations %v", why, note, d.annotations())
	}
}

type notFoundOnDisable struct{ keycloak.Admin }

func (notFoundOnDisable) DisableUser(context.Context, string, string) error {
	return fmt.Errorf("disable user: %w", keycloak.ErrNotFound)
}

// TestARefusalThatPassesDoesNotLeaveThePlatformWithoutAnAdmin checks R1 of the review of lsn-main: in the normal state after D3
// (the initial admin is disabled, no admin was given), one refusal of the client of the operator that passes, a 401 while the client
// is disabled for a moment, finds no admin to bootstrap with; it must not forget that the client was bootstrapped, or the platform
// asks for an admin for ever, even once the client works again.
func TestARefusalThatPassesDoesNotLeaveThePlatformWithoutAnAdmin(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.initial = true
	d.blip = true
	why, _ := d.pass()
	if !strings.Contains(why, "bootstrap-admin") || strings.Contains(why, "(unauthorized_client)") {
		t.Errorf("during the refusal: why %q, want the request for an admin", why)
	}
	if d.annotations()[annotationBootstrapped] != "kc-uid" {
		t.Errorf("the record of the bootstrap was forgotten with no admin to make it again: %v", d.annotations())
	}
	d.blip = false
	if why, note := d.pass(); why != "" || note != "" || d.annotations()[annotationClientRefused] != "" {
		t.Errorf("after the refusal: why %q note %q, annotations %v, want the client to work again", why, note, d.annotations())
	}
}

// TestAnExternalKeycloakIsLookedAtAgainWhileWorkIsLeft checks R2: the legacy client of an external Keycloak whose admin does not
// work yet is a note, and nothing wakes the platform, so it is looked at again.
func TestAnExternalKeycloakIsLookedAtAgainWhileWorkIsLeft(t *testing.T) {
	d := newD3(t)
	sp := d.sp
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: false, External: &lasuitev1alpha1.ExternalKeycloak{
		URL: "https://auth.example.com", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
		AdminSecretRef: &corev1.LocalObjectReference{Name: identity.InitialAdminSecretName("dev")}}}
	// The legacy client is pending, and the admin of the Secret is refused.
	if err := d.c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev"),
		Annotations: map[string]string{annotationBootstrapped: "url:https://auth.example.com", annotationLegacyPending: "url:https://auth.example.com"}},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("s")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, Secret: "s", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
		t.Fatal(err)
	}
	d.initial = true
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := creds.(keycloak.AdminPassword); ok {
			return refusing{Admin: d.fake, refuse: func() bool { return true }}, nil
		}
		return d.fake, nil
	}
	poll, err := d.r.reconcileExternalKeycloak(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if cond == nil || cond.Status != metav1.ConditionTrue || !strings.Contains(cond.Message, "v0.5 is not deleted yet") {
		t.Fatalf("the platform is not ready with a note about the legacy client: %+v", cond)
	}
	if poll == 0 {
		t.Error("the platform is not looked at again while the legacy client is still to be deleted")
	}
}

// TestAClosedGateNeverDisablesTheInitialAdmin holds the gate design of lsn-main and lsn-security on a979a23f: while the read of the
// check answers anything but Keycloak's own 404 or a confirmed one, the initial admin stays enabled.
func TestAClosedGateNeverDisablesTheInitialAdmin(t *testing.T) {
	for name, gate := range map[string]error{
		"a WAF HTML 200":      &keycloak.Error{Op: "read realm x", Unusable: true},
		"a proxy 404":         &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true},
		"a 404, list refused": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true},
		"a WAF 403":           &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden},
		// F-A of lsn-main's early note on ef05e0d1: Keycloak's own 404, with a list that proves nothing.
		"a JSON 404, list 401": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, AdminNotFound: true,
			ProbeStatus: http.StatusUnauthorized},
		"a JSON 404, list login": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true,
			AdminNotFound: true, ProbeLogin: true},
		"a JSON 404, list 404": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, AdminNotFound: true,
			ProbeStatus: http.StatusNotFound},
		"a JSON 404, list unanswered": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true,
			AdminNotFound: true, ProbeUnanswered: true},
		"a JSON 404, list over bounds": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true,
			AdminNotFound: true, ProbeUnusable: true, ProbeOverBounds: true},
		// The F-A refinement: an empty list, or a 403 page of the list, is no refusal of Keycloak's own.
		"a JSON 404, list empty or a 403 page": &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true,
			AdminNotFound: true, ProbeForbidden: true},
	} {
		d := newD3(t)
		d.pass()
		s := &corev1.Secret{}
		key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
		if err := d.c.Get(context.Background(), key, s); err != nil {
			t.Fatal(err)
		}
		delete(s.Annotations, annotationAdminRetired)
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if _, own := creds.(keycloak.ClientCredentials); own {
				return gateAdmin{Admin: d.fake, err: gate}, nil
			}
			return refusing{Admin: d.fake, refuse: func() bool { return false }}, nil
		}
		_, note := d.pass()
		if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Errorf("%s: the initial admin was disabled behind a closed gate", name)
		}
		if name == "a JSON 404, list over bounds" && !strings.Contains(note, "an admin of Keycloak shortens the display names or "+
			"removes realms") {
			t.Errorf("%s: note %q, want the cause and the way out", name, note)
		}
	}
}

// findFails answers FindClient with err, as the real client does when the list of the clients of master gets a 404 that its list of
// the realms does not confirm.
type findFails struct {
	keycloak.Admin
	err error
}

func (f findFails) FindClient(context.Context, string, string) (*keycloak.OIDCClient, error) {
	return nil, f.err
}

// countReads counts the reads of a realm.
type countReads struct {
	keycloak.Admin
	n *int
}

func (c countReads) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	*c.n++
	return c.Admin.GetRealm(ctx, name)
}

// TestAnUnconfirmedFindOfTheClientEndsThePass holds (3b) of lsn-main's review of 374d9fdb: the initial admin's find of the client of
// the operator in master gets a 404 that the list of the realms does not confirm (it names master). The pass ends there: the client
// of the operator never reads the realm of the check (the verify), and the initial admin is never disabled. Should a change let the
// pass go on, this fails, and the memo of the pass must hold the list of each client (MA).
func TestAnUnconfirmedFindOfTheClientEndsThePass(t *testing.T) {
	d := newD3(t)
	reads := 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, admin := creds.(keycloak.AdminPassword); admin {
			return findFails{Admin: d.fake, err: &keycloak.Error{Op: "find client lsn-operator-dev in realm master",
				Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true}}, nil
		}
		return countReads{Admin: d.fake, n: &reads}, nil
	}
	why, _ := d.pass()
	if !strings.Contains(why, "cannot read the lsn-operator client") {
		t.Errorf("why %q, want the pass to end on the find", why)
	}
	if reads != 0 {
		t.Errorf("the client of the operator read %d realms after an unconfirmed find, want none", reads)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the initial admin was disabled")
	}
}

// TestTheBootstrapVerifyIsTheStrictGate holds T1 of lsn-main's review of 374d9fdb: the check after a bootstrap is adminAPIProven, not
// readiness. A 403 of the realm of the check proves nothing about the client: the bootstrap is not recorded, and the initial admin
// stays enabled.
func TestTheBootstrapVerifyIsTheStrictGate(t *testing.T) {
	d := newD3(t)
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, own := creds.(keycloak.ClientCredentials); own {
			return gateAdmin{Admin: d.fake, err: &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden}}, nil
		}
		return refusing{Admin: d.fake, refuse: func() bool { return false }}, nil
	}
	why, _ := d.pass()
	if !strings.Contains(why, "was bootstrapped but") {
		t.Errorf("why %q, want the verify to refuse a 403", why)
	}
	s := &corev1.Secret{}
	err := d.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}, s)
	if err == nil && s.Annotations[annotationBootstrapped] != "" {
		t.Errorf("the bootstrap was recorded behind a 403: %v", s.Annotations)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the initial admin was disabled behind a 403")
	}
}

// TestAnOpenGateDisablesTheInitialAdmin is the positive control of TestAClosedGateNeverDisablesTheInitialAdmin (T2 of lsn-main's
// review of 374d9fdb): Keycloak's own JSON 404 of the realm of the check opens the gate, and a closed one says why in the note.
func TestAnOpenGateDisablesTheInitialAdmin(t *testing.T) {
	for name, tc := range map[string]struct {
		gate     error
		disabled bool
	}{
		"Keycloak's own 404": {&keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, AdminNotFound: true}, true},
		"a proxy 404": {&keycloak.Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, ProbeListed: true},
			false},
	} {
		d := newD3(t)
		d.pass()
		s := &corev1.Secret{}
		key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
		if err := d.c.Get(context.Background(), key, s); err != nil {
			t.Fatal(err)
		}
		delete(s.Annotations, annotationAdminRetired)
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if _, own := creds.(keycloak.ClientCredentials); own {
				return gateAdmin{Admin: d.fake, err: tc.gate}, nil
			}
			return refusing{Admin: d.fake, refuse: func() bool { return false }}, nil
		}
		_, note := d.pass()
		if got := d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"); got != tc.disabled {
			t.Errorf("%s: disabled %v, want %v (note %q)", name, got, tc.disabled, note)
		}
		if !tc.disabled && !strings.Contains(note, "is not disabled yet") {
			t.Errorf("%s: note %q, want why the initial admin stays", name, note)
		}
	}
}

// roleless lists no realm role for anyone.
type roleless struct{ keycloak.Admin }

func (roleless) RealmRoleMappings(context.Context, string, string) ([]string, error) {
	return []string{}, nil
}

func (roleless) RoleMappings(context.Context, string, string) (keycloak.RoleMapping, error) {
	return keycloak.RoleMapping{Clients: []keycloak.ClientRoles{{ID: "c", ClientID: "c", Roles: []keycloak.RoleRef{{ID: "r", Name: "r"}}}}},
		nil
}

// TestTheInitialAdminStaysUntilTheClientHoldsCreateRealm holds S2 of lsn-main's review of 374d9fdb: Keycloak's own 404 proves the
// token, not its rights; the initial admin is disabled only once it reads create-realm on the client of the operator.
func TestTheInitialAdminStaysUntilTheClientHoldsCreateRealm(t *testing.T) {
	d := newD3(t)
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, own := creds.(keycloak.ClientCredentials); own {
			return gateAdmin{Admin: d.fake, err: &keycloak.Error{Op: "read realm x", Status: http.StatusNotFound,
				AdminNotFound: true}}, nil
		}
		return roleless{refusing{Admin: d.fake, refuse: func() bool { return false }}}, nil
	}
	_, note := d.pass()
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the initial admin was disabled while the client shows no create-realm")
	}
	if !strings.Contains(note, "does not hold the role create-realm") {
		t.Errorf("note %q", note)
	}
}

// TestOwnerTextKeepsTheFormatOnly holds S7 of lsn-main's review of 374d9fdb: an owner read from Keycloak reaches a condition only in
// the format of the owners that the operator writes.
func TestOwnerTextKeepsTheFormatOnly(t *testing.T) {
	for owner, kept := range map[string]bool{
		"team-a/docs": true, "dev": true, keycloak.LegacyOwner: true,
		"team-a/docs\nInjected: yes": false, "team\u202ea/docs": false, "Team/Docs": false, "a/b/c": false,
		strings.Repeat("a", 64) + "/x": false, "": false,
	} {
		if got := ownerText(owner); (got == owner) != kept {
			t.Errorf("ownerText(%q) = %q, kept %v", owner, got, kept)
		}
	}
}

// grantRoles gives the service account of the client clientID of master create-realm, and the roles that Keycloak gives the creator
// of each of the realms whose client <realm>-realm is named, as a client of v0.5 holds them.
func grantRoles(f *keycloak.Fake, clientID string, realmClients ...string) {
	ctx := context.Background()
	c := f.ClientByClientID(keycloak.MasterRealm, clientID)
	if c == nil {
		panic("no client " + clientID)
	}
	user, err := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, c.ID)
	if err != nil {
		panic(err)
	}
	_ = f.AddRealmRoles(ctx, keycloak.MasterRealm, user, "create-realm")
	for _, rc := range realmClients {
		_ = f.AddClientRoles(ctx, keycloak.MasterRealm, user, rc, "manage-realm", "view-realm")
	}
}

// legacyStep fails the v0.5 step of the admin of the master realm in one way.
type legacyStep struct {
	keycloak.Admin
	how     string
	deleted *bool
}

func (a legacyStep) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID && (a.how == "first lookup" || a.how == "lookup after the delete" && *a.deleted) {
		return nil, &keycloak.Error{Op: "find client " + clientID, Status: http.StatusInternalServerError}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

func (a legacyStep) DeleteClient(ctx context.Context, realm, id string) error {
	*a.deleted = true
	return a.Admin.DeleteClient(ctx, realm, id)
}

func (a legacyStep) RoleMappings(ctx context.Context, realm, user string) (keycloak.RoleMapping, error) {
	if a.how == "too many roles" {
		return keycloak.RoleMapping{}, fmt.Errorf("read the role mappings: %w", keycloak.ErrTooManyRoles)
	}
	return a.Admin.RoleMappings(ctx, realm, user)
}

func (a legacyStep) GrantClientRoles(ctx context.Context, realm, user string, roles keycloak.ClientRoles) error {
	if a.how == "roles not taken" {
		return nil
	}
	return a.Admin.GrantClientRoles(ctx, realm, user, roles)
}

// TestAFailedLegacyStepKeepsTheAdmins holds lsn-main's rulings and lsn-security's conditions on 374d9fdb: a failed step of the client
// of v0.5 is a note, never an error of the pass; the Secret of the given admin and the initial admin stay, and so does the mark,
// whatever failed (the first lookup, the roles, the check, the lookup after the delete). Once a person deleted that client, the next
// pass sees it gone, clears the mark, then retires.
func TestAFailedLegacyStepKeepsTheAdmins(t *testing.T) {
	for _, how := range []string{"first lookup", "too many roles", "roles not taken", "lookup after the delete"} {
		d := newD3(t)
		ctx := context.Background()
		if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
			Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
			t.Fatal(err)
		}
		d.give()
		deleted := false
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if _, admin := creds.(keycloak.AdminPassword); admin {
				return legacyStep{Admin: d.fake, how: how, deleted: &deleted}, nil
			}
			return d.fake, nil
		}
		why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
		if err != nil || why != "" {
			t.Fatalf("%s: a failed v0.5 step stops the pass: %q, %v", how, why, err)
		}
		// The copy of the move, or its check, fails on the first three: the platform stays on the client of v0.5 (S2 of
		// lsn-security's R11 on ef05e0d1); the last one fails the delete.
		moved := how == "lookup after the delete"
		want := "still on the client lsn-operator of the operator v0.5"
		if moved {
			// The delete answered and its check did not: deleted, the admins and the mark kept (R2's NIT of lsn-main's verdict on
			// 7fb78708; before it, "is not deleted yet"), in the words of N1 of lsn-security's addendum 1 on 7fb78708.
			want = "answered, but the check after it did not confirm it: the mark stays, so the operator keeps the admins of the " +
				"master realm that it holds"
		}
		if !strings.Contains(note, want) || len(note) > maxConditionMessage {
			t.Errorf("%s: note %q", how, note)
		}
		if how == "too many roles" && (!strings.Contains(note, "more than 10000") || strings.Contains(note, "manage-realm") ||
			!strings.Contains(note, "an admin of Keycloak gives lsn-operator-dev the roles of the client of v0.5 for its realms (identity.md, The client of v0.5 by hand); then delete the client lsn-operator only once no other platform of this Keycloak, of any cluster, may still log in with it")) {
			t.Errorf("%s: note %q, want the bound and no role name", how, note)
		}
		if moved && d.annotations()[annotationLegacyPending] == "" {
			t.Errorf("%s: the mark of the v0.5 step went", how)
		}
		if !d.given() {
			t.Errorf("%s: the Secret of the given admin went", how)
		}
		if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Errorf("%s: the initial admin was disabled", how)
		}
		if how != "lookup after the delete" && d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: the client of v0.5 was deleted", how)
		}
		// A person deletes the client of v0.5; the next pass sees it gone, clears the mark, then retires.
		d.fake.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if c, ok := creds.(keycloak.ClientCredentials); ok {
				// A client logs in only while it exists; once gone, Keycloak answers invalid_client.
				return refusing{Admin: d.fake, refuse: func() bool { return d.fake.ClientByClientID(keycloak.MasterRealm, c.ClientID) == nil },
					err: &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
						LoginError: "invalid_client"}}, nil
			}
			return d.fake, nil
		}
		if _, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err != nil ||
			strings.Contains(note, "not deleted yet") {
			t.Errorf("%s: after the delete by hand: %q, %v", how, note, err)
		}
		if d.annotations()[annotationLegacyPending] != "" || !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.given() {
			t.Errorf("%s: after the delete by hand: annotations %v, given %v", how, d.annotations(), d.given())
		}
	}
}

// TestARedirectOrAnUpgradeKeepsTheURLOutOfTheConditions holds S1 of lsn-main's review of 374d9fdb with the real client: a 302 or a
// 101, of the Admin API or of the token endpoint, reaches the condition of a team and the note of a platform with its status, never
// with the URL of the Admin API or of the token endpoint.
func TestARedirectOrAnUpgradeKeepsTheURLOutOfTheConditions(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusSwitchingProtocols} {
		for _, at := range []string{"/admin/realms/acme", "/realms/master/protocol/openid-connect/token"} {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path != at:
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"t","expires_in":300,"token_type":"Bearer"}`)
				case status == http.StatusFound:
					w.Header().Set("Location", "https://sso.example.org/elsewhere")
					w.WriteHeader(http.StatusFound)
				default:
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n")
					_ = rw.Flush()
					_ = conn.Close()
				}
			}))
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			admin, err := keycloak.New(keycloak.Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second},
				keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "s"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = admin.GetRealm(context.Background(), "acme")
			s, _ := kindsSuite()
			_, _ = (&SuiteReconciler{}).realmProblem(context.Background(), s, "cannot read realm acme", err)
			c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
			host := strings.TrimPrefix(srv.URL, "https://")
			for _, text := range []string{c.Message, keycloakText(context.Background(), err)} {
				if strings.Contains(text, host) || strings.Contains(text, "https://") || strings.Contains(text, "example.org") ||
					!strings.Contains(text, strconv.Itoa(status)) {
					t.Errorf("%d at %s: %q", status, at, text)
				}
			}
			srv.Close()
		}
	}
}

// manyClientRoles gives the service account of the client clientID of master n client roles, as the realms that it made give it.
func manyClientRoles(t *testing.T, f *keycloak.Fake, clientID string, n int) string {
	t.Helper()
	c := f.ClientByClientID(keycloak.MasterRealm, clientID)
	user, err := f.ServiceAccountUserID(context.Background(), keycloak.MasterRealm, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	roles := make([]string, n)
	for i := range roles {
		roles[i] = fmt.Sprintf("role-%05d", i)
	}
	if err := f.AddClientRoles(context.Background(), keycloak.MasterRealm, user, "many-realm", roles...); err != nil {
		t.Fatal(err)
	}
	return user
}

// TestTheRetireReadsTheRealmRolesOnly holds ME of lsn-main's verdict on ef05e0d1: the client of the operator that made many realms
// holds more client roles than the operator reads; the retire checks its realm roles only, so the initial admin goes once it holds
// create-realm, and stays without it.
func TestTheRetireReadsTheRealmRolesOnly(t *testing.T) {
	for _, withCreateRealm := range []bool{true, false} {
		d := newD3(t)
		d.pass()
		user := manyClientRoles(t, d.fake, "lsn-operator-dev", keycloak.MaxRoleNames+1)
		if !withCreateRealm {
			d.fake.RemoveRealmRole(keycloak.MasterRealm, user, "create-realm")
		}
		s := &corev1.Secret{}
		key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
		if err := d.c.Get(context.Background(), key, s); err != nil {
			t.Fatal(err)
		}
		delete(s.Annotations, annotationAdminRetired)
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
		_, note := d.pass()
		if got := d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"); got != withCreateRealm {
			t.Errorf("create-realm %v: disabled %v (note %q)", withCreateRealm, got, note)
		}
	}
}

// TestAnOwnClientOverTheBoundKeepsTheLegacyClient holds ME: when the client of the operator holds more roles than the operator reads,
// the check of the roles of the client of v0.5 cannot run; that client stays, and the note gives the count and the step of a person.
func TestAnOwnClientOverTheBoundKeepsTheLegacyClient(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	_, sp := kindsSuite()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), Scheme: scheme}
	f := keycloak.NewFake()
	for _, c := range []keycloak.OIDCClient{{ClientID: identity.LegacyOperatorClientID, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}, {ClientID: "lsn-operator-dev",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}} {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, c); err != nil {
			t.Fatal(err)
		}
	}
	grantRoles(f, identity.LegacyOperatorClientID, "acme-realm")
	manyClientRoles(t, f, "lsn-operator-dev", keycloak.MaxRoleNames+1)
	_, _, _, err := r.removeLegacyClient(ctx, sp, f, "lsn-operator-dev")
	note := legacyNote(ctx, "lsn-operator-dev", err)
	if err == nil || f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil ||
		!strings.Contains(note, "10001 roles, more than the operator reads") || strings.Contains(note, "role-0") {
		t.Errorf("%v; note %q", err, note)
	}
}

// TestAnEmptyUserProfileIsNeverWrittenOver holds MF of lsn-main's verdict on ef05e0d1 with the real client: a user profile answered
// empty, cut before its first byte under its Content-Length, or honestly empty, is an error, and the profile is not written.
func TestAnEmptyUserProfileIsNeverWrittenOver(t *testing.T) {
	for name, length := range map[string]string{"cut under its length": "500", "empty, no length": "", "empty, length 0": "0",
		"compressed": "gzip"} {
		puts := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/realms/master/protocol/openid-connect/token":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"t","expires_in":300,"token_type":"Bearer"}`)
			case r.Method == http.MethodPut:
				puts++
				w.WriteHeader(http.StatusNoContent)
			case length == "500":
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					return
				}
				_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n")
				_ = rw.Flush()
				_ = conn.Close()
			case length == "gzip":
				// Z9 of lsn-security's addendum: a compressed profile is refused, never an empty one written over.
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0})
			default:
				w.Header().Set("Content-Type", "application/json")
				if length != "" {
					w.Header().Set("Content-Length", length)
				}
				w.WriteHeader(http.StatusOK)
			}
		}))
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		admin, err := keycloak.New(keycloak.Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second},
			keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "s"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := syncRealmContent(context.Background(), admin, "acme"); err == nil || puts != 0 {
			t.Errorf("%s: %v, %d writes of the profile", name, err, puts)
		}
		srv.Close()
	}
}

// TestAnEmptyLookupOfTheLegacyClientDoesNotMove holds SHOULD (a) of lsn-main's addendum on ef05e0d1: at the move, a client of v0.5 that
// its clientId does not show, while its credentials still log in, is a note; the platform stays on it, and nothing is retired.
func TestAnEmptyLookupOfTheLegacyClientDoesNotMove(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, admin := creds.(keycloak.AdminPassword); admin {
			return emptyLegacyFind{Admin: d.fake}, nil
		}
		return d.fake, nil
	}
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	if err != nil || why != "" || !strings.Contains(note, "not found by its clientId, but its credentials still log in") {
		t.Errorf("why %q note %q, %v", why, note, err)
	}
	s := &corev1.Secret{}
	if err := d.c.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}, s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data[keyClientID]) != identity.LegacyOperatorClientID || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("moved: client %q, initial admin disabled %v", s.Data[keyClientID], d.fake.UserDisabled(keycloak.MasterRealm,
			"temp-admin"))
	}
}

// TestTheGivenAdminStaysUntilTheClientHoldsCreateRealm holds SHOULD (b) of lsn-main's addendum on ef05e0d1: the Secret of the admin
// that a person gave is deleted only once the client of the operator holds create-realm.
func TestTheGivenAdminStaysUntilTheClientHoldsCreateRealm(t *testing.T) {
	d := newD3(t)
	d.give()
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, admin := creds.(keycloak.AdminPassword); admin {
			return roleless{refusing{Admin: d.fake, refuse: func() bool { return false }}}, nil
		}
		return d.fake, nil
	}
	_, note := d.pass()
	if !d.given() || !strings.Contains(note, "of the bootstrap admin is kept") {
		t.Errorf("given %v, note %q", d.given(), note)
	}
}

// listFails fails every list of the Kubernetes API, as an API server that does not answer.
type listFails struct{ client.Client }

func (listFails) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("the API server is not answering")
}

// TestAKubernetesErrorOfTheLegacyStepIsAPassError holds S-g of lsn-main's verdict on ef05e0d1: an error of the Kubernetes API in the
// step of the client of v0.5 is an error of the pass, with its backoff, never a note.
func TestAKubernetesErrorOfTheLegacyStepIsAPassError(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	d.r.Client = listFails{d.c}
	_, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	if err == nil || strings.Contains(note, "not deleted yet") {
		t.Errorf("note %q, %v; want an error of the pass", note, err)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the initial admin was disabled")
	}
}

// TestATLSRefusalIsNamed holds a nit of lsn-main's verdict on ef05e0d1: a certificate that the operator refuses is said as such, not
// as a Keycloak that does not answer, and without its URL.
func TestATLSRefusalIsNamed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ca := otherCA(t) // a CA that did not sign the certificate of the server
	admin, err := keycloak.New(keycloak.Config{URL: srv.URL + "/", CA: ca, OnlyCA: true, Timeout: 5 * time.Second},
		keycloak.ClientCredentials{ClientID: "lsn-operator", Secret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = admin.GetRealm(context.Background(), "acme")
	text := keycloakText(context.Background(), err)
	if !strings.Contains(text, "refuses the TLS of Keycloak") || strings.Contains(text, strings.TrimPrefix(srv.URL, "https://")) {
		t.Errorf("%q (%v)", text, err)
	}
}

// otherCA is the PEM of a self-signed CA made for the spec.
func otherCA(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another-ca"}, IsCA: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestANewBootstrapDuringTheLegacyStepRetiresNothing holds M4 of lsn-security's R11 on ef05e0d1: a person deletes the Secret of the
// client of the operator (a new bootstrap, identity.md) while the step of the client of v0.5 is pending, before the move or after it.
// The new Secret has no mark; Keycloak still shows the client of v0.5, so nothing is retired and the step runs, then the retire.
func TestANewBootstrapDuringTheLegacyStepRetiresNothing(t *testing.T) {
	for _, how := range []string{"too many roles", "roles not taken"} {
		d := newD3(t)
		ctx := context.Background()
		if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}
		if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name,
			Labels: identity.Labels("dev")}, Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID),
			keyClientSecret: []byte("shared")}}); err != nil {
			t.Fatal(err)
		}
		deleted := false
		failing := func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if _, admin := creds.(keycloak.AdminPassword); admin {
				return legacyStep{Admin: d.fake, how: how, deleted: &deleted}, nil
			}
			return d.fake, nil
		}
		d.r.NewKeycloakAdmin = failing
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err != nil {
			t.Fatal(err)
		}
		if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name}}); err != nil {
			t.Fatal(err)
		}
		d.give() // the new bootstrap with an admin that a person gives
		_, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
		if err != nil || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationLegacyPending] == "" ||
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil || !d.given() ||
			!strings.Contains(note, "is not deleted yet") {
			t.Errorf("%s: after the new bootstrap: note %q, %v, annotations %v, given %v", how, note, err, d.annotations(), d.given())
		}
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) { return d.fake, nil }
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err != nil {
			t.Fatal(err)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
			!d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationLegacyPending] != "" || d.given() {
			t.Errorf("%s: once the step can run: annotations %v, given %v", how, d.annotations(), d.given())
		}
	}
}

// countGrants counts the grants of client roles.
type countGrants struct {
	keycloak.Admin
	n *int
}

func (a countGrants) GrantClientRoles(ctx context.Context, realm, user string, roles keycloak.ClientRoles) error {
	*a.n++
	return a.Admin.GrantClientRoles(ctx, realm, user, roles)
}

// TestOnlyTheRolesOfV05AreTakenOver holds S8 and S6 of lsn-security's R11 on ef05e0d1: the own client takes over create-realm,
// default-roles-master and the roles of the clients <realm>-realm only, never those of master-realm or another realm role; and a copy
// that runs again grants nothing that is held.
func TestOnlyTheRolesOfV05AreTakenOver(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	for _, c := range []keycloak.OIDCClient{{ClientID: identity.LegacyOperatorClientID, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}, {ClientID: "lsn-operator-dev",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}} {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, c); err != nil {
			t.Fatal(err)
		}
	}
	legacyUser := manyClientRoles(t, f, identity.LegacyOperatorClientID, 0)
	f.SetRealmRoles(keycloak.MasterRealm, "offline_access", "default-roles-master")
	for _, role := range []string{"create-realm", "default-roles-master", "offline_access"} {
		if err := f.AddRealmRoles(ctx, keycloak.MasterRealm, legacyUser, role); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.AddClientRoles(ctx, keycloak.MasterRealm, legacyUser, "acme-realm", "manage-realm", "view-realm")
	_ = f.AddClientRoles(ctx, keycloak.MasterRealm, legacyUser, keycloak.MasterRealmClient, "realm-admin")
	_ = f.AddClientRoles(ctx, keycloak.MasterRealm, legacyUser, "broker", "read-token") // T12: a client of master, not <realm>-realm
	old := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	grants := 0
	admin := countGrants{Admin: f, n: &grants}
	if err := copyRoles(ctx, admin, old, "lsn-operator-dev"); err != nil {
		t.Fatal(err)
	}
	ownUser, _ := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").ID)
	realm, clients := f.RealmRoles(keycloak.MasterRealm, ownUser), f.ClientRoles(keycloak.MasterRealm, ownUser)
	slices.Sort(realm)
	slices.Sort(clients)
	if !slices.Equal(realm, []string{"create-realm", "default-roles-master"}) ||
		!slices.Equal(clients, []string{"acme-realm/manage-realm", "acme-realm/view-realm"}) {
		t.Errorf("taken over: %v %v", realm, clients)
	}
	if outside, err := holdsRolesOf(ctx, admin, old, "lsn-operator-dev"); err != nil || outside != 3 {
		t.Errorf("the check over the roles taken over: %v, %d roles outside, want 3 (offline_access, master-realm/realm-admin, "+
			"broker/read-token)", err, outside)
	}
	grants = 0
	if err := copyRoles(ctx, admin, old, "lsn-operator-dev"); err != nil || grants != 0 {
		t.Errorf("a copy again: %v, %d grants", err, grants)
	}
	// The delete goes on, and its note counts the roles not taken over, without their names.
	scheme := recordScheme(t)
	_, sp := kindsSuite()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), Scheme: scheme}
	note, _, _, err := r.removeLegacyClient(ctx, sp, f, "lsn-operator-dev")
	if err != nil || f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		!strings.Contains(note, "3 of its roles were not taken over") || strings.Contains(note, "realm-admin") {
		t.Errorf("the delete: %q, %v", note, err)
	}
}

// TestAKubernetesTransportErrorKeepsItsURLOut holds S4 of lsn-security's R11 on ef05e0d1: an error of the transport of the Kubernetes
// API in a team condition is a fixed text that does not blame Keycloak and names no URL nor address, and it ends the pass.
func TestAKubernetesTransportErrorKeepsItsURLOut(t *testing.T) {
	s, _ := kindsSuite()
	kube := fmt.Errorf("create the client Secret: %w", &url.Error{Op: "Post", URL: "https://api.example.org/api",
		Err: errors.New("dial tcp 192.0.2.10:443: i/o timeout")})
	_, err := (&SuiteReconciler{}).realmProblem(context.Background(), s, "cannot write the clients of realm acme", kube)
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if err == nil || c == nil || strings.Contains(c.Message, "example.org") || strings.Contains(c.Message, "192.0.2.10") ||
		strings.Contains(c.Message, "Keycloak did not answer") || !strings.Contains(c.Message, "Kubernetes API did not answer") {
		t.Errorf("%v; condition %+v", err, c)
	}
}

// TestRolesAreCopiedOnlyFromTheClientOfV05 holds S-d of lsn-main's verdict on ef05e0d1: a Secret that names a client lsn-operator that
// v0.5 did not tag gives no role at the move.
func TestRolesAreCopiedOnlyFromTheClientOfV05(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: "someone-else"}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	grants := 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, admin := creds.(keycloak.AdminPassword); admin {
			return countGrants{Admin: d.fake, n: &grants}, nil
		}
		return d.fake, nil
	}
	if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err != nil {
		t.Fatal(err)
	}
	own := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	user, _ := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, own.ID)
	if grants != 0 || len(d.fake.ClientRoles(keycloak.MasterRealm, user)) != 0 {
		t.Errorf("roles copied from a client that v0.5 did not tag: %d grants, %v", grants, d.fake.ClientRoles(keycloak.MasterRealm, user))
	}
}

// TestACopyThatFailsWithADeadLegacyClientIsNotReady holds S-c of lsn-main's verdict on ef05e0d1: the client of v0.5 no longer logs in,
// so the platform is not ready, with why; since MUST 7 of lsn-main's verdict on 4bbaa403 the move then waits before any copy.
func TestACopyThatFailsWithADeadLegacyClientIsNotReady(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	deleted := false
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if c, ok := creds.(keycloak.ClientCredentials); ok && c.ClientID == identity.LegacyOperatorClientID {
			return refusing{Admin: d.fake, refuse: func() bool { return true }}, nil
		}
		if _, admin := creds.(keycloak.AdminPassword); admin {
			return legacyStep{Admin: d.fake, how: "too many roles", deleted: &deleted}, nil
		}
		return d.fake, nil
	}
	why, _, err := d.r.moveOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc), mustCreds(t, d),
		keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "shared"})
	if err != nil || !strings.Contains(why, "Keycloak refuses the client lsn-operator of the operator v0.5 with these credentials") ||
		d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Errorf("why %q, %v", why, err)
	}
}

func mustCreds(t *testing.T, d *d3) *corev1.Secret {
	t.Helper()
	s := &corev1.Secret{}
	if err := d.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")},
		s); err != nil {
		t.Fatal(err)
	}
	return s
}

// failsForUser fails the role mappings of one user.
type failsForUser struct {
	keycloak.Admin
	user string
}

func (a failsForUser) RoleMappings(ctx context.Context, realm, user string) (keycloak.RoleMapping, error) {
	if user == a.user {
		return keycloak.RoleMapping{}, &keycloak.Error{Op: "read the role mappings", Status: http.StatusInternalServerError}
	}
	return a.Admin.RoleMappings(ctx, realm, user)
}

// TestAFailedReadOfTheLegacyRolesKeepsIt holds N13 of lsn-security's addendum on ef05e0d1: the role mappings of the client of v0.5
// that cannot be read are no check, and the client stays.
func TestAFailedReadOfTheLegacyRolesKeepsIt(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	_, sp := kindsSuite()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), Scheme: scheme}
	f := keycloak.NewFake()
	for _, c := range []keycloak.OIDCClient{{ClientID: identity.LegacyOperatorClientID, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}, {ClientID: "lsn-operator-dev",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}} {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, c); err != nil {
			t.Fatal(err)
		}
	}
	grantRoles(f, identity.LegacyOperatorClientID, "acme-realm")
	legacyUser, _ := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, f.ClientByClientID(keycloak.MasterRealm,
		identity.LegacyOperatorClientID).ID)
	if _, _, _, err := r.removeLegacyClient(ctx, sp, failsForUser{Admin: f, user: legacyUser}, "lsn-operator-dev"); err == nil ||
		f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("%v: the client of v0.5 went on roles that could not be read", err)
	}
}

// TestCapTextDropsWhatStartsALine holds N30 of lsn-security's addendum on ef05e0d1.
func TestCapTextDropsWhatStartsALine(t *testing.T) {
	got := capText("a\x07b\u202ec\u2028d\u2029e\nf")
	if got != "abcdef" {
		t.Errorf("%q", got)
	}
}

// TestNoFallbackRecordForMaster holds MS2 of lsn-security's addendum on ef05e0d1.
func TestNoFallbackRecordForMaster(t *testing.T) {
	s, sp := kindsSuite()
	s.Spec.Identity.Realm = keycloak.MasterRealm
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true}
	if rec := fallbackRecord(s, sp); rec != nil {
		t.Errorf("a fallback record for master: %+v", rec)
	}
}

// m4Fault fails one step of the check of the client of v0.5 by an admin of the master realm, and counts the disables.
type m4Fault struct {
	keycloak.Admin
	how              string
	logins, disables *int
}

func (a m4Fault) Login(ctx context.Context) error {
	*a.logins++
	if a.how == "a login with no answer" && *a.logins == 2 {
		return &keycloak.Error{Op: "log in to the master realm", Status: http.StatusServiceUnavailable, Login: true}
	}
	return a.Admin.Login(ctx)
}

func (a m4Fault) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	op := "find client " + clientID + " in realm " + realm
	switch {
	case clientID == identity.LegacyOperatorClientID && a.how == "a 503":
		return nil, &keycloak.Error{Op: op, Status: http.StatusServiceUnavailable}
	case clientID == identity.LegacyOperatorClientID && a.how == "a 500":
		return nil, &keycloak.Error{Op: op, Status: http.StatusInternalServerError}
	case clientID == identity.LegacyOperatorClientID && a.how == "a timeout":
		return nil, keycloak.TransportError(op, context.DeadlineExceeded)
	case clientID == identity.LegacyOperatorClientID && a.how == "an entry over its bounds":
		return nil, &keycloak.Error{Op: op, Unusable: true, Message: "an answer that the operator does not read"}
	case a.how == "an empty control" && (clientID == identity.LegacyOperatorClientID || clientID == keycloak.MasterRealmClient):
		return nil, &keycloak.Error{Op: op, Status: http.StatusNotFound, Message: "no such client"}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

func (a m4Fault) DisableUser(ctx context.Context, realm, username string) error {
	*a.disables++
	return a.Admin.DisableUser(ctx, realm, username)
}

// TestACheckThatCannotConcludeRetiresNothing holds M1 of lsn-security's R11 on 13e82922 and MG of lsn-main's verdict: a new bootstrap,
// no admin given, while the client of v0.5 is still there; the check of it by an admin of the master realm cannot conclude (a 503, a
// 500, a timeout, an entry over its bounds, an empty control, a login with no answer). No DisableUser, no record of a retire, and a
// note that says the initial admin stays and why, at every pass; once Keycloak answers, the step runs, then the retire.
func TestACheckThatCannotConcludeRetiresNothing(t *testing.T) {
	for _, how := range []string{"a 503", "a 500", "a timeout", "an entry over its bounds", "an empty control", "a login with no answer"} {
		d := newD3(t)
		ctx := context.Background()
		if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		for pass := range 2 {
			logins, disables := 0, 0
			d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
				if _, admin := creds.(keycloak.AdminPassword); admin {
					return m4Fault{Admin: d.fake, how: how, logins: &logins, disables: &disables}, nil
				}
				return d.fake, nil
			}
			_, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
			// The check that cannot conclude says so; a later step of the client of v0.5 that fails says that the admins stay.
			told := strings.Contains(note, "the initial admin of Keycloak is not disabled yet: the operator cannot check that the "+
				"client lsn-operator of the operator v0.5 is gone") || strings.Contains(note, "lsn-operator of the operator v0.5 is "+
				"not deleted yet, so the operator keeps the admins of the master realm")
			if err != nil || disables != 0 || d.annotations()[annotationAdminRetired] != "" || !told {
				t.Errorf("%s, pass %d: %v, %d disables, annotations %v, note %q", how, pass, err, disables, d.annotations(), note)
			}
		}
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) { return d.fake, nil }
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err != nil {
			t.Fatal(err)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
			!d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Errorf("%s: once Keycloak answers: annotations %v", how, d.annotations())
		}
	}
}

// TestARecordOnlyRetireStillRecordsADisabledAdmin holds M1 of lsn-security's R11 on 13e82922: a pass that stopped after the disable
// left no record; the given admin works, but its lookup of the client of v0.5 gets a 503: the initial admin, already disabled, is
// recorded all the same, with a note, and nothing is disabled.
func TestARecordOnlyRetireStillRecordsADisabledAdmin(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	d.give()
	logins, disables, lookups, given := 0, 0, 0, 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, admin := creds.(keycloak.AdminPassword); admin {
			if cr.Username == "boot-admin" {
				given++
			}
			return refusing{Admin: countLookups{m4Fault{Admin: d.fake, how: "a 503", logins: &logins, disables: &disables}, &lookups},
				refuse: func() bool {
					return cr.Username == "temp-admin" && d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin")
				}, err: disabledAccount()}, nil
		}
		return d.fake, nil
	}
	_, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	// The check cannot conclude since no admin that it may try works: the initial admin is disabled, and the given admin, never
	// used, is never tried (M1 of lsn-main's verdict on fd09754d). The disabled initial admin is still recorded, with the note.
	if err != nil || d.annotations()[annotationAdminRetired] != "kc-uid" || disables != 0 || lookups != 0 || given != 0 ||
		!strings.Contains(note, "the initial admin of Keycloak is disabled already; the operator cannot check") ||
		// NIT b of lsn-main's addendum 1 on a81002e7: nothing checks again by itself, so the unused given Secret asks for the check
		// by hand rather than to keep it until the operator can check.
		strings.Contains(note, "keep it until the operator can check") ||
		!strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it, check by hand") {
		t.Errorf("%v: annotations %v, %d disables, %d lookups, %d logins of the given admin, note %q", err, d.annotations(),
			disables, lookups, given, note)
	}
}

// countLookups counts the lookups of the client of v0.5.
type countLookups struct {
	keycloak.Admin
	n *int
}

func (a countLookups) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.n++
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestAnEmptyLookupAndALoginWithNoAnswerDoesNotMove holds M2 of lsn-security's R11 on 13e82922: the clientId of the client of v0.5
// shows nothing, and its login gets no answer: that proves nothing, and the platform stays on it, with a note.
func TestAnEmptyLookupAndALoginWithNoAnswerDoesNotMove(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	logins := 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		switch c := creds.(type) {
		case keycloak.AdminPassword:
			return emptyLegacyFind{Admin: d.fake}, nil
		case keycloak.ClientCredentials:
			if c.ClientID == identity.LegacyOperatorClientID {
				// Every login of the client of v0.5 gets no answer.
				return refusing{Admin: d.fake, refuse: func() bool { logins++; return true },
					err: keycloak.TransportError("log in to the master realm", context.DeadlineExceeded)}, nil
			}
		}
		return d.fake, nil
	}
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	s := mustCreds(t, d)
	if err != nil || string(s.Data[keyClientID]) != identity.LegacyOperatorClientID || d.fake.UserDisabled(keycloak.MasterRealm,
		"temp-admin") || !strings.Contains(why+note, "gets no verdict with these credentials") || logins == 0 {
		t.Errorf("why %q note %q, %v; client %q", why, note, err, s.Data[keyClientID])
	}
}

// TestTheGivenAdminStaysUntilKeycloakTookTheToken holds S2 of lsn-main's verdict on 13e82922: the Secret of a given admin goes only
// once Keycloak itself took the token of the client of the operator (adminAPIProven), not on readiness (a JSON 403 of the check).
func TestTheGivenAdminStaysUntilKeycloakTookTheToken(t *testing.T) {
	d := newD3(t)
	d.give()
	d.pass()
	// A later pass finds the given Secret again, used and still there (a pass that stopped before its delete).
	d.give()
	s := mustCreds(t, d)
	s.Annotations[annotationGivenUsed] = "kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, own := creds.(keycloak.ClientCredentials); own {
			// Ready (a JSON 403 of the check), not proven.
			return gateAdmin{Admin: d.fake, err: &keycloak.Error{Op: "read realm x", Status: http.StatusForbidden, JSONBody: true}}, nil
		}
		return refusing{Admin: d.fake, refuse: func() bool { return false }}, nil
	}
	_, note := d.pass()
	if !d.given() || !strings.Contains(note, "of the bootstrap admin is kept") {
		t.Errorf("given %v, note %q", d.given(), note)
	}
}

// TestAGivenSecretGoneClearsItsMark holds S3 of lsn-main's verdict on 13e82922: a pass that stopped after the delete of the Secret of
// a given admin left its mark; the next pass clears it, and asks for nothing.
func TestAGivenSecretGoneClearsItsMark(t *testing.T) {
	d := newD3(t)
	d.give()
	d.pass()
	s := mustCreds(t, d)
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
	s.Annotations[annotationGivenUsed] = "kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if d.given() {
		t.Fatal("the given Secret is still there")
	}
	d.initial = true // no admin works: the mark is cleared before any admin is asked for (F7 of lsn-main's list on 2fbec518)
	_, note := d.pass()
	if d.annotations()[annotationGivenUsed] != "" || strings.Contains(note, "bootstrap admin") {
		t.Errorf("annotations %v, note %q", d.annotations(), note)
	}
}

// failingChecker fails the detection of the Keycloak operator with an error that names the API server.
type failingChecker struct{}

func (failingChecker) KeycloakMissing(context.Context, string) (string, time.Duration, error) {
	return "", 0, fmt.Errorf("discover keycloaks.k8s.keycloak.org: %w", &url.Error{Op: "Get",
		URL: "https://api.example.org/apis", Err: errors.New("dial tcp 192.0.2.10:443: i/o timeout")})
}

// TestADetectionErrorKeepsTheAPIServerOut holds S4 of lsn-main's verdict on 13e82922: an error of discovery is a fixed text in the
// condition of the platform, which every Suite copies; the error goes to the log.
func TestADetectionErrorKeepsTheAPIServerOut(t *testing.T) {
	d := newD3(t)
	d.sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true}
	d.r.Identity = failingChecker{}
	if _, _, err := d.r.checkIdentity(context.Background(), d.sp); err == nil {
		t.Error("no error returned")
	}
	c := meta.FindStatusCondition(d.sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil || c.Reason != lasuitev1alpha1.ReasonDetectionFailed || strings.Contains(c.Message, "example.org") ||
		strings.Contains(c.Message, "192.0.2.10") {
		t.Errorf("%+v", c)
	}
}

// forgedMapping gives the roles of a client <realm>-realm under the id of another client.
type forgedMapping struct{ keycloak.Admin }

func (a forgedMapping) RoleMappings(ctx context.Context, realm, user string) (keycloak.RoleMapping, error) {
	m, err := a.Admin.RoleMappings(ctx, realm, user)
	for i := range m.Clients {
		if m.Clients[i].ClientID == "acme-realm" {
			m.Clients[i].ID = "builtin-master-realm"
		}
	}
	return m, err
}

// TestAGrantGoesToTheClientOfItsClientId holds N7 of lsn-security's R11 on 13e82922: the roles of a client go to the client that its
// clientId shows, never to an id that the role mappings gave for it alone.
func TestAGrantGoesToTheClientOfItsClientId(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	for _, c := range []keycloak.OIDCClient{{ClientID: identity.LegacyOperatorClientID, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}, {ClientID: "lsn-operator-dev",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}} {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, c); err != nil {
			t.Fatal(err)
		}
	}
	grantRoles(f, identity.LegacyOperatorClientID, "acme-realm")
	grants := 0
	err := copyRoles(ctx, countGrants{Admin: forgedMapping{f}, n: &grants},
		f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID), "lsn-operator-dev")
	if err == nil || grants != 0 || !strings.Contains(err.Error(), "is not the one that its clientId shows") ||
		strings.Contains(err.Error(), "<nil>") {
		t.Errorf("%v, %d grants", err, grants)
	}
}

// silentRealmClient gets no answer to the lookup of acme-realm.
type silentRealmClient struct{ keycloak.Admin }

func (a silentRealmClient) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == "acme-realm" {
		return nil, keycloak.TransportError("find client acme-realm in realm master", &url.Error{Op: "Get",
			URL: "https://kc.example.org:8443/admin/realms/master/clients", Err: errors.New("dial tcp 192.0.2.10:8443: i/o timeout")})
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestALookupOfAGrantKeepsItsFixedText holds F3 of lsn-main's list on 2fbec518: a lookup of a client of the role mappings that gets no
// answer keeps its fixed text in the note, with neither the URL of Keycloak nor the address that it dials.
func TestALookupOfAGrantKeepsItsFixedText(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	for _, c := range []keycloak.OIDCClient{{ClientID: identity.LegacyOperatorClientID, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}, {ClientID: "lsn-operator-dev",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}} {
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, c); err != nil {
			t.Fatal(err)
		}
	}
	grantRoles(f, identity.LegacyOperatorClientID, "acme-realm")
	err := copyRoles(ctx, silentRealmClient{f}, f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID),
		"lsn-operator-dev")
	note := legacyNote(ctx, "lsn-operator-dev", err)
	if err == nil || !strings.Contains(note, "did not answer") || strings.Contains(note, "example.org") ||
		strings.Contains(note, "192.0.2.10") {
		t.Errorf("%v; note %q", err, note)
	}
}

// TestAGivenSecretStaysWhenTheCheckCannotConclude holds M1 of lsn-security's R11 on 13e82922 for the given admin: the check of the
// client of v0.5 cannot conclude, so the Secret of the admin that a person gave stays, with a note.
func TestAGivenSecretStaysWhenTheCheckCannotConclude(t *testing.T) {
	d := newD3(t)
	d.give()
	logins, disables := 0, 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, admin := creds.(keycloak.AdminPassword); admin {
			return m4Fault{Admin: d.fake, how: "a 503", logins: &logins, disables: &disables}, nil
		}
		return d.fake, nil
	}
	_, note := d.pass()
	if !d.given() || disables != 0 || !strings.Contains(note, "of the bootstrap admin is kept: the operator cannot check") {
		t.Errorf("given %v, %d disables, note %q", d.given(), disables, note)
	}
}

// TestOnlyKeycloaksRefusalMeansGone holds F4 of lsn-main's list on 2fbec518: at the move, an empty lookup of the client of v0.5 with a
// 401 page of a gateway on its login proves nothing (no move, a note); with Keycloak's invalid_client, it is gone, and the move goes on.
func TestOnlyKeycloaksRefusalMeansGone(t *testing.T) {
	for name, tc := range map[string]struct {
		refusal *keycloak.Error
		moves   bool
	}{
		"a 401 page": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true}, false},
		"invalid_client": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}, true},
		// F4' of lsn-main's rulings on f8cb1241: the client is there with another secret, so the move waits.
		"unauthorized_client": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true,
			Message: "unauthorized_client", LoginError: "unauthorized_client"}, false},
	} {
		d := newD3(t)
		ctx := context.Background()
		if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
			Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
			t.Fatal(err)
		}
		refusal := tc.refusal
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			switch c := creds.(type) {
			case keycloak.AdminPassword:
				return emptyLegacyFind{Admin: d.fake}, nil
			case keycloak.ClientCredentials:
				if c.ClientID == identity.LegacyOperatorClientID {
					return refusing{Admin: d.fake, refuse: func() bool { return true }, err: refusal}, nil
				}
			}
			return d.fake, nil
		}
		why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
		moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"
		want := "not Keycloak's refusal of a client"
		if name == "unauthorized_client" {
			want = "Keycloak refuses the client lsn-operator of the operator v0.5 with these credentials (unauthorized_client: "
		}
		if err != nil || moved != tc.moves || !tc.moves && !strings.Contains(why+note, want) {
			t.Errorf("%s: moved %v, why %q, note %q, %v", name, moved, why, note, err)
		}
	}
}

// TestA401PageMakesNothingAgain holds F4 of lsn-main's list on 2fbec518 on the path that makes a refused client again: a 401 page of a
// gateway on the login of the client of the operator is no refusal, so the client is not made again, and the platform says why.
func TestA401PageMakesNothingAgain(t *testing.T) {
	d := newD3(t)
	d.pass()
	before := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, own := creds.(keycloak.ClientCredentials); own {
			return refusing{Admin: d.fake, refuse: func() bool { return true },
				err: &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true}}, nil
		}
		return d.fake, nil
	}
	why, _ := d.pass()
	if after := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret; after != before ||
		!strings.Contains(why, "not Keycloak's refusal of a client") {
		t.Errorf("made again: %v, why %q", after != before, why)
	}
}

// discoveryFails fails every discovery with an error that names the API server.
type discoveryFails struct{}

func (discoveryFails) err() error {
	return fmt.Errorf("discover route.openshift.io/v1: %w", &url.Error{Op: "Get", URL: "https://api.example.org/apis",
		Err: errors.New("dial tcp 192.0.2.10:443: i/o timeout")})
}
func (d discoveryFails) Detect(context.Context) (lasuitev1alpha1.PlatformType, error) {
	return "", d.err()
}
func (d discoveryFails) Missing(context.Context, lasuitev1alpha1.ComponentKind, string) (string, error) {
	return "", d.err()
}
func (discoveryFails) Invalidate() {}

// TestADiscoveryErrorKeepsTheAPIServerOut holds F5 of lsn-main's list on 2fbec518: an error of discovery is a fixed text in the
// Degraded condition of the platform, in ProviderAvailable, and in the detection of an app, with the error returned.
func TestADiscoveryErrorKeepsTheAPIServerOut(t *testing.T) {
	ctx := context.Background()
	clean := func(name, m string) {
		if strings.Contains(m, "example.org") || strings.Contains(m, "192.0.2.10") || !strings.Contains(m, "operator log has the error") {
			t.Errorf("%s: %q", name, m)
		}
	}
	var conds []metav1.Condition
	_, _, err := setProviders(ctx, discoveryFails{}, &conds, 1, map[lasuitev1alpha1.ComponentKind]lasuitev1alpha1.Component{
		lasuitev1alpha1.ComponentPostgreSQL: {Managed: true, Provider: "cnpg"}},
		[]lasuitev1alpha1.ComponentKind{lasuitev1alpha1.ComponentPostgreSQL})
	if err == nil {
		t.Error("ProviderAvailable: no error returned")
	}
	if c := meta.FindStatusCondition(conds, lasuitev1alpha1.ConditionProviderAvailable); c != nil {
		clean("ProviderAvailable", c.Message)
	} else {
		t.Error("no ProviderAvailable")
	}
	_, s := (&appReconciler{detector: discoveryFails{}}).openShift(ctx, &lasuitev1alpha1.Docs{})
	if s == nil {
		t.Fatal("no step on a failed detection")
	}
	clean("the detection of an app", s.message)
}

// TestADiscoveryErrorOfThePlatformKeepsTheAPIServerOut holds F5 on the platform: a failed detection writes a fixed text, which every
// Suite copies, and the pass returns the error.
func TestADiscoveryErrorOfThePlatformKeepsTheAPIServerOut(t *testing.T) {
	ctx := context.Background()
	scheme := recordScheme(t)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p", Finalizers: []string{lasuitev1alpha1.Finalizer}},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "platform-ns"}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	r := &SuitePlatformReconciler{Client: cl, Scheme: scheme, Detector: discoveryFails{}}
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(sp)}); err == nil {
		t.Error("no error returned")
	}
	got := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), got); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range got.Status.Conditions {
		if strings.Contains(c.Message, "example.org") || strings.Contains(c.Message, "192.0.2.10") {
			t.Errorf("%s: %q", c.Type, c.Message)
		}
		found = found || c.Reason == lasuitev1alpha1.ReasonDetectionFailed
	}
	if !found {
		t.Errorf("no DetectionFailed condition: %+v", got.Status.Conditions)
	}
}

// hideOnce answers NotFound to the first read of one Secret, then reads through: the Secret came back between the read of the check
// and the read of finishGiven (the setup of lsn-security's TestRevA2GivenSecretAppearsBetweenTheTwoReads).
type hideOnce struct {
	client.Reader
	name   string
	hidden *bool
}

func (h hideOnce) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if key.Name == h.name && !*h.hidden {
		*h.hidden = true
		return apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, key.Name)
	}
	return h.Reader.Get(ctx, key, obj, opts...)
}

// TestTheGivenSecretGoesOnlyAsTheCheckSawIt holds F6 of lsn-main's list on 2fbec518 (C3 of lsn-security's R11): the initial admin is
// retired, the client of v0.5 is in Keycloak again, and the used given Secret is missed by the first read of the pass, then found by
// finishGiven: no check covered it, so it stays.
func TestTheGivenSecretGoesOnlyAsTheCheckSawIt(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.give()
	d.pass()
	if d.annotations()[annotationAdminRetired] != "kc-uid" || d.given() {
		t.Fatalf("setup: %v, given %v", d.annotations(), d.given())
	}
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	d.give()
	s := mustCreds(t, d)
	s.Annotations[annotationGivenUsed] = "kc-uid"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	hidden := false
	d.r.APIReader = hideOnce{Reader: d.c, name: identity.BootstrapAdminSecretName("dev"), hidden: &hidden}
	_, note := d.pass()
	if !d.given() || !strings.Contains(note, "it appeared during this pass") {
		t.Errorf("given %v, legacy %v, note %q", d.given(),
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil, note)
	}
}

// usedGivenAdmin gives the platform a given admin whose Secret is marked used, as after a bootstrap with it.
func usedGivenAdmin(t *testing.T, d *d3) {
	t.Helper()
	d.give()
	s := mustCreds(t, d)
	s.Annotations[annotationGivenUsed] = "kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// legacyClientOfV05 puts the client lsn-operator of v0.5 in master.
func legacyClientOfV05(t *testing.T, d *d3) {
	t.Helper()
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
		ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
}

// TestNoRecordWhileTheCheckCannotConcludeAndAGivenAdminWaits holds S-A of lsn-main's final ruling on f8cb1241, specs (1) and (2): the
// check of the client of v0.5 cannot conclude and the initial admin is disabled already. With a used given Secret there, nothing is
// recorded and the Secret stays, with the note at every pass; with no given Secret, the retire is recorded, with the note in that pass.
func TestNoRecordWhileTheCheckCannotConcludeAndAGivenAdminWaits(t *testing.T) {
	for _, given := range []bool{true, false} {
		d := newD3(t)
		ctx := context.Background()
		d.pass()
		s := mustCreds(t, d)
		delete(s.Annotations, annotationAdminRetired)
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		legacyClientOfV05(t, d)
		if given {
			usedGivenAdmin(t, d)
		}
		logins, disables := 0, 0
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cr, admin := creds.(keycloak.AdminPassword); admin {
				return refusing{Admin: m4Fault{Admin: d.fake, how: "a 503", logins: &logins, disables: &disables},
					refuse: func() bool {
						return cr.Username == "temp-admin" && d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin")
					}, err: disabledAccount()}, nil
			}
			return d.fake, nil
		}
		passes := 1
		if given {
			passes = 2
		}
		for pass := range passes {
			_, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
			recorded := d.annotations()[annotationAdminRetired] == "kc-uid"
			if err != nil || disables != 0 || recorded == given || !strings.Contains(note, "the initial admin of Keycloak is disabled already") ||
				given && !d.given() {
				t.Errorf("given %v, pass %d: %v, recorded %v, %d disables, note %q", given, pass, err, recorded, disables, note)
			}
		}
	}
}

// TestAnUnusedGivenAdminIsNeverTriedAndItsNoteIsMeasured holds S-A of lsn-main's final ruling on f8cb1241, specs (3) to (5): once the
// retire is recorded, an unused given Secret starts no check (no login with it, over 3 passes) and gets the neutral note; through the
// hideOnce race it never gets "delete it"; in a pass whose check concluded gone on the Secret it read, it gets "delete it".
func TestAnUnusedGivenAdminIsNeverTriedAndItsNoteIsMeasured(t *testing.T) {
	ctx := context.Background()
	// (3) after the record, no login with the unused given admin, and the neutral note.
	d := newD3(t)
	d.pass()
	d.give()
	for pass := range 3 {
		d.logins = nil
		_, note := d.pass()
		if slices.Contains(d.logins, "boot-admin") || !strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it") {
			t.Errorf("(3) pass %d: logins %v, note %q", pass, d.logins, note)
		}
	}
	// (4) the race: absent at the first read, present at finishGiven's read, with the retire pending: never "delete it".
	d = newD3(t)
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	d.give()
	hidden := false
	d.r.APIReader = hideOnce{Reader: d.c, name: identity.BootstrapAdminSecretName("dev"), hidden: &hidden}
	if _, note := d.pass(); strings.Contains(note, "does not need: delete it") ||
		!strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it, check by hand") {
		t.Errorf("(4) note %q", note)
	}
	// (5) the check of this pass concluded gone on the Secret that it read: "delete it".
	d = newD3(t)
	d.pass()
	s = mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	d.give()
	d.logins = nil
	// The check concludes through the initial admin: the unused given admin is never tried (M1 of lsn-main's verdict on fd09754d).
	if _, note := d.pass(); !strings.Contains(note, "does not need: delete it") || !slices.Contains(d.logins, "temp-admin") ||
		slices.Contains(d.logins, "boot-admin") {
		t.Errorf("(5) logins %v, note %q", d.logins, note)
	}
}

// TestARetireStuckPendingNeverTriesAnUnusedGivenAdmin holds M1 of lsn-main's verdict on fd09754d (H1 through the retire): the
// initial admin is refused as a wrong password, so the retire stays pending and the check runs at every pass; an unused given
// Secret is never tried for it (no login with that admin over 3 passes), it is kept, and nothing is recorded.
func TestARetireStuckPendingNeverTriesAnUnusedGivenAdmin(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	d.give()
	d.initial, d.plain = true, true
	for pass := range 3 {
		d.logins = nil
		_, note := d.pass()
		if slices.Contains(d.logins, "boot-admin") || d.annotations()[annotationAdminRetired] != "" || !d.given() ||
			!strings.Contains(note, "keep it until the operator can check") || strings.Contains(note, "is disabled: check by hand") ||
			// X13 and W34 of lsn-security's addendum 3 on 9caaabfb: the whole reason of a skipped given admin, in parentheses after
			// the note of the unused given Secret.
			!strings.Contains(note, "is gone (the admin of the Secret "+identity.InitialAdminSecretName("dev")+" is refused by Keycloak: "+
				"on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, disable the initial admin of this Keycloak: check in the master "+
				"realm that it is that user (the Secret dev-keycloak-initial-admin names it, and whoever may write Secrets may change "+
				"that name); if a person or another platform may use it, or you cannot tell, keep it and tell its owner; otherwise "+
				"disable it (with an admin that you made: identity.md, The console), and the operator then records it as retired; or "+
				"check by hand that the client "+
				identity.LegacyOperatorClientID+" of the operator v0.5 is gone (identity.md, The client of v0.5 by hand))") {
			t.Errorf("pass %d: logins %v, annotations %v, given %v, note %q", pass, d.logins, d.annotations(), d.given(), note)
		}
	}
}

// TestASharedKeycloakNeverSaysToDeleteAnUnusedGivenAdmin holds C2 of lsn-main's verdict on fd09754d: on a Keycloak that another
// platform of the cluster uses, the client of v0.5 is not asked about, so an unused given Secret gets the neutral text, never
// "delete it", with the retire pending.
func TestASharedKeycloakNeverSaysToDeleteAnUnusedGivenAdmin(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
	other.Spec.Namespace = "lasuite-other"
	other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d.sp),
		RealmManagement: lasuitev1alpha1.RealmManagementManaged}
	if err := d.c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if shared, err := d.r.keycloakShared(ctx, d.sp); err != nil || !shared {
		t.Fatalf("the Keycloak is not shared: %v", err)
	}
	d.give()
	if _, note := d.pass(); strings.Contains(note, "does not need: delete it") ||
		!strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it, check by hand") {
		t.Errorf("note %q", note)
	}
}

// replaceGiven deletes the given Secret and makes it again with another admin, as another admin of the cluster may: an API server
// gives it another UID and another version (the fake client checks no UID and starts it at the same version; one update moves it).
func replaceGiven(t *testing.T, d *d3) {
	t.Helper()
	ctx := context.Background()
	key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")}
	old := &corev1.Secret{}
	if err := d.c.Get(ctx, key, old); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(ctx, old); err != nil {
		t.Fatal(err)
	}
	made := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, UID: "made-again"},
		Data: map[string][]byte{"username": []byte("other-admin"), "password": []byte("another")}}
	if err := d.c.Create(ctx, made); err != nil {
		t.Fatal(err)
	}
	made.Labels = map[string]string{"made": "again"}
	if err := d.c.Update(ctx, made); err != nil {
		t.Fatal(err)
	}
}

// TestAGivenSecretReplacedAfterTheFirstReadStays holds C3 of lsn-main's verdict on fd09754d and S1 of its verdict on fb0caa75: a used
// given Secret made again, or updated in place (another admin inside), between the first read of the pass and the read of finishGiven
// (here, while the check logs in) is not the Secret that was checked: it stays, with a note.
func TestAGivenSecretReplacedAfterTheFirstReadStays(t *testing.T) {
	for _, how := range []string{"made again", "updated in place"} {
		d := newD3(t)
		d.pass()
		usedGivenAdmin(t, d)
		inner := d.r.NewKeycloakAdmin
		replaced := false
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if _, ok := creds.(keycloak.AdminPassword); ok && !replaced && strings.Contains(string(debug.Stack()), ".legacyStillThere(") {
				replaced = true
				if how == "made again" {
					replaceGiven(t, d)
				} else {
					updateGiven(t, d)
				}
			}
			return inner(cfg, creds)
		}
		_, note := d.pass()
		if !replaced || !d.given() || !strings.Contains(note, "changed during this pass") {
			t.Errorf("%s: replaced %v, given %v, note %q", how, replaced, d.given(), note)
		}
	}
}

// updateGiven puts another admin in the given Secret, in place: the same UID, another version.
func updateGiven(t *testing.T, d *d3) {
	t.Helper()
	ctx := context.Background()
	cur := &corev1.Secret{}
	if err := d.c.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")}, cur); err != nil {
		t.Fatal(err)
	}
	cur.Data = map[string][]byte{"username": []byte("other-admin"), "password": []byte("another")}
	if err := d.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
}

// sharedAndPending puts the platform in the step of the client of v0.5 (legacy-pending) on a Keycloak that another platform of the
// cluster uses, with the client lsn-operator of v0.5 in master: nothing asks Keycloak about it on that path (after lsn-security's own
// spec on fb0caa75).
func sharedAndPending(t *testing.T, d *d3, retire bool) {
	t.Helper()
	ctx := context.Background()
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid"
	if retire {
		delete(s.Annotations, annotationAdminRetired)
	}
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if retire {
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
	}
	legacyClientOfV05(t, d)
	other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
	other.Spec.Namespace = "lasuite-other"
	other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d.sp),
		RealmManagement: lasuitev1alpha1.RealmManagementManaged}
	if err := d.c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if shared, err := d.r.keycloakShared(ctx, d.sp); err != nil || !shared {
		t.Fatalf("the Keycloak is not shared: %v", err)
	}
}

// TestTheStepOnASharedKeycloakAsksNothingAndSaysSo holds M2 of lsn-main's verdict on fb0caa75 (after lsn-security's own specs): on a
// shared Keycloak the step of the client of v0.5 asks nothing, so an unused given Secret gets the neutral text, never "delete it", and
// a used given Secret that goes, or an initial admin that is retired, comes with the note that the client of v0.5 is not checked. The
// same Keycloak on the path of the check says it too (the control).
func TestTheStepOnASharedKeycloakAsksNothingAndSaysSo(t *testing.T) {
	const shared = "is not checked while another platform of this cluster names the same Admin URL"
	d := newD3(t)
	d.pass()
	sharedAndPending(t, d, false)
	d.give()
	if _, note := d.pass(); strings.Contains(note, "does not need: delete it") ||
		!strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it, check by hand") || !strings.Contains(note, shared) {
		t.Errorf("unused: note %q", note)
	}
	d = newD3(t)
	d.pass()
	usedGivenAdmin(t, d)
	sharedAndPending(t, d, false)
	if _, note := d.pass(); d.given() || !strings.Contains(note, shared) {
		t.Errorf("used: given %v, note %q", d.given(), note)
	}
	d = newD3(t)
	d.pass()
	sharedAndPending(t, d, true)
	if _, note := d.pass(); d.annotations()[annotationAdminRetired] != "kc-uid" || !strings.Contains(note, shared) {
		t.Errorf("retire: annotations %v, note %q", d.annotations(), note)
	}
	d = newD3(t)
	d.pass()
	sharedAndPending(t, d, true)
	s := mustCreds(t, d)
	delete(s.Annotations, annotationLegacyPending)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if _, note := d.pass(); !strings.Contains(note, shared) {
		t.Errorf("control, the path of the check: note %q", note)
	}
}

// TestTheStepThatDeletesTheLegacyClientSaysToDeleteAnUnusedGivenAdmin holds the other side of M2: on a Keycloak that no other platform
// uses, the step of the client of v0.5 asks Keycloak and deletes that client, so an unused given Secret is said to delete.
func TestTheStepThatDeletesTheLegacyClientSaysToDeleteAnUnusedGivenAdmin(t *testing.T) {
	d := newD3(t)
	d.pass()
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	d.give()
	if _, note := d.pass(); !strings.Contains(note, "does not need: delete it") ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Errorf("legacy %v, note %q", d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil, note)
	}
}

// TestTheFirstReadOfTheGivenSecretHoldsItsUID holds S5 of lsn-main's verdict on fb0caa75 (lsn-security's A1): through finishBootstrap,
// with a given Secret that has a UID, the Secret that goes is the one read first; one that another admin made again with another UID
// between the first read and finishGiven's read stays.
func TestTheFirstReadOfTheGivenSecretHoldsItsUID(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	usedGivenAdmin(t, d)
	creds := mustCreds(t, d)
	own := keycloak.ClientCredentials{ClientID: string(creds.Data[keyClientID]), Secret: string(creds.Data[keyClientSecret])}
	// The control: the used given Secret, with its UID, goes.
	if note, err := d.r.finishBootstrap(ctx, d.sp, managedTarget(d.sp, d.kc), creds, own, ""); err != nil || d.given() {
		t.Fatalf("control: %v, given %v, note %q", err, d.given(), note)
	}
	usedGivenAdmin(t, d)
	creds = mustCreds(t, d)
	inner := d.r.NewKeycloakAdmin
	replaced := false
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); ok && !replaced && strings.Contains(string(debug.Stack()), ".legacyStillThere(") {
			replaced = true
			replaceGiven(t, d) // UID "made-again", where the first read saw "given-1"
		}
		return inner(cfg, cr)
	}
	note, err := d.r.finishBootstrap(ctx, d.sp, managedTarget(d.sp, d.kc), creds, own, "")
	if err != nil || !replaced || !d.given() || !strings.Contains(note, "changed during this pass") {
		t.Errorf("%v: replaced %v, given %v, note %q", err, replaced, d.given(), note)
	}
}

// failingVersion fails the version of the cluster, as client-go does when the API server does not answer.
type failingVersion struct{ discovery.DiscoveryInterface }

func (failingVersion) ServerVersion() (*version.Info, error) {
	return nil, &url.Error{Op: "Get", URL: "https://api.example.org/version", Err: errors.New("dial tcp 192.0.2.10:443: i/o timeout")}
}

// TestACapabilitiesErrorKeepsTheAPIServerOut holds F5 of lsn-main's verdict on f8cb1241 (C-S1 of lsn-security): the error of the
// capabilities of the cluster is a fixed text in the condition of an app.
func TestACapabilitiesErrorKeepsTheAPIServerOut(t *testing.T) {
	_, s := capabilitiesStep(context.Background(), failingVersion{})
	if s == nil || s.message != capabilitiesText {
		t.Errorf("%+v", s)
	}
}

// TestARefusedReloginIsSaidAsALogin holds A5 of lsn-security's R11 on f8cb1241: a refused login (the login again inside a call) reads
// as a login, not as a 401 of the Admin API, in the readiness and in the measure before a step that cannot be undone (lsn-main's nit
// on fd09754d).
func TestARefusedReloginIsSaidAsALogin(t *testing.T) {
	login := gateAdmin{err: &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true,
		Message: "invalid_client", LoginError: "invalid_client"}}
	why, refused := adminAPIReady(context.Background(), login)
	if refused || !strings.Contains(why, "cannot log in") {
		t.Errorf("readiness: %q, refused %v", why, refused)
	}
	if why := adminAPIProven(context.Background(), login); !strings.Contains(why, "cannot log in") {
		t.Errorf("proof: %q", why)
	}
}

// countWrites counts the creates and the updates of clients.
type countWrites struct {
	keycloak.Admin
	n *int
}

func (a countWrites) CreateClient(ctx context.Context, realm string, c keycloak.OIDCClient) (string, error) {
	*a.n++
	return a.Admin.CreateClient(ctx, realm, c)
}

func (a countWrites) UpdateClient(ctx context.Context, realm string, c keycloak.OIDCClient) error {
	*a.n++
	return a.Admin.UpdateClient(ctx, realm, c)
}

// TestKeycloaksRefusalMakesTheClientAgain holds F4' of lsn-main's rulings on f8cb1241 and C6 of its addendum on fd09754d on the path
// that makes a refused client again: only Keycloak's invalid_client (gone or disabled) makes it again; unauthorized_client is a reason,
// and a 401 page makes nothing. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): invalid_client records the client as
// refused and writes nothing either; only the delete of the Secret makes it again, with a new secret.
func TestKeycloaksRefusalMakesTheClientAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		refusal *keycloak.Error
		again   bool
	}{
		"invalid_client": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}, false},
		// C6 of lsn-main's addendum on fd09754d: never made again on unauthorized_client; a reason says why.
		"unauthorized_client": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true,
			Message: "unauthorized_client", LoginError: "unauthorized_client"}, false},
		"a 401 page": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true}, false},
		// S10 of lsn-main's verdict on 9caaabfb: a disabled service-account user answers 401 invalid_request, which names its code.
		"invalid_request": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_request",
			LoginError: "invalid_request"}, false},
		// lsn-main's verdict on 9b97d782: a code that is not of the closed list never reaches the text.
		"a hostile code": {&keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, LoginError: "eyJfake.x"}, false},
		// Addendum 1 to that verdict: a bearer-only client that kept a secret gets 400 invalid_client from Keycloak 26 (one whose
		// secret Keycloak cleared gets 401 unauthorized_client): the default reason, fail closed, nothing made again.
		"a 400 invalid_client": {&keycloak.Error{Op: "log in", Status: http.StatusBadRequest, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}, false},
	} {
		d := newD3(t)
		d.pass()
		writes, refused := 0, true
		refusal := tc.refusal
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if _, own := creds.(keycloak.ClientCredentials); own {
				return refusing{Admin: d.fake, refuse: func() bool { return refused }, err: refusal}, nil
			}
			return countWrites{Admin: refusing{Admin: d.fake, refuse: func() bool { return false }}, n: &writes}, nil
		}
		why, _ := d.pass()
		// RH1 of lsn-main's verdict on 5442041a: step d before every way out on a Keycloak that the operator runs.
		// The doubt of a revocation stops first (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141).
		if name == "invalid_request" && why != "If it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop "+
			"there; if not: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot "+
			"tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The "+
			"step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, follow identity.md, A refused client: the lsn-operator-dev client gets a "+
			"401 with the OAuth 2.0 code (invalid_request), which "+
			"does not say that the client is gone; Keycloak answers invalid_request when the service-account user of the client is "+
			"disabled, which may be a stop (identity.md, A refused client)" ||
			name == "a 400 invalid_client" && !strings.Contains(why, "client cannot log in") ||
			name == "invalid_client" && !strings.Contains(why, refusedGateWhy) ||
			(name == "a 401 page" || name == "a hostile code") && !strings.Contains(why, "something in front of Keycloak answers") ||
			strings.Contains(why, "eyJfake") {
			t.Errorf("%s: why %q", name, why)
		}
		if (writes > 0) != tc.again || name == "unauthorized_client" && (!strings.Contains(why, "(unauthorized_client)") ||
			!strings.Contains(why, "another platform of the same name") || !strings.Contains(why, "The way out: delete the Secret") ||
			!strings.Contains(why, "given back by hand") || !strings.Contains(why, "lasuite-dev/")) {
			t.Errorf("%s: %d client writes, want made again %v; why %q", name, writes, tc.again, why)
		}
	}
}

// TestTheGivenSecretThatGoesIsTheOneTheCheckSaw holds A4 of lsn-security's R11 on f8cb1241 (after its reviewer A's spec): a given
// Secret deleted and made again by another admin while the pass runs is not deleted unseen.
func TestTheGivenSecretThatGoesIsTheOneTheCheckSaw(t *testing.T) {
	d := newD3(t)
	d.give()
	d.pass()
	usedGivenAdmin(t, d)
	inner := d.r.NewKeycloakAdmin
	replaced := false
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		// The targetAdmin of finishGiven, after its read of the Secret.
		if _, ok := creds.(keycloak.AdminPassword); ok && !replaced && strings.Contains(string(debug.Stack()), ".finishGiven(") {
			replaced = true
			replaceGiven(t, d)
		}
		return inner(cfg, creds)
	}
	_, note := d.pass()
	if !replaced || !d.given() || !strings.Contains(note, "changed during this pass") {
		t.Errorf("replaced %v, given %v, note %q", replaced, d.given(), note)
	}
}

// secretChecking refuses the login of a client as Keycloak 26 does: invalid_client for a client that is gone, unauthorized_client for
// another secret (after lsn-security's reviewer B); the read of the realm of the readiness logs in first.
type secretChecking struct {
	keycloak.Admin
	f     *keycloak.Fake
	creds keycloak.ClientCredentials
}

func (a secretChecking) refusal() error {
	switch c := a.f.ClientByClientID(keycloak.MasterRealm, a.creds.ClientID); {
	case c == nil:
		return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}
	case c.Secret != a.creds.Secret:
		return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client",
			LoginError: "unauthorized_client"}
	}
	return nil
}

func (a secretChecking) Login(ctx context.Context) error {
	if err := a.refusal(); err != nil {
		return err
	}
	return a.Admin.Login(ctx)
}

func (a secretChecking) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if err := a.refusal(); err != nil {
		return nil, err
	}
	return a.Admin.GetRealm(ctx, name)
}

// TestTwoPlatformsOfOneNameNeverFightOverTheSecret holds C6 of lsn-main's addendum on fd09754d (lsn-security's D1, after its reviewer
// B's spec): two platforms of the same name, in two clusters, on one external Keycloak share the client lsn-operator-<name>. Once the
// second one bootstrapped it, the first one is refused with unauthorized_client and says why: no client write over 6 alternate passes.
func TestTwoPlatformsOfOneNameNeverFightOverTheSecret(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "temp-admin")
	writes := 0
	type cluster struct {
		r  *SuitePlatformReconciler
		sp *lasuitev1alpha1.SuitePlatform
	}
	newCluster := func() cluster {
		scheme := runtime.NewScheme()
		for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
			if err := add(scheme); err != nil {
				t.Fatal(err)
			}
		}
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-admin"},
			Data:       map[string][]byte{"username": []byte("temp-admin"), "password": []byte("fake")}}).Build()
		r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
		r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return secretChecking{Admin: f, f: f, creds: cc}, nil
			}
			return countWrites{Admin: f, n: &writes}, nil
		}
		return cluster{r: r, sp: sp}
	}
	a, b := newCluster(), newCluster()
	target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "kc-admin")
	for _, p := range []cluster{a, b} { // each bootstraps once: B takes the client over
		if _, _, err := p.r.bootstrapOperatorClient(ctx, p.sp, target); err != nil {
			t.Fatal(err)
		}
	}
	writes = 0
	for i := range 6 {
		p := []cluster{a, b}[i%2]
		why, _, err := p.r.bootstrapOperatorClient(ctx, p.sp, target)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 && !strings.Contains(why, "(unauthorized_client)") || i%2 == 1 && why != "" {
			t.Errorf("pass %d: why %q", i, why)
		}
	}
	if writes != 0 {
		t.Errorf("%d client writes in 6 alternate passes of two platforms of one name", writes)
	}
}

// TestAnUnusedGivenAdminIsNeverTriedWhileTheDisableFails holds M1 of lsn-main's verdict on fd09754d through another stuck retire (after
// lsn-security's reviewer A's spec): the disable of the initial admin fails at every pass, and a given Secret with a typo, never
// used, is never tried over 3 passes.
func TestAnUnusedGivenAdminIsNeverTriedWhileTheDisableFails(t *testing.T) {
	d := newD3(t)
	given := 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		base := failDisable{Admin: d.fake, fail: func() bool { return true }}
		if cr, ok := creds.(keycloak.AdminPassword); ok && cr.Username == "boot-admin" {
			given++
			return refusing{Admin: base, refuse: func() bool { return true }, err: &keycloak.Error{Op: "log in to the master realm",
				Status: http.StatusUnauthorized, Login: true, Message: "the credentials are refused (invalid_grant)",
				LoginError: "invalid_grant"}}, nil
		}
		return base, nil
	}
	if why, note := d.pass(); why != "" || d.annotations()[annotationAdminRetired] != "" || !strings.Contains(note, "not disabled yet") {
		t.Fatalf("setup: why %q, note %q", why, note)
	}
	d.give()
	for pass := range 3 {
		given = 0
		if _, note := d.pass(); given != 0 {
			t.Errorf("pass %d: %d logins of the unused given admin, note %q", pass, given, note)
		}
	}
}

// TestAStaleUnusedGivenAdminIsNeverTriedWhileTheCheckFails holds M1 of lsn-main's verdict on fd09754d (after lsn-security's own spec):
// a given Secret with a stale password, skipped by the bootstrap, while the check of the client of v0.5 cannot conclude (a 503 on its
// lookup) and the retire waits: never tried after the bootstrap, over 3 passes.
func TestAStaleUnusedGivenAdminIsNeverTriedWhileTheCheckFails(t *testing.T) {
	d := newD3(t)
	d.give()
	given, logins, disables := 0, 0, 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok {
			if cr.Username == "boot-admin" {
				given++
				return refusing{Admin: d.fake, refuse: func() bool { return true }, err: &keycloak.Error{Op: "log in to the master realm",
					Status: http.StatusUnauthorized, Login: true, Message: "the credentials are refused (invalid_grant)",
					LoginError: "invalid_grant"}}, nil
			}
			return m4Fault{Admin: d.fake, how: "a 503", logins: &logins, disables: &disables}, nil
		}
		return d.fake, nil
	}
	legacyClientOfV05(t, d)
	d.pass() // the bootstrap tries the given admin first, and skips it
	for pass := range 3 {
		given = 0
		if _, note := d.pass(); given != 0 {
			t.Errorf("pass %d: %d logins of the stale unused given admin, note %q", pass, given, note)
		}
	}
}

// TestAConcludedCheckRecordsWhileAUsedGivenAdminWaits holds C4+ of lsn-main's addendum on fd09754d (after lsn-security's reviewer A's
// spec): the check concludes (the client of v0.5 is gone), the used given Secret waits (the own client shows no create-realm), and the
// initial admin, disabled already, is recorded as retired: only a check that cannot conclude holds the record back.
func TestAConcludedCheckRecordsWhileAUsedGivenAdminWaits(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	usedGivenAdmin(t, d)
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, admin := creds.(keycloak.AdminPassword); admin {
			return roleless{refusing{Admin: d.fake, refuse: func() bool {
				return cr.Username == "temp-admin" && d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin")
			}, err: disabledAccount()}}, nil
		}
		return d.fake, nil
	}
	_, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	if err != nil || d.annotations()[annotationAdminRetired] != "kc-uid" || !d.given() {
		t.Errorf("%v: annotations %v, given %v, note %q", err, d.annotations(), d.given(), note)
	}
}

// TestASharedKeycloakSaysTheLegacyClientIsNotChecked holds C2+ of lsn-main's addendum on fd09754d (lsn-security's D4): on a Keycloak
// that another platform of the cluster uses, the used given Secret goes and the initial admin is retired with no check of the client
// of v0.5, and the pass says so.
func TestASharedKeycloakSaysTheLegacyClientIsNotChecked(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.give()
	d.pass()
	usedGivenAdmin(t, d)
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
	other.Spec.Namespace = "lasuite-other"
	other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d.sp),
		RealmManagement: lasuitev1alpha1.RealmManagementManaged}
	if err := d.c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if _, note := d.pass(); !strings.Contains(note, "is not checked while another platform of this cluster names the same Admin URL") {
		t.Errorf("given %v, note %q", d.given(), note)
	}
}

// TestTheCheckNamesARefusedUsedGivenAdmin holds lsn-main's nit on fd09754d: a used given admin whose password changed is refused at
// the check of the client of v0.5, the initial admin works, and the note still names the refused Secret.
func TestTheCheckNamesARefusedUsedGivenAdmin(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	usedGivenAdmin(t, d)
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok && cr.Username == "boot-admin" {
			return refusing{Admin: d.fake, refuse: func() bool { return true }, err: &keycloak.Error{Op: "log in to the master realm",
				Status: http.StatusUnauthorized, Login: true, Message: "the credentials are refused (invalid_grant)",
				LoginError: "invalid_grant"}}, nil
		}
		return d.fake, nil
	}
	if _, note := d.pass(); !strings.Contains(note, "the admin of the Secret "+identity.BootstrapAdminSecretName("dev")+
		" is refused by Keycloak: fix it only after step d of identity.md, The step of v0.5 on a former Keycloak, allows; otherwise delete it") {
		t.Errorf("note %q", note)
	}
}

// sharedMove puts the platform on the client of v0.5 (its Secret names lsn-operator), with that client in Keycloak, and another
// platform of the cluster on the same Keycloak: the move of the next pass sets legacy-pending, and the step asks nothing on a shared
// Keycloak (after lsn-security's reviewer B on fb0caa75).
func sharedMove(t *testing.T, d *d3) {
	t.Helper()
	ctx := context.Background()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
	other.Spec.Namespace = "lasuite-other"
	other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d.sp),
		RealmManagement: lasuitev1alpha1.RealmManagementManaged}
	if err := d.c.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if shared, err := d.r.keycloakShared(ctx, d.sp); err != nil || !shared {
		t.Fatalf("the Keycloak is not shared: %v", err)
	}
}

// TestTheMoveOnASharedKeycloakAsksNothingAndSaysSo holds M2 of lsn-main's verdict on fb0caa75 through the move itself (addendum 1,
// lsn-security's reviewer B): on a shared Keycloak, an unused given Secret (a typo, the initial admin moved the platform) gets the
// neutral text, never "delete it"; a given admin that moved the platform goes, the initial admin is disabled, and the pass says that the
// client of v0.5, still there, is not checked.
func TestTheMoveOnASharedKeycloakAsksNothingAndSaysSo(t *testing.T) {
	const notChecked = "is not checked while another platform of this cluster names the same Admin URL"
	d := newD3(t)
	sharedMove(t, d)
	d.give()
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok && cr.Username == "boot-admin" {
			return refusing{Admin: d.fake, refuse: func() bool { return true }, err: wrongPassword()}, nil
		}
		return inner(cfg, creds)
	}
	why, note := d.pass()
	if got := string(mustCreds(t, d).Data[keyClientID]); why != "" || got != "lsn-operator-dev" ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatalf("setup: client %q, why %q, note %q", got, why, note)
	}
	if strings.Contains(note, "does not need: delete it") ||
		!strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it, check by hand") || !strings.Contains(note, notChecked) ||
		strings.Count(note, "is refused by Keycloak: fix it only after step d of identity.md, The step of v0.5 on a former Keycloak, allows; otherwise delete it") != 1 { // the move and the step say it once (lsn-main's nit on 9caaabfb)
		t.Errorf("unused: note %q", note)
	}
	d = newD3(t)
	sharedMove(t, d)
	d.give() // it works: the move uses it, so it goes in the same pass
	why, note = d.pass()
	if got := string(mustCreds(t, d).Data[keyClientID]); why != "" || got != "lsn-operator-dev" {
		t.Fatalf("setup: client %q, why %q, note %q", got, why, note)
	}
	if d.given() || !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil || !strings.Contains(note, notChecked) {
		t.Errorf("used: given %v, initial disabled %v, note %q", d.given(), d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"), note)
	}
}

// TestTheReasonWhenTheInitialAdminSecretIsGone holds lsn-main's nit on fb0caa75 (after lsn-security's reviewer B): the check skips an
// unused given admin, and with the Secret of the initial admin gone its reason says to restore that admin or to check the client of
// v0.5 by hand, never that an admin of the master realm is needed while one is given.
func TestTheReasonWhenTheInitialAdminSecretIsGone(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.InitialAdminSecretName("dev")}}); err != nil {
		t.Fatal(err)
	}
	d.give()
	d.logins = nil
	// S3 of lsn-main's verdict on 2cf66ab0 + 35f05141: with its Secret gone, nothing names that admin: no disable, the checks and a residual.
	if _, note := d.pass(); !strings.Contains(note, "was not found: never write it by hand") || strings.Contains(note, "disable the "+
		"initial admin of this Keycloak") ||
		!strings.Contains(note, "check by hand that the client "+identity.LegacyOperatorClientID) ||
		strings.Contains(note, "an admin of the master realm is needed") || slices.Contains(d.logins, "boot-admin") {
		t.Errorf("logins %v, note %q", d.logins, note)
	}
}

// TestTheReasonOfARefusedClientHasOneWayOut holds the MUST of lsn-main's verdict on 9b97d782 (and X19 of lsn-security's addendum 3 on
// 9caaabfb): the reason of unauthorized_client names the causes and ONE way out, the delete of the Secret of the client, which makes a
// new random secret; it says never to copy a secret either way, nor to send a partial client, and keeps no way that restores a secret
// or deletes the client in Keycloak.
func TestTheReasonOfARefusedClientHasOneWayOut(t *testing.T) {
	d := newD3(t)
	d.pass()
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	c.Secret = "fake-rotated"
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return secretChecking{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		return d.fake, nil
	}
	why, _ := d.pass()
	const secret = "lasuite-dev/dev-keycloak-operator-client"
	full := "Keycloak refuses the client lsn-operator-dev (unauthorized_client): its secret differs (changed or expired in " +
		"Keycloak, a rotation policy, the Secret of the client changed in the cluster, or another platform of the same name uses " +
		"this Keycloak), its service accounts are disabled, or it was made a public or bearer-only client (Keycloak then clears " +
		"its secret). First rule out a platform of the same name on this Keycloak: with one, or when you cannot tell, the way out moves " +
		"the refusal to " +
		"the other one: stop, " +
		"and tell the owners of both; on a Keycloak that the operator runs, that platform is another cluster's: its owner renames " +
		"or removes theirs; never delete or re-create this SuitePlatform for it (that deletes its Keycloak and, with a managed " +
		"database, its realms and users), and never another platform's. If you did not change the client or its secret, ask who " +
		"did (it may be a stop); if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a " +
		"Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: " +
		"do not delete the Secret " + secret + " and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, " +
		"step d); otherwise, after the strip of step d, follow the way out. The way out: delete the Secret " + secret + " with an admin given in the Secret " +
		"dev-keycloak-bootstrap-admin (its password from stdin, never in --from-literal) in the same step (the old secret stays valid in Keycloak until " +
		"the realign); the operator makes a new random secret and realigns the client. For a bearer-only client, set bearerOnly=false first (if you did not make that change, ask who did: " +
		"identity.md); under a secret rotation policy, exclude the client from it first. Never copy a secret between Keycloak " +
		"and the Secret, in either direction, and never send a partial client to Keycloak (it deletes its service-account " +
		"user); after any of these causes (service accounts disabled, a public or bearer-only client), or a deleted client, the " +
		"admin roles of the realms of the Suites are given back by hand (identity.md, A refused client)"
	if why != full {
		t.Errorf("the reason:\n%q\nwant\n%q", why, full)
	}
	for _, want := range []string{"The way out: delete the Secret " + secret, "Never copy a secret", "partial", "bearerOnly=false"} {
		if !strings.Contains(why, want) {
			t.Errorf("no %q in %q", want, why)
		}
	}
	for _, gone := range []string{"restore", "delete the client in Keycloak", "Ways out", "(1)", "(2)"} {
		if strings.Contains(why, gone) {
			t.Errorf("%q left in %q", gone, why)
		}
	}
}

// wireSecretChecking makes the client of the operator log in only with the secret that Keycloak holds (secretChecking), and the initial admin
// refused once disabled, as Keycloak 26 does; it counts the writes of clients by an admin.
func wireSecretChecking(d *d3, writes *int) {
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		switch cr := creds.(type) {
		case keycloak.ClientCredentials:
			return secretChecking{Admin: d.fake, f: d.fake, creds: cr}, nil
		case keycloak.AdminPassword:
			return countWrites{Admin: refusing{Admin: d.fake, refuse: func() bool {
				return cr.Username == "temp-admin" && d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin")
			}, err: disabledAccount()}, n: writes}, nil
		}
		return nil, errors.New("unexpected credentials")
	}
}

// rotateClientSecret changes the secret of the client of the operator in Keycloak.
func rotateClientSecret(t *testing.T, d *d3, secret string) {
	t.Helper()
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if c == nil {
		t.Fatal("no client")
	}
	c.Secret = secret
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
}

// TestEachWayOutOfARefusedClientWorks (after lsn-security's reviewer B on fb0caa75): after unauthorized_client on the own client (its secret changed in Keycloak), each way out of the
// reason leads to a working platform with no loop: (a) restore the secret, no admin; (b) delete the client in Keycloak, then an admin
// is needed (the initial one is retired: the given one); (c) delete the Secret of the operator's client, the same.
func TestEachWayOutOfARefusedClientWorks(t *testing.T) {
	ctx := context.Background()
	for _, way := range []string{"restore the secret", "delete the client", "delete the Secret"} {
		d := newD3(t)
		d.pass()
		if !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Fatal("setup: the initial admin is not retired")
		}
		writes := 0
		wireSecretChecking(d, &writes)
		good := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret
		rotateClientSecret(t, d, "fake-rotated")
		for pass := range 3 {
			if why, _ := d.pass(); !strings.Contains(why, "(unauthorized_client)") || writes != 0 {
				t.Errorf("%s: pass %d before the way out: %d writes, why %q", way, pass, writes, why)
			}
		}
		switch way {
		case "restore the secret":
			rotateClientSecret(t, d, good)
		case "delete the client":
			d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
		case "delete the Secret":
			if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
				t.Fatal(err)
			}
		}
		why, note := d.pass()
		t.Logf("%s: first pass after the way out: %d writes, why %q, note %q", way, writes, why, note)
		if way != "restore the secret" {
			if !strings.Contains(why, "give an admin of the master realm") || writes != 0 {
				t.Errorf("%s: with no admin, want a reason that asks for one and no write: %d writes, why %q", way, writes, why)
			}
			for range 2 { // no loop while no admin is there (the order to delete the Secret first comes from the second pass on)
				if w, _ := d.pass(); !strings.Contains(w, "give an admin of the master realm") || writes != 0 {
					t.Errorf("%s: no admin: %d writes, why %q", way, writes, w)
				}
			}
			d.give()
			why, note = d.pass()
			t.Logf("%s: with the given admin: %d writes, why %q, note %q", way, writes, why, note)
			if way == "delete the client" {
				// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): a client deleted in Keycloak is recorded as refused,
				// and nothing is written to it while the record holds, even with the given admin; the way out is the delete of the
				// Secret, which brings a new secret.
				if !strings.Contains(why, refusedGateWhy) || writes != 0 {
					t.Errorf("%s: with the given admin under the record: %d writes, why %q", way, writes, why)
				}
				old := string(mustCreds(t, d).Data[keyClientSecret])
				if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
					t.Fatal(err)
				}
				why, note = d.pass() // the given admin is still there: the record gate used it for nothing
				t.Logf("%s: after the delete of the Secret: %d writes, why %q, note %q", way, writes, why, note)
				if now := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); now == nil || now.Secret == old {
					t.Errorf("%s: the client is not made again with a new secret", way)
				}
			}
		}
		if why != "" {
			t.Errorf("%s: the platform does not work: why %q", way, why)
		}
		before := writes
		for range 3 {
			if w, _ := d.pass(); w != "" || writes != before {
				t.Errorf("%s: after the way out: %d writes (was %d), why %q", way, writes, before, w)
			}
		}
		a := d.annotations()
		if a[annotationBootstrapped] != "kc-uid" || a[annotationAdminRetired] != "kc-uid" || d.given() ||
			!d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Errorf("%s: end state: annotations %v, given %v", way, a, d.given())
		}
	}
}

// staleGiven refuses the given admin as a wrong password (a stale Secret), and records its logins.
func staleGiven(d *d3) {
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok && cr.Username == "boot-admin" {
			d.logins = append(d.logins, cr.Username)
			return refusing{Admin: d.fake, refuse: func() bool { return true }, err: wrongPassword()}, nil
		}
		return inner(cfg, creds)
	}
}

// TestTheV05StepOnASharedKeycloakNeverSaysDeleteIt holds M2 of lsn-main's verdict on fb0caa75 (addendum 2, after lsn-security's
// reviewer A): through the move, and through the mark of the step that a pass left, a shared Keycloak never gives a stale unused given
// Secret the text "delete it", and an initial admin retired there comes with the note that the client of v0.5 is not checked.
func TestTheV05StepOnASharedKeycloakNeverSaysDeleteIt(t *testing.T) {
	for _, how := range []string{"the move", "the mark of the step"} {
		d := newD3(t)
		ctx := context.Background()
		switch how {
		case "the move":
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
				Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
				Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
				t.Fatal(err)
			}
		case "the mark of the step":
			d.pass()
			legacyClientOfV05(t, d)
			s := mustCreds(t, d)
			s.Annotations[annotationLegacyPending] = "kc-uid"
			delete(s.Annotations, annotationAdminRetired)
			if err := d.c.Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
				t.Fatal(err)
			}
		}
		other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
		other.Spec.Namespace = "lasuite-other"
		other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d.sp),
			RealmManagement: lasuitev1alpha1.RealmManagementManaged}
		if err := d.c.Create(ctx, other); err != nil {
			t.Fatal(err)
		}
		d.give()
		staleGiven(d)
		why, note := d.pass()
		if why != "" || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Fatalf("%s: setup: why %q", how, why)
		}
		if strings.Contains(note, "does not need: delete it") || !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
			!strings.Contains(note, "is not checked while another platform of this cluster names the same Admin URL") {
			t.Errorf("%s: initial disabled %v, note %q", how, d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"), note)
		}
	}
}

// givenWithUID makes a used given Secret with a UID, as an API server gives every Secret.
func givenWithUID(t *testing.T, d *d3) {
	t.Helper()
	ctx := context.Background()
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.BootstrapAdminSecretName("dev"), UID: "given-uid"},
		Data: map[string][]byte{"username": []byte("boot-admin"), "password": []byte("given")}}); err != nil {
		t.Fatal(err)
	}
	s := mustCreds(t, d)
	s.Annotations[annotationGivenUsed] = "kc-uid"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
}

// TestAUsedGivenSecretWithAUIDGoes holds S5 of lsn-main's verdict on fb0caa75 (after lsn-security's reviewer A): a used given Secret
// with a UID, read, checked and unchanged in the pass, goes, and its mark is cleared; a first read that drops the UID would keep it
// for ever as "changed during this pass".
func TestAUsedGivenSecretWithAUIDGoes(t *testing.T) {
	d := newD3(t)
	d.pass()
	givenWithUID(t, d)
	if _, note := d.pass(); d.given() || d.annotations()[annotationGivenUsed] != "" {
		t.Errorf("the used given Secret, checked and unchanged, stays: note %q", note)
	}
}

// TestAGivenSecretWithAUIDUpdatedAfterTheFirstReadStays holds S1 of lsn-main's verdict on fb0caa75 with an explicit UID (after
// lsn-security's reviewer A): changed in place (the same UID, another password) between the first read and finishGiven's read, while
// the check logs in, the given Secret stays.
func TestAGivenSecretWithAUIDUpdatedAfterTheFirstReadStays(t *testing.T) {
	d := newD3(t)
	d.pass()
	givenWithUID(t, d)
	inner := d.r.NewKeycloakAdmin
	changed := false
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := creds.(keycloak.AdminPassword); ok && !changed && strings.Contains(string(debug.Stack()), ".legacyStillThere(") {
			changed = true
			updateGiven(t, d)
		}
		return inner(cfg, creds)
	}
	if _, note := d.pass(); !changed || !d.given() || !strings.Contains(note, "changed during this pass") {
		t.Errorf("changed %v, given %v, note %q", changed, d.given(), note)
	}
}

// TestADisabledInitialAdminIsNotToldToBeRestored holds A-T2 of lsn-main's addendum 2 on fb0caa75 (after lsn-security's reviewer A):
// the check skips an unused given admin and the initial admin is disabled; the retire is recorded in that pass, and the note asks for
// the check by hand, never to restore the initial admin (enabled again in Keycloak, it would never be disabled again).
func TestADisabledInitialAdminIsNotToldToBeRestored(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	d.give()
	d.initial = true // refused as a disabled account
	_, note := d.pass()
	if d.annotations()[annotationAdminRetired] != "kc-uid" || strings.Contains(note, "restore the initial admin") ||
		!strings.Contains(note, "the initial admin of Keycloak is disabled: check by hand that the client "+identity.LegacyOperatorClientID) {
		t.Errorf("annotations %v, note %q", d.annotations(), note)
	}
}

// TestARefusedUsedGivenAdminIsTriedTwiceWhileItsDeleteWaits holds C-S2 of lsn-main's addendum 2 on fb0caa75 (after lsn-security's
// reviewer C), as identity.md counts it: the check concludes through the initial admin, the delete of the used given Secret waits (the
// own client shows no create-realm), and the given admin, refused, is tried twice per pass (the check, then the delete), with its
// Secret named as refused.
func TestARefusedUsedGivenAdminIsTriedTwiceWhileItsDeleteWaits(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	usedGivenAdmin(t, d)
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	given := 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok {
			if cr.Username == "boot-admin" {
				given++
				return refusing{Admin: d.fake, refuse: func() bool { return true }, err: wrongPassword()}, nil
			}
			return roleless{d.fake}, nil
		}
		return d.fake, nil
	}
	for pass := range 3 {
		given = 0
		if _, note := d.pass(); given != 2 || !d.given() ||
			!strings.Contains(note, identity.BootstrapAdminSecretName("dev")+" is refused by Keycloak") {
			t.Errorf("pass %d: %d logins of the given admin, given %v, note %q", pass, given, d.given(), note)
		}
	}
}

// TestTheStepDoesNotCheckAGivenSecretItDidNotSee holds W14 of lsn-security's addendum 3 on 9caaabfb: on the path of the step of the
// client of v0.5, a used given Secret missed by the first read of the pass and found by finishGiven was covered by no check: it stays,
// with its note, and nothing says to delete it.
func TestTheStepDoesNotCheckAGivenSecretItDidNotSee(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	usedGivenAdmin(t, d)
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	hidden := false
	d.r.APIReader = hideOnce{Reader: d.c, name: identity.BootstrapAdminSecretName("dev"), hidden: &hidden}
	_, note := d.pass()
	if !d.given() || !strings.Contains(note, "it appeared during this pass, after its first read") ||
		strings.Contains(note, "delete it") || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Errorf("given %v, note %q", d.given(), note)
	}
}

// failsGrant fails one grant of roles of the admin of the master realm.
type failsGrant struct {
	keycloak.Admin
	realm bool // AddRealmRoles fails, else GrantClientRoles
}

func (a failsGrant) AddRealmRoles(ctx context.Context, realm, user string, roles ...string) error {
	// Only the grants of the copy fail: the bootstrap of the own client grants create-realm first (lsn-main's verdict on 9b97d782).
	if a.realm && strings.Contains(string(debug.Stack()), ".copyRoles(") {
		return &keycloak.Error{Op: "add realm roles", Status: http.StatusInternalServerError, Message: "injected grant failure"}
	}
	return a.Admin.AddRealmRoles(ctx, realm, user, roles...)
}

func (a failsGrant) GrantClientRoles(ctx context.Context, realm, user string, roles keycloak.ClientRoles) error {
	if !a.realm && strings.Contains(string(debug.Stack()), ".copyRoles(") {
		return &keycloak.Error{Op: "grant client roles", Status: http.StatusInternalServerError, Message: "injected grant failure"}
	}
	return a.Admin.GrantClientRoles(ctx, realm, user, roles)
}

// TestAFailedRoleCopyKeepsTheClientOfV05 holds N18 of lsn-security's addendum 3 on 9caaabfb: at the move, a copy of the roles of the
// client of v0.5 that fails (its realm roles, or the roles of a client) leaves that client in Keycloak and the platform on it, and the
// reason names the failed copy.
func TestAFailedRoleCopyKeepsTheClientOfV05(t *testing.T) {
	for _, realm := range []bool{true, false} {
		d := newD3(t)
		ctx := context.Background()
		// A realm role of master that a bootstrap does not grant (default-roles-master).
		d.fake.SetRealmRoles(keycloak.MasterRealm, "create-realm", "default-roles-master")
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		// A realm role that the own client does not get from its bootstrap, so the copy has a realm role to grant.
		legacy := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, legacy.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.fake.AddRealmRoles(ctx, keycloak.MasterRealm, user, "default-roles-master"); err != nil {
			t.Fatal(err)
		}
		if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
			Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
			t.Fatal(err)
		}
		inner := d.r.NewKeycloakAdmin
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			a, err := inner(cfg, creds)
			if _, ok := creds.(keycloak.AdminPassword); ok {
				return failsGrant{Admin: a, realm: realm}, err
			}
			return a, err
		}
		why, note := d.pass()
		if string(mustCreds(t, d).Data[keyClientID]) != identity.LegacyOperatorClientID ||
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil ||
			!strings.Contains(why+note, "injected grant failure") ||
			!strings.Contains(why+note, "whose roles are not given to lsn-operator-dev yet") {
			t.Errorf("realm roles %v: why %q, note %q", realm, why, note)
		}
	}
}

// TestAnOwnerOfAnotherFormatIsAFixedText holds Q11 of lsn-security's addendum 3 on 9caaabfb: the owner attribute of the client of the
// operator, written by anyone who may edit it in Keycloak (300 characters with a line break here), reaches the reason as a fixed text.
func TestAnOwnerOfAnotherFormatIsAFixedText(t *testing.T) {
	d := newD3(t)
	d.pass()
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	c.Attributes[keycloak.ManagedAttribute] = strings.Repeat("o", 150) + "\n" + strings.Repeat("p", 149)
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
	// The Secret of the client deleted (way 3), so the next pass bootstraps and reads that client again, with a given admin.
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	why, note := d.pass()
	if !strings.Contains(why+note, "belongs to (an owner that is not of the format of the operator)") || strings.Contains(why+note, "ooo") ||
		strings.Contains(why+note, "\n") {
		t.Errorf("why %q, note %q", why, note)
	}
}

// TestAClientIDOfTheSecretIsCappedInTheTexts holds V21 and V22 of lsn-security's addendum 3 on 9caaabfb: a clientId read from the
// Secret, over 256 bytes or with a control character, is capped and cleaned in "the admin may not view its clients (...)" and in
// "the ... client cannot log in".
func TestAClientIDOfTheSecretIsCappedInTheTexts(t *testing.T) {
	long := strings.Repeat("c", 300) + "\x01end"
	_, err := masterClient(context.Background(), notListed{}, long)
	if err == nil || strings.Contains(err.Error(), "\x01") || strings.Contains(err.Error(), strings.Repeat("c", 257)) ||
		!strings.Contains(err.Error(), "admin may not view its clients") {
		t.Errorf("masterClient: %v", err)
	}
	r := &SuitePlatformReconciler{NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return loginFails{err: &keycloak.Error{Op: "log in to the master realm", Status: http.StatusBadGateway, Login: true}}, nil
	}}
	why, err := r.logsIn(context.Background(), keycloak.Config{}, keycloak.ClientCredentials{ClientID: long, Secret: "s"})
	if err != nil || strings.Contains(why, "\x01") || strings.Contains(why, strings.Repeat("c", 257)) ||
		!strings.Contains(why, "client cannot log in") {
		t.Errorf("logsIn: %q, %v", why, err)
	}
}

// loginFails fails its login with err.
type loginFails struct {
	keycloak.Admin
	err error
}

func (a loginFails) Login(context.Context) error { return a.err }

// notListed lists no client of the master realm, not even master-realm.
type notListed struct{ keycloak.Admin }

func (notListed) FindClient(context.Context, string, string) (*keycloak.OIDCClient, error) {
	return nil, keycloak.ErrNotFound
}

// TestCapTextCutsOnARune holds Q15 of lsn-security's addendum 3 on 9caaabfb: a rune of several bytes across the cut gives valid UTF-8 of
// 256 bytes or less.
func TestCapTextCutsOnARune(t *testing.T) {
	// The cut is at byte 253 (256 less the 3 bytes of "…"): 249 to 253 bytes of "a" put a rune of 2 or 3 bytes across it.
	for _, r := range []string{"é", "€"} {
		for pad := 249; pad <= 253; pad++ {
			got := capText(strings.Repeat("a", pad) + strings.Repeat(r, 10))
			if !utf8.ValidString(got) || len(got) > 256 {
				t.Errorf("%q after %d bytes: %d bytes, valid %v", r, pad, len(got), utf8.ValidString(got))
			}
		}
	}
}

// TestANewBootstrapDeletesTheClientSecretFirst holds 1 of lsn-main's addendum 1 on 9b97d782 (after lsn-security's reviewer A): in
// identity.md, "A new bootstrap" deletes the Secret of the client before it gives the admin; in the other order, the pass in between
// makes the client again with the old secret, and the given admin goes in that pass.
func TestANewBootstrapDeletesTheClientSecretFirst(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "identity.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	start := strings.Index(text, "- **A new bootstrap.**")
	end := strings.Index(text, "- **A refused client.**")
	if start < 0 || end < start {
		t.Fatalf("no paragraph A new bootstrap before A refused client")
	}
	para := text[start:end]
	// Adapted (M3 of lsn-main's verdict on 6270e979): the order is now named the way out.
	first := strings.Index(para, "delete that Secret first (the way out), then give the admin below")
	give := strings.Index(para, "give an admin of the master realm in a Secret `<name>-keycloak-bootstrap-admin`")
	if first < 0 || give < 0 || first > give {
		t.Errorf("the delete of the Secret of the client comes first: at %d, the admin at %d", first, give)
	}
}

// TestARefusedRecordedClientAsksToDeleteItsSecretFirst holds S2 of lsn-main's verdict on a81002e7 and T1 of its list on 94727a8b: a
// recorded client that Keycloak refuses as gone (invalid_client), with no admin that works, gets from the second pass on (the refusal
// persists) a reason that asks first to delete the Secret of the client, for a new random secret, before it asks for an admin.
func TestARefusedRecordedClientAsksToDeleteItsSecretFirst(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	first, _ := d.pass()
	if strings.Contains(first, "stays refused") || !strings.Contains(first, "give an admin of the master realm") ||
		!strings.HasPrefix(first, "the client lsn-operator-dev is refused as gone or disabled, or half made: if you did not delete or "+
			"disable it, ask who did; "+refusedRevocationStop(bootstrapTarget{givenSecret: "x"})+"on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot "+
			"tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The "+
			"step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, read "+
			"identity.md, A new bootstrap, before you give an admin; ") || d.annotations()[annotationClientRefused] != "kc-uid" {
		t.Errorf("first pass: why %q, annotations %v", first, d.annotations())
	}
	why, _ := d.pass()
	// On a Keycloak that the operator runs, step d comes before the delete order (H3 of lsn-main's verdict on 7fb78708, its ruling on
	// bdba4502).
	order := strings.Index(why, "the client lsn-operator-dev stays refused as gone or disabled, or half made: if you did not delete "+
		"or disable it, ask who did; "+refusedRevocationStop(bootstrapTarget{givenSecret: "x"})+"on a Keycloak that the operator runs, while another platform may log in with a tagged "+
		"lsn-operator here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the "+
		"operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, delete it first, for a "+
		"new random secret, with an admin given in the Secret dev-keycloak-bootstrap-admin (its password from stdin, never in --from-literal); ")
	give := strings.Index(why, "give an admin of the master realm")
	if order != 0 || give < order {
		t.Errorf("second pass: why %q", why)
	}
	// The hint has its own gate (adminAsk, lsn-main's verdict on 2d669478; it replaces "after step d above").
	if !strings.Contains(why, "is refused by Keycloak: "+"if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: "+"on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot "+
		"tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The "+
		"step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, give an admin of the master realm, its "+
		"password from stdin and never in --from-literal") {
		t.Errorf("second pass: no gate before the hint: %q", why)
	}
	// The Secret deleted (a new random secret) and an admin given: the bootstrap writes the client, and the mark goes.
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	if why, _ := d.pass(); why != "" || d.annotations()[annotationClientRefused] != "" {
		t.Errorf("after the way out: why %q, annotations %v", why, d.annotations())
	}
}

// refusedAfter refuses the logins of the initial admin after the first n, as a password changed during the pass.
type refusedAfter struct {
	keycloak.Admin
	n *int
}

func (a refusedAfter) Login(ctx context.Context) error {
	if *a.n--; *a.n < 0 {
		return wrongPassword()
	}
	return a.Admin.Login(ctx)
}

// TestTheStepKeepsTheNotesOfTheCheck holds R2 of lsn-main's verdict on a81002e7: the check names a refused used given admin, finds the
// client of v0.5, and the step that follows finds no admin that works: its reason comes with the notes of the check, never alone.
func TestTheStepKeepsTheNotesOfTheCheck(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	usedGivenAdmin(t, d)
	legacyClientOfV05(t, d)
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	logins := 1 // the check logs in with the initial admin; the step is refused
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok {
			if cr.Username == "boot-admin" {
				return refusing{Admin: d.fake, refuse: func() bool { return true }, err: wrongPassword()}, nil
			}
			return refusedAfter{Admin: d.fake, n: &logins}, nil
		}
		return d.fake, nil
	}
	creds := mustCreds(t, d)
	own := keycloak.ClientCredentials{ClientID: string(creds.Data[keyClientID]), Secret: string(creds.Data[keyClientSecret])}
	note, err := d.r.finishBootstrap(ctx, d.sp, managedTarget(d.sp, d.kc), creds, own, "")
	if err != nil || !strings.Contains(note, identity.BootstrapAdminSecretName("dev")+" is refused by Keycloak: fix it only after step d of identity.md, The step of v0.5 on a former Keycloak, allows; otherwise delete it") ||
		!strings.Contains(note, "of the operator v0.5 is not deleted yet") {
		t.Errorf("%v: note %q", err, note)
	}
}

// refusedClientDoc is the paragraph "A refused client" of identity.md.
func refusedClientDoc(t *testing.T) string {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "identity.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	start := strings.Index(text, "- **A refused client.**")
	end := strings.Index(text, "## Clients for other apps")
	if start < 0 || end < start {
		t.Fatal("no paragraph A refused client")
	}
	return text[start:end]
}

// TestARefusedClientDocGivesTheRolesAndTheOrder holds lsn-main's verdict on a81002e7 (S3 and a NIT): "A refused client" names the 17
// roles of the creator of a realm and never impersonation, puts no secret on a command line, and after a revocation puts the way out
// before the enable of the service-account user and before bearerOnly=false.
func TestARefusedClientDocGivesTheRolesAndTheOrder(t *testing.T) {
	para := strings.Join(strings.Fields(refusedClientDoc(t)), " ") // folded: a rewrap moves the line breaks
	for _, role := range []string{"create-client", "view-realm", "view-users", "view-clients", "view-events", "view-identity-providers",
		"view-authorization", "manage-realm", "manage-users", "manage-clients", "manage-events", "manage-identity-providers",
		"manage-authorization", "query-users", "query-clients", "query-realms", "query-groups"} {
		if !strings.Contains(para, "`"+role+"`") {
			t.Errorf("no role %s", role)
		}
	}
	if !strings.Contains(para, "Never `impersonation`") || strings.Contains(para, "-s secret=") || strings.Contains(para, "every role of") {
		t.Error("the roles or the secrets of the paragraph")
	}
	inOrder := func(a, b string) {
		t.Helper()
		if i, j := strings.Index(para, a), strings.Index(para, b); i < 0 || j < 0 || i > j {
			t.Errorf("%q (at %d) does not come before %q (at %d)", a, i, b, j)
		}
	}
	inOrder("Ask who disabled it before you enable it", "and only then enable the user")
	inOrder("first the way out (delete the Secret, give an admin;", "kcadm.sh update users/<user-id>")
	// Adapted (RA35-3 of lsn-main's verdict on 55de9219): under E' the way out writes nothing to a bearer-only client, so after a
	// revocation the client is disabled, made confidential, given a new secret in Keycloak and only then enabled, and the way out last.
	inOrder("whoever made it, or on their word, in this order", "disable the client, then set `bearerOnly=false` as above")
	inOrder("disable the client, then set `bearerOnly=false` as above", "then regenerate its secret in Keycloak (never a read of it)")
	inOrder("then regenerate its secret in Keycloak (never a read of it)", "then enable it, then use the way out")
	if strings.Contains(para, "the realign clears the kept secret") {
		t.Error("the bearer-only paragraph still says that the way out clears the kept secret")
	}
	inOrder("First rule out a platform of the same name", "Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way out: delete the Secret")
}

// failsFirstRead answers an API error that is not NotFound (a 403) to the first read of one Secret, then reads through.
type failsFirstRead struct {
	client.Reader
	name   string
	failed *bool
}

func (h failsFirstRead) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if key.Name == h.name && !*h.failed {
		*h.failed = true
		return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, key.Name, errors.New("fake refusal"))
	}
	return h.Reader.Get(ctx, key, obj, opts...)
}

// TestAFailedFirstReadOfTheGivenSecretRecordsNothing holds Y6 of lsn-security's R11 on a81002e7: the first read of the given Secret
// fails (a 403) while a used given Secret waits and the initial admin is disabled; the pass ends on that error, and nothing is
// recorded nor deleted.
func TestAFailedFirstReadOfTheGivenSecretRecordsNothing(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	usedGivenAdmin(t, d)
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	d.initial = true
	failed := false
	d.r.APIReader = failsFirstRead{Reader: d.c, name: identity.BootstrapAdminSecretName("dev"), failed: &failed}
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
	if !failed || err == nil || d.annotations()[annotationAdminRetired] != "" || !d.given() {
		t.Errorf("failed %v, err %v, why %q, note %q, annotations %v, given %v", failed, err, why, note, d.annotations(), d.given())
	}
}

// TestAGivenSecretChangedSinceTheFirstReadIsNotTriedBeforeItsDelete holds NIT a of lsn-main's addendum 1 on a81002e7 (X7 of
// lsn-security's R11): the given Secret updated in place after the first read is said changed before any login with the admin now
// in it.
func TestAGivenSecretChangedSinceTheFirstReadIsNotTriedBeforeItsDelete(t *testing.T) {
	d := newD3(t)
	d.pass()
	givenWithUID(t, d)
	inner := d.r.NewKeycloakAdmin
	changed := false
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := creds.(keycloak.AdminPassword); ok && !changed && strings.Contains(string(debug.Stack()), ".legacyStillThere(") {
			changed = true
			updateGiven(t, d)
		}
		return inner(cfg, creds)
	}
	d.logins = nil
	_, note := d.pass()
	if !changed || !d.given() || !strings.Contains(note, "changed during this pass") || slices.Contains(d.logins, "other-admin") {
		t.Errorf("changed %v, given %v, logins %v, note %q", changed, d.given(), d.logins, note)
	}
}

// TestADisabledInitialAdminDoesNotPromiseACheck holds NIT b of lsn-main's addendum 1 on a81002e7: the retire records a disabled initial
// admin and says that the operator does not check the client of v0.5 again by itself; the note of an unused given Secret in that pass
// asks for the check by hand, never to keep it "until the operator can check".
func TestADisabledInitialAdminDoesNotPromiseACheck(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	d.give()
	d.initial = true
	_, note := d.pass()
	// F15 (S7 of lsn-main's verdict on 2d669478): until step c, and why.
	if !strings.Contains(note, "does not check it again by itself, until step c deletes the Secret of the client (identity.md, The "+
		"step of v0.5 on a former Keycloak): check it by hand (identity.md, The client of v0.5 by hand)") || strings.Contains(note, "keep it until the operator can check") ||
		!strings.Contains(note, "that the operator does not use: on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell, delete it now (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, before you delete it, check by hand") {
		t.Errorf("note %q", note)
	}
}

// TestAnAnswerOfKeycloakIsNoSharedKeycloak holds B15, B16 and B20 of lsn-security's R11 on a81002e7: on a Keycloak that no other
// platform uses, the step finds the client of v0.5 gone or of another owner, and the check finds another owner: Keycloak answered, so an
// unused given Secret is said to delete, with no note of a shared Keycloak.
func TestAnAnswerOfKeycloakIsNoSharedKeycloak(t *testing.T) {
	other := func(t *testing.T, d *d3) {
		t.Helper()
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
			ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: "someone-else"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, how := range []string{"step: gone", "step: another owner", "check: another owner"} {
		d := newD3(t)
		ctx := context.Background()
		d.pass()
		s := mustCreds(t, d)
		if strings.HasPrefix(how, "step") {
			s.Annotations[annotationLegacyPending] = "kc-uid"
		} else {
			delete(s.Annotations, annotationAdminRetired)
		}
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(how, "another owner") {
			other(t, d)
		}
		d.give()
		_, note := d.pass()
		if !strings.Contains(note, "does not need: delete it") || strings.Contains(note, "is not checked while another platform") ||
			d.annotations()[annotationLegacyPending] != "" {
			t.Errorf("%s: note %q, annotations %v", how, note, d.annotations())
		}
	}
}

// TestABootstrapNamesTheRefusedGivenAdmin holds Y11 of lsn-security's R11 on a81002e7: the client of the operator is gone, the
// bootstrap tries the given admin first (refused, a stale password) and bootstraps with the initial admin; that pass names the refused
// given Secret. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the pass that finds the client gone records it as
// refused and writes nothing; the bootstrap runs after the way out, the delete of the Secret of the client.
func TestABootstrapNamesTheRefusedGivenAdmin(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.own = true
	if why, _ := d.pass(); !strings.Contains(why, refusedGateWhy) {
		t.Errorf("the gone client, under its record: why %q", why)
	}
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	staleGiven(d)
	why, note := d.pass()
	if why != "" || !strings.Contains(note, identity.BootstrapAdminSecretName("dev")+" is refused by Keycloak: fix it only after step d of identity.md, The step of v0.5 on a former Keycloak, allows; otherwise delete it") {
		t.Errorf("why %q, note %q", why, note)
	}
}

// TestTheMoveNamesARefusedAdminWhenTheStepFindsNoAdmin holds Z1 of lsn-security's R11 on a81002e7: a move pass whose given admin is
// refused moves with the initial admin, and the step in the same pass finds no admin (the initial admin gets no answer at its second
// login): the reason of the step comes with the refused given Secret.
func TestTheMoveNamesARefusedAdminWhenTheStepFindsNoAdmin(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	d.give()
	inner := d.r.NewKeycloakAdmin
	initial := 0
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cr, ok := creds.(keycloak.AdminPassword); ok {
			switch cr.Username {
			case "boot-admin":
				return refusing{Admin: d.fake, refuse: func() bool { return true }, err: wrongPassword()}, nil
			case "temp-admin":
				if initial++; initial > 1 {
					return loginFails{err: &keycloak.Error{Op: "log in to the master realm", Status: http.StatusServiceUnavailable,
						Login: true}}, nil
				}
			}
		}
		return inner(cfg, creds)
	}
	why, note := d.pass()
	if got := string(mustCreds(t, d).Data[keyClientID]); why != "" || got != "lsn-operator-dev" || !strings.Contains(note, "is not deleted yet") ||
		!strings.Contains(note, identity.BootstrapAdminSecretName("dev")+" is refused by Keycloak") {
		t.Errorf("client %q, why %q, note %q", got, why, note)
	}
}

// TestAUsedGivenSecretMissedByTheFirstReadOfACheckStays holds B27 of lsn-security's R11 on a81002e7: with the retire pending, the
// check runs; a used given Secret missed by the first read and found by finishGiven was covered by no check: it stays.
func TestAUsedGivenSecretMissedByTheFirstReadOfACheckStays(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	usedGivenAdmin(t, d)
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	hidden := false
	d.r.APIReader = hideOnce{Reader: d.c, name: identity.BootstrapAdminSecretName("dev"), hidden: &hidden}
	if _, note := d.pass(); !hidden || !d.given() || !strings.Contains(note, "it appeared during this pass, after its first read") {
		t.Errorf("hidden %v, given %v, note %q", hidden, d.given(), note)
	}
}

// TestTheTwo401TextsOfLogsInCapTheClientID holds Cc1 and Cc2 of lsn-security's R11 on a81002e7: the two texts of a 401 that is no
// refusal cap and clean a clientId of the Secret over 256 bytes with a control character.
func TestTheTwo401TextsOfLogsInCapTheClientID(t *testing.T) {
	long := strings.Repeat("c", 300) + "\x01end"
	for _, code := range []string{"invalid_request", ""} {
		r := &SuitePlatformReconciler{NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return loginFails{err: &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true,
				LoginError: code}}, nil
		}}
		why, err := r.logsIn(context.Background(), keycloak.Config{}, keycloak.ClientCredentials{ClientID: long, Secret: "fake"})
		if err != nil || !strings.Contains(why, "client gets a 401") || strings.Contains(why, "\x01") ||
			strings.Contains(why, strings.Repeat("c", 257)) {
			t.Errorf("%q: %v, why %.120q", code, err, why)
		}
	}
}

// TestAnUntaggedClientIsToBeRemovedNeverTagged holds Z2 of lsn-security's R11 on a81002e7: a client lsn-operator-<platform> of the
// master realm that the operator did not make is to be removed: tagging it would make the operator take it over, with its roles.
func TestAnUntaggedClientIsToBeRemovedNeverTagged(t *testing.T) {
	d := newD3(t)
	d.pass()
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	delete(c.Attributes, keycloak.ManagedAttribute)
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	why, note := d.pass()
	// S5 of lsn-main's verdict on 2cf66ab0 + 35f05141: ask who made it, keep it under the doubt.
	if !strings.Contains(why+note, "it is left alone: ask who made it; if a person or another platform may use it, or you cannot tell, "+
		"keep it and tell its owner (the platform waits); if no person or other platform may use it: on a Keycloak that the operator "+ // B-2 of round 32
		"runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: keep it and give the operator no admin (identity.md, The step of v0.5 "+
		"on a former Keycloak, step d); otherwise, after the strip of step d, remove it (tagging it would make the operator take it over") || // M5 of lsn-main's verdict on 55ee97a5, B1 of its verdict on 11809675

		strings.Contains(why+note, "remove it or tag it") {
		t.Errorf("why %q, note %q", why, note)
	}
}

// TestNoFailureLocksTheOperatorOutOnASharedKeycloak runs the injection of the D3 review on the move of a platform with a given admin,
// on a Keycloak that another platform of the cluster uses (after lsn-security's reviewer B on a81002e7): every call of the pass fails
// in turn, alone or with all that follows; the client of v0.5 stays, and after recovery the platform works, the given Secret is gone,
// the initial admin is retired and the mark of the step is cleared.
func TestNoFailureLocksTheOperatorOutOnASharedKeycloak(t *testing.T) {
	setup := func(h *rv) {
		legacySetup(h)
		giveSetup(h)
		other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
		other.Spec.Namespace = "lasuite-other"
		other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(h.sp),
			RealmManagement: lasuitev1alpha1.RealmManagementManaged}
		if err := h.c.Create(context.Background(), other); err != nil {
			t.Fatal(err)
		}
	}
	clean := newRV(t, setup)
	why, note, err := clean.pass()
	if why != "" || err != nil || !strings.Contains(note, sharedLegacyNote) {
		t.Fatalf("clean pass: why %q, note %q, err %v", why, note, err)
	}
	n := len(clean.ops)
	for _, crash := range []bool{false, true} {
		for i := 1; i <= n; i++ {
			h := newRV(t, setup)
			h.failAt, h.crash = i, crash
			why, note, err := h.pass()
			h.failAt = 0
			if h.lockedOut() {
				t.Errorf("crash=%v fail@%d (%s): locked out (why %q note %q err %v)", crash, i, clean.ops[i-1], why, note, err)
			}
			var lastWhy, lastNote string
			for range 3 {
				lastWhy, lastNote, err = h.pass()
			}
			ann := h.creds().Annotations
			switch {
			case h.lockedOut():
				t.Errorf("crash=%v fail@%d (%s): locked out after recovery", crash, i, clean.ops[i-1])
			case lastWhy != "" || err != nil || !h.storedWorks():
				t.Errorf("crash=%v fail@%d (%s): not working: why %q err %v", crash, i, clean.ops[i-1], lastWhy, err)
			case h.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil:
				t.Errorf("crash=%v fail@%d (%s): the client of v0.5 of a shared Keycloak was deleted", crash, i, clean.ops[i-1])
			case ann[annotationLegacyPending] != "":
				t.Errorf("crash=%v fail@%d (%s): the mark of the step stays: %v", crash, i, clean.ops[i-1], ann)
			case h.givenWorks():
				t.Errorf("crash=%v fail@%d (%s): given Secret left (note %q)", crash, i, clean.ops[i-1], lastNote)
			case !h.f.UserDisabled(keycloak.MasterRealm, "temp-admin") || ann[annotationAdminRetired] != "kc-uid":
				t.Errorf("crash=%v fail@%d (%s): not retired: %v (note %q)", crash, i, clean.ops[i-1], ann, lastNote)
			case h.f.UserDisabled(keycloak.MasterRealm, "boot-admin"):
				t.Errorf("crash=%v fail@%d (%s): the given admin was disabled", crash, i, clean.ops[i-1])
			}
		}
	}
}

// TestAnExternalRefusedClientKeepsTheStepOfTheClientOfV05 holds T1 of lsn-main's list on 94727a8b (after lsn-security's reviewers A and
// B): on an external Keycloak whose step of the client of v0.5 is still to do, the client of the platform deleted and the admin of
// adminSecretRef refused, the order of the second pass points to "A refused client" and to that admin, never to "A new bootstrap" or
// to a bootstrap-admin Secret, and says that the delete of the Secret drops the mark of the step, so that client is checked by hand.
func TestAnExternalRefusedClientKeepsTheStepOfTheClientOfV05(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	ext := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
	pass := func() string {
		t.Helper()
		why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, ext)
		if err != nil {
			t.Fatal(err)
		}
		return why
	}
	if why := pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = ext.marker
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.own, d.initial, d.plain = true, true, true
	if first := pass(); strings.Contains(first, "stays refused") {
		t.Errorf("first pass: %q", first)
	}
	why := pass()
	for _, want := range []string{"the client lsn-operator-dev stays refused", "if you did not delete or disable it, ask who did",
		"with the admin of the Secret " + identity.InitialAdminSecretName("dev") + " working, its password from stdin (never a " +
			"bootstrap-admin Secret on this Keycloak) (identity.md, A refused client)",
		"the step of the client lsn-operator of the operator v0.5 is still to do, and the delete drops its mark: check by hand",
		"if it is there, once the new bootstrap works, follow identity.md, The client of v0.5 by hand"} {
		if !strings.Contains(why, want) {
			t.Errorf("no %q in %q", want, why)
		}
	}
	if strings.Contains(why, "A new bootstrap") || strings.Contains(why, identity.BootstrapAdminSecretName("dev")) {
		t.Errorf("an external Keycloak is sent to a bootstrap-admin Secret: %q", why)
	}
}

// TestDeletingTheSecretIsNoImmediateRevocation holds T2 of lsn-main's list on 94727a8b (after lsn-security's reviewer A), as identity.md
// says it: with no admin that works, the delete of the Secret leaves the old secret on the client in Keycloak; the bootstrap with an
// admin, given in the same step, replaces it.
func TestDeletingTheSecretIsNoImmediateRevocation(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("bootstrap: %q", why)
	}
	d.initial = true
	old := string(mustCreds(t, d).Data[keyClientSecret])
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.pass()
	if c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c == nil || c.Secret != old {
		t.Errorf("with no admin, the client in Keycloak changed: %v", c != nil)
	}
	d.give()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("with the admin: %q", why)
	}
	if c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c == nil || c.Secret == old {
		t.Error("the bootstrap with an admin kept the old secret")
	}
}

// failsCreate fails the creates of clients while *n > 0 (a 503 of Keycloak).
type failsCreate struct {
	keycloak.Admin
	n *int
}

func (a failsCreate) CreateClient(ctx context.Context, realm string, c keycloak.OIDCClient) (string, error) {
	if *a.n > 0 {
		*a.n--
		return "", &keycloak.Error{Op: "create client", Status: http.StatusServiceUnavailable, Message: "fake"}
	}
	return a.Admin.CreateClient(ctx, realm, c)
}

// TestTheOrderOutlivesAFailedRemake holds T5 (B NIT-1) of lsn-main's list on 94727a8b: a remake that fails half way (a 503 on the
// create) forgets the record, but the Secret still holds the secret of the refused client: the next pass with no admin keeps the
// order to delete the Secret first. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): under the record no create is
// tried at all, so the pass with the given admin writes nothing (the failing create is never reached) and says the gate.
func TestTheOrderOutlivesAFailedRemake(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.own, d.initial = true, true
	d.give()
	fails := 1
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if cr, ok := creds.(keycloak.AdminPassword); ok && cr.Username == "boot-admin" && err == nil {
			return failsCreate{Admin: a, n: &fails}, nil
		}
		return a, err
	}
	if why, _ := d.pass(); fails != 1 || !strings.Contains(why, refusedGateWhy) {
		t.Fatalf("setup: fails %d, why %q", fails, why)
	}
	given := &corev1.Secret{}
	if err := d.c.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")}, given); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(ctx, given); err != nil {
		t.Fatal(err)
	}
	if why, _ := d.pass(); !strings.HasPrefix(why, "the client lsn-operator-dev stays refused as gone or disabled, or half made") {
		t.Errorf("why %q, annotations %v", why, d.annotations())
	}
}

// TestAFirstBootstrapHasNoOrder holds T4 of lsn-main's list on 94727a8b (after lsn-security's reviewer B): a first bootstrap, with a
// new random secret and no admin that works, is no refused client, and its reason does not ask to delete the Secret of the client.
func TestAFirstBootstrapHasNoOrder(t *testing.T) {
	d := newD3(t)
	d.initial = true
	for range 2 {
		if why, _ := d.pass(); why == "" || strings.Contains(why, "stays refused") {
			t.Errorf("why %q", why)
		}
	}
}

// failsLegacyLookup answers a 503 to every lookup of the client of v0.5.
type failsLegacyLookup struct{ keycloak.Admin }

func (a failsLegacyLookup) FindClient(ctx context.Context, realm, id string) (*keycloak.OIDCClient, error) {
	if id == identity.LegacyOperatorClientID {
		return nil, &keycloak.Error{Op: "find client " + id, Status: http.StatusServiceUnavailable, Message: "fake"}
	}
	return a.Admin.FindClient(ctx, realm, id)
}

// TestAFailedLookupKeepsTheUnusedGivenSecret holds T4 of lsn-main's list on 94727a8b (after lsn-security's reviewer B): the check cannot
// conclude for a reason that is not a disabled initial admin (a failed lookup), the operator checks again at the next pass, and an
// unused given Secret is to be kept until it can, never "check by hand".
func TestAFailedLookupKeepsTheUnusedGivenSecret(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	d.give()
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return failsLegacyLookup{Admin: a}, nil
		}
		return a, err
	}
	if _, note := d.pass(); !strings.Contains(note, "keep it until the operator can check") ||
		strings.Contains(note, "before you delete it, check by hand") || d.annotations()[annotationAdminRetired] != "" {
		t.Errorf("annotations %v, note %q", d.annotations(), note)
	}
}

// TestABootstrapClearsTheRefusedMark holds T5 of lsn-main's list on 94727a8b: a later refusal starts again with no order on its first
// pass. Adapted (the record gate and W, M3 of lsn-main's verdict on 6270e979): an admin given without the delete of the Secret no longer
// makes the client again (the mark stays, nothing is written); the delete of the Secret does, with a new secret, and the new Secret has
// no mark of the refusal.
func TestABootstrapClearsTheRefusedMark(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.pass()
	if d.annotations()[annotationClientRefused] != "kc-uid" {
		t.Fatalf("setup: annotations %v", d.annotations())
	}
	d.give()
	if why, _ := d.pass(); !strings.Contains(why, refusedGateWhy) || d.annotations()[annotationClientRefused] != "kc-uid" ||
		d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Errorf("a given admin under the record: why %q, annotations %v", why, d.annotations())
	}
	old := string(mustCreds(t, d).Data[keyClientSecret])
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	if why, _ := d.pass(); why != "" || d.annotations()[annotationClientRefused] != "" {
		t.Errorf("after the way out: why %q, annotations %v", why, d.annotations())
	}
	if c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c == nil || c.Secret == old ||
		c.Secret != string(mustCreds(t, d).Data[keyClientSecret]) {
		t.Errorf("the way out did not make the client again with the new secret of its Secret")
	}
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	if why, _ := d.pass(); strings.Contains(why, "stays refused") {
		t.Errorf("a new refusal shows the order on its first pass: %q", why)
	}
}

// TestAnExternalUnauthorizedClientKeepsTheStepOfTheClientOfV05 holds the MUST of lsn-main's verdict on 343cbc4c: on an external
// Keycloak whose step of the client of v0.5 is still to do, Keycloak refuses the secret of the client (unauthorized_client): the reason
// names the admin of adminSecretRef, never the bootstrap-admin Secret, and says that the way out drops the mark of the step, so that
// client is checked, and its roles given, by hand. On a Keycloak that the operator runs, it says that the operator checks it again.
func TestAnExternalUnauthorizedClientKeepsTheStepOfTheClientOfV05(t *testing.T) {
	for _, external := range []bool{true, false} {
		d := newD3(t)
		ctx := context.Background()
		target := managedTarget(d.sp, d.kc)
		if external {
			target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		}
		if why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, target); why != "" || err != nil {
			t.Fatalf("setup: %q %v", why, err)
		}
		s := mustCreds(t, d)
		s.Annotations[annotationLegacyPending] = target.marker
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		c.Secret = "fake-rotated"
		if err := d.fake.UpdateClient(ctx, keycloak.MasterRealm, *c); err != nil {
			t.Fatal(err)
		}
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return secretChecking{Admin: d.fake, f: d.fake, creds: cc}, nil
			}
			return d.fake, nil
		}
		why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, target)
		if err != nil || !strings.Contains(why, "(unauthorized_client)") {
			t.Fatalf("external %v: %v, why %q", external, err, why)
		}
		if external {
			for _, want := range []string{"with the admin of the Secret " + identity.InitialAdminSecretName("dev") + " working",
				"the step of the client lsn-operator of the operator v0.5 is still to do, and the delete drops its mark: check by hand",
				"if it is there, once the new bootstrap works, follow identity.md, The client of v0.5 by hand"} {
				if !strings.Contains(why, want) {
					t.Errorf("external: no %q in %q", want, why)
				}
			}
			if strings.Contains(why, identity.BootstrapAdminSecretName("dev")) {
				t.Errorf("external: the bootstrap-admin Secret is named: %q", why)
			}
		} else if !strings.Contains(why, "the step of the client lsn-operator of the operator v0.5 is still to do: the operator checks it "+
			"again after the new bootstrap") || strings.Contains(why, "check by hand that that client is gone") {
			t.Errorf("managed: %q", why)
		}
	}
}

// TestTheRefusedMarkIsWrittenOncePerRefusal holds lsn-main's nits on 343cbc4c: the mark is written on the first refused pass only (the
// Secret is not written again while the refusal lasts), a mark of another Keycloak is no refusal that persists, and a write of the
// mark that fails ends the pass (fail closed).
func TestTheRefusedMarkIsWrittenOncePerRefusal(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.pass()
	written := mustCreds(t, d).ResourceVersion
	d.pass()
	if got := mustCreds(t, d).ResourceVersion; got != written {
		t.Errorf("the Secret was written again on the second refused pass: %s, then %s", written, got)
	}
	// A mark of another Keycloak (another marker): the first pass of this refusal, with no order.
	s := mustCreds(t, d)
	s.Annotations[annotationClientRefused] = "another-keycloak"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if why, _ := d.pass(); strings.Contains(why, "stays refused") || d.annotations()[annotationClientRefused] != "kc-uid" {
		t.Errorf("a stale mark: why %q, annotations %v", why, d.annotations())
	}
	// A write of the mark that fails ends the pass (fail closed); the next pass writes it.
	s = mustCreds(t, d)
	delete(s.Annotations, annotationClientRefused)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	// A write of the mark that fails ends the pass (fail closed, lsn-security's R11 on 343cbc4c); the next pass writes it.
	d.failPatches = 1
	if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err == nil {
		t.Error("a failed write of the mark did not end the pass")
	}
	if why, _ := d.pass(); !strings.Contains(why, "give an admin of the master realm") || d.annotations()[annotationClientRefused] != "kc-uid" {
		t.Errorf("the next pass: why %q, annotations %v", why, d.annotations())
	}
}
