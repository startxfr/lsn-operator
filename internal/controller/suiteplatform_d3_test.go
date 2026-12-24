/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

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
	return &keycloak.Error{Op: "log in to the master realm", Status: 401, Message: "the account is disabled", Disabled: true}
}

func (r refusing) refusal(op string) error {
	if r.err != nil {
		return r.err
	}
	return fmt.Errorf("%s: %w", op, keycloak.ErrUnauthorized)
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
	// failPatches is the number of patches of Secrets that fail with an API error, before they work again.
	failPatches int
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
			if d.failPatches > 0 {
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
				why = nil
			}
			return refusing{Admin: f, refuse: func() bool { return d.initial && cr.Username == "temp-admin" }, err: why}, nil
		default:
			// The client of the operator is refused until a bootstrap makes it again.
			return refusing{Admin: f, refuse: func() bool {
				return d.blip || d.own && f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil
			}}, nil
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
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")},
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
		// An initial admin that Keycloak says is disabled is retired in silence, and so is one that this pass disables.
		why, note := d.pass()
		if why != "" || note != "" {
			t.Fatalf("refused %v: why %q, note %q", refused, why, note)
		}
		if got := d.annotations()[annotationAdminRetired]; got != "kc-uid" {
			t.Errorf("refused %v: annotation %q", refused, got)
		}
	}
}

// TestAGivenAdminBootstrapsAgainAndIsDeleted checks the way back: the client of the operator is gone, the initial admin is
// disabled, a person gives an admin in the Secret of the platform, the operator bootstraps with it, deletes the Secret and
// does not touch the initial admin again.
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
		if _, note := d.pass(); !strings.Contains(note, "cannot check that the initial admin is disabled") {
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
func TestACrashBetweenTheStepsLeavesAWorkingClient(t *testing.T) {
	for _, failures := range []int{1, 2} {
		d := newD3(t)
		d.failPatches = failures
		// The first patch records the client; the second records the retirement.
		_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, managedTarget(d.sp, d.kc))
		if err == nil {
			t.Fatalf("%d: the failing patch was not reported", failures)
		}
		d.failPatches = 0
		if failures == 1 && d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Error("the initial admin was disabled before the client was recorded")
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
// one: it is bootstrapped again, and the initial admin stays enabled while it does not work.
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
	if !strings.Contains(why, "Admin API refuses it") {
		t.Errorf("why %q", why)
	}
	if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationAdminRetired] != "" {
		t.Error("the initial admin was disabled while the Admin API refuses the client")
	}
	if d.annotations()[annotationBootstrapped] != "" {
		t.Error("a client that the Admin API refuses is still recorded as bootstrapped")
	}
	// The same guard where the pass finishes a client that it has just made: nothing is disabled either.
	creds := &corev1.Secret{}
	if err := d.c.Get(context.Background(), key, creds); err != nil {
		t.Fatal(err)
	}
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: string(creds.Data[keyClientSecret])}
	note, err := d.r.retireInitialAdmin(context.Background(), d.sp, managedTarget(d.sp, d.kc), creds, own)
	if err != nil || !strings.Contains(note, "not disabled yet") || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Errorf("retire with a client that the Admin API refuses: note %q err %v", note, err)
	}
}

// adminAPIRefused is an Admin whose token works and whose API calls answer 401, as a client without its scopes.
type adminAPIRefused struct{ keycloak.Admin }

func (adminAPIRefused) GetRealm(context.Context, string) (*keycloak.Realm, error) {
	return nil, fmt.Errorf("get realm: %w", keycloak.ErrUnauthorized)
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
	if !strings.Contains(why, "admin") {
		t.Errorf("during the refusal: why %q, want the request for an admin", why)
	}
	if d.annotations()[annotationBootstrapped] != "kc-uid" {
		t.Errorf("the record of the bootstrap was forgotten with no admin to make it again: %v", d.annotations())
	}
	d.blip = false
	if why, note := d.pass(); why != "" || note != "" {
		t.Errorf("after the refusal: why %q note %q, want the client to work again", why, note)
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
		d.pass()
		if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
			t.Errorf("%s: the initial admin was disabled behind a closed gate", name)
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
		// The copy of the move fails on the first two: the platform stays on the client of v0.5; the others fail its delete.
		moved := how == "roles not taken" || how == "lookup after the delete"
		want := "still on the client lsn-operator of the operator v0.5"
		if moved {
			want = "is not deleted yet, so the initial admin stays enabled"
		}
		if !strings.Contains(note, want) || len(note) > maxConditionMessage {
			t.Errorf("%s: note %q", how, note)
		}
		if how == "too many roles" && (!strings.Contains(note, "more than 10000") || strings.Contains(note, "manage-realm") ||
			!strings.Contains(note, "an admin of Keycloak gives its roles to lsn-operator-dev, then deletes it")) {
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
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) { return d.fake, nil }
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
			_, _ = (&SuiteReconciler{}).realmProblem(s, "cannot read realm acme", err)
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
