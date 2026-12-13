/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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
}

func (r refusing) Login(ctx context.Context) error {
	if r.refuse() {
		return fmt.Errorf("log in: %w", keycloak.ErrUnauthorized)
	}
	return r.Admin.Login(ctx)
}

func (r refusing) FindClient(ctx context.Context, realm, id string) (*keycloak.OIDCClient, error) {
	if r.refuse() {
		return nil, fmt.Errorf("find client: %w", keycloak.ErrUnauthorized)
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
			return refusing{Admin: f, refuse: func() bool { return d.initial && cr.Username == "temp-admin" }}, nil
		default:
			// The client of the operator is refused until a bootstrap makes it again.
			return refusing{Admin: f, refuse: func() bool {
				return d.own && f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil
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
		// A refused initial admin is said once (it is marked retired at the same pass); a working one is disabled in silence.
		why, note := d.pass()
		if why != "" || (note != "") != refused || (refused && !strings.Contains(note, "refused")) {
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
// client of the operator (lsn-main): a token alone proves nothing.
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
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if _, own := creds.(keycloak.ClientCredentials); own {
			return adminAPIRefused{Admin: d.fake}, nil
		}
		return refusing{Admin: d.fake, refuse: func() bool { return false }}, nil
	}
	_, note := d.pass()
	if !strings.Contains(note, "not disabled yet") {
		t.Errorf("note %q", note)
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
