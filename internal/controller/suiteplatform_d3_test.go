/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.InitialAdminSecretName("dev")},
		Data:       map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")}}).Build()
	d := &d3{t: t, sp: sp, kc: kc, c: c, fake: f}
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
		if why, note := d.pass(); why != "" || note != "" {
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

// TestAMissingInitialAdminSecretIsSaidNotRecordedInSilence checks that a Keycloak bootstrapped before, whose initial admin Secret
// is gone, gets a Warning event instead of a silent record: the admin may still be enabled (lsn-security).
func TestAMissingInitialAdminSecretIsSaidNotRecordedInSilence(t *testing.T) {
	d := newD3(t)
	d.pass()
	recorder := events.NewFakeRecorder(10)
	d.r.Recorder = recorder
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
	d.pass()
	if len(recorder.Events) != 1 || !strings.Contains(<-recorder.Events, "InitialAdminNotVerified") {
		t.Error("no event said that the initial admin could not be verified")
	}
	d.pass()
	if len(recorder.Events) != 0 {
		t.Error("the event was sent again at the next pass")
	}
}
