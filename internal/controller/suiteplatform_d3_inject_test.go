// The injection harness of the targeted review of the D3 branch (lsn-main): every call of the pass to Kubernetes or to Keycloak is
// numbered and made to fail in turn, alone or with all that follows (a crash), and the pass is then run again: at no point may
// the operator be left with only a disabled admin and no client that works.

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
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

// rv is a review harness: a Keycloak model where a password login is refused when the user is disabled or the password is
// wrong, and a client login is refused unless the client exists with that secret. Every call made with a refused identity
// fails with 401 (stricter than a real token cache). Every operation (k8s or Keycloak) gets a sequence number; the op at
// index failAt fails, and in crash mode every later op of the pass fails too.
type rv struct {
	t         *testing.T
	f         *keycloak.Fake
	c         client.Client
	r         *SuitePlatformReconciler
	sp        *lasuitev1alpha1.SuitePlatform
	kc        *unstructured.Unstructured
	passwords map[string]string
	seq       int
	failAt    int
	crash     bool
	ops       []string
	// target is the target of the passes: a managed Keycloak unless a scenario says otherwise.
	target func() bootstrapTarget
}

var errInjected = errors.New("injected")

func (h *rv) step(name string) bool {
	h.seq++
	h.ops = append(h.ops, name)
	if h.failAt > 0 && (h.seq == h.failAt || (h.crash && h.seq > h.failAt)) {
		return true
	}
	return false
}

func (h *rv) kcErr(name string) error {
	if h.step("kc:" + name) {
		return &keycloak.Error{Op: name, Status: http.StatusInternalServerError, Message: "injected"}
	}
	return nil
}

type rvAdmin struct {
	keycloak.Admin
	h     *rv
	creds keycloak.Credentials
}

func (a rvAdmin) valid() error {
	switch c := a.creds.(type) {
	case keycloak.AdminPassword:
		if a.h.f.UserDisabled(keycloak.MasterRealm, c.Username) {
			return disabledAccount()
		}
		if a.h.passwords[c.Username] == "" || a.h.passwords[c.Username] != c.Password {
			return fmt.Errorf("log in: %w", keycloak.ErrUnauthorized)
		}
	case keycloak.ClientCredentials:
		// As Keycloak 26 answers: invalid_client for a client that is gone, unauthorized_client for a wrong secret.
		switch cl := a.h.f.ClientByClientID(keycloak.MasterRealm, c.ClientID); {
		case cl == nil:
			return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
				LoginError: "invalid_client"}
		case cl.Secret != c.Secret:
			return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client",
				LoginError: "unauthorized_client"}
		}
	}
	return nil
}

func (a rvAdmin) pre(name string) error {
	if err := a.h.kcErr(name); err != nil {
		return err
	}
	return a.valid()
}

func (a rvAdmin) Login(ctx context.Context) error { return a.pre("Login") }
func (a rvAdmin) FindClient(ctx context.Context, realm, id string) (*keycloak.OIDCClient, error) {
	if err := a.pre("FindClient " + id); err != nil {
		return nil, err
	}
	return a.Admin.FindClient(ctx, realm, id)
}
func (a rvAdmin) CreateClient(ctx context.Context, realm string, c keycloak.OIDCClient) (string, error) {
	if err := a.pre("CreateClient"); err != nil {
		return "", err
	}
	return a.Admin.CreateClient(ctx, realm, c)
}
func (a rvAdmin) UpdateClient(ctx context.Context, realm string, c keycloak.OIDCClient) error {
	if err := a.pre("UpdateClient"); err != nil {
		return err
	}
	return a.Admin.UpdateClient(ctx, realm, c)
}
func (a rvAdmin) DeleteClient(ctx context.Context, realm, id string) error {
	if err := a.pre("DeleteClient"); err != nil {
		return err
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}
func (a rvAdmin) ServiceAccountUserID(ctx context.Context, realm, id string) (string, error) {
	if err := a.pre("ServiceAccountUserID"); err != nil {
		return "", err
	}
	return a.Admin.ServiceAccountUserID(ctx, realm, id)
}
func (a rvAdmin) AddRealmRoles(ctx context.Context, realm, u string, roles ...string) error {
	if err := a.pre("AddRealmRoles"); err != nil {
		return err
	}
	return a.Admin.AddRealmRoles(ctx, realm, u, roles...)
}
func (a rvAdmin) AddDefaultClientScope(ctx context.Context, realm, id, s string) error {
	if err := a.pre("AddDefaultClientScope"); err != nil {
		return err
	}
	return a.Admin.AddDefaultClientScope(ctx, realm, id, s)
}
func (a rvAdmin) GetRealm(ctx context.Context, realm string) (*keycloak.Realm, error) {
	if err := a.pre("GetRealm"); err != nil {
		return nil, err
	}
	return a.Admin.GetRealm(ctx, realm)
}
func (a rvAdmin) DisableUser(ctx context.Context, realm, u string) error {
	if err := a.pre("DisableUser " + u); err != nil {
		return err
	}
	return a.Admin.DisableUser(ctx, realm, u)
}
func (a rvAdmin) RoleMappings(ctx context.Context, realm, u string) (keycloak.RoleMapping, error) {
	if err := a.pre("RoleMappings"); err != nil {
		return keycloak.RoleMapping{}, err
	}
	return a.Admin.RoleMappings(ctx, realm, u)
}
func (a rvAdmin) RealmRoleMappings(ctx context.Context, realm, u string) ([]string, error) {
	if err := a.pre("RealmRoleMappings"); err != nil {
		return nil, err
	}
	return a.Admin.RealmRoleMappings(ctx, realm, u)
}
func (a rvAdmin) GrantClientRoles(ctx context.Context, realm, u string, roles keycloak.ClientRoles) error {
	if err := a.pre("GrantClientRoles"); err != nil {
		return err
	}
	return a.Admin.GrantClientRoles(ctx, realm, u, roles)
}
func (a rvAdmin) AddClientRoles(ctx context.Context, realm, u, c string, roles ...string) error {
	if err := a.pre("AddClientRoles"); err != nil {
		return err
	}
	return a.Admin.AddClientRoles(ctx, realm, u, c, roles...)
}

func newRV(t *testing.T, setup func(h *rv)) *rv {
	scheme := runtime.NewScheme()
	_ = lasuitev1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	h := &rv{t: t, f: keycloak.NewFake(), sp: sp, kc: kc,
		passwords: map[string]string{"temp-admin": "initial", "boot-admin": "given"}}
	h.f.AddUser(keycloak.MasterRealm, "temp-admin")
	h.f.AddUser(keycloak.MasterRealm, "boot-admin")
	h.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.InitialAdminSecretName("dev")},
		Data:       map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")}}).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if h.step("k8s:Get " + key.Name) {
					return errInjected
				}
				return cl.Get(ctx, key, obj, opts...)
			},
			Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
				if h.step("k8s:Patch " + obj.GetName()) {
					return errInjected
				}
				return cl.Patch(ctx, obj, p, opts...)
			},
			Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if h.step("k8s:Delete " + obj.GetName()) {
					return errInjected
				}
				return cl.Delete(ctx, obj, opts...)
			},
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if h.step("k8s:Create " + obj.GetName()) {
					return errInjected
				}
				return cl.Create(ctx, obj, opts...)
			},
		}).Build()
	h.r = &SuitePlatformReconciler{Client: h.c, Scheme: scheme}
	h.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return rvAdmin{Admin: h.f, h: h, creds: creds}, nil
	}
	if setup != nil {
		saved := h.failAt
		h.failAt = 0
		setup(h)
		h.failAt = saved
	}
	h.seq, h.ops = 0, nil
	return h
}

func (h *rv) pass() (string, string, error) {
	t := managedTarget(h.sp, h.kc)
	if h.target != nil {
		t = h.target()
	}
	return h.r.bootstrapOperatorClient(context.Background(), h.sp, t)
}

func (h *rv) creds() *corev1.Secret {
	s := &corev1.Secret{}
	_ = h.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}, s)
	return s
}

// storedWorks: the Secret of the operator holds a client that logs in and can call the Admin API.
func (h *rv) storedWorks() bool {
	s := h.creds()
	if s.Data == nil {
		return false
	}
	cl := h.f.ClientByClientID(keycloak.MasterRealm, string(s.Data[keyClientID]))
	return cl != nil && cl.Secret == string(s.Data[keyClientSecret])
}

func (h *rv) givenWorks() bool {
	s := &corev1.Secret{}
	err := h.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")}, s)
	return err == nil && !h.f.UserDisabled(keycloak.MasterRealm, "boot-admin")
}

// lockedOut: no working way in for the operator (initial disabled, stored client does not work, no usable given admin).
func (h *rv) lockedOut() bool {
	return h.f.UserDisabled(keycloak.MasterRealm, "temp-admin") && !h.storedWorks() && !h.givenWorks()
}

func runInjection(t *testing.T, name string, setup func(h *rv), wantRetired bool) {
	clean := newRV(t, setup)
	if why, _, err := clean.pass(); why != "" || err != nil {
		t.Fatalf("%s clean pass: %q %v", name, why, err)
	}
	n := len(clean.ops)
	t.Logf("%s: %d ops: %s", name, n, strings.Join(clean.ops, " | "))
	for _, crash := range []bool{false, true} {
		for i := 1; i <= n; i++ {
			h := newRV(t, setup)
			h.failAt, h.crash = i, crash
			why, note, err := h.pass()
			h.failAt = 0
			if h.lockedOut() {
				t.Errorf("%s crash=%v fail@%d (%s): LOCKED OUT after failing pass (why %q note %q err %v)",
					name, crash, i, clean.ops[i-1], why, note, err)
			}
			h.failAt = 0
			var lastWhy, lastNote string
			for range 3 {
				lastWhy, lastNote, err = h.pass()
				if err != nil {
					continue
				}
			}
			ann := h.creds().Annotations
			switch {
			case h.lockedOut():
				t.Errorf("%s crash=%v fail@%d (%s): LOCKED OUT after recovery", name, crash, i, clean.ops[i-1])
			case lastWhy != "" || err != nil || !h.storedWorks():
				t.Errorf("%s crash=%v fail@%d (%s): not working: why %q err %v", name, crash, i, clean.ops[i-1], lastWhy, err)
			case wantRetired && (!h.f.UserDisabled(keycloak.MasterRealm, "temp-admin") || ann[annotationAdminRetired] != "kc-uid"):
				t.Errorf("%s crash=%v fail@%d (%s): not retired: disabled %v ann %v note %q", name, crash, i,
					clean.ops[i-1], h.f.UserDisabled(keycloak.MasterRealm, "temp-admin"), ann, lastNote)
			case h.f.UserDisabled(keycloak.MasterRealm, "boot-admin"):
				t.Errorf("%s fail@%d: given admin disabled", name, i)
			case h.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil:
				t.Errorf("%s crash=%v fail@%d (%s): legacy client left (note %q)", name, crash, i, clean.ops[i-1], lastNote)
			case h.givenWorks():
				t.Errorf("%s crash=%v fail@%d (%s): given Secret left", name, crash, i, clean.ops[i-1])
			}
		}
	}
}

func legacySetup(h *rv) {
	ctx := context.Background()
	_, _ = h.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
	grantRoles(h.f, identity.LegacyOperatorClientID, "acme-realm")
	_ = h.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}})
}

func giveSetup(h *rv) {
	_ = h.c.Create(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")},
		Data:       map[string][]byte{"username": []byte("boot-admin"), "password": []byte("given")}})
}

// TestNoFailureLocksTheOperatorOut runs the injection on six situations of the bootstrap, and on a Keycloak of the customer and a
// managed one whose initial admin Secret is gone, where nothing is retired.
func TestNoFailureLocksTheOperatorOut(t *testing.T) {
	runInjection(t, "fresh", nil, true)
	runInjection(t, "upgrade", func(h *rv) {
		_, _, _ = h.pass()
		// Undo the retirement: a fresh fake with the client, initial admin enabled.
		s := h.creds()
		delete(s.Annotations, annotationAdminRetired)
		_ = h.c.Update(context.Background(), s)
		cl := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		f := keycloak.NewFake()
		f.AddUser(keycloak.MasterRealm, "temp-admin")
		f.AddUser(keycloak.MasterRealm, "boot-admin")
		_, _ = f.CreateClient(context.Background(), keycloak.MasterRealm, *cl)
		grantRoles(f, "lsn-operator-dev") // a client bootstrapped earlier holds create-realm
		h.f = f
	}, true)
	runInjection(t, "move", legacySetup, true)
	// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the re-bootstrap comes after the refused pass and the way out.
	runInjection(t, "rebootstrap-given", func(h *rv) {
		_, _, _ = h.pass()
		h.f.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
		_, _, _ = h.pass()
		wayOutSetup(h)
		giveSetup(h)
	}, true)
	runInjection(t, "move-given-initial-enabled", func(h *rv) { legacySetup(h); giveSetup(h) }, true)
	runInjection(t, "move-given-initial-disabled", func(h *rv) {
		legacySetup(h)
		giveSetup(h)
		_ = h.f.DisableUser(context.Background(), keycloak.MasterRealm, "temp-admin")
	}, true)
	// A Keycloak of the customer: its admin is never disabled, and the legacy client goes with it all the same.
	external := func(h *rv) {
		h.target = func() bootstrapTarget {
			return externalTarget(keycloak.Config{URL: "https://auth.example.com"}, identity.InitialAdminSecretName("dev"))
		}
	}
	runInjection(t, "external-move", func(h *rv) { external(h); legacySetup(h) }, false)
	// A managed Keycloak whose initial admin Secret is gone: the given admin does it all, the legacy client goes, nothing is retired.
	runInjection(t, "move-given-no-initial-secret", func(h *rv) {
		legacySetup(h)
		giveSetup(h)
		_ = h.c.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.InitialAdminSecretName("dev")}})
	}, false)
}

// TestANewDatabaseGetsItsInitialAdminDisabled checks that a new database under the same Keycloak resource, with a fresh and
// enabled initial admin, has it disabled again after the re-bootstrap: the retirement that was recorded is not its own. Adapted (the
// record gate, M3 of lsn-main's verdict on 6270e979): the client of the new database is gone, so it is recorded as refused and the
// re-bootstrap comes after the way out (the delete of the Secret); the fresh initial admin stays enabled until then.
func TestANewDatabaseGetsItsInitialAdminDisabled(t *testing.T) {
	h := newRV(t, nil)
	if why, _, err := h.pass(); why != "" || err != nil {
		t.Fatal(why, err)
	}
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "temp-admin")
	h.f = f
	if why, _, _ := h.pass(); !strings.Contains(why, refusedGateWhy) || h.f.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Errorf("under the record: why %q", why)
	}
	wayOutSetup(h)
	for range 2 {
		why, note, err := h.pass()
		t.Logf("why %q note %q err %v", why, note, err)
	}
	t.Logf("storedWorks %v initialDisabled %v ann %v", h.storedWorks(), h.f.UserDisabled(keycloak.MasterRealm, "temp-admin"),
		h.creds().Annotations)
	if !h.f.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("NEW DATABASE: the fresh initial admin stays enabled after the re-bootstrap")
	}
}

// TestATypoAndNoInitialSecretSaysWhichSecretIsMissing checks that a given admin that Keycloak refuses and an initial admin
// Secret that is gone are both named, and that the operator does not log in with the empty Data of a Secret that does not exist.
func TestATypoAndNoInitialSecretSaysWhichSecretIsMissing(t *testing.T) {
	h := newRV(t, func(h *rv) {
		_ = h.c.Create(context.Background(), &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.BootstrapAdminSecretName("dev")},
			Data:       map[string][]byte{"username": []byte("boot-admin"), "password": []byte("typo")}})
		_ = h.c.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.InitialAdminSecretName("dev")}})
	})
	why, _, err := h.pass()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{identity.BootstrapAdminSecretName("dev") + " is refused", identity.InitialAdminSecretName("dev") +
		" was not found"} {
		if !strings.Contains(why, want) {
			t.Errorf("why %q does not say %q", why, want)
		}
	}
	logins := 0
	for _, op := range h.ops {
		if op == "kc:Login" {
			logins++
		}
	}
	if logins != 1 {
		t.Errorf("%d logins, want one (the given admin): the operator logged in with a Secret that does not exist", logins)
	}
}

// TestAHalfMadeClientIsNotTakenForAGoodOne checks that a client that was made half way (no role, no scope) by a pass that
// stopped, in a platform that was bootstrapped before, is bootstrapped again with the admin that was given, and not taken for a
// good client because its token works (lsn-main F1). Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the bootstrap
// with the given admin comes after the refused pass and the way out (the delete of the Secret).
func TestAHalfMadeClientIsNotTakenForAGoodOne(t *testing.T) {
	setup := func(h *rv) {
		_, _, _ = h.pass()
		h.f.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
		_, _, _ = h.pass()
		wayOutSetup(h)
		giveSetup(h)
	}
	clean := newRV(t, setup)
	if why, _, err := clean.pass(); why != "" || err != nil {
		t.Fatal(why, err)
	}
	for at := 1; at <= len(clean.ops); at++ {
		h := newRV(t, setup)
		h.failAt = at
		_, _, _ = h.pass()
		h.failAt = 0
		var why, note string
		var err error
		for range 3 {
			why, note, err = h.pass()
		}
		cl := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		if cl == nil || why != "" || err != nil {
			t.Fatalf("fail@%d (%s): why %q note %q err %v", at, clean.ops[at-1], why, note, err)
		}
		user, _ := h.f.ServiceAccountUserID(context.Background(), keycloak.MasterRealm, cl.ID)
		if !slices.Contains(h.f.RealmRoles(keycloak.MasterRealm, user), "create-realm") {
			t.Errorf("fail@%d (%s): the client has no create-realm role: %v", at, clean.ops[at-1],
				h.f.RealmRoles(keycloak.MasterRealm, user))
		}
		if h.givenWorks() {
			t.Errorf("fail@%d (%s): the given Secret is still there", at, clean.ops[at-1])
		}
	}
}
