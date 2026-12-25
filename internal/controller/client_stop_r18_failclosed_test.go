/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer B (RBAC and failure modes) on e7df48ba, adapted to this commit (lsn-main's addendum 1).

// Reviewer B (RBAC and failure modes) of the gate on e7df48ba: every answer of each Keycloak call of the move off the client of
// v0.5 (moveOperatorClient, legacyGone, legacyRefusedWhy), what the pass does, and IdentityReady; the claims of the stop paragraph.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r18bFind answers the clientId lookups of an admin: fail, when it gives an error for a clientId, is the answer.
type r18bFind struct {
	keycloak.Admin
	fail func(clientID string) error
}

func (a r18bFind) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if a.fail != nil {
		if err := a.fail(clientID); err != nil {
			return nil, err
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// r18bCase is one answer of Keycloak to the move of a platform still on v0.5, on an external Keycloak.
type r18bCase struct {
	loginErr   error                       // the answer to the login of lsn-operator; nil: as the fake says (keycloak26)
	newAdmin   error                       // newAdmin fails for the credentials of lsn-operator
	find       func(clientID string) error // the lookups of the admin
	adminErr   error                       // the login of the admin of adminSecretRef
	noAdmin    bool                        // no adminSecretRef Secret
	kubeErr    bool                        // the read of the adminSecretRef Secret fails (an error of the Kubernetes API)
	disableOld bool                        // lsn-operator is disabled in Keycloak
	deleteOld  bool                        // lsn-operator is deleted in Keycloak
}

type r18bOutcome struct {
	err          error
	cond         *metav1.Condition
	moved        bool
	ownMade      bool
	oldThere     bool
	rolesCopied  bool
	adminLogins  int
	adminTouched bool // the adminSecretRef Secret is gone
}

func r18bExternal(t *testing.T, c r18bCase) r18bOutcome {
	t.Helper()
	ctx := context.Background()
	scheme := stopScheme(t)
	sp := externalPlatform(lasuitev1alpha1.RealmManagementManaged)
	f := keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake-shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(f, identity.LegacyOperatorClientID, "acme-realm")
	if c.disableOld {
		old := *mustClient(t, f, identity.LegacyOperatorClientID)
		old.Enabled = false
		if err := f.UpdateClient(ctx, keycloak.MasterRealm, old); err != nil {
			t.Fatal(err)
		}
	}
	if c.deleteOld {
		f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("fake-shared")}}}
	if !c.noAdmin {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: "kc-admin"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}})
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...)
	if c.kubeErr {
		b = b.WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey,
			obj client.Object, opts ...client.GetOption) error {
			if key.Name == "kc-admin" {
				return errors.New("fake: the API server is not answering")
			}
			return cl.Get(ctx, key, obj, opts...)
		}})
	}
	cl := b.Build()
	out := r18bOutcome{}
	always := func() bool { return true }
	r := &SuitePlatformReconciler{Client: cl, Scheme: scheme,
		NewKeycloakAdmin: func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			switch cc := cr.(type) {
			case keycloak.AdminPassword:
				out.adminLogins++
				var a keycloak.Admin = r18bFind{Admin: f, fail: c.find}
				if c.adminErr != nil {
					a = refusing{Admin: a, refuse: always, err: c.adminErr}
				}
				return a, nil
			case keycloak.ClientCredentials:
				if cc.ClientID == identity.LegacyOperatorClientID {
					if c.newAdmin != nil {
						return nil, c.newAdmin
					}
					if c.loginErr != nil {
						return refusing{Admin: f, refuse: always, err: c.loginErr}, nil
					}
				}
				return keycloak26{Admin: f, f: f, creds: cc}, nil
			}
			return f, nil
		}}
	_, out.err = r.reconcileExternalKeycloak(ctx, sp)
	out.cond = meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	s := &corev1.Secret{}
	if err := cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev")}, s); err != nil {
		t.Fatal(err)
	}
	out.moved = string(s.Data[keyClientID]) == "lsn-operator-dev"
	own := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	out.ownMade = own != nil
	out.oldThere = f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
	if own != nil {
		user, err := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, own.ID)
		if err != nil {
			t.Fatal(err)
		}
		out.rolesCopied = slices.ContainsFunc(f.ClientRoles(keycloak.MasterRealm, user), func(r string) bool {
			return strings.HasPrefix(r, "acme-realm/")
		})
	}
	if !c.noAdmin && !c.kubeErr {
		out.adminTouched = cl.Get(ctx, client.ObjectKey{Namespace: "lasuite-dev", Name: "kc-admin"}, &corev1.Secret{}) != nil
	}
	return out
}

func r18bLogin(status int, code string) error {
	return &keycloak.Error{Op: "log in to the master realm", Status: status, Login: true, Message: code, LoginError: code}
}

// TestR18EveryAnswerOfTheMoveFailsClosed: each answer of the login of lsn-operator (the proof), of the admin and of the lookup of
// legacyGone, on an external Keycloak through reconcileExternalKeycloak: only a login that works, or invalid_client with a lookup that
// answers NotFound (with its master-realm control), moves; every other answer waits with IdentityReady False and nothing made, or ends
// the pass with an error and nothing made.
func TestR18EveryAnswerOfTheMoveFailsClosed(t *testing.T) {
	notFound := func(id string) error {
		return &keycloak.Error{Op: "find client " + id, Status: http.StatusNotFound, Message: "no such client"}
	}
	only := func(want string, err error) func(string) error {
		return func(id string) error {
			if id == want {
				return err
			}
			return nil
		}
	}
	for name, tc := range map[string]struct {
		c    r18bCase
		want string // "moves", "waits", "error"
	}{
		"login works":                           {r18bCase{}, "moves"},
		"unauthorized_client":                   {r18bCase{loginErr: unauthorizedClient()}, "waits"},
		"invalid_request":                       {r18bCase{loginErr: r18bLogin(401, "invalid_request")}, "waits"},
		"a 401 without a body":                  {r18bCase{loginErr: &keycloak.Error{Op: "log in", Status: 401, Login: true}}, "waits"},
		"400 invalid_client (bearer-only)":      {r18bCase{loginErr: r18bLogin(400, "invalid_client")}, "waits"},
		"403 of the token endpoint":             {r18bCase{loginErr: &keycloak.Error{Op: "log in", Status: 403, Login: true}}, "waits"},
		"404 of a proxy on the token endpoint":  {r18bCase{loginErr: &keycloak.Error{Op: "log in", Status: 404, Login: true}}, "waits"},
		"503 of the token endpoint":             {r18bCase{loginErr: &keycloak.Error{Op: "log in", Status: 503, Login: true}}, "waits"},
		"a timeout of the login":                {r18bCase{loginErr: keycloak.TransportError("log in", context.DeadlineExceeded)}, "waits"},
		"newAdmin fails for lsn-operator":       {r18bCase{newAdmin: errors.New("fake: bad configuration")}, "error"},
		"invalid_client, lsn-operator deleted":  {r18bCase{deleteOld: true}, "moves"},
		"invalid_client, lsn-operator disabled": {r18bCase{disableOld: true}, "waits"},
		"invalid_client, lookup 403":            {r18bCase{loginErr: invalidClient(), find: only(identity.LegacyOperatorClientID, &keycloak.Error{Op: "find", Status: 403})}, "waits"},
		"invalid_client, empty without control": {r18bCase{loginErr: invalidClient(), find: func(id string) error { return notFound(id) }}, "waits"},
		"invalid_client, lookup 404 of a proxy": {r18bCase{loginErr: invalidClient(), find: only(identity.LegacyOperatorClientID, &keycloak.Error{Op: "find", Status: 404, Unconfirmed: true, ProbeListed: true})}, "waits"},
		"invalid_client, lookup 503":            {r18bCase{loginErr: invalidClient(), find: only(identity.LegacyOperatorClientID, &keycloak.Error{Op: "find", Status: 503})}, "waits"},
		"invalid_client, lookup timeout":        {r18bCase{loginErr: invalidClient(), find: only(identity.LegacyOperatorClientID, keycloak.TransportError("find", context.DeadlineExceeded))}, "waits"},
		"invalid_client, lookup 401":            {r18bCase{loginErr: invalidClient(), find: only(identity.LegacyOperatorClientID, &keycloak.Error{Op: "find", Status: 401})}, "waits"},
		"invalid_client, control 503": {r18bCase{loginErr: invalidClient(), find: func(id string) error {
			if id == keycloak.MasterRealmClient {
				return &keycloak.Error{Op: "find", Status: 503}
			}
			return notFound(id)
		}}, "waits"},
		"invalid_client, admin refused":   {r18bCase{loginErr: invalidClient(), adminErr: wrongPassword()}, "waits"},
		"invalid_client, admin 503":       {r18bCase{loginErr: invalidClient(), adminErr: &keycloak.Error{Op: "log in", Status: 503, Login: true}}, "waits"},
		"invalid_client, no admin Secret": {r18bCase{loginErr: invalidClient(), noAdmin: true}, "waits"},
		"invalid_client, kube error":      {r18bCase{loginErr: invalidClient(), kubeErr: true}, "error"},
		"login works, kube error":         {r18bCase{kubeErr: true}, "error"},
	} {
		o := r18bExternal(t, tc.c)
		status, msg := "none", ""
		if o.cond != nil {
			status, msg = string(o.cond.Status), o.cond.Message
		}
		t.Logf("%-40s err=%v IdentityReady=%s moved=%v ownMade=%v lsn-operator=%v copied=%v adminLogins=%d: %.160s", name,
			o.err != nil, status, o.moved, o.ownMade, o.oldThere, o.rolesCopied, o.adminLogins, msg)
		switch tc.want {
		case "moves":
			if o.err != nil || !o.moved || status != "True" {
				t.Errorf("%s: should move: %+v %q", name, o.err, msg)
			}
		case "waits":
			if o.err != nil || o.moved || o.ownMade || status != "False" || o.cond.Reason != lasuitev1alpha1.ReasonComponentNotReady ||
				!o.oldThere && !tc.c.deleteOld || o.adminTouched {
				t.Errorf("%s: should wait with False and nothing made: err %v moved %v own %v status %s old %v: %q", name, o.err,
					o.moved, o.ownMade, status, o.oldThere, msg)
			}
		case "error":
			if o.err == nil || o.moved || o.ownMade || o.cond != nil {
				t.Errorf("%s: should end the pass with an error, nothing made, no condition written: err %v moved %v own %v cond %v",
					name, o.err, o.moved, o.ownMade, o.cond)
			}
		}
	}
}

// TestR18ADocumentedStopOfAV05PlatformTriesNoAdmin: a platform still on v0.5, stopped as identity.md says (the secret of
// lsn-operator regenerated, or its service-account user disabled), or whose login gets no verdict, never logs in with an admin, never
// tries the given Secret (a stale one would be locked out), and keeps it, over several passes. The proof comes before targetAdmin.
// Measured, for the record: a disabled lsn-operator (not the documented stop) tries the admins at every pass.
func TestR18ADocumentedStopOfAV05PlatformTriesNoAdmin(t *testing.T) {
	invalidRequest := r18bLogin(401, "invalid_request")
	for name, stop := range map[string]func(d *d3){
		"regenerated": func(d *d3) { regenerateClient(t, d, identity.LegacyOperatorClientID) },
		"service-account user disabled": func(d *d3) {
			inner := d.r.NewKeycloakAdmin
			d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
				if cc, ok := creds.(keycloak.ClientCredentials); ok && cc.ClientID == identity.LegacyOperatorClientID {
					return refusing{Admin: d.fake, refuse: func() bool { return true }, err: invalidRequest}, nil
				}
				return inner(cfg, creds)
			}
		},
		"a 401 page": func(d *d3) {
			inner := d.r.NewKeycloakAdmin
			d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
				if cc, ok := creds.(keycloak.ClientCredentials); ok && cc.ClientID == identity.LegacyOperatorClientID {
					return refusing{Admin: d.fake, refuse: func() bool { return true },
						err: &keycloak.Error{Op: "log in", Status: 401, Login: true}}, nil
				}
				return inner(cfg, creds)
			}
		},
	} {
		d := newD3(t)
		withKeycloak26(d)
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		v05Secret(t, d, "shared")
		d.give() // a given Secret, never used
		stop(d)
		for i := range 3 {
			if why, _ := d.pass(); why == "" {
				t.Errorf("%s pass %d: the platform runs", name, i)
			}
		}
		if len(d.logins) != 0 || !d.given() || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
			d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
			t.Errorf("%s: admins tried %v, given there %v, initial disabled %v", name, d.logins, d.given(),
				d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
		}
	}
	// The record: lsn-operator disabled (invalid_client, still there) waits too, and tries the admins at every pass (the given one first).
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	d.give()
	old := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
	old.Enabled = false
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, old); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if why, _ := d.pass(); !strings.Contains(why, "still there") {
			t.Errorf("disabled pass %d: %q", i, why)
		}
	}
	t.Logf("lsn-operator disabled: 3 passes, admin logins %v, given there %v", d.logins, d.given())
	if !d.given() || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Error("lsn-operator disabled: the given Secret went, or a client was made")
	}
}

// TestR18AClientIDOtherThanLsnOperatorNeverTouchesLsnOperator: the proof (and legacyGone) is about the client that the Secret
// names; the step of v0.5 that the move records (markBootstrapped with legacyPending) acts on lsn-operator. A Secret that names
// another client (absent: invalid_client and NotFound; or one whose secret works) moves, and the step then copies the roles of an
// lsn-operator that this platform cannot log in with into lsn-operator-<platform> and deletes it: what MUST 7 and its commit message
// ("invalid_client moves only when the admin's lookup on this target finds no lsn-operator either"; "a switch of Keycloak never
// copies nor deletes another Keycloak's lsn-operator") exclude, and what S-d (no copy from a client of another name) meant.
func TestR18AClientIDOtherThanLsnOperatorNeverTouchesLsnOperator(t *testing.T) {
	for _, works := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		ctx := context.Background()
		legacyClientOfV05(t, d) // its secret is "shared", which this platform does not hold
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		if works {
			if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-old",
				Enabled: true, Secret: "fake-old", ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: "old"}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
			Data: map[string][]byte{keyClientID: []byte("lsn-operator-old"), keyClientSecret: []byte("fake-old")}}); err != nil {
			t.Fatal(err)
		}
		// The proof of this platform on lsn-operator itself: refused (another secret).
		if proof, err := d.r.logsIn(ctx, keycloak.Config{URL: "https://kc.example.org"},
			keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "fake-old"}); err != nil || proof != errWrongSecret {
			t.Fatalf("setup: lsn-operator should refuse this platform: %q %v", proof, err)
		}
		tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		for range 2 {
			if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg); err != nil {
				t.Fatal(err)
			}
		}
		copied := false
		if own := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); own != nil {
			user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, own.ID)
			if err != nil {
				t.Fatal(err)
			}
			copied = slices.ContainsFunc(d.fake.ClientRoles(keycloak.MasterRealm, user), func(r string) bool {
				return strings.HasPrefix(r, "other-realm/")
			})
		}
		if gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil; gone || copied {
			t.Errorf("Secret naming lsn-operator-old (its login works: %v): lsn-operator deleted %v, its roles copied into "+
				"lsn-operator-dev %v, though this platform cannot log in with lsn-operator", works, gone, copied)
		}
	}
}

// TestR18TheV05StopSentenceHoldsForADeletedLsnOperator: identity.md says that "a platform still on `v0.5` waits for a person as
// long as Keycloak refuses `lsn-operator`". A stopped platform still on v0.5 (admins revoked, lsn-operator regenerated) whose
// lsn-operator is then deleted by a person (Keycloak still refuses it: invalid_client) moves as soon as an admin works again, and the
// operator runs: the sentence holds only while lsn-operator stays in place.
func TestR18TheV05StopSentenceHoldsForADeletedLsnOperator(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	d.initial = true // every admin revoked
	regenerateClient(t, d, identity.LegacyOperatorClientID)
	if why, _ := d.pass(); !strings.Contains(why, "a person decides") {
		t.Fatalf("setup: the stop does not hold: %q", why)
	}
	d.fake.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID) // deleted by a person
	if proof, err := d.r.logsIn(context.Background(), managedTarget(d.sp, d.kc).config,
		keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "shared"}); err != nil || proof != errRefused {
		t.Fatalf("setup: Keycloak should refuse lsn-operator: %q %v", proof, err)
	}
	if why, _ := d.pass(); why == "" {
		t.Fatalf("no admin: %q", why)
	}
	d.initial = false // an admin comes back
	why, _ := d.pass()
	moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"
	// SHOULD 2 of lsn-main's verdict on e7df48ba: identity.md now says what the code does.
	claim := strings.Contains(stopParagraph(t), "a platform still on `v0.5` waits for a person as long as `lsn-operator` stays in "+
		"place and refuses these credentials (its secret regenerated, its service-account user or the client disabled); a deleted "+
		"`lsn-operator`, or a new endpoint on another Keycloak, lets it move once an admin works.")
	if !claim || !moved || why != "" {
		t.Errorf("a deleted lsn-operator lets the stopped platform move once an admin works, as identity.md must say: said %v, moved "+
			"%v, why %q", claim, moved, why)
	}
}

// TestR18AV05SecretDeletedGivesTheAdminsRefused: the effect check says that once the Secret is deleted IdentityReady is False with
// the admins refused; on a stopped platform still on v0.5 the new Secret is the own client, and the admins are refused.
func TestR18AV05SecretDeletedGivesTheAdminsRefused(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	v05Secret(t, d, "shared")
	d.initial = true
	regenerateClient(t, d, identity.LegacyOperatorClientID)
	if err := d.c.Delete(context.Background(), mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	why, _ := d.pass()
	if !strings.Contains(why, "refused by Keycloak") || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Errorf("why %q", why)
	}
}

// TestR18AForeignMarkIsSaidInTheOtherRefusals: identity.md (The step of v0.5 on a former Keycloak) says that IdentityReady says
// that the step was recorded for another Keycloak "in the reason of a refused client", and the commit "a foreign mark is said in every
// refusal". A client whose service-account user is disabled (401 invalid_request, "it may be a stop") and a bearer-only client that
// kept its secret (400 invalid_client) are refused clients of "A refused client", whose way out is the delete of the Secret, which
// drops the mark: their reason says nothing of the mark.
func TestR18AForeignMarkIsSaidInTheOtherRefusals(t *testing.T) {
	for name, c := range map[string]passCase{
		"managed, invalid_request": {clientErr: r18bLogin(401, "invalid_request"), adminThere: true,
			legacy: "url:https://old.example.org"},
		"external, invalid_request": {external: "kc-admin", clientErr: r18bLogin(401, "invalid_request"), adminThere: true,
			legacy: "kc-uid"},
		"external, bearer-only 400 invalid_client": {external: "kc-admin", clientErr: r18bLogin(400, "invalid_client"),
			adminThere: true, legacy: "kc-uid"},
	} {
		if why := runPass(t, c); why == "" || !strings.Contains(why, "was recorded for another Keycloak") {
			t.Errorf("%s: a refused client with a foreign mark, and its reason does not say so: %q", name, why)
		}
	}
}
