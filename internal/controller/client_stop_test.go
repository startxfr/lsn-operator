package controller

// The stop of the operator as identity.md writes it, and a step of the client of v0.5 recorded for another Keycloak: specs adapted
// from lsn-security's reviewer A on ff94f655 (lsn-main's verdict on ff94f655, MUST 3, 4 and 6, SHOULD 1).

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// stopParagraph is the paragraph "To stop the operator" of identity.md, whitespace folded.
func stopParagraph(t *testing.T) string {
	t.Helper()
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	start := strings.Index(text, "To stop the operator, in this order:")
	if start < 0 {
		t.Fatal("no stop paragraph")
	}
	end := strings.Index(text[start:], "on the former Keycloak.")
	if end < 0 {
		t.Fatal("no end of the stop paragraph")
	}
	return text[start : start+end]
}

// rotatingKC answers the login of a client of the operator as Keycloak does under a client secret rotation policy: the current
// secret, or the rotated one until it is invalidated.
type rotatingKC struct {
	keycloak.Admin
	f       *keycloak.Fake
	creds   keycloak.ClientCredentials
	rotated map[string]string
}

func (a rotatingKC) verdict(op string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, a.creds.ClientID)
	switch {
	case c == nil || !c.Enabled:
		return &keycloak.Error{Op: op, Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}
	case c.Secret != a.creds.Secret && (a.rotated[a.creds.ClientID] == "" || a.rotated[a.creds.ClientID] != a.creds.Secret):
		return &keycloak.Error{Op: op, Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client",
			LoginError: "unauthorized_client"}
	}
	return nil
}

func (a rotatingKC) Login(ctx context.Context) error {
	if err := a.verdict("log in"); err != nil {
		return err
	}
	return a.Admin.Login(ctx)
}

func (a rotatingKC) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if err := a.verdict("log in"); err != nil {
		return nil, err
	}
	return a.Admin.GetRealm(ctx, name)
}

// TestAStopUnderARotationPolicyInvalidatesTheRotatedSecret (MUST 3, after reviewer A's RA1): under a client secret rotation policy
// the regenerate keeps the old secret valid as the rotated one, so the operator keeps working until the rotated secret is
// invalidated too; the stop of identity.md says so, and with that step the stop holds.
func TestAStopUnderARotationPolicyInvalidatesTheRotatedSecret(t *testing.T) {
	if !strings.Contains(stopParagraph(t), "(under a secret rotation policy, also invalidate the rotated secret: Console, "+
		"Credentials, Invalidate, or `kcadm.sh delete clients/<id>/client-secret/rotated -r master --config <path>`)") {
		t.Errorf("the stop says nothing of the rotated secret: %q", stopParagraph(t))
	}
	for _, invalidate := range []bool{false, true} {
		d := newD3(t)
		rotated := map[string]string{}
		inner := d.r.NewKeycloakAdmin
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return rotatingKC{Admin: d.fake, f: d.fake, creds: cc, rotated: rotated}, nil
			}
			return inner(cfg, creds)
		}
		tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		pass := func() string {
			t.Helper()
			why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			if err != nil {
				t.Fatal(err)
			}
			return why
		}
		if why := pass(); why != "" {
			t.Fatalf("setup: %q", why)
		}
		d.initial = true // first revoke the admin of adminSecretRef
		pass()
		rotated["lsn-operator-dev"] = d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret
		changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" }) // then regenerate
		if invalidate {
			delete(rotated, "lsn-operator-dev") // Console, Credentials, Invalidate
		}
		var why string
		for range 3 {
			why = pass()
		}
		switch {
		case invalidate && !strings.Contains(why, "unauthorized_client"):
			t.Errorf("the documented stop, rotated secret invalidated, does not hold: %q", why)
		case !invalidate && why != "":
			t.Errorf("without the invalidate the rotated secret should still log in (the reason of the clause): %q", why)
		}
	}
}

// TestAStopRevokesAnInitialAdminThatWasNeverDisabled (MUST 4, after reviewer A's RA2): an initial admin that the retire never
// disabled (it logs in by e-mail, so the retire cannot find it by that name) makes the client again once the Secret is deleted;
// the stop names every initial admin that IdentityReady does not say is disabled, and with it revoked the stop holds.
func TestAStopRevokesAnInitialAdminThatWasNeverDisabled(t *testing.T) {
	if !strings.Contains(stopParagraph(t), "and the initial admin unless `IdentityReady` says that it is disabled (disable it)") ||
		!strings.Contains(stopParagraph(t), "any bootstrap-admin Secret (delete it, and disable or delete that admin in Keycloak)") {
		t.Errorf("the stop names only some of the admins of a managed Keycloak: %q", stopParagraph(t))
	}
	for _, revoke := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		ctx := context.Background()
		initial := &corev1.Secret{}
		key := client.ObjectKey{Namespace: "lasuite-dev", Name: identity.InitialAdminSecretName("dev")}
		if err := d.c.Get(ctx, key, initial); err != nil {
			t.Fatal(err)
		}
		initial.Data["username"] = []byte("temp-admin@example.org") // it logs in by e-mail: the retire cannot find it by that name
		if err := d.c.Update(ctx, initial); err != nil {
			t.Fatal(err)
		}
		if why, note := d.pass(); why != "" || !strings.Contains(note, "is not found by that user name") {
			t.Fatalf("setup: why %q note %q", why, note)
		}
		if revoke { // disable it: the harness refuses temp-admin once d.initial is set
			if err := d.c.Get(ctx, key, initial); err != nil {
				t.Fatal(err)
			}
			initial.Data["username"] = []byte("temp-admin")
			if err := d.c.Update(ctx, initial); err != nil {
				t.Fatal(err)
			}
			d.initial = true
		}
		changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" }) // then regenerate
		if why, _ := d.pass(); !strings.Contains(why, "unauthorized_client") {
			t.Fatalf("revoke %v, after the regenerate: %q", revoke, why)
		}
		if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil { // delete the Secret only after that
			t.Fatal(err)
		}
		why, _ := d.pass()
		switch {
		case revoke && why == "":
			t.Error("every admin revoked, the operator runs again after the delete")
		case !revoke && why != "":
			t.Errorf("an initial admin left enabled should make the client again (the reason of the clause): %q", why)
		}
	}
}

// v05Platform is a platform whose Secret still holds the client lsn-operator of v0.5, whose move fails on the roles (more than the
// operator copies): it stays on that client, which works. revoked makes the admin refused.
func v05Platform(t *testing.T, d *d3, revoked *bool) {
	t.Helper()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	if err := d.c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte("shared")}}); err != nil {
		t.Fatal(err)
	}
	deleted := false
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		if *revoked {
			return refusing{Admin: d.fake, refuse: func() bool { return true }, err: disabledAccount()}, nil
		}
		return legacyStep{Admin: d.fake, how: "too many roles", deleted: &deleted}, nil
	}
}

// TestAStopOfAPlatformStillOnV05CoversTheClientOfV05 (SHOULD 1, after reviewer A's RA3): a platform still on the client lsn-operator
// of v0.5 keeps running on it when only lsn-operator-<platform> is regenerated; the stop says which client the Secret names and
// covers lsn-operator too, and with it the platform stops.
func TestAStopOfAPlatformStillOnV05CoversTheClientOfV05(t *testing.T) {
	p := stopParagraph(t)
	for _, want := range []string{
		"`kubectl -n <namespace> get secret <name>-keycloak-operator-client -o jsonpath='{.data.clientId}' | base64 -d; echo`",
		"While `lsn-operator` exists, the stop covers it too",
		"stopping it stops every platform still on `v0.5` on that Keycloak: tell their owners first",
		"Never restore a Secret from before the move",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in the stop", want)
		}
	}
	for _, also := range []bool{false, true} {
		d := newD3(t)
		revoked := false
		v05Platform(t, d, &revoked)
		tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		pass := func() string {
			t.Helper()
			why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			if err != nil {
				t.Fatal(err)
			}
			return why
		}
		if why := pass(); why != "" {
			t.Fatalf("setup: %q", why)
		}
		revoked = true                                                                             // first revoke the admin
		changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" }) // lsn-operator-dev
		if also {
			c := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
			c.Secret = "fake-regenerated"
			if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
				t.Fatal(err)
			}
		}
		why := pass()
		switch {
		case also && why == "":
			t.Error("lsn-operator regenerated too, the platform still on v0.5 still runs")
		case !also && why != "":
			t.Errorf("only lsn-operator-dev regenerated, the platform should still run on lsn-operator (the reason of the "+
				"clause): %q", why)
		}
	}
}

// TestAV05MarkOfAnotherKeycloakIsNeverActedOn (MUST 6 of lsn-main's verdict on ff94f655): after a switch from a managed Keycloak to
// an external one with the step of the client of v0.5 still to do, the mark holds the marker of the former Keycloak. On the new
// one, an lsn-operator tagged by v0.5 (another cluster's, maybe) gets no copy of its roles, no delete and no grant; the mark stays,
// and IdentityReady says at every pass that the step was recorded for another Keycloak, naming its kind only.
func TestAV05MarkOfAnotherKeycloakIsNeverActedOn(t *testing.T) {
	for _, c := range []struct {
		old, kind string
		target    func(d *d3) bootstrapTarget
	}{
		{"kc-uid", "(a managed one)", func(*d3) bootstrapTarget {
			return externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		}},
		{"url:https://user:fake@old.example.org", "(an external one)", func(d *d3) bootstrapTarget { return managedTarget(d.sp, d.kc) }},
	} {
		d := newD3(t)
		if why, _ := d.pass(); why != "" {
			t.Fatalf("setup: %q", why)
		}
		s := mustCreds(t, d)
		s.Annotations[annotationLegacyPending] = c.old
		if c.old != "kc-uid" {
			s.Annotations[annotationBootstrapped] = c.old // the platform ran on that external Keycloak before
		}
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		tg := c.target(d)
		for i := range 2 {
			why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
			if err != nil || why != "" {
				t.Fatalf("%s pass %d: %q %v", c.kind, i, why, err)
			}
			if !strings.Contains(note, "the step of the client lsn-operator of the operator v0.5 was recorded for another Keycloak "+
				c.kind+"; the operator does not act on it here: check that Keycloak by hand (identity.md, The client of v0.5 by hand)") {
				t.Errorf("%s pass %d: no note: %q", c.kind, i, note)
			}
			if strings.Contains(note, "old.example.org") || strings.Contains(note, "fake@") {
				t.Errorf("the note prints the former marker: %q", note)
			}
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: the client lsn-operator of the new Keycloak was deleted on a mark of another Keycloak", c.kind)
		}
		own := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		user, err := d.fake.ServiceAccountUserID(context.Background(), keycloak.MasterRealm, own.ID)
		if err != nil {
			t.Fatal(err)
		}
		if roles := d.fake.ClientRoles(keycloak.MasterRealm, user); slices.ContainsFunc(roles, func(r string) bool {
			return strings.Contains(r, "other-realm")
		}) {
			t.Errorf("%s: the roles of lsn-operator were copied on a mark of another Keycloak: %v", c.kind, roles)
		}
		if got := d.annotations()[annotationLegacyPending]; got != c.old {
			t.Errorf("%s: the mark changed to %q", c.kind, got)
		}
		// Nothing said that the client of v0.5 is gone: no admin goes (fail closed), so the initial admin of the managed Keycloak is
		// not retired on the new bootstrap.
		if tg.retireAdmin && d.annotations()[annotationAdminRetired] != "" {
			t.Errorf("%s: the initial admin was retired while the step of the client of v0.5 waits on another Keycloak", c.kind)
		}
	}
}

// TestTheSharedLegacyNoteKeepsItsGuard (lsn-main's verdict on ff94f655, mutant MU1): the note of a shared Keycloak points to the
// canonical hand step and keeps the client of v0.5 until no other platform of this Keycloak uses it.
func TestTheSharedLegacyNoteKeepsItsGuard(t *testing.T) {
	for _, want := range []string{"check by hand that it is gone once no other platform of this Keycloak still uses it",
		"(identity.md, The client of v0.5 by hand)"} {
		if !strings.Contains(sharedLegacyNote, want) {
			t.Errorf("no %q in %q", want, sharedLegacyNote)
		}
	}
}
