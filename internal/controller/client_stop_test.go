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

// mustClient is the client clientID of the master realm of the fake; a spec without it fails, never panics.
func mustClient(t *testing.T, f *keycloak.Fake, clientID string) *keycloak.OIDCClient {
	t.Helper()
	c := f.ClientByClientID(keycloak.MasterRealm, clientID)
	if c == nil {
		t.Fatalf("no client %s in the master realm", clientID)
	}
	return c
}

// stopParagraph is the paragraph "To stop the operator" of identity.md, whitespace folded.
func stopParagraph(t *testing.T) string {
	t.Helper()
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	start := strings.Index(text, "To stop the operator, in this order:")
	if start < 0 {
		t.Fatal("no stop paragraph")
	}
	// The end of the switch sentence: the residuals of the former Keycloak, nothing through a former URL (the user's decision of
	// 2026-12-26).
	end := strings.Index(text[start:], "as the residuals of that section, for its owner: nothing through a former URL.")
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
		rotated["lsn-operator-dev"] = mustClient(t, d.fake, "lsn-operator-dev").Secret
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
	if !strings.Contains(stopParagraph(t), "and the initial admin (disable it in any case: a retired one shows no note)") ||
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
		"`KUBERC=off command kubectl -n <namespace> get secret <name>-keycloak-operator-client --allow-missing-template-keys=true -o jsonpath='{.data.clientId}' | base64 -d | cat -vet; echo`",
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
			c := mustClient(t, d.fake, identity.LegacyOperatorClientID)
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
			// The residual of the former Keycloak, step c, the exception of v0.5 and step d (the user's decision of 2026-12-26).
			if !strings.Contains(note, "the step of the client lsn-operator of the operator v0.5 was recorded for another Keycloak "+
				c.kind+", or for this one under another URL or Keycloak resource; the operator does not act on it here, and "+
				"retires no admin until the mark goes; whoever may write the Secret may write that mark: never take the "+
				"former Keycloak from it. What a former Keycloak holds is a residual for its owner: nothing through a "+
				"former URL. On this Keycloak (identity.md, The step of v0.5 on a former Keycloak): note the mark; on a "+
				"Keycloak that the operator runs, if another platform may log in with a tagged lsn-operator here, or you "+
				"cannot tell, give the operator no admin, keep the mark, tell the owners and stop there (step d); otherwise, after the strip of step d (remove from that lsn-operator the <realm>-realm roles of the realms that the records of this platform's Suites do not name), give "+
				"lsn-operator-<platform> a new secret by the delete of the Secret of the client of the operator, which drops the "+
				"mark, never while it names lsn-operator; then the client lsn-operator of v0.5 here (identity.md, The client of "+
				"v0.5 by hand)") {
				t.Errorf("%s pass %d: no note: %q", c.kind, i, note)
			}
			if strings.Contains(note, "old.example.org") || strings.Contains(note, "fake@") {
				t.Errorf("the note prints the former marker: %q", note)
			}
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: the client lsn-operator of the new Keycloak was deleted on a mark of another Keycloak", c.kind)
		}
		own := mustClient(t, d.fake, "lsn-operator-dev")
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
	for _, want := range []string{"check by hand whether it is gone (identity.md, The client of v0.5 by hand), then delete the client " +
		"lsn-operator only once no other platform of this Keycloak, of any cluster, may still log in with it",
		"(identity.md, The client of v0.5 by hand)"} {
		if !strings.Contains(sharedLegacyNote, want) {
			t.Errorf("no %q in %q", want, sharedLegacyNote)
		}
	}
}

// v05Secret writes the Secret of a platform still on the client lsn-operator of v0.5, with the secret given.
func v05Secret(t *testing.T, d *d3, secret string) {
	t.Helper()
	if err := d.c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(identity.LegacyOperatorClientID), keyClientSecret: []byte(secret)}}); err != nil {
		t.Fatal(err)
	}
}

// TestAStoppedV05PlatformNeverMoves (MUST 7 of lsn-main's verdict on 4bbaa403, failure (a)): a platform still on the client of v0.5,
// stopped as identity.md says (lsn-operator regenerated, its service-account user disabled, or the client disabled), with an admin
// that works again: nothing proves that lsn-operator is its client, so the move waits with a reason; no client of the platform is
// made, no role is copied, lsn-operator stays. The control: not stopped, the platform moves.
func TestAStoppedV05PlatformNeverMoves(t *testing.T) {
	invalidRequest := &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "invalid_request",
		LoginError: "invalid_request"}
	for name, stop := range map[string]func(d *d3) error{
		"regenerated": func(d *d3) error {
			c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
			c.Secret = "fake-regenerated"
			return d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c)
		},
		"client disabled": func(d *d3) error {
			c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
			c.Enabled = false
			return d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c)
		},
		"service-account user disabled": func(d *d3) error {
			inner := d.r.NewKeycloakAdmin
			d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
				if cc, ok := creds.(keycloak.ClientCredentials); ok && cc.ClientID == identity.LegacyOperatorClientID {
					return refusing{Admin: d.fake, refuse: func() bool { return true }, err: invalidRequest}, nil
				}
				return inner(cfg, creds)
			}
			return nil
		},
		"not stopped": nil,
	} {
		d := newD3(t)
		withKeycloak26(d)
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		v05Secret(t, d, "shared")
		if stop != nil {
			if err := stop(d); err != nil {
				t.Fatal(err)
			}
		}
		why, _ := d.pass()
		moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"
		if stop == nil {
			if !moved || why != "" {
				t.Errorf("control: the platform does not move: %q", why)
			}
			continue
		}
		// A refusal is for a person; a 401 with another code is no verdict, and the next pass asks again (lsn-main's nit on e7df48ba).
		want := "a person decides, and the operator moves nothing (identity.md, A client of v0.5 that waits)"
		if name == "service-account user disabled" {
			want = "a stop, most likely; ask who did it, and never enable that user to unblock the move"
		}
		if moved || why == "" || !strings.Contains(why, want) {
			t.Errorf("%s: moved %v, why %q", name, moved, why)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
			t.Errorf("%s: the client of the platform was made", name)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: lsn-operator was deleted", name)
		}
	}
}

// TestAV05SecretOnAnotherKeycloakNeverMoves (MUST 7 of lsn-main's verdict on 4bbaa403, failure (b)): a platform still on v0.5 whose
// target switched to a Keycloak with its own lsn-operator, tagged by v0.5 with another secret and the roles of another realm (another
// cluster's, maybe): no copy, no delete, a reason. The control: the secret of the Secret logs in there, so the client is this
// platform's, and the move goes on as documented.
func TestAV05SecretOnAnotherKeycloakNeverMoves(t *testing.T) {
	for _, same := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		legacyClientOfV05(t, d) // its secret is "shared"
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		secret := "fake-s1"
		if same {
			secret = "shared"
		}
		v05Secret(t, d, secret)
		tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		why, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
		if err != nil {
			t.Fatal(err)
		}
		moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"
		if same {
			if !moved || why != "" {
				t.Errorf("control: the platform does not move: %q", why)
			}
			continue
		}
		if moved || !strings.Contains(why, "Keycloak refuses the client lsn-operator of the operator v0.5 with these credentials "+
			"(unauthorized_client: its secret differs, its service accounts are disabled, or it is a public or bearer-only client): a stop, a secret changed, or another Keycloak") {
			t.Errorf("moved %v, why %q", moved, why)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil ||
			d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
			t.Error("lsn-operator of the other Keycloak was deleted, or a client was made for this platform")
		}
	}
}

// TestLegacyPendingHereNeedsAMarker: an empty marker never matches an empty mark (lsn-main's verdict on 4bbaa403).
func TestLegacyPendingHereNeedsAMarker(t *testing.T) {
	for _, c := range []struct {
		mark, marker string
		want         bool
	}{{"", "", false}, {"kc-uid", "kc-uid", true}, {"kc-uid", "", false}, {"", "kc-uid", false}, {"url:x", "kc-uid", false}} {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationLegacyPending: c.mark}}}
		if got := legacyPendingHere(s, bootstrapTarget{marker: c.marker}); got != c.want {
			t.Errorf("mark %q marker %q: %v", c.mark, c.marker, got)
		}
	}
}

// TestTheManagedHintSaysUnlessRevokedOnPurpose (lsn-security's mutant V6): the hint of a Keycloak that the operator runs starts with
// "unless the admins were revoked on purpose".
func TestTheManagedHintSaysUnlessRevokedOnPurpose(t *testing.T) {
	// After the gate of step d (lsn-main's verdict on 2d669478).
	if h := (bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin", clientSecret: "lasuite-dev/dev-keycloak-operator-client"}).hint(); !strings.HasPrefix(h,
		"on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, unless the admins were revoked on purpose, give an admin of the master realm") {
		t.Errorf("hint %q", h)
	}
}
