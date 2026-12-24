package controller

// The mark lasuite.startx.fr/client-refused and the texts around a refused client: specs adapted from lsn-security's reviewers A, B
// and C on 343cbc4c (lsn-main's addendum 1 to its verdict on 343cbc4c).

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode"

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

// countClientSecretPatches makes the reconciler of d count its patches of the Secret of the operator's client.
func countClientSecretPatches(t *testing.T, d *d3) *int {
	t.Helper()
	n := new(int)
	ww, ok := d.c.(client.WithWatch)
	if !ok {
		t.Fatal("the client of the harness is no WithWatch")
	}
	d.r.Client = interceptor.NewClient(ww, interceptor.Funcs{Patch: func(ctx context.Context, cl client.WithWatch,
		obj client.Object, p client.Patch, opts ...client.PatchOption) error {
		if obj.GetName() == identity.OperatorClientSecretName("dev") {
			*n++
		}
		return cl.Patch(ctx, obj, p, opts...)
	}})
	return n
}

// gateState is what the gates decide: the client in Keycloak, the admins, the given Secret, the records (the mark left out).
type gateState struct {
	clientThere, clientSecretSame, initialDisabled, givenThere bool
	ann                                                        map[string]string
}

func gateSnapshot(t *testing.T, d *d3) gateState {
	t.Helper()
	s := mustCreds(t, d)
	cl := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	ann := maps.Clone(s.Annotations)
	delete(ann, annotationClientRefused)
	return gateState{clientThere: cl != nil, clientSecretSame: cl != nil && cl.Secret == string(s.Data[keyClientSecret]),
		initialDisabled: d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"), givenThere: d.given(), ann: ann}
}

func setRefusedMark(t *testing.T, d *d3, value string) {
	t.Helper()
	if value == "" {
		return
	}
	s := mustCreds(t, d)
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
	s.Annotations[annotationClientRefused] = value
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// TestTheRefusedMarkNeverChangesAGate: for each situation, the same passes with no mark, with the mark of this Keycloak (set by hand,
// as a writer of the Secret could), and with the mark of another Keycloak end in the same client, admins, given Secret and records.
func TestTheRefusedMarkNeverChangesAGate(t *testing.T) {
	situations := map[string]struct {
		setup func(d *d3)
		run   func(d *d3)
	}{
		"works, retire pending": {
			setup: func(d *d3) {
				d.pass()
				s := mustCreds(t, d)
				delete(s.Annotations, annotationAdminRetired)
				if err := d.c.Update(context.Background(), s); err != nil {
					t.Fatal(err)
				}
				if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
					t.Fatal(err)
				}
			},
			run: func(d *d3) { d.pass(); d.pass() },
		},
		"refused, given admin": {
			setup: func(d *d3) {
				d.pass()
				d.initial, d.own = true, true
				d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
				d.give()
			},
			run: func(d *d3) { d.pass(); d.pass() },
		},
		"refused, no admin": {
			setup: func(d *d3) {
				d.pass()
				d.initial, d.own = true, true
				d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
			},
			run: func(d *d3) { d.pass(); d.pass(); d.pass() },
		},
		"blip, no admin": {
			setup: func(d *d3) { d.pass(); d.initial, d.blip = true, true },
			run:   func(d *d3) { d.pass(); d.blip = false; d.pass(); d.pass() },
		},
		"refused, initial admin enabled again": {
			setup: func(d *d3) {
				d.pass()
				d.own = true
				d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
				if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
					t.Fatal(err)
				}
			},
			run: func(d *d3) { d.pass(); d.pass() },
		},
	}
	for name, s := range situations {
		var want gateState
		for i, mark := range []string{"", "kc-uid", "other-uid"} {
			d := newD3(t)
			s.setup(d)
			setRefusedMark(t, d, mark)
			s.run(d)
			got := gateSnapshot(t, d)
			if i == 0 {
				want = got
				continue
			}
			if got.clientThere != want.clientThere || got.clientSecretSame != want.clientSecretSame ||
				got.initialDisabled != want.initialDisabled || got.givenThere != want.givenThere || !maps.Equal(got.ann, want.ann) {
				t.Errorf("%s: mark %q changes a gate: %+v, with no mark %+v", name, mark, got, want)
			}
		}
	}
}

// TestAFailedPatchOfTheRefusedMarkFailsClosed: the patch that sets the mark (a refused client, an admin given) or clears it (a client
// that works, a retire pending) fails: the pass ends with the error, before any re-make, delete or retire; the next pass does it all.
func TestAFailedPatchOfTheRefusedMarkFailsClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("set", func(t *testing.T) {
		d := newD3(t)
		d.pass()
		d.initial, d.own = true, true
		d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
		d.give()
		d.failPatches = 1
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err == nil {
			t.Fatal("no error")
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil || !d.given() ||
			d.annotations()[annotationBootstrapped] != "kc-uid" || d.annotations()[annotationClientRefused] != "" {
			t.Errorf("after the failed patch: %+v %v", gateSnapshot(t, d), d.annotations())
		}
		if why, _ := d.pass(); why != "" || d.given() || d.annotations()[annotationClientRefused] != "" ||
			d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
			t.Errorf("next pass: why %q %+v %v", why, gateSnapshot(t, d), d.annotations())
		}
	})
	t.Run("clear", func(t *testing.T) {
		d := newD3(t)
		d.pass()
		s := mustCreds(t, d)
		delete(s.Annotations, annotationAdminRetired)
		s.Annotations[annotationClientRefused] = "kc-uid"
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
		d.failPatches = 1
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc)); err == nil {
			t.Fatal("no error")
		}
		if d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") || d.annotations()[annotationAdminRetired] != "" {
			t.Errorf("the initial admin went in the failed pass: %v", d.annotations())
		}
		if why, _ := d.pass(); why != "" || !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
			d.annotations()[annotationClientRefused] != "" {
			t.Errorf("next pass: why %q %v", why, d.annotations())
		}
	})
}

// TestTheRefusedMarkIsWrittenOncePerChange: a refusal that persists writes the Secret once; a flapping client (refused,
// works, refused) once per change; a client that works, or stays refused, writes nothing at the next passes.
func TestTheRefusedMarkIsWrittenOncePerChange(t *testing.T) {
	d := newD3(t)
	d.pass()
	n := countClientSecretPatches(t, d)
	d.initial = true
	var got []int
	step := func() {
		before := *n
		d.pass()
		got = append(got, *n-before)
	}
	step() // works: nothing
	d.blip = true
	step() // refused: the mark
	step() // refused: nothing
	step()
	d.blip = false
	step()        // works: the mark goes
	step()        // nothing
	for range 3 { // flapping
		d.blip = true
		step()
		d.blip = false
		step()
	}
	want := []int{0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1}
	if !slices.Equal(got, want) {
		t.Errorf("patches per pass %v, want %v", got, want)
	}
}

// TestNoRefusedMarkOutlivesAnInjectedFailure: the re-make of a refused client, with the mark set or not before it, fails at each call
// in turn (alone, or with all that follows: a crash); after three passes the client works, the mark is gone, and a steady pass
// writes nothing.
func TestNoRefusedMarkOutlivesAnInjectedFailure(t *testing.T) {
	for name, setup := range map[string]func(h *rv){
		"refused then given": func(h *rv) {
			_, _, _ = h.pass()
			h.f.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
			giveSetup(h)
		},
		"refused twice with no admin, then given": func(h *rv) {
			_, _, _ = h.pass()
			h.f.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
			_, _, _ = h.pass()
			_, _, _ = h.pass()
			if h.creds().Annotations[annotationClientRefused] != "kc-uid" {
				h.t.Fatalf("setup: no mark %v", h.creds().Annotations)
			}
			giveSetup(h)
		},
	} {
		clean := newRV(t, setup)
		if why, _, err := clean.pass(); why != "" || err != nil {
			t.Fatalf("%s: clean pass %q %v", name, why, err)
		}
		for _, crash := range []bool{false, true} {
			for at := 1; at <= len(clean.ops); at++ {
				h := newRV(t, setup)
				h.failAt, h.crash = at, crash
				_, _, _ = h.pass()
				h.failAt = 0
				var why string
				var err error
				for range 3 {
					why, _, err = h.pass()
				}
				h.ops = nil
				_, _, _ = h.pass()
				patches := 0
				for _, op := range h.ops {
					if strings.HasPrefix(op, "k8s:Patch") {
						patches++
					}
				}
				if why != "" || err != nil || !h.storedWorks() || h.creds().Annotations[annotationClientRefused] != "" || patches != 0 {
					t.Errorf("%s crash=%v fail@%d (%s): why %q err %v works %v ann %v, %d patches in a steady pass", name, crash,
						at, clean.ops[at-1], why, err, h.storedWorks(), h.creds().Annotations, patches)
				}
			}
		}
	}
}

// TestARegeneratedSecretComesBackAfterANewURL tests the new sentence of identity.md: "regenerating the secret of the client in
// Keycloak (the operator then gets unauthorized_client, the reason above, and never makes it again)". On an external Keycloak whose
// admin works, the same Keycloak reached under another URL (another marker: no record) is a bootstrap, which realigns the client
// with the clientSecret of the Secret: the regenerated secret, the revocation, is undone.
func TestARegeneratedSecretComesBackAfterANewURL(t *testing.T) {
	ctx := context.Background()
	url := "https://kc.example.org"
	h := newRV(t, func(h *rv) {
		h.target = func() bootstrapTarget {
			return externalTarget(keycloak.Config{URL: url}, identity.InitialAdminSecretName("dev"))
		}
	})
	if why, _, err := h.pass(); why != "" || err != nil {
		t.Fatal(why, err)
	}
	cl := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	old := cl.Secret
	cl.Secret = "fake-regenerated"
	if err := h.f.UpdateClient(ctx, keycloak.MasterRealm, *cl); err != nil {
		t.Fatal(err)
	}
	if why, _, _ := h.pass(); !strings.Contains(why, "(unauthorized_client)") {
		t.Fatalf("not the C6 reason: %q", why)
	}
	url = "https://sso.example.org" // the same Keycloak under another name
	why, _, err := h.pass()
	// As identity.md says: a new endpoint URL is a bootstrap, which writes the clientSecret of the Secret back; after a regenerate,
	// also delete the Secret.
	if got := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret; got != old {
		t.Errorf("a bootstrap under a new URL did not write the secret of the Secret back (why %q err %v): identity.md is wrong", why, err)
	}
}

// TestARegeneratedSecretComesBackAfterAHalfMadeRemake: the same sentence, on a managed Keycloak: a refused client re-made with a
// given admin, half way (the grant of create-realm fails: the client is there with the secret of the Secret, the record gone). An admin
// of Keycloak regenerates its secret, to revoke it: the next pass, with the given admin still there, realigns it with the old secret.
func TestARegeneratedSecretComesBackAfterAHalfMadeRemake(t *testing.T) {
	ctx := context.Background()
	setup := func(h *rv) {
		_, _, _ = h.pass()
		h.f.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
		giveSetup(h)
	}
	clean := newRV(t, setup)
	if why, _, err := clean.pass(); why != "" || err != nil {
		t.Fatal(why, err)
	}
	at := slices.Index(clean.ops, "kc:AddRealmRoles") + 1
	if at == 0 {
		t.Fatalf("no grant in %v", clean.ops)
	}
	h := newRV(t, setup)
	h.failAt = at
	if why, _, err := h.pass(); err != nil || !strings.Contains(why, "create-realm") {
		t.Fatalf("not half made: %q %v", why, err)
	}
	h.failAt = 0
	cl := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if cl == nil {
		t.Fatal("no client")
	}
	old := cl.Secret
	cl.Secret = "fake-regenerated"
	if err := h.f.UpdateClient(ctx, keycloak.MasterRealm, *cl); err != nil {
		t.Fatal(err)
	}
	why, _, err := h.pass()
	// As identity.md says: a remake that stopped half way is a bootstrap, which writes the clientSecret of the Secret back.
	if got := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret; got != old {
		t.Errorf("the half-made remake did not write the secret of the Secret back (why %q err %v, ann %v): identity.md is wrong",
			why, err, h.creds().Annotations)
	}
}

// TestTheOrderNeverShowsForAnotherKeycloak: the mark of another Keycloak (a stale one) gives no order, and is not written again.
func TestTheOrderNeverShowsForAnotherKeycloak(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	setRefusedMark(t, d, "other-uid")
	n := countClientSecretPatches(t, d)
	first, _ := d.pass()
	if strings.Contains(first, "stays refused") || d.annotations()[annotationClientRefused] != "kc-uid" || *n != 1 {
		t.Errorf("first pass: %q, %v, %d patches", first, d.annotations(), *n)
	}
}

// TestARemakeWithTheAdminOfTheTargetClearsTheMark kills M13: on an external Keycloak whose admin works, a refused client is made
// again in the same pass (with the admin of adminSecretRef, not a given one): the mark goes with the record.
func TestARemakeWithTheAdminOfTheTargetClearsTheMark(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	ext := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
	if why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, ext); why != "" || err != nil {
		t.Fatalf("setup: %q %v", why, err)
	}
	d.own = true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	if why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, ext); why != "" || err != nil ||
		d.annotations()[annotationClientRefused] != "" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
		t.Errorf("why %q err %v annotations %v", why, err, d.annotations())
	}
}

// TestNoV05TextWithoutTheStep kills M11: with no step of the client of v0.5 to do, the order says nothing of it.
func TestNoV05TextWithoutTheStep(t *testing.T) {
	d := newD3(t)
	d.pass()
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.pass()
	if why, _ := d.pass(); !strings.Contains(why, "stays refused") || strings.Contains(why, identity.LegacyOperatorClientID+" of the operator v0.5") {
		t.Errorf("why %q", why)
	}
}

// keycloak26 answers the login of a client of the operator as Keycloak 26 does, from the state of the fake: a client that is gone or
// disabled gets 401 invalid_client, one that is there with another secret 401 unauthorized_client.
type keycloak26 struct {
	keycloak.Admin
	f     *keycloak.Fake
	creds keycloak.ClientCredentials
}

func (a keycloak26) verdict(op string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, a.creds.ClientID)
	switch {
	case c == nil || !c.Enabled:
		return &keycloak.Error{Op: op, Status: http.StatusUnauthorized, Login: true, Message: "invalid_client",
			LoginError: "invalid_client"}
	case c.Secret != a.creds.Secret:
		return &keycloak.Error{Op: op, Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client",
			LoginError: "unauthorized_client"}
	}
	return nil
}

func (a keycloak26) Login(ctx context.Context) error {
	if err := a.verdict("log in"); err != nil {
		return err
	}
	return a.Admin.Login(ctx)
}

func (a keycloak26) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if err := a.verdict("log in"); err != nil {
		return nil, err
	}
	return a.Admin.GetRealm(ctx, name)
}

// withKeycloak26 keeps the admins of the harness and answers the client of the operator as Keycloak 26 does.
func withKeycloak26(d *d3) {
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		return inner(cfg, creds)
	}
}

// changeOperatorClient changes the client of the operator in Keycloak, as an admin of Keycloak does.
func changeOperatorClient(t *testing.T, d *d3, change func(c *keycloak.OIDCClient)) {
	t.Helper()
	c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if c == nil {
		t.Fatal("no client")
	}
	change(c)
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
}

// TestARegenerateThenADisableBringsTheSecretBack: identity.md (A refused client) says that a regenerate revokes only while the record
// holds and the client stays enabled and in place: an admin of Keycloak who regenerates the secret after a leak and then also disables
// (or deletes) the client, while an admin works (always on an external Keycloak), gets the secret of the Secret back on the client,
// enabled; so after a regenerate the Secret is deleted too (after lsn-security's reviewer A on 343cbc4c).
func TestARegenerateThenADisableBringsTheSecretBack(t *testing.T) {
	for _, then := range []string{"disable", "delete"} {
		for _, target := range []string{"external", "managed"} {
			d := newD3(t)
			withKeycloak26(d)
			ctx := context.Background()
			tg := managedTarget(d.sp, d.kc)
			if target == "external" {
				tg = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
			}
			pass := func() string {
				t.Helper()
				why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
				if err != nil {
					t.Fatal(err)
				}
				return why
			}
			if why := pass(); why != "" {
				t.Fatalf("%s/%s setup: %q", then, target, why)
			}
			leaked := string(mustCreds(t, d).Data[keyClientSecret])
			// The revocation that identity.md gives: regenerate the secret of the client in Keycloak.
			changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" })
			if why := pass(); !strings.Contains(why, "unauthorized_client") {
				t.Fatalf("%s/%s: after the regenerate, want the reason of a refused client: %q", then, target, why)
			}
			// ... and, as a second belt, the client disabled or deleted (an admin of the master realm still works: the adminSecretRef
			// of an external Keycloak, or an initial admin that is not retired yet / a given admin on a managed one).
			if then == "disable" {
				changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Enabled = false })
			} else {
				d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
			}
			for range 2 {
				pass()
			}
			// As identity.md says: a client disabled or deleted while an admin works is a bootstrap, which writes the clientSecret of the
			// Secret back; after a regenerate, also delete the Secret (the way out).
			if c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c == nil || c.Secret != leaked || !c.Enabled {
				t.Errorf("%s/%s: the client did not come back with the secret of the Secret: identity.md is wrong", then, target)
			}
		}
	}
}

// TestAForgedRefusedMarkIsTextOnly: a Secret writer who sets (forges) the mark on a client that works, or clears it while the
// client stays refused, changes no write to Keycloak and no decision: a forged mark is cleared, a cleared one comes back.
func TestAForgedRefusedMarkIsTextOnly(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	s := mustCreds(t, d)
	s.Annotations[annotationClientRefused] = "kc-uid"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	before := len(d.fake.Calls)
	if why, _ := d.pass(); why != "" || d.annotations()[annotationClientRefused] != "" {
		t.Errorf("forged mark on a client that works: why %q, annotations %v", why, d.annotations())
	}
	for _, call := range d.fake.Calls[before:] {
		if strings.HasPrefix(call, "create") || strings.HasPrefix(call, "update") || strings.HasPrefix(call, "delete") {
			t.Errorf("a forged mark led to a write in Keycloak: %s", call)
		}
	}
	// Cleared at every pass while the client stays refused and no admin works: the order never shows, the reason still asks for an
	// admin, and nothing is written in Keycloak.
	d.initial, d.own = true, true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	for range 3 {
		s := mustCreds(t, d)
		delete(s.Annotations, annotationClientRefused)
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		why, _ := d.pass()
		if strings.Contains(why, "stays refused") || !strings.Contains(why, "give an admin of the master realm") {
			t.Errorf("cleared mark: why %q", why)
		}
		if d.annotations()[annotationClientRefused] != "kc-uid" {
			t.Errorf("a cleared mark did not come back: %v", d.annotations())
		}
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Error("the client was made again with no admin")
	}
}

// TestAManagedLegacyOrderSaysTheOperatorChecksAgain: on a managed Keycloak, the order says that the delete of the Secret drops
// the mark of the step of the client of v0.5 and asks for a check by hand; the way out (Secret deleted, admin given) then runs the
// check and the step by itself (identity.md: "the mark is not the only guard").
func TestAManagedLegacyOrderSaysTheOperatorChecksAgain(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	s := mustCreds(t, d)
	s.Annotations[annotationLegacyPending] = "kc-uid"
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	d.own, d.initial = true, true
	d.pass()
	why, _ := d.pass()
	if !strings.Contains(why, "the operator checks it again after the new bootstrap") || strings.Contains(why, "check by hand") {
		t.Fatalf("managed order: %q", why)
	}
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	for range 3 {
		d.pass()
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Errorf("the operator did not finish the step of the client of v0.5 after the way out (annotations %v)", d.annotations())
	}
}

// refusedWhy is the reason of a pass on a platform whose recorded client is gone in Keycloak, whose refusal was seen on an
// earlier pass (the mark), with the step of the client of v0.5 still to do, and no admin that Keycloak accepts (every admin
// Secret there, every login refused as a wrong password). external is the name of adminSecretRef, or "" for a managed Keycloak.
func refusedWhy(t *testing.T, name, ns, external string) string {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if external != "" {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, external)
	}
	admin := map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}
	objs := []client.Object{sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
			Annotations: map[string]string{annotationBootstrapped: target.marker, annotationClientRefused: target.marker,
				annotationLegacyPending: target.marker}},
			Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret}, Data: admin}}
	if target.givenSecret != "" {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.givenSecret}, Data: admin})
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
	always := func() bool { return true }
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); ok {
			return refusing{Admin: f, refuse: always, err: wrongPassword()}, nil
		}
		return refusing{Admin: f, refuse: always, err: &keycloak.Error{Op: "log in to the master realm",
			Status: http.StatusUnauthorized, Login: true, Message: "invalid_client", LoginError: "invalid_client"}}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// dnsName253 is a DNS subdomain of 253 bytes, the longest metadata.name that the API server takes.
func dnsName253() string {
	return strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
}

// TestTheV05WarningSurvivesALongAdminSecretRefName: adminSecretRef.name has no maxLength nor pattern in the CRD; a name of
// 3800 bytes put there after the refusal pushes the warning that the delete of the Secret drops the mark of the v0.5 step past the
// cap of the condition.
func TestTheV05WarningSurvivesALongAdminSecretRefName(t *testing.T) {
	long := strings.Repeat("s", 3800)
	why := capCondition(refusedWhy(t, "dev", "lasuite-dev", long))
	if !strings.Contains(why, "check by hand that that client is gone") {
		t.Errorf("the v0.5 warning is cut by the cap (%d bytes before the cap)", len(refusedWhy(t, "dev", "lasuite-dev", long)))
	}
}

// TestTheAdminSecretRefNameReachesTheReasonSafe: adminSecretRef.name is capped and cleaned (capText) wherever it reaches the reason,
// as it already did in hint() and in the waiting text; a line break or a bidirectional override in it lands in IdentityReady of the
// platform and of every Suite that copies it.
func TestTheAdminSecretRefNameReachesTheReasonSafe(t *testing.T) {
	why := capCondition(refusedWhy(t, "dev", "lasuite-dev", "fake\nsecond-line\u202efake"))
	unsafe := func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
	order := why[:strings.Index(why, "(identity.md, A refused client)")]
	if strings.ContainsFunc(order, unsafe) {
		t.Errorf("a control or format character of adminSecretRef reaches the order: %q", order)
	}
	if strings.ContainsFunc(why, unsafe) {
		t.Errorf("a control or format character of adminSecretRef reaches IdentityReady: %q", why)
	}
	t.Logf("copies of the name in the reason: %d", strings.Count(why, "fake\nsecond-line"))
}

// TestAMarkOfAnotherKeycloakShowsNoOrder: the mark of a refusal on another Keycloak (another marker: a new Keycloak resource)
// does not make the first bootstrap of the new one say that its client "stays refused". It kills the mutant
// refusedBefore := creds.Annotations[annotationClientRefused] != "" that the specs of the commit leave alive.
func TestAMarkOfAnotherKeycloakShowsNoOrder(t *testing.T) {
	d := newD3(t)
	d.pass()
	s := mustCreds(t, d)
	s.Annotations[annotationBootstrapped] = "old-kc-uid"
	s.Annotations[annotationClientRefused] = "old-kc-uid"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	d.initial = true
	if why, _ := d.pass(); why == "" || strings.Contains(why, "stays refused") {
		t.Errorf("why %q", why)
	}
}

// TestTheHintSaysNeverFromLiteral: the request for a given admin says to keep its password off the command line (T3, hint()).
// It kills the mutant that drops that clause, which the specs of the commit leave alive.
func TestTheHintSaysNeverFromLiteral(t *testing.T) {
	d := newD3(t)
	d.initial = true
	if why, _ := d.pass(); !strings.Contains(why, "its password from stdin (identity.md, A new bootstrap), never in --from-literal") {
		t.Errorf("why %q", why)
	}
}

// TestTheLongestRefusedReasonFitsTheCap (after lsn-security's reviewer C on 343cbc4c): with the longest names that the API server
// takes (a platform of 253 bytes, a namespace of 63, an adminSecretRef of 253), the reason of a refused client with the order, the
// clause of the client of v0.5 and the request for an admin fits maxConditionMessage whole.
func TestTheLongestRefusedReasonFitsTheCap(t *testing.T) {
	ns := strings.Repeat("n", 63)
	for name, why := range map[string]string{
		"managed":  refusedWhy(t, dnsName253(), ns, ""),
		"external": refusedWhy(t, dnsName253(), ns, dnsName253()),
	} {
		if len(why) > maxConditionMessage || capCondition(why) != why {
			t.Errorf("%s: %d bytes, over the cap", name, len(why))
		}
		want := "the operator checks it again after the new bootstrap"
		if name == "external" {
			want = "check by hand that that client is gone"
		}
		if !strings.Contains(why, "stays refused") || !strings.Contains(why, want) {
			t.Errorf("%s: %q", name, why)
		}
		if name == "managed" && !strings.HasSuffix(why, "ADR-0025)") || name == "external" &&
			!strings.HasSuffix(why, "restore the admin of the master realm in the Secret "+dnsName253()) {
			t.Errorf("%s: the hint is cut: %q", name, why[len(why)-80:])
		}
	}
}
