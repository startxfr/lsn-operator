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
// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): in "set", the next pass writes the mark and nothing to the client
// (no re-make under the record); the given Secret waits.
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
		if why, _ := d.pass(); !strings.Contains(why, refusedGateWhy) || !d.given() ||
			d.annotations()[annotationClientRefused] != "kc-uid" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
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
// writes nothing. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the re-make comes after the way out, the delete of
// the Secret of the client (wayOutSetup), in both setups; the patch of a new secret (W) is one of the calls that fail in turn.
func TestNoRefusedMarkOutlivesAnInjectedFailure(t *testing.T) {
	for name, setup := range map[string]func(h *rv){
		"refused then given": func(h *rv) {
			_, _, _ = h.pass()
			h.f.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
			_, _, _ = h.pass()
			wayOutSetup(h)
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
			wayOutSetup(h)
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

// wayOutSetup is the way out of a refused client: the delete of the Secret of the client (the record gate, M3 of lsn-main's verdict on
// 6270e979).
func wayOutSetup(h *rv) {
	_ = h.c.Delete(context.Background(), h.creds())
}

// TestARegeneratedSecretNeverComesBackAfterANewURL: on an external Keycloak whose admin works, the same Keycloak reached under another
// URL (another marker: no record) is a bootstrap. Adapted and inverted (W, M3 of lsn-main's verdict on 6270e979; it held the former
// flaw, the secret of the Secret written back): the bootstrap sends a new random secret, stored in the Secret first, never the former
// one, and never keeps the one that the owner regenerated either.
func TestARegeneratedSecretNeverComesBackAfterANewURL(t *testing.T) {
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
	got := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret
	if got == old || got == "fake-regenerated" || got != string(h.creds().Data[keyClientSecret]) {
		t.Errorf("a bootstrap under a new URL: the client holds the former secret %v, the regenerated one %v, or not the new one of "+
			"its Secret (why %q err %v)", got == old, got == "fake-regenerated", why, err)
	}
}

// TestARegeneratedSecretNeverComesBackAfterAHalfMadeRemake: the same, on a managed Keycloak: a refused client re-made with a given admin
// after the way out, half way (the grant of create-realm fails: the client is there with the secret of the Secret, no record). An admin
// of Keycloak regenerates its secret, to revoke it: the next pass, with the given admin still there, realigns it. Adapted and inverted
// (the record gate and W, M3 of lsn-main's verdict on 6270e979): with a new random secret, never the former one.
func TestARegeneratedSecretNeverComesBackAfterAHalfMadeRemake(t *testing.T) {
	ctx := context.Background()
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
	if got := h.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").Secret; got == old || got == "fake-regenerated" ||
		got != string(h.creds().Data[keyClientSecret]) {
		t.Errorf("the half-made remake: the former secret %v, the regenerated one %v, or not the new one of its Secret (why %q err %v, "+
			"ann %v)", got == old, got == "fake-regenerated", why, err, h.creds().Annotations)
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
// again (with the admin of adminSecretRef, not a given one): the mark goes with the record. Adapted (the record gate, M3 of lsn-main's
// verdict on 6270e979): not in the refused pass, which writes nothing and keeps the mark, but after the way out.
func TestARemakeWithTheAdminOfTheTargetClearsTheMark(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	ext := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
	if why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, ext); why != "" || err != nil {
		t.Fatalf("setup: %q %v", why, err)
	}
	d.own = true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	if why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, ext); !strings.Contains(why, refusedGateWhy) || err != nil ||
		d.annotations()[annotationClientRefused] != ext.marker || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Errorf("the refused pass: why %q err %v annotations %v", why, err, d.annotations())
	}
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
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

// TestARegenerateThenADisableNeverBringsTheSecretBack: an admin of Keycloak who regenerates the secret after a leak and then also
// disables (or deletes) the client, while an admin works (always on an external Keycloak), after lsn-security's reviewer A on
// 343cbc4c. Adapted and inverted (the record gate and E, M3 of lsn-main's verdict on 6270e979; it held the former flaw, the secret of
// the Secret back on the client, enabled): nothing is written to the client, which stays disabled, or gone, and never holds the secret
// of the Secret again.
func TestARegenerateThenADisableNeverBringsTheSecretBack(t *testing.T) {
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
			if c := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c != nil && (c.Secret == leaked || c.Enabled) {
				t.Errorf("%s/%s: the client came back, enabled %v, with the secret of the Secret %v", then, target, c.Enabled,
					c.Secret == leaked)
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

// TestAManagedLegacyOrderSaysTheOperatorChecksAgain: on a managed Keycloak, the order says that the operator checks the client of
// v0.5 again after the new bootstrap; the way out (Secret deleted, admin given) then runs the check and the step by itself
// (identity.md: "the mark is not the only guard").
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

// TestTheAdminSecretRefNameReachesTheReasonSafe: adminSecretRef.name is capped and cleaned (capText) wherever it reaches the reason
// (the order, hint(), the waiting text): a line break or a bidirectional override in it never lands in IdentityReady of the
// platform nor of a Suite that copies it.
func TestTheAdminSecretRefNameReachesTheReasonSafe(t *testing.T) {
	why := capCondition(refusedWhy(t, "dev", "lasuite-dev", "fake\nsecond-line\u202efake"))
	unsafe := func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
	end := strings.Index(why, "(identity.md, A refused client)")
	if end < 0 {
		t.Fatalf("no pointer to A refused client in %q", why)
	}
	order := why[:end]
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
	// Before the name of the Secret (S1 of lsn-main's verdict on 2cf66ab0 + 35f05141).
	if why, _ := d.pass(); !strings.Contains(why, "its password from stdin and never in --from-literal, in the Secret") {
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
		// External, the mark of this target (RA32-2, F1 of lsn-main's verdict on 11809675; adapted): after the stop of the mark the
		// reason is a statement, with no restore, no ask for an admin and no stdin form, and it ends whole with it.
		if name == "external" {
			i := strings.Index(why, legacyDeleteOnceStop)
			rest := strings.ToLower(why[max(i, 0):])
			if i < 0 || strings.Contains(rest, "restore") || strings.Contains(rest, "give an admin") || strings.Contains(rest, "from stdin") {
				t.Errorf("external: an ask after the stop of the mark: %q", why)
			}
		}
		if name == "managed" && !strings.HasSuffix(why, "ADR-0025)") || name == "external" &&
			!strings.HasSuffix(why, "the admin of the Secret "+dnsName253()+" is refused by Keycloak") {
			t.Errorf("%s: the hint is cut: %q", name, why[len(why)-80:])
		}
	}
}

// unauthorizedWhy is the reason of a pass on a platform whose recorded client Keycloak refuses with unauthorized_client (C6), with the
// step of the client of v0.5 still to do. external is the name of adminSecretRef, or "" for a managed Keycloak.
func unauthorizedWhy(t *testing.T, name, ns, external string) string {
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
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
			Annotations: map[string]string{annotationBootstrapped: target.marker, annotationLegacyPending: target.marker}},
			Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}}).Build()
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return refusing{Admin: f, refuse: func() bool { return true }, err: &keycloak.Error{Op: "log in to the master realm",
			Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client", LoginError: "unauthorized_client"}}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// TestTheLongestUnauthorizedReasonKeepsTheV05Clause (lsn-main's nit on eb2d6866): with the longest names that the API server takes,
// the reason of unauthorized_client (C6) with the clause of the client of v0.5 fits maxConditionMessage whole, the clause kept.
func TestTheLongestUnauthorizedReasonKeepsTheV05Clause(t *testing.T) {
	ns := strings.Repeat("n", 63)
	for name, why := range map[string]string{
		"managed":  unauthorizedWhy(t, dnsName253(), ns, ""),
		"external": unauthorizedWhy(t, dnsName253(), ns, dnsName253()),
	} {
		want := "the operator checks it again after the new bootstrap, unless another platform of this cluster names the same Admin URL"
		if name == "external" {
			want = "check by hand that that client is gone"
		}
		if len(why) > maxConditionMessage || capCondition(why) != why || !strings.Contains(why, "(unauthorized_client)") ||
			!strings.Contains(why, want) || !strings.HasSuffix(why, "(identity.md, A refused client)") {
			t.Errorf("%s: %d bytes: %q", name, len(why), why)
		}
	}
}

// TestTheWaitingTextCapsTheAdminSecretRefName (lsn-main's nit on eb2d6866): an adminSecretRef whose Secret is not there gives the
// waiting text, with its name capped and cleaned.
func TestTheWaitingTextCapsTheAdminSecretRefName(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).Build(), Scheme: scheme,
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return keycloak.NewFake(), nil }}
	name := strings.Repeat("s", 300) + "\nsecond-line\u202e"
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, externalTarget(keycloak.Config{URL: "https://kc.example.org"}, name))
	unsafe := func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
	if err != nil || !strings.Contains(why, "waiting for the") || strings.ContainsFunc(why, unsafe) ||
		strings.Contains(why, strings.Repeat("s", 257)) {
		t.Errorf("%v: %q", err, why)
	}
}

// TestOtherPlatformGrantsAreScopedByRecords (after lsn-security's reviewer A): wherever a text asks to give the client of each other platform the roles of the
// shared client of v0.5, the realms are those that the records of its Suites name (the scope of "Shared Keycloaks"), never every
// <realm>-realm that the shared client of v0.5 holds, which are the realms of every cluster.
func TestOtherPlatformGrantsAreScopedByRecords(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	n := 0
	for i := 0; ; {
		j := strings.Index(text[i:], "client of each other platform")
		if j < 0 {
			break
		}
		at := i + j
		n++
		if after := text[at:min(len(text), at+250)]; !strings.Contains(after, "records of its Suites") {
			t.Errorf("identity.md: an unscoped grant to other platforms: %q", text[max(0, at-260):min(len(text), at+80)])
		}
		i = at + 1
	}
	if n < 2 {
		t.Errorf("only %d grants to other platforms", n)
	}
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationLegacyPending: "url:https://kc.example.org"}}}
	why := legacyClause(externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "kc-admin"), creds)
	if strings.Contains(why, "each other platform") && !strings.Contains(why, "record") {
		t.Errorf("the reason: an unscoped grant to other platforms: %q", why)
	}
}

// TestStoppingTheOperatorInTheOrderOfTheTextHolds holds MUST 2 of lsn-main's addendum on eb2d6866 (after lsn-security's reviewer A):
// "To stop the operator" of identity.md, in its order, on an external Keycloak whose admin of adminSecretRef works: first revoke that
// admin, then regenerate the secret of the client, and delete the Secret only after that. The polls in between never realign the
// client: the operator stays stopped.
func TestStoppingTheOperatorInTheOrderOfTheTextHolds(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
	pass := func() string {
		t.Helper()
		why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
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
	changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" }) // then regenerate
	if why := pass(); !strings.Contains(why, "unauthorized_client") {
		t.Fatalf("after the regenerate: %q", why)
	}
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil { // the delete of the Secret only after that
		t.Fatal(err)
	}
	for range 2 {
		pass() // the polls of the platform (30 s)
	}
	why := pass()
	cl := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if why == "" || cl != nil && cl.Enabled && cl.Secret == string(mustCreds(t, d).Data[keyClientSecret]) {
		t.Errorf("stopped in the order of identity.md, the operator holds a working client again (why %q)", why)
	}
}

// TestTheHandGrantsKeepTheirGuards (after lsn-security's reviewer A): every text that asks to give the roles of the client of v0.5 by
// hand keeps the guards (never impersonation, never a role of master-realm), and deletes that client only once no platform of this
// Keycloak still uses it (the guard of the code itself, sharedLegacyNote).
func TestTheHandGrantsKeepTheirGuards(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{annotationLegacyPending: "url:https://kc.example.org"}}}
	start := strings.Index(text, "**The client of `v0.5` by hand**. In this order.")
	if start < 0 {
		t.Fatal("no canonical step")
	}
	end := strings.Index(text[start:], "and an admin works).")
	if end < 0 {
		t.Fatal("no end of the canonical step")
	}
	texts := []string{legacyClause(externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "kc-admin"), creds),
		text[start : start+end]}
	for _, s := range texts {
		// S3 of lsn-main's verdict on 5442041a: of any cluster, and keep it in doubt.
		for _, guard := range []string{"impersonation", "master-realm", "only once no other platform of this Keycloak, of any cluster, may still log in with it"} {
			if !strings.Contains(s, guard) {
				t.Errorf("no guard %q: %q", guard, s)
			}
		}
	}
}

// TestAStopWithoutTheDeleteHolds: the control of the spec above (after lsn-security's reviewer A): regenerate, then revoke the admin of
// adminSecretRef, no delete of the Secret in between, stops the operator too.
func TestAStopWithoutTheDeleteHolds(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
	pass := func() string {
		t.Helper()
		why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
		if err != nil {
			t.Fatal(err)
		}
		return why
	}
	if why := pass(); why != "" {
		t.Fatalf("setup: %q", why)
	}
	changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" })
	pass()
	d.initial = true
	pass()
	why := pass()
	cl := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if why == "" || cl != nil && cl.Enabled && cl.Secret == string(mustCreds(t, d).Data[keyClientSecret]) {
		t.Errorf("not stopped (why %q)", why)
	}
}

// passCase is one pass of bootstrapOperatorClient on a platform whose client was bootstrapped in the target (adapted from
// lsn-security's reviewer B on eb2d6866).
type passCase struct {
	name, ns   string // the platform and its namespace, "dev" and "lasuite-dev" when empty
	external   string // the name of adminSecretRef, "" for a managed Keycloak
	clientErr  error  // what Keycloak answers to the login of the client of the operator
	adminErr   error  // what Keycloak answers to the login of an admin; nil: it works
	adminThere bool   // the Secret of the admin (adminSecretRef, or the initial admin and the given one) is there
	refused    string // the value of the client-refused mark, "" none
	legacy     string // the value of the legacy-client-pending mark, "" none
}

func runPass(t *testing.T, c passCase) string {
	t.Helper()
	name, ns := c.name, c.ns
	if name == "" {
		name, ns = "dev", "lasuite-dev"
	}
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
	if c.external != "" {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, c.external)
	}
	ann := map[string]string{annotationBootstrapped: target.marker}
	if c.refused != "" {
		ann[annotationClientRefused] = c.refused
	}
	if c.legacy != "" {
		ann[annotationLegacyPending] = c.legacy
	}
	admin := map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns,
		Name: identity.OperatorClientSecretName(name), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}}}
	if c.adminThere {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret}, Data: admin})
		if target.givenSecret != "" {
			objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.givenSecret}, Data: admin})
		}
	}
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	always := func() bool { return true }
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); ok {
			if c.adminErr == nil {
				return f, nil
			}
			return refusing{Admin: f, refuse: always, err: c.adminErr}, nil
		}
		return refusing{Admin: f, refuse: always, err: c.clientErr}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

func unauthorizedClient() error {
	return &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client",
		LoginError: "unauthorized_client"}
}

func invalidClient() error {
	return &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true,
		Message: "invalid_client", LoginError: "invalid_client"}
}

// TestTheAdminSecretRefNameIsSafeAtEveryExternalSite (after lsn-security's reviewer B on eb2d6866): on an external Keycloak, every
// text that names the Secret of adminSecretRef keeps a control, format or line-separator character of its name out of IdentityReady:
// the waiting text (no Secret), the failed login that is no 401 (cannot log in), the order, and C6.
func TestTheAdminSecretRefNameIsSafeAtEveryExternalSite(t *testing.T) {
	const marker = "url:https://kc.example.org"
	unsafe := func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	}
	notAnswering := &keycloak.Error{Op: "log in to the master realm", Status: http.StatusInternalServerError, Login: true,
		Message: "fake"}
	for name, c := range map[string]passCase{
		"waiting, first refused pass": {clientErr: invalidClient()},
		"waiting, order":              {clientErr: invalidClient(), refused: marker},
		"cannot log in, first pass":   {clientErr: invalidClient(), adminThere: true, adminErr: notAnswering},
		"cannot log in, order":        {clientErr: invalidClient(), adminThere: true, adminErr: notAnswering, refused: marker},
		"refused, order": {clientErr: invalidClient(), adminThere: true, adminErr: wrongPassword(), refused: marker,
			legacy: marker},
		"C6": {clientErr: unauthorizedClient(), adminThere: true, legacy: marker},
	} {
		c.external = "fake\nsecond-line\u202efake\u2028x"
		why := runPass(t, c)
		if !strings.Contains(why, "fake") {
			t.Fatalf("%s: the name is not in the reason: %q", name, why)
		}
		if strings.ContainsFunc(why, unsafe) {
			t.Errorf("%s: a control or format character of adminSecretRef reaches IdentityReady: %q", name, why)
		}
	}
}

// TestTheFirstRefusedPassPointsToTheRightProcedure (after lsn-security's reviewer B on eb2d6866): the pointer of the first refused
// pass names "A refused client" and asks to restore the admin of adminSecretRef on an external Keycloak (never "A new bootstrap",
// whose admin is a bootstrap-admin Secret), and names "A new bootstrap" and a given admin on a Keycloak that the operator runs.
func TestTheFirstRefusedPassPointsToTheRightProcedure(t *testing.T) {
	for ext, want := range map[string]string{
		// Adapted (F4 of lsn-main's verdict on 11809675): the keep of a refused pass is refusedRevocationStop.
		"dev-admin": "the client lsn-operator-dev is refused as gone or disabled, or half made: if you did not delete or disable it, ask " +
			"who did; " + refusedRevocationStop(bootstrapTarget{}) + "read identity.md, A refused client, " +
			"before you restore the admin of adminSecretRef; ",
		// The gate first (lsn-main's verdict on 2d669478).
		"": "the client lsn-operator-dev is refused as gone or disabled, or half made: if you did not delete or disable it, ask who did; " +
			refusedRevocationStop(bootstrapTarget{givenSecret: "x"}) + "on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, read identity.md, A " +
			"new bootstrap, before you give an admin; ",
	} {
		why := runPass(t, passCase{external: ext, clientErr: invalidClient(), adminThere: true, adminErr: wrongPassword()})
		if !strings.HasPrefix(why, want) || strings.Contains(why, "stays refused") ||
			ext != "" && (strings.Contains(why, "A new bootstrap") || strings.Contains(why, "give an admin")) {
			t.Errorf("external %q: %q", ext, why)
		}
	}
}

// TestALegacyMarkOfAnotherKeycloakKeepsTheV05Clause (after lsn-security's reviewer B on eb2d6866): the mark of the step of the
// client of v0.5 holds whatever the target (finishBootstrap runs the step on any value); after a switch from a managed Keycloak to an
// external one its value is the old marker, and a refused client on the new target still says that the delete drops that mark.
func TestALegacyMarkOfAnotherKeycloakKeepsTheV05Clause(t *testing.T) {
	for name, c := range map[string]passCase{
		"order": {clientErr: invalidClient(), adminThere: true, adminErr: wrongPassword(), refused: "url:https://kc.example.org"},
		"C6":    {clientErr: unauthorizedClient(), adminThere: true},
	} {
		c.external, c.legacy = "dev-admin", "kc-uid-of-the-managed-keycloak"
		// The residual of the former Keycloak, nothing through a former URL (the user's decision of 2026-12-26).
		if why := runPass(t, c); !strings.Contains(why, "the step of the client lsn-operator of the operator v0.5 was recorded for another Keycloak (a managed "+
			"one), or for this one under another URL or Keycloak resource (whoever may write the Secret may write "+
			"that mark: never take the former Keycloak from it): note it, since the delete drops its mark; what a "+
			"former Keycloak holds is a residual for its owner, nothing through a former URL; on a Keycloak that the "+
			"operator runs, give no admin while another platform may log in with a tagged lsn-operator here, or you cannot tell "+
			"(identity.md, The step of v0.5 on a former Keycloak)") {
			t.Errorf("%s: a mark of another Keycloak hides the v0.5 clause: %q", name, why)
		}
	}
}

// TestTheExternalV05ClauseKeepsItsGrantBounds (after lsn-security's reviewer B on eb2d6866, anchored on the canonical hand step):
// on an external Keycloak, the v0.5 clause of the order and of C6 sends the hand step to "The client of v0.5 by hand" only once the
// new bootstrap works, bars impersonation and the roles of master-realm, and deletes the client of v0.5 only once no platform of
// this Keycloak still uses it.
func TestTheExternalV05ClauseKeepsItsGrantBounds(t *testing.T) {
	const clause = "; the step of the client lsn-operator of the operator v0.5 is still to do, and the delete drops its mark: check " +
		"by hand that that client is gone; if it is there, once the new bootstrap works, follow identity.md, The client of v0.5 by " +
		"hand (never impersonation, never a role of master-realm); then delete the client lsn-operator only once no other platform " +
		"of this Keycloak, of any cluster, may still log in with it; if one may, or you cannot tell, keep it, " +
		// The stop of lsn-main's ruling on 55ee97a5, with the lever of F1 of its verdict on 11809675 (adapted).
		externalAdminLever
	for name, c := range map[string]passCase{
		"order": {clientErr: invalidClient(), adminThere: true, adminErr: wrongPassword(), refused: "url:https://kc.example.org"},
		"C6":    {clientErr: unauthorizedClient(), adminThere: true},
	} {
		c.external, c.legacy = "dev-admin", "url:https://kc.example.org"
		if why := runPass(t, c); !strings.Contains(why, clause) {
			t.Errorf("%s: %q", name, why)
		}
	}
}

// TestTheFirstRefusedPassKeepsTheV05Clause: while the step of the client of v0.5 is still to do, the pointer of the first refused
// pass already carries its clause (the delete of the Secret drops the mark on an external Keycloak), before any order shows.
func TestTheFirstRefusedPassKeepsTheV05Clause(t *testing.T) {
	for ext, want := range map[string]string{
		"dev-admin": "before you restore the admin of adminSecretRef; the step of the client lsn-operator of the operator v0.5 is " +
			"still to do, and the delete of the Secret lasuite-dev/dev-keycloak-operator-client drops its mark: check by hand that " +
			"that client is gone",
		"": "before you give an admin; the step of the client lsn-operator of the operator v0.5 is still to do: the operator " +
			"checks it again after the new bootstrap",
	} {
		marker := "kc-uid"
		if ext != "" {
			marker = "url:https://kc.example.org"
		}
		why := runPass(t, passCase{external: ext, clientErr: invalidClient(), adminThere: true, adminErr: wrongPassword(),
			legacy: marker})
		if !strings.Contains(why, want) || strings.Contains(why, "stays refused") {
			t.Errorf("external %q: %q", ext, why)
		}
	}
}

// TestTheLongestFirstRefusedPassFitsTheCap: the first refused pass, which names the Secret whose delete drops the mark of the step of
// the client of v0.5, keeps that clause and the hint whole under the cap with the longest names that the API server takes.
func TestTheLongestFirstRefusedPassFitsTheCap(t *testing.T) {
	ns := strings.Repeat("n", 63)
	for _, ext := range []string{"", dnsName253()} {
		marker := "kc-uid"
		if ext != "" {
			marker = "url:https://kc.example.org"
		}
		why := runPass(t, passCase{name: dnsName253(), ns: ns, external: ext, clientErr: invalidClient(), adminThere: true,
			adminErr: wrongPassword(), legacy: marker})
		if len(why) > maxConditionMessage || capCondition(why) != why {
			t.Errorf("external %v: %d bytes, over the cap", ext != "", len(why))
		}
		end := "ADR-0025)"
		if ext != "" {
			// Adapted (RA32-2, F1 of lsn-main's verdict on 11809675): after the stop of the mark, a statement with no ask.
			end = " is refused by Keycloak"
			i := strings.Index(why, legacyDeleteOnceStop)
			rest := strings.ToLower(why[max(i, 0):])
			if i < 0 || strings.Contains(rest, "restore") || strings.Contains(rest, "give an admin") || strings.Contains(rest, "from stdin") {
				t.Errorf("external: an ask after the stop of the mark: %q", why)
			}
		}
		if !strings.Contains(why, "of the operator v0.5 is still to do") || !strings.HasSuffix(why, end) {
			t.Errorf("external %v: %q", ext != "", why)
		}
	}
}
