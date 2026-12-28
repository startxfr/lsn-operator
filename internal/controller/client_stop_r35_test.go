/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Round 34 of lsn-main (its verdict on 55de9219, with lsn-security's R11): the text of a stopped client puts F1's lever first on an
// external Keycloak with the mark of this target (S35-1) and the gate of step d first on a Keycloak that the operator runs (S35-2);
// the bearer-only order of identity.md never revives the kept secret (RA35-3); the second read of the client after the store of the
// new secret writes nothing on any change (S-1 and its addendum). Fake data only (example.org hosts, fake-* names and values).
//
// Adopted from lsn-security's TestSec35StoppedTextOrderThenTheStep (zz_sec35_test.go), reviewer A's TestRevA35StoppedSetBackBeforeTheLever,
// TestRevA35StoppedSetBackControlLeverFirst, TestRevA35BearerOnlyKeptSecretAfterTheWayOut and TestRevA35StoppedInTheMoveAtTheLongestNames
// (zz_reva35_*_test.go), lsn-main's R3 TestR3R34StoppedCaseIIIActBeforeTheLever and R1 TestR1R34ADisableDuringTheWPatchIsOverwritten.
// Adapted anchors: the order checks are inverted (they failed as REACHED on 55de9219 and pass on the fold); the effect of the set-back
// is logged, not failed, since the set-back now comes only in the otherwise branch of the mark or after the strip of step d, where the
// step may run; the bearer-only spec follows the new order of identity.md; the disable during the W patch is now refused by the second
// read (S-1); the move's measure asserts the margins.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r35SetBack is what "its owner sets it back, in Keycloak" does: the client enabled, its service accounts on, confidential.
func r35SetBack(t *testing.T, f *keycloak.Fake) {
	t.Helper()
	c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	c.Enabled, c.ServiceAccountsEnabled, c.Public, c.BearerOnly = true, true, false, false
	if err := f.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
		t.Fatal(err)
	}
}

// r35Legacy puts a tagged lsn-operator of v0.5 in the fake, with create-realm on its service account.
func r35Legacy(t *testing.T, f *keycloak.Fake) {
	t.Helper()
	ctx := context.Background()
	id, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake-legacy", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
	if err != nil {
		t.Fatal(err)
	}
	user, err := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.AddRealmRoles(ctx, keycloak.MasterRealm, user, "create-realm"); err != nil {
		t.Fatal(err)
	}
}

const r35SetBackText = "its owner sets it back, in Keycloak"

// TestR35TheStoppedTextPutsTheLeverAndTheGateFirst (S35-1 and S35-2): a client stopped in each of the five ways, with a tagged
// lsn-operator of v0.5 there. On an external Keycloak with the mark of this target, the text opens on the clause of the mark, F1's
// lever comes before the set-back, and the set-back only after the "; otherwise, " of the mark (class a). On a Keycloak that the
// operator runs, whatever the mark, the gate of step d comes before the set-back, with "keep the mark, " when there is one (class 4).
// The pass writes nothing; what the next pass does after the set-back is logged.
func TestR35TheStoppedTextPutsTheLeverAndTheGateFirst(t *testing.T) {
	gate := "while another platform may log in with a tagged " + identity.LegacyOperatorClientID + " here, or you cannot tell: "
	strip := "give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of " +
		"step d, " + r35SetBackText
	for _, external := range []bool{true, false} {
		marks := map[string]string{"this target's mark": "<marker>"}
		if !external {
			marks = map[string]string{"no mark": "", "this target's mark": "<marker>", "a foreign mark": "kc-former-uid"}
		}
		for mname, mark := range marks {
			for _, stop := range []string{"disabled", "sa-off", "public", "bearer", "unread"} {
				ann := map[string]string{}
				if mark != "" {
					ann[annotationLegacyPending] = mark
				}
				x := r34m3New(t, r34m3World{external: external, stop: stop, ann: ann})
				r35Legacy(t, x.f)
				at := fmt.Sprintf("external %v, %s, %s", external, mname, stop)
				why, _, err := x.pass(t)
				if err != nil || x.writes() != 0 || !strings.Contains(why, "is disabled in Keycloak") {
					t.Fatalf("%s: pass 1: err %v, %d writes, why %q", at, err, x.writes(), why)
				}
				setBack := strings.Index(why, r35SetBackText)
				if setBack < 0 || strings.Count(why, r35SetBackText) != 1 {
					t.Errorf("%s: not one set-back: %q", at, why)
					continue
				}
				if external {
					lever := strings.Index(why, externalAdminLever)
					branch := strings.Index(why, legacyDeleteOnceStop+"; otherwise, ")
					if !strings.HasPrefix(why, "the step of the client "+identity.LegacyOperatorClientID) || lever < 0 || branch < 0 ||
						setBack < lever || setBack < branch {
						t.Errorf("%s: the set-back at %d is not after F1's lever (%d) and the otherwise of the mark (%d): %q", at,
							setBack, lever, branch, why)
					}
					r33CheckA(t, at, why)
				} else {
					g := strings.Index(why, gate)
					keep := strings.Contains(why, gate+"keep the mark, keep it as it is and "+strip)
					plain := strings.Contains(why, gate+"keep it as it is and "+strip)
					if g < 0 || g > setBack || (mark != "" && !keep) || (mark == "" && !plain) {
						t.Errorf("%s: the gate of step d (at %d) is not right before the set-back (at %d), keep the mark %v: %q", at,
							g, setBack, keep, why)
					}
				}
				r35SetBack(t, x.f)
				why2, note2, err2 := x.pass(t)
				t.Logf("%s: after the set-back the next pass: err %v, lsn-operator deleted %v, why %.100q, note %.100q", at, err2,
					x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil, why2, note2)
			}
		}
	}
}

// TestR35TheLeverFirstRunsNoStep (the effect of S35-1, A's control): on an external Keycloak with the mark of this target, the reader
// who follows the text in its order applies F1's lever first (deletes this platform's Secret of adminSecretRef) when another platform
// may still log in with lsn-operator; then the owner sets the client back: the next pass has no admin and runs no step.
func TestR35TheLeverFirstRunsNoStep(t *testing.T) {
	for _, stop := range []string{"disabled", "sa-off", "public"} {
		x := r34m3New(t, r34m3World{external: true, stop: stop, ann: map[string]string{annotationLegacyPending: "<marker>"}})
		r35Legacy(t, x.f)
		why, _, err := x.pass(t)
		if err != nil || !strings.HasPrefix(why, "the step of the client "+identity.LegacyOperatorClientID) {
			t.Fatalf("%s: pass 1: err %v, why %q", stop, err, why)
		}
		if err := x.c.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: x.sp.Spec.Namespace,
			Name: x.target.adminSecret}}); err != nil {
			t.Fatal(err)
		}
		r35SetBack(t, x.f)
		why, _, err = x.pass(t)
		if x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil || x.writes() != 0 {
			t.Errorf("%s: the lever first, then the set-back: the step ran or the client was written (err %v, %d writes, why %.160q)",
				stop, err, x.writes(), why)
		}
	}
}

// TestR35TheStoppedTextOfCaseIIIFromAHistory (R3's spec, on the world of TestRevB34CaseIIIActsBeforeTheLever): an external Keycloak
// with the mark of this target, the client neither recorded nor refused, the admin of adminSecretRef works, and the own client is
// disabled: the set-back comes after F1's lever and inside the otherwise branch of the mark.
func TestR35TheStoppedTextOfCaseIIIFromAHistory(t *testing.T) {
	ctx := context.Background()
	w := revb34World{external: true, mark: "own"}
	x := revb34New(t, &w)
	own := identity.OperatorClientID(x.sp.Name)
	if _, err := x.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: false, Secret: "fake",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: x.sp.Name}}); err != nil {
		t.Fatal(err)
	}
	why, ran := x.pass(t)
	if ran || !strings.Contains(why, "is disabled in Keycloak") {
		t.Fatalf("setup: ran %v, why %q", ran, why)
	}
	act := strings.Index(why, r35SetBackText)
	f1 := strings.Index(why, externalAdminLever)
	branch := strings.Index(why, legacyDeleteOnceStop+"; otherwise, ")
	if act < 0 || f1 < 0 || act < f1 || branch < 0 || act < branch {
		t.Errorf("%q at %d, F1's lever at %d, the otherwise branch of the mark at %d: %q", r35SetBackText, act, f1, branch, why)
	}
}

// r35OldLogsIn tells whether the former secret (fake-old) logs in to lsn-operator-dev, as Keycloak would answer.
func r35OldLogsIn(f *keycloak.Fake) bool {
	c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if c == nil || c.BearerOnly || c.Public || !c.ServiceAccountsEnabled {
		return false
	}
	return r34m3Own{Admin: f, f: f, cr: keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
		Secret: "fake-old"}}.Login(context.Background()) == nil
}

// TestR35TheBearerOnlyOrderNeverRevivesTheKeptSecret (RA35-3): a bearer-only client that kept its secret (a revocation). The way out
// alone writes nothing to it (E'). The order of identity.md after a revocation: disable it, bearerOnly=false, regenerate its secret
// in Keycloak, enable it, then the way out: at no step does the kept secret log in, and the next pass gives the client the new secret
// of the Secret. The control: the order of 55de9219 (the way out, then bearerOnly=false) revives it.
func TestR35TheBearerOnlyOrderNeverRevivesTheKeptSecret(t *testing.T) {
	ctx := context.Background()
	for _, external := range []bool{true, false} {
		at := fmt.Sprintf("external %v", external)
		x := r34m3New(t, r34m3World{external: external, stop: "bearer", ann: map[string]string{annotationBootstrapped: "<marker>"}})
		update := func(step string, change func(c *keycloak.OIDCClient)) {
			c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			change(c)
			if err := x.f.UpdateClient(ctx, keycloak.MasterRealm, *c); err != nil {
				t.Fatal(err)
			}
			if r35OldLogsIn(x.f) {
				t.Errorf("%s: after %s, the kept secret logs in", at, step)
			}
		}
		update("the disable", func(c *keycloak.OIDCClient) { c.Enabled = false })
		update("bearerOnly=false", func(c *keycloak.OIDCClient) { c.BearerOnly = false })
		update("the regenerate", func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" })
		update("the enable", func(c *keycloak.OIDCClient) { c.Enabled = true })
		if err := x.c.Delete(ctx, x.creds(t)); err != nil { // the way out
			t.Fatal(err)
		}
		why, _, err := x.pass(t)
		c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		stored := string(x.creds(t).Data[keyClientSecret])
		if err != nil || why != "" || r35OldLogsIn(x.f) || c.Secret != stored || c.Secret == "fake-regenerated" {
			t.Errorf("%s: after the way out: err %v, why %.120q, the client holds the secret of the Secret %v", at, err, why,
				c.Secret == stored)
		}
		// The control: the order of 55de9219.
		y := r34m3New(t, r34m3World{external: external, stop: "bearer", ann: map[string]string{annotationBootstrapped: "<marker>"}})
		if err := y.c.Delete(ctx, y.creds(t)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := y.pass(t); err != nil {
			t.Fatal(err)
		}
		k := y.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		k.BearerOnly = false
		if err := y.f.UpdateClient(ctx, keycloak.MasterRealm, *k); err != nil {
			t.Fatal(err)
		}
		if y.writes() != 0 || !r35OldLogsIn(y.f) {
			t.Errorf("%s: control: the former order did not revive the kept secret (%d writes)", at, y.writes())
		}
	}
}

// TestR35TheStoppedTextInTheMoveAtTheLongestNames (the measure that lsn-main asked for, after A's spec): the text of a stopped client
// inside the reason and the note of the move, at the longest names (platform 253, namespace 63, adminSecretRef of 14, 253 and 3800
// bytes), both targets, every mark: the platform condition is whole, and the safety clauses (the doubt, stoppedNever, F4's take-out,
// the gate of step d, F1's lever, the stop of the mark) end in the copy of a Suite tag30Margin bytes before the cap. Least margins
// logged.
func TestR35TheStoppedTextInTheMoveAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	own := identity.OperatorClientID(name)
	limit := maxConditionMessage - tag30Margin
	clauses := map[string]string{"the doubt": strings.TrimSuffix(revocationStop, "; if not: "), "stoppedNever": stoppedNever,
		"the take-out": "answers NotFound); if it cannot be taken out", "the stop of the mark": legacyDeleteOnceStop,
		"F1's lever": externalAdminLever, "the gate of step d": "otherwise, after the strip of step d, " + r35SetBackText}
	least, leastAt, platform := 1<<30, "", 1<<30
	for _, external := range []bool{true, false} {
		refs := []string{"fake-admin-ref", dnsName253(), strings.Repeat("s", 3800)}
		if !external {
			refs = []string{""}
		}
		for _, ref := range refs {
			for _, mark := range []string{"", "own", "foreign"} {
				tg := managedTarget(sp, kc)
				if external {
					tg = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, ref)
				}
				creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
					Annotations: map[string]string{}}}
				switch mark {
				case "own":
					creds.Annotations[annotationLegacyPending] = tg.marker
				case "foreign":
					creds.Annotations[annotationLegacyPending] = "url:https://old.example.org"
				}
				tg.creds = creds
				stopped := stoppedText(tg, own)
				for wrap, text := range map[string]string{
					"the stopped text": stopped,
					"the move's reason": "the client " + capText(identity.LegacyOperatorClientID) + " of the operator v0.5 does " +
						"not work, and its own client " + own + " cannot be bootstrapped: " + stopped,
					"the move's note": "still on the client " + capText(identity.LegacyOperatorClientID) + " of the operator v0.5, " +
						"which the platforms of one Keycloak share; " + own + " cannot be bootstrapped yet: " + stopped,
				} {
					at := fmt.Sprintf("%s, external %v, ref %d, mark %q", wrap, external, len(ref), mark)
					if capCondition(text) != text {
						t.Errorf("%s: the platform condition is cut: %d bytes", at, len(text))
					}
					platform = min(platform, maxConditionMessage-len(text))
					for cname, c := range clauses {
						i := strings.LastIndex(text, c)
						if i < 0 {
							continue
						}
						end := tag44SuitePrefix + i + len(c)
						if limit-end < least {
							least, leastAt = limit-end, at+", "+cname
						}
						if end > limit {
							t.Errorf("%s: %s ends at %d in the copy of a Suite, past %d", at, cname, end, limit)
						}
					}
				}
			}
		}
	}
	t.Logf("the stopped text, alone and in the move: least margin over the reserve %d at %s; least platform margin %d", least,
		leastAt, platform)
}

// r35ReadAdmin answers the reads of lsn-operator-dev in turn: the n-th read runs reads[n] first (a change in Keycloak), or answers
// its error.
type r35ReadAdmin struct {
	keycloak.Admin
	n     *int
	reads map[int]func() error
}

func (a r35ReadAdmin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == "lsn-operator-dev" {
		*a.n++
		if f := a.reads[*a.n]; f != nil {
			if err := f(); err != nil {
				return nil, err
			}
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestR35TheSecondReadWritesNothingOnAChange (S-1 and its addendum): the client is read again after W stored the new secret. A change
// made between the two reads, or an error of the second read, writes nothing to Keycloak: a disable, its service accounts off, public,
// bearer-only, a delete (NotFound), a delete and a remake (another ID), a remake by another owner or untagged, no
// answer, 401, 403. A stop gets the text of a stopped client; the Secret then keeps the new secret, not marked bootstrapped. The control:
// with no change, the update goes to the ID of the second read. A change in place (the same ID: untagged, another owner, the owner of
// v0.5) and an unread state at the second read only are in TestR36InPlaceChangesBetweenTheReads.
func TestR35TheSecondReadWritesNothingOnAChange(t *testing.T) {
	ctx := context.Background()
	type change struct {
		run     func(f *keycloak.Fake) error
		stopped bool
	}
	set := func(fn func(c *keycloak.OIDCClient)) func(f *keycloak.Fake) error {
		return func(f *keycloak.Fake) error {
			c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			fn(c)
			return f.UpdateClient(ctx, keycloak.MasterRealm, *c)
		}
	}
	remake := func(attrs map[string]string) func(f *keycloak.Fake) error {
		return func(f *keycloak.Fake) error {
			c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			if err := f.DeleteClient(ctx, keycloak.MasterRealm, c.ID); err != nil {
				return err
			}
			_, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Enabled: true,
				ServiceAccountsEnabled: true, Secret: "fake-other", Attributes: attrs})
			return err
		}
	}
	answer := func(err error) func(*keycloak.Fake) error { return func(*keycloak.Fake) error { return err } }
	changes := map[string]change{
		"a disable":            {run: set(func(c *keycloak.OIDCClient) { c.Enabled = false }), stopped: true},
		"service accounts off": {run: set(func(c *keycloak.OIDCClient) { c.ServiceAccountsEnabled = false }), stopped: true},
		"public":               {run: set(func(c *keycloak.OIDCClient) { c.Public = true }), stopped: true},
		"bearer-only":          {run: set(func(c *keycloak.OIDCClient) { c.BearerOnly = true }), stopped: true},
		"a delete": {run: func(f *keycloak.Fake) error {
			return f.DeleteClient(ctx, keycloak.MasterRealm, f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").ID)
		}},
		"a remake":                  {run: remake(map[string]string{keycloak.ManagedAttribute: "dev"})},
		"a remake by another owner": {run: remake(map[string]string{keycloak.ManagedAttribute: "fake-other-platform"})},
		"a remake untagged":         {run: remake(nil)},
		"no answer":                 {run: answer(keycloak.TransportError("read the client", context.DeadlineExceeded))},
		"401":                       {run: answer(&keycloak.Error{Op: "read the client", Status: 401})},
		"403":                       {run: answer(&keycloak.Error{Op: "read the client", Status: 403})},
		"none (the control)":        {},
	}
	for _, external := range []bool{true, false} {
		for cname, ch := range changes {
			at := fmt.Sprintf("external %v, %s", external, cname)
			x := r34m3New(t, r34m3World{external: external, ann: map[string]string{annotationBootstrapped: "fake-other"}})
			first := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev").ID
			n := 0
			reads := map[int]func() error{}
			if ch.run != nil {
				run := ch.run
				reads[2] = func() error { return run(x.f) }
			}
			inner := x.r.NewKeycloakAdmin
			x.r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
				a, err := inner(cfg, cr)
				if _, ok := cr.(keycloak.AdminPassword); ok && err == nil {
					return r35ReadAdmin{Admin: a, n: &n, reads: reads}, nil
				}
				return a, err
			}
			why, _, err := x.pass(t)
			creds := x.creds(t)
			stored := string(creds.Data[keyClientSecret])
			if ch.run == nil {
				c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
				if err != nil || why != "" || n < 2 || x.writes() != 1 || c == nil || c.ID != first || c.Secret != stored {
					t.Errorf("%s: err %v, why %q, %d reads, %d writes", at, err, why, n, x.writes())
				}
				continue
			}
			if err != nil || why == "" || x.writes() != 0 || n != 2 {
				t.Errorf("%s: err %v, %d reads, %d writes, why %.200q", at, err, n, x.writes(), why)
			}
			if ch.stopped != strings.Contains(why, "is disabled in Keycloak, its service accounts are off") {
				t.Errorf("%s: the text of a stopped client %v, want %v: %.200q", at, !ch.stopped, ch.stopped, why)
			}
			if stored == "fake-old" || creds.Annotations[annotationBootstrapped] != "fake-other" {
				t.Errorf("%s: the Secret does not hold W's new secret, unmarked: %v", at, creds.Annotations)
			}
			if c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c != nil && c.Secret == stored {
				t.Errorf("%s: the new secret reached Keycloak", at)
			}
		}
	}
}

// TestR35ADisableDuringTheWPatchIsKept (R1's spec, inverted by S-1): a person disables lsn-operator-dev while the pass waits for the
// API server to answer the W patch of the Secret (after the first read of the client, before the update): the second read sees it,
// and the client stays disabled. The control: the same disable made before the pass is respected (E).
func TestR35ADisableDuringTheWPatchIsKept(t *testing.T) {
	for _, during := range []bool{false, true} {
		x := r34m3New(t, r34m3World{external: true, ann: map[string]string{annotationBootstrapped: "fake-other"}})
		disable := func() {
			c := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
			c.Enabled = false
			if err := x.f.UpdateClient(context.Background(), keycloak.MasterRealm, *c); err != nil {
				t.Fatal(err)
			}
		}
		if !during {
			disable()
		}
		done := false
		inner := x.r.Client.(client.WithWatch)
		x.r.Client = interceptor.NewClient(inner, interceptor.Funcs{Patch: func(ctx context.Context, cl client.WithWatch,
			obj client.Object, p client.Patch, opts ...client.PatchOption) error {
			if during && !done && obj.GetName() == identity.OperatorClientSecretName("dev") {
				done = true
				disable()
			}
			return cl.Patch(ctx, obj, p, opts...)
		}})
		why, _, err := x.pass(t)
		after := x.f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
		if err != nil || after.Enabled || x.writes() != 0 || !strings.Contains(why, stoppedNever) || during != done {
			t.Errorf("during %v: err %v, enabled after %v, %d writes, why %.120q", during, err, after.Enabled, x.writes(), why)
		}
	}
}

// TestR35TheSecondReadIsTheSameFindClient: the second read goes through the admin of the pass (the same FindClient), never another
// reader, so an error of that admin reaches it.
func TestR35TheSecondReadIsTheSameFindClient(t *testing.T) {
	x := r34m3New(t, r34m3World{ann: map[string]string{annotationBootstrapped: "fake-other"}})
	n := 0
	inner := x.r.NewKeycloakAdmin
	x.r.NewKeycloakAdmin = func(cfg keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, cr)
		if _, ok := cr.(keycloak.AdminPassword); ok && err == nil {
			return r35ReadAdmin{Admin: a, n: &n, reads: map[int]func() error{2: func() error { return errors.New("fake: no read") }}},
				nil
		}
		return a, err
	}
	why, _, err := x.pass(t)
	if err != nil || n != 2 || x.writes() != 0 || !strings.Contains(why, "cannot read the lsn-operator client") {
		t.Errorf("err %v, %d reads, %d writes, why %.160q", err, n, x.writes(), why)
	}
}

// TestR35TheRecordedPassAsksNothingThatRunsTheStep (the condition of lsn-main's ruling on the anchor of r33CheckA): on an external
// Keycloak with the mark of this target, a client recorded as refused (disabled or deleted), a tagged lsn-operator of v0.5 there, and
// the admin of adminSecretRef missing. The first refused pass asks to read A refused client before the restore of that admin, before
// F1's lever (r33RecordedHead keeps F4's take-out as the anchor; accepted by lsn-main and lsn-security for those texts only). That
// order is harmless while the client stays refused:
//   - (a) the client still refused, once the reader restores the admin, the next passes write nothing to Keycloak and run no step:
//     lsn-operator stays;
//   - (b) once the Secret of the client is deleted (the way out), the mark is gone, and neither that pass nor the next runs the step;
//   - (c) the designed flow, pinned so that "no step after a restore" is never read as general: once the client works again (its
//     owner enables it) with the admin restored, the record is cleared and the step of the mark runs with that admin, by design: in
//     the recorded text the ask of the restore comes before F1's lever, and the restore, the owner's enable and the next pass run the
//     step (the order of that text is on lsn-main's v0.12 list).
func TestR35TheRecordedPassAsksNothingThatRunsTheStep(t *testing.T) {
	ctx := context.Background()
	for _, stop := range []string{"disabled", "deleted"} {
		x := r34m3New(t, r34m3World{external: true, stop: stop,
			ann: map[string]string{annotationBootstrapped: "<marker>", annotationLegacyPending: "<marker>"}})
		r35Legacy(t, x.f)
		legacyThere := func() bool { return x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil }
		admin := &corev1.Secret{}
		if err := x.c.Get(ctx, client.ObjectKey{Namespace: x.sp.Spec.Namespace, Name: x.target.adminSecret}, admin); err != nil {
			t.Fatal(err)
		}
		if err := x.c.Delete(ctx, admin.DeepCopy()); err != nil {
			t.Fatal(err)
		}
		why, _, err := x.pass(t)
		if err != nil || !strings.Contains(why, r33RecordedHead) || !strings.Contains(why, "before you restore the admin") {
			t.Fatalf("%s: pass 1 is not the recorded text that asks for the restore: err %v, why %q", stop, err, why)
		}
		// (a) The reader restores the admin of adminSecretRef; the client stays refused.
		if err := x.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: admin.Namespace, Name: admin.Name},
			Data: admin.Data}); err != nil {
			t.Fatal(err)
		}
		for pass := 2; pass <= 3; pass++ {
			why, _, err := x.pass(t)
			if err != nil || x.writes() != 0 || !legacyThere() || !strings.Contains(why, refusedGateWhy) {
				t.Errorf("%s, (a) pass %d after the restore: err %v, %d writes, lsn-operator there %v, why %.160q", stop, pass, err,
					x.writes(), legacyThere(), why)
			}
		}
		// (b) The way out: the delete of the Secret of the client drops the mark.
		if err := x.c.Delete(ctx, x.creds(t)); err != nil {
			t.Fatal(err)
		}
		for pass := 4; pass <= 5; pass++ {
			why, note, err := x.pass(t)
			if err != nil || !legacyThere() || x.creds(t).Annotations[annotationLegacyPending] != "" {
				t.Errorf("%s, (b) pass %d after the way out: err %v, lsn-operator there %v, mark %q, why %.120q, note %.120q", stop,
					pass, err, legacyThere(), x.creds(t).Annotations[annotationLegacyPending], why, note)
			}
		}
	}
	// (c) The admin restored and the client enabled again by its owner: the record is cleared, and the step of the mark runs.
	x := r34m3New(t, r34m3World{external: true, stop: "disabled",
		ann: map[string]string{annotationBootstrapped: "<marker>", annotationLegacyPending: "<marker>"}})
	r35Legacy(t, x.f)
	admin := &corev1.Secret{}
	if err := x.c.Get(ctx, client.ObjectKey{Namespace: x.sp.Spec.Namespace, Name: x.target.adminSecret}, admin); err != nil {
		t.Fatal(err)
	}
	if err := x.c.Delete(ctx, admin.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	if why, _, err := x.pass(t); err != nil || !strings.Contains(why, r33RecordedHead) {
		t.Fatalf("(c) pass 1: err %v, why %q", err, why)
	}
	if err := x.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: admin.Namespace, Name: admin.Name},
		Data: admin.Data}); err != nil {
		t.Fatal(err)
	}
	r35SetBack(t, x.f)
	why, note, err := x.pass(t)
	gone := x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	if err != nil || !gone || x.creds(t).Annotations[annotationClientRefused] != "" {
		t.Errorf("(c) the client works again and the admin is back: err %v, lsn-operator deleted %v, record %q, why %.160q, note %.160q",
			err, gone, x.creds(t).Annotations[annotationClientRefused], why, note)
	}
}
