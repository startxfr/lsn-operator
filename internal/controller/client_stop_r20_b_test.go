/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's R11 on 3fbec79a (zz_revb20_test.go), with the doc anchors adapted to the wording of the fold where said.

// Reviewer B (RBAC and failure modes) of the gate on 3fbec79a: the optimistic lock of markBootstrapped (Q4 of lsn-main), the gone
// semantics of the move, invalid_request, the new case of clientWorks, and capProof. Fake data only (example.org, "fake" values).

import (
	"context"
	"math/rand/v2"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revB20Writer arms a writer of the Secret of the client of the operator that acts right before the record of a bootstrap or of a
// move (the patch whose object carries the bootstrapped-in marker), on the first limit of them: a person or a tool that writes an
// annotation, or the clientSecret, in the window of a pass.
func revB20Writer(t *testing.T, d *d3, marker string, limit int, write func(cur *corev1.Secret)) *int {
	t.Helper()
	n := 0
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		s, ok := obj.(*corev1.Secret)
		if !ok || n >= limit || s.Name != identity.OperatorClientSecretName("dev") || s.Annotations[annotationBootstrapped] != marker {
			return
		}
		n++
		cur := mustCreds(t, d)
		if cur.Annotations == nil {
			cur.Annotations = map[string]string{}
		}
		write(cur)
		if err := d.c.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}}
	return &n
}

func revB20Logs(d *d3, creds keycloak.ClientCredentials) bool {
	return keycloak26{Admin: d.fake, f: d.fake, creds: creds}.Login(context.Background()) == nil
}

// Q4, path 1: the plain bootstrap. bootstrapWith wrote the clientSecret of the Secret into Keycloak, then the record conflicts. Keycloak
// holds the secret that the pass read; the Secret holds it too, or what the other writer wrote. No admin goes in that pass. The next
// pass bootstraps again with the clientSecret that the Secret holds then, records it, and only then retires the initial admin.
func TestRevB20Q4PlainBootstrapConflict(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, hand := range []bool{false, true} {
			label := map[bool]string{true: "managed", false: "external"}[managed] + map[bool]string{true: ", clientSecret written",
				false: ", an annotation written"}[hand]
			d := newD3(t)
			withKeycloak26(d)
			ctx := context.Background()
			tg := testTarget()
			if managed {
				tg = managedTarget(d.sp, d.kc)
			}
			n := revB20Writer(t, d, tg.marker, 1, func(cur *corev1.Secret) {
				cur.Annotations["example.org/touched"] = "fake"
				if hand {
					cur.Data[keyClientSecret] = []byte("fake-hand-secret")
				}
			})
			if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg); !apierrors.IsConflict(err) || *n != 1 {
				t.Fatalf("%s: the record over a write since the read: %v (writes %d), want a conflict", label, err, *n)
			}
			s := mustCreds(t, d)
			inKC := mustClient(t, d.fake, "lsn-operator-dev").Secret
			t.Logf("%s, after the conflict: Secret clientSecret == Keycloak's: %v, recorded %q, initial admin disabled %v", label,
				string(s.Data[keyClientSecret]) == inKC, s.Annotations[annotationBootstrapped],
				d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
			if s.Annotations[annotationBootstrapped] != "" || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
				(string(s.Data[keyClientSecret]) == inKC) == hand {
				t.Errorf("%s: after the conflict: recorded %q, initial admin disabled %v, Secret and Keycloak agree %v", label,
					s.Annotations[annotationBootstrapped], d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"),
					string(s.Data[keyClientSecret]) == inKC)
			}
			why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
			s = mustCreds(t, d)
			own := keycloak.ClientCredentials{ClientID: string(s.Data[keyClientID]), Secret: string(s.Data[keyClientSecret])}
			if err != nil || why != "" || s.Annotations[annotationBootstrapped] != tg.marker || !revB20Logs(d, own) ||
				s.Annotations["example.org/touched"] != "fake" || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") != managed {
				t.Errorf("%s: the next pass: why %q err %v, recorded %q, the Secret logs in %v, the other write kept %v, initial admin "+
					"disabled %v", label, why, err, s.Annotations[annotationBootstrapped], revB20Logs(d, own),
					s.Annotations["example.org/touched"] == "fake", d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
			}
		}
	}
}

// Q4, path 2: the move. bootstrapWith made lsn-operator-dev with a fresh random secret S1 and giveLegacyRoles copied the roles of
// lsn-operator, then the record conflicts. Keycloak holds S1, which no Secret holds; the Secret still names lsn-operator, which still
// logs in and still holds its roles; no mark; no admin goes. The next pass realigns lsn-operator-dev to a new S2, records S2 with the
// mark, and runs the step. Also the gone move (lsn-operator absent).
func TestRevB20Q4MoveConflict(t *testing.T) {
	for _, managed := range []bool{false, true} {
		for _, there := range []bool{true, false} {
			label := map[bool]string{true: "managed", false: "external"}[managed] + map[bool]string{true: ", lsn-operator logs in",
				false: ", lsn-operator gone"}[there]
			d := newD3(t)
			withKeycloak26(d)
			ctx := context.Background()
			tg := testTarget()
			if managed {
				tg = managedTarget(d.sp, d.kc)
			}
			if there {
				legacyClientOfV05(t, d)
				grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			}
			v05Secret(t, d, "shared")
			n := revB20Writer(t, d, tg.marker, 1, func(cur *corev1.Secret) { cur.Annotations["example.org/touched"] = "fake" })
			if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg); !apierrors.IsConflict(err) || *n != 1 {
				t.Fatalf("%s: the record of the move over a write since the read: %v (writes %d), want a conflict", label, err, *n)
			}
			s := mustCreds(t, d)
			s1 := mustClient(t, d.fake, "lsn-operator-dev").Secret
			legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "shared"}
			oldThere := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
			t.Logf("%s, after the conflict: Secret names %q, S1 in the Secret %v, lsn-operator there %v and logs in %v, roles copied %v, "+
				"mark %q, initial admin disabled %v", label, s.Data[keyClientID], string(s.Data[keyClientSecret]) == s1, oldThere,
				revB20Logs(d, legacy), holdsRealm(heldRoles(t, d), "acme-realm"), s.Annotations[annotationLegacyPending],
				d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
			if string(s.Data[keyClientID]) != identity.LegacyOperatorClientID || string(s.Data[keyClientSecret]) != "shared" ||
				s1 == "shared" || oldThere != there || there && !revB20Logs(d, legacy) || s.Annotations[annotationLegacyPending] != "" ||
				d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
				t.Errorf("%s: the state after the conflict", label)
			}
			why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
			s = mustCreds(t, d)
			s2 := mustClient(t, d.fake, "lsn-operator-dev").Secret
			own := keycloak.ClientCredentials{ClientID: string(s.Data[keyClientID]), Secret: string(s.Data[keyClientSecret])}
			if err != nil || why != "" || own.ClientID != "lsn-operator-dev" || own.Secret != s2 || s2 == s1 || !revB20Logs(d, own) ||
				d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
				s.Annotations[annotationLegacyPending] != "" || there && !holdsRealm(heldRoles(t, d), "acme-realm") ||
				d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") != managed {
				t.Errorf("%s: the next pass: why %q err %v note %.200q, client %q, S2 recorded %v, S2 != S1 %v, logs in %v, lsn-operator "+
					"there %v, mark %q, initial admin disabled %v", label, why, err, note, own.ClientID, own.Secret == s2, s2 != s1,
					revB20Logs(d, own), d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil,
					s.Annotations[annotationLegacyPending], d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
			}
		}
	}
}

// Q4: a writer at every pass. Each pass conflicts, realigns lsn-operator-dev to a new secret, deletes nothing and retires nothing; the
// platform keeps working on lsn-operator. Once the writer stops, the next pass moves.
func TestRevB20Q4ConflictAtEveryPassOnlyDelays(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	tg := managedTarget(d.sp, d.kc)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	const conflicts = 5
	i := 0
	n := revB20Writer(t, d, tg.marker, conflicts, func(cur *corev1.Secret) {
		i++
		cur.Annotations["example.org/touched"] = strings.Repeat("x", i)
	})
	seen := map[string]bool{}
	for pass := range conflicts {
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg); !apierrors.IsConflict(err) {
			t.Fatalf("pass %d: %v, want a conflict", pass, err)
		}
		seen[mustClient(t, d.fake, "lsn-operator-dev").Secret] = true
		s := mustCreds(t, d)
		if string(s.Data[keyClientID]) != identity.LegacyOperatorClientID || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") ||
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil ||
			!revB20Logs(d, keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID, Secret: "shared"}) {
			t.Fatalf("pass %d: acted on a conflict", pass)
		}
	}
	why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" || *n != conflicts {
		t.Fatalf("after the writer stops: why %q err %v writes %d", why, err, *n)
	}
	t.Logf("%d conflicts, %d distinct secrets of lsn-operator-dev written to Keycloak meanwhile", conflicts, len(seen))
	if len(seen) != conflicts {
		t.Errorf("each conflicting pass realigns the client with its own fresh secret: %d distinct of %d", len(seen), conflicts)
	}
}

// staleReader answers the Secret of the client of the operator with a copy read before a write, for its first n reads (a reader that
// lags); every other read goes through.
type staleReader struct {
	client.Reader
	stale *corev1.Secret
	n     *int
}

func (r staleReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if s, ok := obj.(*corev1.Secret); ok && *r.n > 0 && key.Name == identity.OperatorClientSecretName("dev") {
		*r.n--
		r.stale.DeepCopyInto(s)
		return nil
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// Q4: a read with an old resourceVersion conflicts at every pass while the reader lags, and never acts; the first fresh read moves.
func TestRevB20Q4ALaggingReadConflictsUntilFresh(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	stale := mustCreds(t, d)
	cur := mustCreds(t, d)
	cur.Annotations = map[string]string{"example.org/touched": "fake"}
	if err := d.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	lag := 3
	d.r.APIReader = staleReader{Reader: d.c, stale: stale, n: &lag}
	for pass := range 3 {
		if _, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, testTarget()); !apierrors.IsConflict(err) {
			t.Fatalf("pass %d with a lagging read: %v, want a conflict", pass, err)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Fatalf("pass %d: lsn-operator deleted on a lagging read", pass)
		}
	}
	why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, testTarget())
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Errorf("the first fresh read: why %q err %v", why, err)
	}
}

// Q4: an object with no resourceVersion (never from the API server) makes markBootstrapped fail before any write, never a write
// without the lock.
func TestRevB20Q4NoResourceVersionFailsBeforeAnyWrite(t *testing.T) {
	d := newD3(t)
	v05Secret(t, d, "shared")
	before := mustCreds(t, d)
	creds := before.DeepCopy()
	creds.ResourceVersion = ""
	err := d.r.markBootstrapped(context.Background(), creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
		Secret: "fake-own"}, testTarget().marker, false, setLegacyMark)
	after := mustCreds(t, d)
	t.Logf("markBootstrapped with no resourceVersion: %v", err)
	if err == nil || apierrors.IsConflict(err) || after.ResourceVersion != before.ResourceVersion ||
		string(after.Data[keyClientID]) != identity.LegacyOperatorClientID {
		t.Errorf("err %v, written %v", err, after.ResourceVersion != before.ResourceVersion)
	}
}

// The clear of markBootstrapped removes a mark of this target only, never a mark of another Keycloak (a defence in depth: the move
// never asks for a clear on a foreign mark, so no spec of the move reaches it).
func TestRevB20TheClearKeepsAForeignMark(t *testing.T) {
	const foreign = "url:https://old.example.org"
	for _, c := range []struct {
		mark string
		step legacyMark
		want string
	}{
		{foreign, clearLegacyMark, foreign},
		{"url:https://kc.example.org", clearLegacyMark, ""},
		{"url:https://kc.example.org", keepLegacyMark, "url:https://kc.example.org"},
		{"", setLegacyMark, "url:https://kc.example.org"},
		{"", clearLegacyMark, ""},
	} {
		d := newD3(t)
		markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", c.mark)
		if err := d.r.markBootstrapped(context.Background(), mustCreds(t, d), keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
			Secret: "fake-own"}, testTarget().marker, false, c.step); err != nil {
			t.Fatal(err)
		}
		if got := d.annotations()[annotationLegacyPending]; got != c.want {
			t.Errorf("mark %q, step %d: %q, want %q", c.mark, c.step, got, c.want)
		}
	}
}

// revB20Vanishing removes the client of v0.5 right before the first lookup of it by an admin, and makes it again (tagged true, as a
// v0.5 of another cluster does, with the roles of that cluster's realm) right before the second one.
type revB20Vanishing struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
	deletes *int // deletes of the client lsn-operator by the operator (adapted, below)
}

// DeleteClient counts the deletes of the client lsn-operator (adapted: see TestRevB20AGoneVerdictOfTheSecondLoginLeavesNoMark).
func (a revB20Vanishing) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		*a.deletes++
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

func (a revB20Vanishing) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.lookups++
		switch *a.lookups {
		case 1:
			a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		case 2:
			_, _ = a.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
				Enabled: true, Secret: "fake-other-cluster", ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
			grantRoles(a.f, identity.LegacyOperatorClientID, "fake-oc-realm")
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// FINDING (S2 does not hold on the second gone verdict). The login of lsn-operator works at the start of the pass, then the lookup of
// giveLegacyRoles does not find it and the second login gets invalid_client: Keycloak said that it is gone, and giveLegacyRoles moves
// on ("refused: gone, the way out"), but gone stays false, so the move SETS the mark, and the step of finishBootstrap in the same pass
// copies from and deletes an lsn-operator that appeared after that verdict (here made again by another cluster's v0.5, with the roles
// of its realm). Safe expectation, as for the gone of legacyGone (TestAGoneMoveLeavesNoMark): no mark, nothing copied from or deleted
// on a client that the pass found gone.
func TestRevB20AGoneVerdictOfTheSecondLoginLeavesNoMark(t *testing.T) {
	d := newD3(t)
	lookups, deletes := 0, 0
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		a, err := inner(cfg, creds)
		return revB20Vanishing{Admin: a, f: d.fake, lookups: &lookups, deletes: &deletes}, err
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget())
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: why %q err %v", why, err)
	}
	// Adapted (lsn-operator, fold of 3fbec79a): the client is made again at the second lookup of lsn-operator, which only the step
	// of finishBootstrap does; once the gone verdict leaves no mark, that lookup never comes, so "absent at the end" no longer means
	// "deleted by the operator". The spec counts the deletes of lsn-operator by the operator instead, and asks for no mark and no
	// second lookup: no step at all on a client that the pass found gone. Nothing is weakened: the step that the fix stops is the
	// only path to a delete or a copy.
	deleted := deletes > 0
	copied := holdsRealm(heldRoles(t, d), "fake-oc-realm")
	if mark := d.annotations()[annotationLegacyPending]; mark != "" || lookups > 1 {
		t.Errorf("a gone verdict of the second login: mark %q, %d lookups of lsn-operator (the step ran)", mark, lookups)
	}
	t.Logf("lookups %d, mark %q, the lsn-operator that appeared deleted %v, its roles copied %v, note %.160q", lookups,
		d.annotations()[annotationLegacyPending], deleted, copied, note)
	if deleted || copied {
		t.Errorf("a client that the pass found gone (lookup not found, then invalid_client) and that appeared after it: deleted %v, "+
			"the roles of another cluster's realm copied %v", deleted, copied)
	}
}

// revB20Realm is the client of the operator, which logs in, on an Admin API that answers the read of the check realm with err.
type revB20Realm struct {
	keycloak26
	err error
}

func (a revB20Realm) GetRealm(context.Context, string) (*keycloak.Realm, error) { return nil, a.err }

// The new case of clientWorks: every answer of the Admin API that is not its refusal ends the pass with the reason and the clause of
// the mark (when there is one): no admin logs in, the Secret is not written, the client is not realigned, and the reason never reads
// as a sentinel of logsIn. The same set-up with Keycloak's own 401 is the control: a refusal, which an admin then makes again.
func TestRevB20TheNoRefusalReasonsOfTheAdminAPIChangeNothingButTheText(t *testing.T) {
	answers := map[string]error{
		"no answer":                 keycloak.TransportError("get realm", context.DeadlineExceeded),
		"503":                       &keycloak.Error{Op: "get realm", Status: http.StatusServiceUnavailable},
		"401 not Keycloak's":        &keycloak.Error{Op: "get realm", Status: http.StatusUnauthorized},
		"a refused login":           &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "invalid_client"},
		"a login 400":               &keycloak.Error{Op: "log in", Status: 400, Login: true, LoginError: "invalid_request"},
		"a 403 page":                &keycloak.Error{Op: "get realm", Status: http.StatusForbidden},
		"a 500 with Keycloak JSON":  &keycloak.Error{Op: "get realm", Status: 500, JSONBody: true, KeycloakError: "fake"},
		"control: Keycloak's 401":   &keycloak.Error{Op: "get realm", Status: 401, JSONBody: true, KeycloakError: "HTTP 401 Unauthorized"},
		"a 401 with another object": &keycloak.Error{Op: "get realm", Status: 401, JSONBody: true, KeycloakError: "fake"},
	}
	for _, managed := range []bool{false, true} {
		for _, mark := range []string{"", "this", "url:https://old.example.org"} {
			for name, answer := range answers {
				d := newD3(t)
				ctx := context.Background()
				tg := testTarget()
				if managed {
					tg = managedTarget(d.sp, d.kc)
				}
				if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
					Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
					Attributes: map[string]string{keycloak.ManagedAttribute: "dev"}}); err != nil {
					t.Fatal(err)
				}
				m := mark
				if mark == "this" {
					m = tg.marker
				}
				markedOperatorSecret(t, d, "lsn-operator-dev", "fake", m)
				s := mustCreds(t, d)
				s.Annotations[annotationBootstrapped] = tg.marker
				if err := d.c.Update(ctx, s); err != nil {
					t.Fatal(err)
				}
				version := mustCreds(t, d).ResourceVersion
				inner := d.r.NewKeycloakAdmin
				d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
					if cc, ok := creds.(keycloak.ClientCredentials); ok {
						return revB20Realm{keycloak26{Admin: d.fake, f: d.fake, creds: cc}, answer}, nil
					}
					return inner(cfg, creds)
				}
				why, _, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
				label := map[bool]string{true: "managed", false: "external"}[managed] + ", mark " + mark + ", " + name
				if strings.HasPrefix(name, "control") {
					if err != nil || len(d.logins) == 0 {
						t.Errorf("%s: a refusal of the Admin API is not made again: err %v why %q", label, err, why)
					}
					continue
				}
				if err != nil || why == "" || why == errRefused || why == errWrongSecret {
					t.Errorf("%s: err %v why %q", label, err, why)
					continue
				}
				if len(d.logins) != 0 || mustCreds(t, d).ResourceVersion != version || mustClient(t, d.fake, "lsn-operator-dev").Secret != "fake" {
					t.Errorf("%s: admins %v, Secret written %v, realigned %v", label, d.logins,
						mustCreds(t, d).ResourceVersion != version, mustClient(t, d.fake, "lsn-operator-dev").Secret != "fake")
				}
				if said := strings.Contains(why, "the step of the client lsn-operator of the operator v0.5"); said != (mark != "") {
					t.Errorf("%s: the clause of the mark said %v: %q", label, said, why)
				}
			}
		}
	}
}

// invalid_request of the client of the Secret in the move, whatever its client id (exact, with a newline, at the bound of capText,
// with a bidi control) or its status: a wait, before any admin logs in; nothing made, copied, marked or written. The comparison of
// legacyRefusedWhy holds for every id (the reason says the stop), and a 400 invalid_request is no verdict, also a wait.
func TestRevB20InvalidRequestInTheMoveIsAlwaysAWait(t *testing.T) {
	ids := []string{identity.LegacyOperatorClientID, identity.LegacyOperatorClientID + "\n", strings.Repeat("x", 300),
		"\u202e" + identity.LegacyOperatorClientID, strings.Repeat("é", 200)}
	for _, managed := range []bool{false, true} {
		for _, status := range []int{401, 400} {
			for _, id := range ids {
				d := newD3(t)
				ctx := context.Background()
				tg := testTarget()
				if managed {
					tg = managedTarget(d.sp, d.kc)
					d.give()
				}
				legacyClientOfV05(t, d)
				grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
				operatorSecret(t, d, id, "shared")
				version := mustCreds(t, d).ResourceVersion
				answer := &keycloak.Error{Op: "log in", Status: status, Login: true, Message: "invalid_request", LoginError: "invalid_request"}
				inner := d.r.NewKeycloakAdmin
				d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
					if _, ok := creds.(keycloak.ClientCredentials); ok {
						return refusing{Admin: d.fake, refuse: func() bool { return true }, err: answer}, nil
					}
					return inner(cfg, creds)
				}
				why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
				label := map[bool]string{true: "managed", false: "external"}[managed] + ", " + http.StatusText(status) + ", " +
					strings.ToValidUTF8(id[:min(len(id), 20)], "?")
				if err != nil || why == "" || note != "" || len(d.logins) != 0 || mustCreds(t, d).ResourceVersion != version ||
					d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil ||
					d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil || managed && !d.given() {
					t.Errorf("%s: err %v why %.120q note %q admins %v", label, err, why, note, d.logins)
				}
				if stop := strings.Contains(why, "a stop, most likely; ask who did it, and never enable that user"); stop != (status == 401) {
					t.Errorf("%s: the stop text %v: %.200q", label, stop, why)
				}
			}
		}
	}
}

// capProof on generated inputs (runes of 1 to 4 bytes, spaces, invalid bytes, controls, bidi, separators): within maxProof bytes
// (so within maxProof + len("…")), valid UTF-8, no unsafe rune, a prefix of the safe text cut at a rune start, at a space only within
// maxWordCut bytes of the bound, whole when short; no panic. Inputs stay under 16 KiB each, with a TotalAlloc bound.
func TestRevB20CapProofOnGeneratedInputs(t *testing.T) {
	units := []string{"a", "b", " ", "é", "€", "\U0001D11E", "\xff", "\xe2\x82", "\x1b", "\u202e", "\u2028", "\n", "\t", "\u00a0",
		"\u0085", "\u200b", "  ", "word "}
	edge := []string{"", " ", strings.Repeat(" ", 1000), " " + strings.Repeat("x", 900), strings.Repeat("\xff", 1000),
		strings.Repeat("\u0085", 1000), strings.Repeat("\U0001D11E", 400), strings.Repeat("x", 637) + " " + strings.Repeat("y", 100),
		strings.Repeat("x", 572) + " " + strings.Repeat("y", 100), strings.Repeat("x", 573) + " " + strings.Repeat("y", 100),
		strings.Repeat("x", maxProof), strings.Repeat("x", maxProof+1), strings.Repeat("é", maxProof/2)}
	rng := rand.New(rand.NewPCG(20, 26))
	inputs := make([]string, 0, len(edge)+4000) // lint: prealloc
	inputs = append(inputs, edge...)
	for range 4000 {
		var b strings.Builder
		for range rng.IntN(1200) {
			b.WriteString(units[rng.IntN(len(units))])
		}
		inputs = append(inputs, b.String())
	}
	for i, v := range inputs {
		got := capProof(v)
		safe := keycloak.SafeText(v)
		if len(got) > maxProof || len(got) > maxProof+len("…") || !utf8.ValidString(got) {
			t.Fatalf("input %d: %d bytes, valid %v", i, len(got), utf8.ValidString(got))
		}
		for _, r := range got {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
				t.Fatalf("input %d: unsafe rune %U", i, r)
			}
		}
		if len(safe) <= maxProof {
			if got != safe {
				t.Fatalf("input %d: a short proof is changed", i)
			}
			continue
		}
		body, ok := strings.CutSuffix(got, "…")
		if !ok || !strings.HasPrefix(safe, body) || !utf8.RuneStart(safe[len(body)]) {
			t.Fatalf("input %d: not a prefix cut at a rune with …: %q", i, got[max(0, len(got)-12):])
		}
		bound := maxProof - len("…")
		if len(body) < bound-utf8.UTFMax-maxWordCut {
			t.Fatalf("input %d: the cut leaves %d bytes", i, len(body))
		}
		if len(body) < bound-utf8.UTFMax && safe[len(body)] != ' ' {
			t.Fatalf("input %d: cut %d bytes before the bound, not at a space", i, bound-len(body))
		}
	}
}

func TestRevB20CapProofAllocations(t *testing.T) {
	v := strings.Repeat("\xff word \u202e", (1<<20)/10) // 1 MiB, about 1.2 MiB once SafeText replaces the invalid bytes
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := capProof(v)
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; len(got) > maxProof || alloc > 8<<20 {
		t.Errorf("%d bytes, TotalAlloc %d for a 1 MiB proof", len(got), alloc)
	}
}

// The bound of maxWordCut, at its edge: a space exactly maxWordCut bytes before the bound is taken, one byte further it is not.
func TestRevB20CapProofWordCutEdge(t *testing.T) {
	bound := maxProof - len("\u2026")
	at := capProof(strings.Repeat("x", bound-maxWordCut) + " " + strings.Repeat("y", 100))
	past := capProof(strings.Repeat("x", bound-maxWordCut-1) + " " + strings.Repeat("y", 100))
	if at != strings.Repeat("x", bound-maxWordCut)+"\u2026" {
		t.Errorf("a space %d bytes before the bound is not taken: %d bytes", maxWordCut, len(at))
	}
	if len(past) != bound+len("\u2026") {
		t.Errorf("a space %d bytes before the bound is taken: %d bytes", maxWordCut+1, len(past))
	}
}

// Q2 (a false "another", the harmful direction): step 1 of the test of the mark decides "another Keycloak" on "no kid in common"
// alone. The same server behind a cache that still serves its keys from before a full rotation (or a read on each side of a rotation)
// shows no kid in common, and the branch of another Keycloak then deletes lsn-operator-<platform> "there, in the console", through
// the former URL: the live client of the platform, and its role mappings of the realms with it. Safe expectation: "no kid in common"
// alone never decides another Keycloak while a cache or a rotation may explain it (the key written through the new URL, read on the
// former one after the cache could expire, or the owner's proof). Text evidence only: this spec FAILS on 3fbec79a.
func TestRevB20NoKidInCommonAloneNeverDecidesAnotherKeycloak(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	// Anchors adapted: step 2 now starts with "2. add a passive test key", and "No `kid` in common: another Keycloak." is now
	// "Both URLs print a `kid` and none in common, and your records show no copy: another Keycloak" (MUST 13 of lsn-main's verdict
	// on 3fbec79a, H1 of its verdict on 4c1b6cdb).
	step1 := between(t, text, "1. read the public keys of the master realm on each URL", "2. add a passive test key")
	if !strings.Contains(step1, "Both URLs print a `kid` and none in common, and your records show no copy: another Keycloak") {
		t.Fatalf("step 1 changed: %q", step1)
	}
	for _, w := range []string{"cache", "proxy", "rotat", "stale"} {
		if strings.Contains(step1, w) {
			return
		}
	}
	t.Errorf("step 1 decides another Keycloak on no kid in common alone, with no word on a cache or a key rotation in front of the "+
		"same server; the branch of another Keycloak then deletes lsn-operator-<platform> through the former URL: %q", step1)
}

// NIT (pre-existing, not changed by 3fbec79a): N4 locks the record of the move only. The clear of the mark after the step
// (setAnnotation, a plain merge patch) deletes the annotation whatever its value on the server: a mark of another Keycloak written
// while the step ran is deleted, with no conflict, which N4 avoids for the record. Evidence spec: FAILS on 3fbec79a.
func TestRevB20AForeignMarkWrittenDuringTheStepIsNotDeleted(t *testing.T) {
	const foreign = "url:https://old.example.org"
	d := newD3(t)
	withKeycloak26(d)
	tg := testTarget()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	written := false
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		s, ok := obj.(*corev1.Secret)
		if !ok || written || string(s.Data[keyClientID]) != "lsn-operator-dev" || s.Annotations[annotationLegacyPending] != "" ||
			mustCreds(t, d).Annotations[annotationLegacyPending] != tg.marker {
			return
		}
		written = true // the clear after the step, on a Secret that holds the mark of this target
		cur := mustCreds(t, d)
		cur.Annotations[annotationLegacyPending] = foreign
		if err := d.c.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}}
	_, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
	mark := d.annotations()[annotationLegacyPending]
	t.Logf("written %v, err %v, mark now %q", written, err, mark)
	if !written {
		t.Fatal("no clear after the step")
	}
	if mark != foreign && !apierrors.IsConflict(err) {
		t.Errorf("a mark of another Keycloak written during the step is deleted by the clear (now %q), with no conflict", mark)
	}
}

// Killer of the surviving mutant M23 (the plain bootstrap clears the mark instead of keeping it): on an external Keycloak, a platform
// that moved and whose step is still to do (the mark of this target) gets its own client made again (deleted in Keycloak, an admin
// works). The record of that remake keeps the mark, so the step runs in the same pass: the roles of lsn-operator are given to
// lsn-operator-dev, then lsn-operator is deleted. With a clear, nothing ever deletes lsn-operator on an external Keycloak.
func TestRevB20AnEqualMarkSurvivesARemakeOfTheOwnClient(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	tg := testTarget()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	s := mustCreds(t, d)
	s.Annotations[annotationBootstrapped] = tg.marker
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	// lsn-operator-dev is not in Keycloak: refused as gone (invalid_client), made again with the admin of the external Keycloak.
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	if err != nil || why != "" || mustClient(t, d.fake, "lsn-operator-dev").Secret != "fake-own" {
		t.Fatalf("no remake: why %q err %v", why, err)
	}
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	if !gone || !holdsRealm(heldRoles(t, d), "acme-realm") || d.annotations()[annotationLegacyPending] != "" {
		t.Errorf("the step of this target after a remake: lsn-operator deleted %v, its roles given %v, mark %q (note %.160q)", gone,
			holdsRealm(heldRoles(t, d), "acme-realm"), d.annotations()[annotationLegacyPending], note)
	}
}
