/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's R11 on 6d5953e3 (reva_tag19_test.go), renamed and adapted.

// Reviewer A (threat model) on 6d5953e3. Test data: example.org hosts and fake placeholders only.
//
// Not adopted: A's TestRevA19TheCleanUpOfTheFormerKeycloakLeavesTheNewOneWorking. It measures an effect of the design (a Secret
// deleted while the initial admin is retired waits for an admin), and identity.md no longer asks for that delete after a switch, which
// TestR19ATheCleanUpOfAnotherKeycloakNeverDeletesTheLiveSecret pins (deviation 4 of 3fbec79a, accepted by lsn-main with this comment).

import (
	"context"
	"fmt"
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

// ciKeycloak answers the login of a client as a Keycloak on a case-insensitive, PAD SPACE database (MySQL or MariaDB default
// collations) would: the clientId of the token request finds a client whatever its case and its trailing blanks.
type ciKeycloak struct {
	keycloak.Admin
	f     *keycloak.Fake
	creds keycloak.ClientCredentials
}

func (a ciKeycloak) verdict(op string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, strings.ToLower(strings.TrimRight(a.creds.ClientID, " ")))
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

func (a ciKeycloak) Login(ctx context.Context) error {
	if err := a.verdict("log in"); err != nil {
		return err
	}
	return a.Admin.Login(ctx)
}

func (a ciKeycloak) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if err := a.verdict("log in"); err != nil {
		return nil, err
	}
	return a.Admin.GetRealm(ctx, name)
}

func withCaseInsensitiveKeycloak(d *d3) {
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return ciKeycloak{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		return inner(cfg, creds)
	}
}

func r19SetLegacyMark(t *testing.T, d *d3, mark string) {
	t.Helper()
	s := mustCreds(t, d)
	if s.Annotations == nil {
		s.Annotations = map[string]string{}
	}
	if mark == "" {
		delete(s.Annotations, annotationLegacyPending)
	} else {
		s.Annotations[annotationLegacyPending] = mark
	}
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

func ownHolds(t *testing.T, d *d3, realm string) bool {
	t.Helper()
	if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
		return false
	}
	return holdsRealm(heldRoles(t, d), realm)
}

// (a) MUST 10, clientId variants: on an external Keycloak, exact (Keycloak 26 on PostgreSQL) or case-insensitive with PAD SPACE
// (MySQL), no variant of lsn-operator in the Secret ever records the mark, copies a role of lsn-operator or deletes it, at any pass.
func TestR19ANoVariantOfTheClientIdMarksOrTouchesLsnOperator(t *testing.T) {
	op := identity.LegacyOperatorClientID
	variants := []string{"LSN-OPERATOR", "Lsn-Operator", op + " ", op + "   ", " " + op, op + "\n", op + "\r\n", op + "\t", "",
		op + strings.Repeat(" ", 300), strings.Repeat("a", 4096), op + "\x00", "lsn\u2010operator", op + "\u200b"}
	for _, ci := range []bool{false, true} {
		for _, id := range variants {
			name := fmt.Sprintf("ci=%v/%q", ci, id)
			if len(name) > 60 {
				name = name[:60]
			}
			t.Run(name, func(t *testing.T) {
				d := newD3(t)
				if ci {
					withCaseInsensitiveKeycloak(d)
				} else {
					withKeycloak26(d)
				}
				legacyClientOfV05(t, d) // tagged true, its secret "shared"
				grantRoles(d.fake, op, "other-realm")
				operatorSecret(t, d, id, "shared")
				for pass := range 3 {
					why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget())
					if err != nil {
						t.Fatal(err)
					}
					if mark := d.annotations()[annotationLegacyPending]; mark != "" {
						t.Fatalf("pass %d: the step is marked (%q) for a Secret that names %q; why %q note %q", pass, mark, id, why, note)
					}
					if d.fake.ClientByClientID(keycloak.MasterRealm, op) == nil {
						t.Fatalf("pass %d: lsn-operator deleted for a Secret that names %q", pass, id)
					}
					if ownHolds(t, d, "other-realm") {
						t.Fatalf("pass %d: the roles of lsn-operator copied for a Secret that names %q", pass, id)
					}
				}
				t.Logf("moved: %v", string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev")
			})
		}
	}
}

// (a) A mark of THIS target already on a Secret that never named lsn-operator: since MUST 10b of lsn-main's verdict on 6d5953e3 the
// move clears it in the same patch, and the step never runs (adapted: reviewer A pinned the behaviour of 6d5953e3, the residual).
func TestR19AMarkOfThisTargetBeforeTheMoveIsCleared(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "fake-other",
		Enabled: true, Secret: "fake-s", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	operatorSecret(t, d, "fake-other", "fake-s")
	r19SetLegacyMark(t, d, testTarget().marker)
	whys, notes := passes(t, d, testTarget(), 1)
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	copied := ownHolds(t, d, "other-realm")
	t.Logf("why %q note %q: lsn-operator gone %v, roles copied %v", whys[0], notes[0], gone, copied)
	if gone || copied || d.annotations()[annotationLegacyPending] != "" {
		t.Errorf("a mark of this target on a Secret that names another client: lsn-operator gone %v, roles copied %v, mark %q", gone,
			copied, d.annotations()[annotationLegacyPending])
	}
}

// (b) keptForeign: a foreign mark on a Secret still on v0.5 survives the move, every later pass, and a remake of the client of the
// platform (gone in Keycloak, an admin works); the step never runs here.
func TestR19AAForeignMarkSurvivesEveryLaterPassAndARemake(t *testing.T) {
	for _, old := range []string{"url:https://old.example.org", "fake-old-kc-uid"} {
		t.Run(old, func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			v05Secret(t, d, "shared")
			r19SetLegacyMark(t, d, old)
			tg := testTarget()
			whys, _ := passes(t, d, tg, 1)
			if whys[0] != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
				t.Fatalf("no move: %q", whys)
			}
			check := func(when string) {
				if got := d.annotations()[annotationLegacyPending]; got != old {
					t.Errorf("%s: the foreign mark became %q", when, got)
				}
				if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
					t.Errorf("%s: the step ran here", when)
				}
			}
			check("after the move")
			passes(t, d, tg, 2)
			check("after two passes")
			d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
			whys, notes := passes(t, d, tg, 3)
			check("after a remake")
			if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
				t.Errorf("no remake: %q %q", whys, notes)
			}
		})
	}
}

// injectingClient runs before() ahead of every patch, as a writer of the Secret that acts in the window of a pass.
type injectingClient struct {
	client.Client
	before func(obj client.Object)
}

func (c injectingClient) Patch(ctx context.Context, obj client.Object, p client.Patch, opts ...client.PatchOption) error {
	if c.before != nil {
		c.before(obj)
	}
	return c.Client.Patch(ctx, obj, p, opts...)
}

// (a)/(b) A mark written in the window between the read of the Secret and the patch of the move (actor 1). The record of the move
// carries the resourceVersion of the pass (N4 of lsn-main's addendum 1 on 6d5953e3): it is a conflict, and the next pass reads the
// mark. A: the marker of this target on a Secret that names another client: cleared, the step never runs. B: a foreign mark on a
// Secret that names lsn-operator: kept, the step does not run here (adapted from reviewer A, who pinned 6d5953e3).
func TestR19AMarkWrittenDuringTheMove(t *testing.T) {
	for _, c := range []struct {
		name, id, secret, inject string
		other                    bool
	}{
		{"A: this target, another client", "fake-other", "fake-s", "url:https://kc.example.org", true},
		{"B: a foreign mark, lsn-operator", identity.LegacyOperatorClientID, "shared", "url:https://old.example.org", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
			if c.other {
				if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: c.id,
					Enabled: true, Secret: c.secret, ServiceAccountsEnabled: true}); err != nil {
					t.Fatal(err)
				}
			}
			operatorSecret(t, d, c.id, c.secret)
			injected := false
			d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
				s, ok := obj.(*corev1.Secret)
				if !ok || injected || string(s.Data[keyClientID]) != "lsn-operator-dev" {
					return
				}
				injected = true
				r19SetLegacyMark(t, d, c.inject)
			}}
			if _, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget()); !apierrors.IsConflict(err) {
				t.Fatalf("the record of the move over a mark written since the read: %v, want a conflict", err)
			}
			if !injected {
				t.Fatal("nothing injected")
			}
			whys, notes := passes(t, d, testTarget(), 2)
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			copied := ownHolds(t, d, "other-realm")
			mark := d.annotations()[annotationLegacyPending]
			t.Logf("why %q, note %q, mark now %q, lsn-operator gone %v, roles copied %v", whys, notes, mark, gone, copied)
			// A move proven from lsn-operator gives its roles (B); a move from another client copies none (A); neither deletes it.
			if gone || copied && c.other {
				t.Errorf("lsn-operator gone %v, its roles copied %v", gone, copied)
			}
			if want := map[bool]string{true: "", false: c.inject}[c.other]; mark != want {
				t.Errorf("the mark is %q, want %q", mark, want)
			}
		})
	}
}

// legacyLookupFailsAt answers the lookup number failAt of the client lsn-operator by an admin with a 403 (no verdict).
type legacyLookupFailsAt struct {
	keycloak.Admin
	n      *int
	failAt int
}

func (a legacyLookupFailsAt) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.n++
		if *a.n == a.failAt {
			return nil, &keycloak.Error{Op: "find client", Status: http.StatusForbidden, Message: "fake forbidden"}
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// (a) the gone path still records the mark. Keycloak said in this pass that lsn-operator is gone (invalid_client, and two lookups
// that do not find it); the lookup of the step gets no verdict, so the mark stays. Later an lsn-operator tagged true appears (a v0.5
// of another cluster makes it again): the next pass copies its roles and deletes it, though no pass ever proved that it is this
// platform's. Safe expectation: nothing is copied from, nor deleted on, a client that the pass of the move proved absent.
func TestR19AAGoneMoveLeavesNoMarkForALaterLsnOperator(t *testing.T) {
	d := newD3(t)
	inner := d.r.NewKeycloakAdmin
	n := 0
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		a, err := inner(cfg, creds)
		return legacyLookupFailsAt{Admin: a, n: &n, failAt: 3}, err
	}
	v05Secret(t, d, "shared") // lsn-operator is not in this Keycloak: invalid_client
	tg := testTarget()
	whys, notes := passes(t, d, tg, 1)
	t.Logf("pass 1: why %q note %q mark %q lookups %d", whys[0], notes[0], d.annotations()[annotationLegacyPending], n)
	legacyClientOfV05(t, d) // made again later, by someone else
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
	whys, notes = passes(t, d, tg, 1)
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	copied := ownHolds(t, d, "fake-other-cluster-realm")
	if gone || copied {
		t.Errorf("a client that the move proved absent is acted on later: lsn-operator deleted %v, its roles copied %v (why %q, "+
			"note %q)", gone, copied, whys[0], notes[0])
	}
}

// (b)/(c) After a move that kept a foreign mark, the person removes the mark as the note says. On an external Keycloak the
// lsn-operator of THIS Keycloak, which this pass proved by its login, still logs in with its roles: the note of every pass while the
// mark stays, and identity.md, say that the step is due on this Keycloak too (S4 of lsn-main's addendum 1 on 6d5953e3; adapted from
// reviewer A, whose condition excluded the note that holds the mark).
func TestR19AfterAKeptForeignMarkGoesSomeTextNamesThisLsnOperator(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	r19SetLegacyMark(t, d, "url:https://old.example.org")
	tg := testTarget()
	_, n1 := passes(t, d, tg, 1)
	w2, n2 := passes(t, d, tg, 1)
	r19SetLegacyMark(t, d, "") // the person: "then remove the annotation"
	w3, n3 := passes(t, d, tg, 2)
	login := keycloak26{Admin: d.fake, f: d.fake, creds: keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID,
		Secret: "shared"}}
	live := login.Login(context.Background()) == nil
	later := strings.Join(append(append(append([]string{}, w2...), n2[0]), append(w3, n3...)...), " | ")
	said := strings.Contains(n2[0], "if this platform moved from lsn-operator while that mark was there, the step is due on this "+
		"Keycloak too (identity.md, The client of v0.5 by hand)") && strings.Contains(docText(t), "When the pass of a move said that "+
		"it keeps the mark of another Keycloak, the step of the client of `v0.5` is due on this Keycloak too, once the mark goes: on "+
		"an external Keycloak, follow **The client of `v0.5` by hand** (nothing deletes that `lsn-operator`)")
	if live && !said {
		t.Errorf("lsn-operator of this Keycloak still logs in (live %v) and only the pass of the move said it (%q); later: %q", live,
			n1[0], later)
	}
}

// (c) MUST 12 backstop on a shared Keycloak: another cluster's move deleted lsn-operator first; this platform, still on v0.5, moves
// as gone and copies nothing. The note should say that its realms of v0.5 lost their admin roles (the hand step), not only point to
// a former Keycloak.
func TestR19ATheGoneNoteOnASharedKeycloakNamesTheLostRoles(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	v05Secret(t, d, "shared") // lsn-operator deleted by the move of another cluster
	whys, notes := passes(t, d, testTarget(), 1)
	if whys[0] != "" {
		t.Fatalf("no move: %q", whys)
	}
	if !strings.Contains(notes[0], "The client of v0.5 by hand") && !strings.Contains(notes[0], "roles") {
		t.Errorf("the gone note names only a former Keycloak: %q", notes[0])
	}
}

func docText(t *testing.T) string {
	t.Helper()
	return strings.Join(strings.Fields(identityDoc(t)), " ")
}

func between(t *testing.T, text, from, to string) string {
	t.Helper()
	i := strings.Index(text, from)
	if i < 0 {
		t.Fatalf("no %q", from)
	}
	j := strings.Index(text[i:], to)
	if j < 0 {
		t.Fatalf("no %q after %q", to, from)
	}
	return text[i : i+j]
}

// (c) The branch "Another Keycloak" sends to "On a platform that no longer manages the realms, steps 1 to 4", whose step 3 deletes the
// Secret <name>-keycloak-operator-client. After a switch, that Secret is the live one of the new Keycloak (deleted once already at
// the switch): a literal reader deletes it again, and on a managed Keycloak whose initial admin is retired the platform then waits
// for a given admin.
func TestR19ATheCleanUpOfAnotherKeycloakNeverDeletesTheLiveSecret(t *testing.T) {
	text := docText(t)
	branch := between(t, text, "- **Another Keycloak** (both URLs print a `kid` and none in common", "The clean-up of another Keycloak applies with no mark too")
	none := between(t, text, "**On a platform that no longer manages the realms**", "**A Suite that left the managed identity")
	step3 := between(t, none, "3. delete", "4. delete")
	if strings.Contains(branch, "steps 1 to 4") && strings.Contains(step3, "then the Secret `<name>-keycloak-operator-client`") &&
		!strings.Contains(branch, "not the Secret `<name>-keycloak-operator-client`") ||
		!strings.Contains(branch, "never delete the Secret `<name>-keycloak-operator-client` for that clean-up") {
		t.Errorf("the clean-up of another Keycloak includes step 3 of None, which deletes the live Secret of the client:\n  branch: "+
			"%q\n  step 3: %q", branch[:200], step3)
	}
}

// (c) The test "same Keycloak or another" logs in with an admin of the master realm on the former URL, before anything shows that
// it is this Keycloak, and its first example of the same Keycloak is http to https: the password crosses in clear, to whatever
// answers that URL now, which also chooses the id that decides the branch.
func TestR19ATheSameKeycloakTestSendsNoAdminPasswordToAnUnprovenURL(t *testing.T) {
	text := docText(t)
	head := between(t, text, "A marker names a URL or a resource, not the data behind it", "- **The same Keycloak**")
	same := between(t, text, "- **The same Keycloak**", "- **Another Keycloak**")
	if strings.Contains(head, "logged in on each") && strings.Contains(same, "`http` to `https`") && !strings.Contains(head, "https") {
		t.Errorf("the test logs in on the former URL with no https condition, its first example being http: %q", head)
	}
}

// (c) The paragraph of the wait files every other 401 under "No verdict ... check Keycloak", invalid_request included, which a
// documented stop gives (the service-account user of lsn-operator disabled): its stop branch does not name that answer.
func TestR19ATheWaitNamesTheStopByADisabledServiceAccountUser(t *testing.T) {
	para := between(t, docText(t), "- **A client of `v0.5` that waits.**", "- **A refused client.**")
	if !strings.Contains(para, "invalid_request") && !strings.Contains(para, "service-account user") {
		t.Errorf("the paragraph of the wait does not name invalid_request (a stop by a disabled service-account user): %q", para)
	}
}

// (d) actor 2: a hostile answer as the proof of a wait, with bidi, separators, invalid UTF-8, and a hostile client id: bounded and safe.
func TestR19AAHostileProofIsSafeAndBounded(t *testing.T) {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	unit := "a\u202eb\u2066c\r\n\x85\u0085\u2028d e\xff\xfe f\x1b[2J "
	proof := strings.Repeat(unit, (512<<10)/len(unit))
	id := strings.Repeat("\u202elsn-operator\n", 40)
	why := legacyRefusedWhy(keycloak.ClientCredentials{ClientID: id}, proof)
	runtime.ReadMemStats(&after)
	if len(why) > 1300 {
		t.Errorf("the reason is %d bytes", len(why))
	}
	if !utf8.ValidString(why) {
		t.Error("the reason is not valid UTF-8")
	}
	for _, r := range why {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			t.Fatalf("an unsafe rune %U in the reason", r)
		}
	}
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Errorf("TotalAlloc %d bytes for a 512 KiB proof", alloc)
	}
}

// (c)/(d) actor 1 with actor 3: a writer of the Secret, who cannot read it, sets a foreign mark naming a URL of its choice, made to
// look like this Keycloak (http for https: the first example of "the same Keycloak" in identity.md). At every pass the operator says
// that the mark may be "this one under another URL" and sends to the paragraph whose test reads a realm id on the former URL "logged
// in on each": a person who follows it types an admin password of the master realm, most likely the one of this Keycloak since the
// question is whether it is the same, for a URL that the writer chose. Safe expectation: the texts say that a mark may be written by
// whoever may write the Secret, and never ask for an admin login on the URL of a mark before that URL is known to be a Keycloak of
// yours.
func TestR19AAForgedForeignMarkNeverLeadsToALoginOnItsURL(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	operatorSecret(t, d, "lsn-operator-dev", "fake-own")
	tg := testTarget()
	if whys, _ := passes(t, d, tg, 1); whys[0] != "" {
		t.Fatalf("setup: %q", whys)
	}
	r19SetLegacyMark(t, d, "url:http://kc.example.org") // actor 1
	whys, notes := passes(t, d, tg, 1)
	text := docText(t)
	head := between(t, text, "**The step of `v0.5` on a former Keycloak**.", "- **The same Keycloak**")
	primed := strings.Contains(whys[0]+notes[0], "or for this one under another URL")
	login := strings.Contains(head, "logged in on each")
	warned := strings.Contains(head, "whoever may write") || strings.Contains(whys[0]+notes[0], "whoever may write")
	if primed && login && !warned {
		t.Errorf("a forged mark leads a person to log in with an admin on the URL that the writer chose:\n  note: %q\n  doc: %q",
			notes[0], head)
	}
}
