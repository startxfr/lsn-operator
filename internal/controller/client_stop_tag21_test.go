/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on e7df48ba (MUST 10, MUST 12, SHOULD 5, SHOULD 8 and the nits on the move) and of lsn-security's
// replay on it (TestSec18TheMarkOfTheMoveNeedsAProofAboutLsnOperator and its managed variant, adopted here with assertions).

// operatorSecret writes the Secret of the client of the operator with the client id and the secret given.
func operatorSecret(t *testing.T, d *d3, clientID, secret string) {
	t.Helper()
	if err := d.c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte(secret)}}); err != nil {
		t.Fatal(err)
	}
}

// heldRoles is the client roles that the service-account user of the client lsn-operator-dev of the master realm holds.
func heldRoles(t *testing.T, d *d3) []string {
	t.Helper()
	c := mustClient(t, d.fake, "lsn-operator-dev")
	user, err := d.fake.ServiceAccountUserID(context.Background(), keycloak.MasterRealm, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	return d.fake.ClientRoles(keycloak.MasterRealm, user)
}

func holdsRealm(roles []string, realm string) bool {
	return slices.ContainsFunc(roles, func(r string) bool { return strings.Contains(r, realm) })
}

// testTarget is the external Keycloak of these specs.
func testTarget() bootstrapTarget {
	return externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
}

// passes runs n passes on the target, and returns the reasons and the notes.
func passes(t *testing.T, d *d3, tg bootstrapTarget, n int) (whys, notes []string) {
	t.Helper()
	for range n {
		why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, tg)
		if err != nil {
			t.Fatal(err)
		}
		whys, notes = append(whys, why), append(notes, note)
	}
	return whys, notes
}

// TestAMoveFromAnotherClientNeverTouchesLsnOperator (MUST 10 of lsn-main's verdict on e7df48ba, lsn-security's
// TestSec18TheMarkOfTheMoveNeedsAProofAboutLsnOperator): on an external Keycloak with a tagged lsn-operator that holds the roles of
// another realm, a Secret that names another client (gone or logging in, a client id with a newline, an empty one) moves with no
// copy, no mark and no delete: nothing proved that lsn-operator is this platform's. The control: the Secret names lsn-operator, which
// logs in, and the documented move copies its roles and deletes it.
func TestAMoveFromAnotherClientNeverTouchesLsnOperator(t *testing.T) {
	for _, c := range []struct {
		name, id, secret string
		exists, control  bool
	}{
		{"another client, gone", "fake-other", "fake-s", false, false},
		{"another client that logs in", "fake-other", "fake-s", true, false},
		{"a client id with a newline", identity.LegacyOperatorClientID + "\n", "shared", false, false},
		{"a client id with a trailing blank", identity.LegacyOperatorClientID + " ", "shared", false, false},
		{"an empty client id", "", "shared", false, false},
		{"control: lsn-operator that logs in", identity.LegacyOperatorClientID, "shared", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			legacyClientOfV05(t, d) // tagged true, its secret "shared"
			grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
			if c.exists {
				if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: c.id,
					Enabled: true, Secret: c.secret, ServiceAccountsEnabled: true}); err != nil {
					t.Fatal(err)
				}
			}
			operatorSecret(t, d, c.id, c.secret)
			whys, _ := passes(t, d, testTarget(), 3)
			if moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"; !moved || whys[0] != "" {
				t.Fatalf("the platform does not move: %q", whys)
			}
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			copied := holdsRealm(heldRoles(t, d), "other-realm")
			if c.control {
				if !gone || !copied {
					t.Errorf("control: lsn-operator gone %v, its roles copied %v", gone, copied)
				}
				return
			}
			if gone || copied {
				t.Errorf("a Secret that names %q: lsn-operator gone %v, its roles copied %v", c.id, gone, copied)
			}
			if mark := d.annotations()[annotationLegacyPending]; mark != "" {
				t.Errorf("a Secret that names %q: the step is marked (%q)", c.id, mark)
			}
		})
	}
}

// TestOnAManagedKeycloakTheD3CheckRunsTheStepWhateverTheMark (lsn-main's ruling on e7df48ba, lsn-security's
// TestSec18ManagedTheD3CheckRunsTheStepWhateverTheMark): on a Keycloak that the operator runs, the move from another client sets no
// mark, and the check of finishBootstrap, before the initial admin goes, finds the tagged lsn-operator and runs the step in the same
// pass, as designed: an lsn-operator there comes from this cluster.
func TestOnAManagedKeycloakTheD3CheckRunsTheStepWhateverTheMark(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-old",
		Enabled: true, Secret: "fake-x", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	operatorSecret(t, d, "lsn-operator-old", "fake-x")
	if why, _ := d.pass(); why != "" {
		t.Fatalf("the move: %q", why)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		!holdsRealm(heldRoles(t, d), "other-realm") || !d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
		t.Error("the check of D3 did not run the step of the client of v0.5 before the initial admin went")
	}
}

// failingLegacyLookup answers the lookup of the client of v0.5 with err.
type failingLegacyLookup struct {
	keycloak.Admin
	err error
}

func (a failingLegacyLookup) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		return nil, a.err
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestALookupWithNoVerdictAfterInvalidClientMovesNothing (SHOULD 5 of lsn-main's verdict on e7df48ba): Keycloak refuses the client of
// v0.5 as gone or disabled, and its lookup gives no verdict (a 403, no view of master-realm, no answer): no client of the platform is
// made, the Secret is unchanged, and the reason says that the move waits.
func TestALookupWithNoVerdictAfterInvalidClientMovesNothing(t *testing.T) {
	for name, wrap := range map[string]func(keycloak.Admin) keycloak.Admin{
		"403": func(a keycloak.Admin) keycloak.Admin {
			return failingLegacyLookup{Admin: a, err: &keycloak.Error{Op: "find client", Status: http.StatusForbidden}}
		},
		"no view of master-realm": func(a keycloak.Admin) keycloak.Admin { return noControlFind{emptyLegacyFind{Admin: a}} },
		"no answer": func(a keycloak.Admin) keycloak.Admin {
			return failingLegacyLookup{Admin: a, err: keycloak.TransportError("find client", context.DeadlineExceeded)}
		},
	} {
		d := newD3(t)
		operatorSecret(t, d, identity.LegacyOperatorClientID, "shared") // lsn-operator is not in Keycloak: invalid_client
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
			}
			return wrap(d.fake), nil
		}
		whys, _ := passes(t, d, testTarget(), 2)
		s := mustCreds(t, d)
		if !strings.Contains(whys[1], "is refused as gone or disabled, and its lookup gives no verdict (") ||
			!strings.Contains(whys[1], "): the move waits, and the next pass asks again") {
			t.Errorf("%s: %q", name, whys)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil ||
			string(s.Data[keyClientID]) != identity.LegacyOperatorClientID || string(s.Data[keyClientSecret]) != "shared" ||
			len(s.Annotations) != 0 {
			t.Errorf("%s: something moved: client %v, Secret %q, annotations %v", name,
				d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil, s.Data[keyClientID], s.Annotations)
		}
	}
}

// TestALegacyClientStillThereAfterInvalidClientWaits (lsn-main's verdict on e7df48ba, the mutant C24-gone-found): a client of v0.5
// that Keycloak refuses as gone or disabled while its lookup finds it waits, with the reason that points to the paragraph of the
// wait, never a panic and never a move.
func TestALegacyClientStillThereAfterInvalidClientWaits(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
	c.Enabled = false // Keycloak 26 answers invalid_client for a disabled client
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c); err != nil {
		t.Fatal(err)
	}
	operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
	whys, _ := passes(t, d, testTarget(), 1)
	if whys[0] != "Keycloak refuses the client lsn-operator of the operator v0.5 as gone or disabled, and it is still there: a "+
		"stop, or another Keycloak (after a switch, the former Keycloak keeps its lsn-operator); a person decides, and the operator "+
		"moves nothing (identity.md, A client of v0.5 that waits)" ||
		d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
		t.Errorf("%q", whys)
	}
}

// urlRecorder records the URL of every Admin API client that the operator makes, with the kind of its credentials.
type urlRecorder struct {
	urls []string
	who  []string
}

// TestTheProofTheLookupAndTheRemovalUseTheTarget (SHOULD 8 of lsn-main's verdict on e7df48ba): the login of the proof, the lookups,
// the copy and the delete of the move run on the URL of the target, never on another Keycloak: every Admin API client of the pass is
// made for the URL of the target, the proof with the credentials of the Secret among them.
func TestTheProofTheLookupAndTheRemovalUseTheTarget(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
	rec := &urlRecorder{}
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		who := "admin"
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			who = cc.ClientID
		}
		rec.urls, rec.who = append(rec.urls, cfg.URL), append(rec.who, who)
		return inner(cfg, creds)
	}
	tg := testTarget()
	whys, _ := passes(t, d, tg, 1)
	if whys[0] != "" || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("the move did not run: %q", whys)
	}
	for i, u := range rec.urls {
		if u != tg.config.URL {
			t.Errorf("the client %d (%s) of the pass is made for %q, not the target", i, rec.who[i], u)
		}
	}
	if !slices.Contains(rec.who, identity.LegacyOperatorClientID) || !slices.Contains(rec.who, "admin") {
		t.Errorf("the pass made no proof or no admin: %v", rec.who)
	}
}

// TestAGoneMoveSaysTheFormerKeycloak (the backstop of MUST 12 of lsn-main's verdict on e7df48ba): a platform still on v0.5 that
// switched Keycloak moves on the new one, where lsn-operator is not found, and the pass of that move says that the client of v0.5 is
// not on this Keycloak, with the pointer to the clean-up of the former one. A move where it logs in does not say it.
func TestAGoneMoveSaysTheFormerKeycloak(t *testing.T) {
	const want = "the client lsn-operator of the operator v0.5 is not on this Keycloak: if this platform used another Keycloak " +
		"before, what it holds there is a residual for its owner, nothing through a former URL (identity.md, The step of v0.5 on a " +
		"former Keycloak)"
	for _, there := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		if there {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		}
		operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
		whys, notes := passes(t, d, testTarget(), 1)
		if whys[0] != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("there %v: no move: %q", there, whys)
		}
		if said := strings.Contains(notes[0], want); said == there {
			t.Errorf("there %v: note %q", there, notes[0])
		}
		if mark := d.annotations()[annotationLegacyPending]; mark != "" {
			t.Errorf("there %v: the mark stays: %q", there, mark)
		}
	}
}

// appearingLegacy makes the client of v0.5 appear in Keycloak right after the first lookup of it: two lookups of one pass disagree.
type appearingLegacy struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
}

func (a appearingLegacy) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	c, err := a.Admin.FindClient(ctx, realm, clientID)
	if clientID == identity.LegacyOperatorClientID {
		if *a.lookups++; *a.lookups == 1 {
			_, _ = a.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
				Enabled: false, Secret: "shared", ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
		}
	}
	return c, err
}

// TestALookupThatDisagreesInOnePassWaits (lsn-main's nit on e7df48ba): the lookup of legacyGone said gone, and the lookup of the roles
// in the same pass finds the client: the move waits, the Secret stays on the client of v0.5, and lsn-operator is not deleted.
func TestALookupThatDisagreesInOnePassWaits(t *testing.T) {
	d := newD3(t)
	operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
	lookups := 0
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
		}
		return appearingLegacy{Admin: d.fake, f: d.fake, lookups: &lookups}, nil
	}
	whys, notes := passes(t, d, testTarget(), 1)
	if !strings.Contains(whys[0]+notes[0], "found by its clientId after a lookup of the same pass did not find it: the move waits") ||
		string(mustCreds(t, d).Data[keyClientID]) != identity.LegacyOperatorClientID ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("why %q, note %q, lookups %d", whys, notes, lookups)
	}
}

// TestANoVerdictProofIsNotCutAtTheBoundOfAName (lsn-main's nit on e7df48ba): the proof in the no-verdict reason is bounded as a whole
// condition, not at the 256 bytes of a name, so the reason does not end mid-word.
func TestANoVerdictProofIsNotCutAtTheBoundOfAName(t *testing.T) {
	proof := strings.Repeat("a long answer ", 30) + "with its end"
	why := legacyRefusedWhy(keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}, proof)
	if !strings.Contains(why, "("+proof+"): the move waits, and the next pass asks again; if it lasts, it may be a stop, a secret "+
		"changed, or another Keycloak (identity.md, A client of v0.5 that waits)") {
		t.Errorf("%q", why)
	}
}

// TestTheProofOfAWaitIsMadeSafeBeforeItsBound (M13 of lsn-security's reviewer C): the proof of a move that waits loses its control,
// format and line-separator characters before it is bounded, so they neither reach the reason nor count against the bound.
func TestTheProofOfAWaitIsMadeSafeBeforeItsBound(t *testing.T) {
	if got := capProof("no answer\x1b[31m\u2028from\u200b keycloak\n"); got != "no answer[31mfrom keycloak" {
		t.Errorf("%q", got)
	}
	short := strings.Repeat("word ", 100) + strings.Repeat("\x07", maxProof)
	if got, want := capProof(short), strings.Repeat("word ", 100); got != want {
		t.Errorf("a proof under the bound once made safe is cut: %d bytes, want %d", len(got), len(want))
	}
}

// TestTheWaitOfAV05ClientHasItsParagraph (SHOULD 3 of lsn-main's verdict on e7df48ba): the reasons of a move that waits point to one
// paragraph of identity.md, which names the cases (a stop, a switch, a secret changed, no verdict) and what a person does in each.
func TestTheWaitOfAV05ClientHasItsParagraph(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "- **A client of `v0.5` that waits.**")
	j := strings.Index(text, "- **A refused client.**")
	if i < 0 || j < i {
		t.Fatal("no paragraph of the wait before A refused client")
	}
	para := text[i:j]
	for _, want := range []string{
		"a stop (**To stop the operator**, below), always the first guess for `invalid_request`: nothing to do",
		"never touch the `lsn-operator` of the new Keycloak, which may be another cluster's",
		"a secret changed: ask who did first (it may be the stop of another cluster that shares this Keycloak); if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a " +
			"Keycloak that the operator runs, while another platform may log in with a tagged `lsn-operator` there, or you " +
			"cannot tell, or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this " +
			"Secret, and give the operator no admin (step d). Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way out",
		"No verdict (a login or a lookup with no answer, another 401 than `invalid_request`): the next pass asks again by itself",
	} {
		if !strings.Contains(para, want) {
			t.Errorf("no %q in the paragraph of the wait", want)
		}
	}
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	for name, why := range map[string]string{
		"unauthorized_client": legacyRefusedWhy(legacy, errWrongSecret),
		"no verdict":          legacyRefusedWhy(legacy, "no answer"),
	} {
		if !strings.HasSuffix(why, "(identity.md, A client of v0.5 that waits)") || strings.Contains(why, "The client of v0.5 by hand") {
			t.Errorf("%s: %q", name, why)
		}
	}
}

// TestTheTag21DocSentences (lsn-main's verdict on e7df48ba): every read of a Secret in identity.md pins
// --allow-missing-template-keys=true (SHOULD 4: with false from a kuberc a missing key prints the whole Secret, clientSecret
// included); the summary of the move names the proof and the wait; both pointers of a refused client to the former Keycloak are there.
func TestTheTag21DocSentences(t *testing.T) {
	raw := strings.ReplaceAll(identityDoc(t), "\\\n", " ") // a command continued on the next line is one command
	n := 0
	for _, line := range strings.Split(raw, "\n") {
		for _, cmd := range regexp.MustCompile(`kubectl [^`+"`"+`]*\bget secrets?\b[^`+"`"+`]*`).FindAllString(line, -1) {
			if !strings.Contains(cmd, " -o ") {
				continue
			}
			// -o name prints the name of the object only: no template, so a missing key cannot print the Secret (lsn-main's ruling 2
			// on round 32, for the check of R3-3 that the Secret stays gone).
			if strings.HasSuffix(strings.TrimSpace(cmd), " -o name") {
				continue
			}
			n++
			if !strings.Contains(cmd, "--allow-missing-template-keys=true") {
				t.Errorf("a read of a Secret without --allow-missing-template-keys=true: %q", cmd)
			}
		}
	}
	if n < 8 {
		t.Errorf("only %d reads of a Secret", n)
	}
	creates := regexp.MustCompile(`kubectl create secret [^`+"`"+`]*`).FindAllString(raw, -1)
	if len(creates) < 2 {
		t.Errorf("only %d creations of a Secret, want the bootstrap admin and the admin of a refused client", len(creates))
	}
	for _, cmd := range creates {
		if !strings.Contains(cmd, " --save-config=false ") {
			t.Errorf("a creation of a Secret without --save-config=false (a kuberc default would copy the password): %q", cmd)
		}
	}
	text := strings.Join(strings.Fields(raw), " ")
	for _, want := range []string{
		"it moves to its own client only once the credentials of its Secret log in on this Keycloak, or once Keycloak refuses " +
			"them as gone or disabled and the client is not found either (gone: the move then copies nothing)",
		// bootstrapWith runs before giveLegacyRoles: no role copied and nothing deleted, not "nothing made" (lsn-main's nit on
		// 3fbec79a).
		"Any other answer leaves the move waiting, with no role copied and nothing deleted (**A client of `v0.5` that waits**).",
		"Otherwise `IdentityReady` is `False`, and the operator copies no role and deletes nothing (it makes no client, but in " +
			"the case of a client found again within the pass, below, where `lsn-operator-<platform>` is made already):",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	if c := strings.Count(text, "If the reason says instead that the step was recorded for another Keycloak, follow **The step "+
		"of `v0.5` on a former Keycloak**."); c != 2 {
		t.Errorf("%d pointers of a refused client to the former Keycloak, want 2 (A new bootstrap, and the way out)", c)
	}
}

// TestTheMoveKeepsAForeignMarkAndSaysSo (RA18-4 of lsn-main's addendum 1 on e7df48ba): a Secret still on v0.5 that carries a mark of
// another Keycloak moves, keeps that mark (never overwritten with this target), runs no step of the client of v0.5 here, and the note
// of the move says so.
func TestTheMoveKeepsAForeignMarkAndSaysSo(t *testing.T) {
	const old = "url:https://old.example.org"
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	s := mustCreds(t, d)
	s.Annotations = map[string]string{annotationLegacyPending: old}
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	whys, notes := passes(t, d, testTarget(), 1)
	if whys[0] != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: %q", whys)
	}
	if !strings.Contains(notes[0], "the move keeps the mark of another Keycloak on the Secret of the client of the operator, and "+
		"does not run the step of the client lsn-operator of the operator v0.5 here") || d.annotations()[annotationLegacyPending] != old ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("note %q, mark %q", notes[0], d.annotations()[annotationLegacyPending])
	}
}
