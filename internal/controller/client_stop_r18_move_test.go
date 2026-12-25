/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer A (threat model) on e7df48ba, adapted to this commit (lsn-main's addendum 1): MUST 7, MUST 10,
// MUST 12 and the stop of a platform still on v0.5. Fake data only.

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r18aNoAnswerLegacyFind answers the lookup of lsn-operator with no answer of Keycloak (a transport error).
type r18aNoAnswerLegacyFind struct {
	keycloak.Admin
}

func (a r18aNoAnswerLegacyFind) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		return nil, keycloak.TransportError("find client "+clientID, context.DeadlineExceeded)
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// r18aSwitchSentence is the switch sentence of the stop, whitespace folded.
func r18aSwitchSentence(t *testing.T) string {
	t.Helper()
	p := stopParagraph(t)
	i := strings.Index(p, "At a switch of Keycloak")
	if i < 0 {
		t.Fatal("no switch sentence")
	}
	return p[i:] + "on the former Keycloak."
}

// RA18-PIN (passes on e7df48ba, pins legacyGone): invalid_client on the login of lsn-operator (disabled: maybe a stop) and an admin
// lookup that cannot tell (no view of the clients of master, or no answer): nothing is made, nothing copied, nothing deleted.
func TestR18AnInvalidClientWithALookupThatCannotTellNeverMoves(t *testing.T) {
	for name, wrap := range map[string]func(keycloak.Admin) keycloak.Admin{
		"neither lsn-operator nor master-realm listed": func(a keycloak.Admin) keycloak.Admin {
			return noControlFind{emptyLegacyFind{Admin: a}}
		},
		"no answer to the lookup": func(a keycloak.Admin) keycloak.Admin { return r18aNoAnswerLegacyFind{Admin: a} },
	} {
		d := newD3(t)
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		v05Secret(t, d, "shared")
		c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
		c.Enabled = false // a stop that disabled lsn-operator: Keycloak 26 answers invalid_client
		if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c); err != nil {
			t.Fatal(err)
		}
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
			}
			return wrap(d.fake), nil
		}
		why, note := d.pass()
		if string(mustCreds(t, d).Data[keyClientID]) != identity.LegacyOperatorClientID || why == "" ||
			!strings.Contains(why, "its lookup gives no verdict") {
			t.Errorf("%s: why %q note %q", name, why, note)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") != nil {
			t.Errorf("%s: the client of the platform was made on an invalid_client whose lookup cannot tell", name)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: lsn-operator was deleted", name)
		}
	}
}

// RA18-1 (fails on e7df48ba): a platform still on v0.5 at a switch. The new Keycloak has no lsn-operator, so the move goes on there
// (invalid_client and not found: gone, as ruled); the former Keycloak keeps lsn-operator, with the secret that went through the Secret
// and the admin roles of this platform's realms. The operator writes no mark and no note of the former Keycloak, so the switch sentence
// is the only text left, and it must name that lsn-operator; a reason that names "another Keycloak" must send to the former Keycloak's
// clean-up, not to the hand grant.
func TestR18TheSwitchOfAPlatformStillOnV05NamesItsLsnOperator(t *testing.T) {
	ctx := context.Background()
	former := keycloak.NewFake()
	if _, err := former.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "shared", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(former, identity.LegacyOperatorClientID, "acme-realm")

	d := newD3(t) // its fake is the new Keycloak, with no lsn-operator
	withKeycloak26(d)
	v05Secret(t, d, "shared")
	tg := externalTarget(keycloak.Config{URL: "https://kc-new.example.org"}, identity.InitialAdminSecretName("dev"))
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("setup: the move on the new Keycloak: why %q note %q err %v", why, note, err)
	}
	// The backstop of MUST 12: the pass of the move points to the clean-up of the former Keycloak; no mark stays.
	if !strings.Contains(note, goneLegacyNote(keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID})) ||
		d.annotations()[annotationLegacyPending] != "" {
		t.Fatalf("setup: the pass of the move does not point to the former Keycloak: %q", note)
	}
	if former.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatal("setup: lsn-operator of the former Keycloak is gone")
	}
	sw := r18aSwitchSentence(t)
	if !strings.Contains(sw, "or the Secret still names `lsn-operator` (read the client id as above)") {
		t.Errorf("the switch sentence does not cover a platform still on v0.5 (its lsn-operator on the former Keycloak, which "+
			"nothing names after the move): %q", sw)
	}

	// The same switch to a Keycloak that has its own lsn-operator (another secret): the move waits, and the reason names "another
	// Keycloak" but sends to the hand grant of "The client of v0.5 by hand".
	d2 := newD3(t)
	withKeycloak26(d2)
	legacyClientOfV05(t, d2) // the new Keycloak's own lsn-operator, secret "shared"
	v05Secret(t, d2, "fake-former-secret")
	why2, _, err := d2.r.bootstrapOperatorClient(ctx, d2.sp, tg)
	if err != nil || !strings.Contains(why2, "another Keycloak") {
		t.Fatalf("setup 2: %q %v", why2, err)
	}
	if !strings.Contains(why2, "former Keycloak") {
		t.Errorf("the reason of a v0.5 move refused after a switch names another Keycloak and sends only to the hand grant: %q", why2)
	}
}

// RA18-3 (fails on e7df48ba, NIT): the proof (a login, or invalid_client and not found) looks at the clientId of the Secret, the step
// at lsn-operator. On an external Keycloak (where nothing else checks lsn-operator), a Secret whose clientId is not exactly lsn-operator
// (a trailing blank: invalid_client and an empty lookup; or another client that logs in) moves, records the step, and the step copies
// the roles of lsn-operator and deletes it, with neither a login of lsn-operator nor a NotFound of its lookup. On a Keycloak that the
// operator runs, the check of the client of v0.5 (M4) deletes it anyway, by design.
func TestR18TheGoneProofLooksAtTheClientThatIsDeleted(t *testing.T) {
	for name, c := range map[string]struct{ clientID, secret string }{
		"a trailing blank":            {identity.LegacyOperatorClientID + " ", "fake-x"},
		"another client that logs in": {"lsn-operator-prod", "fake-prod"},
	} {
		d := newD3(t)
		withKeycloak26(d)
		ctx := context.Background()
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-prod", Enabled: true,
			Secret: "fake-prod", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "prod"}}); err != nil {
			t.Fatal(err)
		}
		if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
			Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev")},
			Data: map[string][]byte{keyClientID: []byte(c.clientID), keyClientSecret: []byte(c.secret)}}); err != nil {
			t.Fatal(err)
		}
		tg := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, identity.InitialAdminSecretName("dev"))
		why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
		if err != nil {
			t.Fatal(err)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("%s: lsn-operator was deleted (its roles copied to %s) on the proof of another clientId: why %q note %q", name,
				mustCreds(t, d).Data[keyClientID], why, note)
		}
	}
}

// RA18-4 (fails on e7df48ba): a v0.5 Secret that carries a mark of another Keycloak (a forged mark, or a forbidden restore): the move
// overwrites the mark with this target, silently, and the note of the former Keycloak is gone.
func TestR18TheMoveKeepsAForeignMark(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	s := mustCreds(t, d)
	s.Annotations = map[string]string{annotationLegacyPending: "url:https://old.example.org"}
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	why, note := d.pass()
	if got := d.annotations()[annotationLegacyPending]; got != "url:https://old.example.org" && !strings.Contains(note, "another Keycloak") {
		t.Errorf("the mark of another Keycloak was dropped at the move (now %q) with no note: why %q note %q", got, why, note)
	}
}

// RA18-5 (fails on e7df48ba): the paragraph of the former Keycloak sends a person to give the client of each other platform the roles
// of its realms there, without "still on that Keycloak". Another platform that switched too has, on the former Keycloak, a client whose
// secret is the clientSecret of its Secret (every bootstrap on the new Keycloak takes it): a grant there is the MUST 9 case for it.
func TestR18TheFormerKeycloakGrantIsOnlyForPlatformsStillThere(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "**The step of `v0.5` on a former Keycloak**.")
	if i < 0 {
		t.Fatal("no paragraph of the mark")
	}
	para := text[i:]
	const give = "The client of each other platform"
	j := strings.Index(para, give)
	if j < 0 {
		t.Fatal("no grant sentence in the paragraph of the mark")
	}
	clause := para[j:]
	if k := strings.Index(clause, " gets"); k >= 0 {
		clause = clause[:k]
	}
	if !strings.Contains(clause, "still on that Keycloak") || !strings.Contains(para, "A platform that switched away too gets "+
		"nothing there: its client there may hold the `clientSecret` that its new Keycloak uses") {
		t.Errorf("the grant on the former Keycloak is not limited to the platforms still on it: %q", clause)
	}
}
