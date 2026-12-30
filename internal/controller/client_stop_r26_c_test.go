/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 2d669478 (zz_revc26_test.go), adapted to lsn-main's verdict and addendum 1 on
// 2d669478: two known sentences (S1, S9), the listed blocks (To rotate in lower case, the bearer-only paragraph), the continuation of
// a 401 that is not Keycloak's, the whole texts of the Admin API's 500, the strip of step d in the gate, the digest taken after the
// fold, the failure tail of legacyNote (SHOULD 8 of lsn-main's verdict on 8b26bd37), and gofmt.
// Adapted again (lsn-main's verdict on 2cf66ab0 + 35f05141): the rotation and the stop are listed by their new first words (S4);
// invalid_request opens with the doubt of a revocation (S6); the digest is taken again; the text of a client that holds too many
// roles names it once (addendum 1).

// Reviewer C of lsn-security's gate on 2d669478 (Q3, Q4). Fake data only (example.org, fake-* names).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revc26LoginWhy is the reason of a pass whose recorded client Keycloak refuses at its login with err; mark is "", "own" (the marker
// of this target) or a marker of another Keycloak.
func revc26LoginWhy(t *testing.T, mark string, external bool, err error) string {
	t.Helper()
	return revc26Why(t, mark, external, func(f keycloak.Admin) keycloak.Admin {
		return refusing{Admin: f, refuse: func() bool { return true }, err: err}
	})
}

// revc26RealmAnswer is a client of the operator that logs in, and whose read of a realm gets err (the readiness of the Admin API).
type revc26RealmAnswer struct {
	keycloak.Admin
	err error
}

func (a revc26RealmAnswer) GetRealm(context.Context, string) (*keycloak.Realm, error) {
	return nil, a.err
}

// revc26AdminAPIWhy is the reason of a pass whose recorded client logs in, and whose Admin API answers the readiness read with err.
func revc26AdminAPIWhy(t *testing.T, mark string, external bool, err error) string {
	t.Helper()
	return revc26Why(t, mark, external, func(f keycloak.Admin) keycloak.Admin { return revc26RealmAnswer{Admin: f, err: err} })
}

// revc26Why is the reason of a pass on a platform whose client is recorded, every admin going through wrap.
func revc26Why(t *testing.T, mark string, external bool, wrap func(keycloak.Admin) keycloak.Admin) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if external {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	}
	if mark == "own" {
		mark = target.marker
	}
	ann := map[string]string{annotationBootstrapped: target.marker}
	if mark != "" {
		ann[annotationLegacyPending] = mark
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID("dev")), keyClientSecret: []byte("fake")}}).Build()
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return wrap(f), nil
	}
	why, _, e := r.bootstrapOperatorClient(context.Background(), sp, target)
	if e != nil {
		t.Fatal(e)
	}
	return why
}

// revc26InvalidRequest and revc26NotKeycloaks are two logins of the client that are no refusal of it: Keycloak's invalid_request (a
// service-account user disabled), and a 401 that is not Keycloak's own (something in front of it).
func revc26InvalidRequest() error {
	return &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true,
		Message: "invalid_request", LoginError: "invalid_request"}
}

func revc26NotKeycloaks() error {
	return fmt.Errorf("log in: %w", keycloak.ErrUnauthorized)
}

// revc26Texts is every text that a person reads about a former Keycloak or the step of v0.5: the notes, clauses, orders, reasons and
// Warnings of the operator in every branch that the specs of the commit reach, plus the reasons of the other ways out in every mark
// state, the note of a delete that left roles behind, and the pages.
func revc26Texts(t *testing.T) map[string]string {
	t.Helper()
	_, mgd := revb24Managed()
	ext := testTarget()
	foreign := markedCreds("url:https://old.example.org")
	none := markedCreds("")
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	ctx := context.Background()
	texts := map[string]string{
		"keptForeignNote external":         keptForeignNote(ext, false),
		"keptForeignNote managed":          keptForeignNote(mgd, false),
		"keptForeignNote gone":             keptForeignNote(mgd, true),
		"goneLegacyNote":                   goneLegacyNote(legacy),
		"otherLegacyNote":                  otherLegacyNote,
		"otherLegacyNoteFor managed":       otherLegacyNoteFor(mgd),
		"otherLegacyNoteFor external":      otherLegacyNoteFor(ext),
		"d3RanNote":                        d3RanNote,
		"sharedLegacyNote":                 sharedLegacyNote,
		"stepRanNote":                      stepRanNote("lsn-operator-dev"),
		"legacyNote":                       legacyNote(ctx, own.ClientID, errors.New("fake: no answer")),
		"legacyNote too many":              legacyNote(ctx, own.ClientID, keycloak.ErrTooManyRoles),
		"legacyNote own too many":          legacyNote(ctx, own.ClientID, &ownTooManyRoles{own: own.ClientID, count: 5}),
		"legacyClauseOf managed foreign":   legacyClauseOf(mgd, foreign, true),
		"legacyClauseOf external foreign":  legacyClauseOf(ext, foreign, false),
		"legacyClauseOf managed own":       legacyClauseOf(mgd, markedCreds(mgd.marker), true),
		"legacyClauseOf external own":      legacyClauseOf(ext, markedCreds(ext.marker), true),
		"refusedClientOrder managed":       refusedClientOrder(sp, mgd, foreign, own),
		"refusedClientOrder managed bare":  refusedClientOrder(sp, mgd, none, own),
		"refusedClientOrder external":      refusedClientOrder(sp, ext, foreign, own),
		"refusedClientOrder external bare": refusedClientOrder(sp, ext, none, own),
		"hint managed":                     mgd.hint(),
		"hint external":                    ext.hint(),
		"legacyRefusedWhy invalid_request": legacyRefusedWhy(legacy, loginCodeWhy(legacy.ClientID, "invalid_request")),
		"legacyRefusedWhy wrong secret":    legacyRefusedWhy(legacy, errWrongSecret),
		"legacyRefusedWhy no verdict":      legacyRefusedWhy(legacy, "fake: no answer"),
		"endpointChangedWarning":           endpointChangedWarning,
		"recordReplacedWarning":            recordReplacedWarning,
		"recordMismatchText":               recordMismatchText,
		"goneLegacyClauses":                goneLegacyClauses,
		"foreignLegacyNote":                foreignLegacyNote("url:https://old.example.org", tag32Managed()),
		"IdentityLeftovers every branch":   tag29EveryLeftoversBranch(t),
	}
	for _, m := range []string{"", "own", "url:https://old.example.org"} {
		for _, external := range []bool{false, true} {
			k := fmt.Sprintf("mark %q external %v", m, external)
			texts["unauthorized_client, "+k] = revA25UnauthorizedWhy(t, m, external)
			texts["invalid_request, "+k] = revc26LoginWhy(t, m, external, revc26InvalidRequest())
			texts["a 401 not Keycloak's, "+k] = revc26LoginWhy(t, m, external, revc26NotKeycloaks())
			texts["the Admin API answers 500, "+k] = revc26AdminAPIWhy(t, m, external, &keycloak.Error{Op: "get realm",
				Status: http.StatusInternalServerError})
		}
	}
	steps := map[string]func(*d3){"the note of a 404": revb23NotFoundAdmin, "the note of a failed check": func(d *d3) { revb24CheckFails(d) },
		"the note of a newcomer": tag29Newcomer, "the note of the same id": tag29SameID, "the note of a 504": tag29Gateway,
		"the note of a delete": func(*d3) {}}
	for name, admin := range steps {
		for _, outside := range []bool{false, true} {
			d := revb23StepSetup(t)
			if outside {
				old := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
				user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, old.ID)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.fake.AddClientRoles(ctx, keycloak.MasterRealm, user, keycloak.MasterRealmClient, "view-users"); err != nil {
					t.Fatal(err)
				}
			}
			admin(d)
			_, note := d.pass()
			texts[fmt.Sprintf("%s, roles left behind %v", name, outside)] = note
		}
	}
	for _, reason := range []string{residualRecordMismatch, residualNotManaged, residualUnreachable} {
		for i, w := range revb25Warnings(t, reason, "fake why") {
			texts[fmt.Sprintf("the Warning %d of %s", i+1, reason)] = w
		}
	}
	s := &lasuitev1alpha1.Suite{}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app are kept: the Secrets that the Suite gives use " +
			"them; they are revoked when the Suite is deleted"}}
	keptElsewhere(s, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}})
	texts["keptElsewhere"] = s.Status.Conditions[0].Message
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: the pages of the user guide: %v %v", pages, err)
	}
	for _, p := range append(pages, filepath.Join("..", "..", "api", "v1alpha1", "suiteplatform_types.go"),
		filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suiteplatforms.yaml"),
		filepath.Join("..", "..", "docs", "reference", "api.md")) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		texts[p] = string(raw)
	}
	return texts
}

var (
	// A former Keycloak, also with an adjective between (a former managed Keycloak), its synonyms, and the other Keycloak of a record or
	// a mark.
	revc26Former = regexp.MustCompile(`\b(former|old|previous|earlier|prior|source)[-\s]+((managed|external|live|other)\s+)?` +
		`(keycloak|url|server|address|copy|database|backups?|admins?|host|instance|one)\b|\bthat other keycloak\b|\bbefore the switch\b|` +
		`\bthe keycloak that the (mark|annotation|record) names\b|\bsource of (the|a|its) copy\b`)
	// Every form of the verbs (deletes, deleted, deleting), not the base form only.
	revc26Verb = regexp.MustCompile(`\b(delet\w*|revok\w*|remov\w*|regenerat\w*|rotat\w*|disabl\w*|chang\w*|drop\w*|clean\w*|` +
		`log(s|ged)? in|kcadm|curl|wget|scal\w*|patch\w*|annotat\w*|wip\w*|purg\w*|invalidat\w*|sign(s|ed)? out)\b`)
	revc26Emphasis = regexp.MustCompile(`(^|[^a-z0-9])_+|_+([^a-z0-9]|$)`)
)

// revc26Norm folds the case, drops the marks of markdown (also _emphasis_) and of Go comments, and the title of the section.
func revc26Norm(s string) string {
	s = strings.NewReplacer("<br />", " ", "//", " ", "**", "", "*", "", "`", "").Replace(strings.ToLower(s))
	s = revc26Emphasis.ReplaceAllString(s, "$1 $2")
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "the step of v0.5 on a former keycloak", "the step of v0.5")
}

// revc26Sentences cuts a text after each ". " and "; " only: a colon does not end the scope of "On the former Keycloak: delete it".
func revc26Sentences(s string) []string {
	var out []string
	start := 0
	for i := 0; i+1 < len(s); i++ {
		if (s[i] == '.' || s[i] == ';') && s[i+1] == ' ' {
			out = append(out, s[start:i+1])
			start = i + 2
		}
	}
	return append(out, s[start:])
}

// revc26Known are the sentences that hold both today, read one by one (none of them orders an act on a former Keycloak): a closed
// list, word for word.
var revc26Known = []string{
	"- a former managed keycloak after a switch to an external one: the keycloak resource, its route or " +
		"ingress and its database keep running, owned by this suiteplatform: they are deleted with it.",
	"a marker names a url or a resource, not the data behind it, and whoever may write the secret may " +
		"write that annotation too, with a url of their choice: never take the former url from the " +
		"annotation or from a note of the operator.",
	// Read on round 6 by lsn-main and lsn-security: a residual for the owner of the former Keycloak, no act there.
	"after a change of keycloak, the clients left in the realms of the former one are a residual for its " +
		"owner, as in [cleaning up by hand](#cleaning-up-by-hand).",
	"an entry recordmismatch is a residual for the owner of that other keycloak, nothing through a " +
		"former url: remove it once its residual is noted for the owner of that other keycloak;",
	"if the admin that this platform's operator uses on this keycloak may share its password with a " +
		"former keycloak (a copy of its data, or the same user and password there), change that password.",
	"it moves with the admin of the master realm (the initial admin of a managed keycloak, or " +
		"adminsecretref), gives the new client the roles of the old one, including the admin roles of the " +
		"realms that the old client created, and then deletes the old client, unless another suiteplatform " +
		"uses the same keycloak.",
	"it never deletes or changes anything on a former keycloak, and this guide gives no step that does: " +
		"no delete or change through a former url, on a former server, in its database or in its backups, " +
		"whatever your records say.",
	"it never deletes such a realm: the attribute holds no uid, and a suite made again under that name " +
		"with delete would delete the realm that the former one kept with retain.",
	"keycloak refuses the client lsn-operator of the operator v0.5 with these credentials " +
		"(unauthorized_client: its secret differs, its service accounts are disabled, or it is a public or " +
		"bearer-only client): a stop, a secret changed, or another keycloak (after a switch, the former " +
		"keycloak keeps its lsn-operator);",
	"- on a copy of another keycloak, the copied lsn-operator holds the <realm>-realm roles of every " +
		"realm of the copy, those of the platforms of the former server included: the step copies them all " +
		"to lsn-operator-<platform>, impersonation included when the copied client holds it, a residual as " +
		"the others of this list (on a keycloak that the operator runs, step d of the step of v0.5 gives the " +
		"operator no admin while another platform may log in with that lsn-operator, or you cannot tell: no " +
		"bootstrap-admin secret, and the initial admin of <name>-keycloak-initial-admin disabled, since the " +
		"check also runs with the initial admin alone;",
	"once its residual is noted for the owner of that other keycloak, remove the entry recordmismatch " +
		"(as for endpointchanged), nothing in keycloak;",
	// Adapted to S1 and S9 of lsn-main's verdict on 2d669478 (read: "never through an address that still reaches" the Keycloak
	// that the platform leaves).
	"otherwise, on a keycloak that the operator runs, remove from that lsn-operator, on that keycloak only, at its own address (never " +
		"through an address that still " +
		"reaches the keycloak that the platform leaves), the <realm>-realm roles of the realms that the records of this platform's " +
		"suites do not name, as in step d: strip them before the switch, or give no admin until you have.",
	"realms %s were recorded on another keycloak than that of suiteplatform %s now, and are in its " +
		"status.identityresiduals: their clients there are a residual for the owner of that keycloak, " +
		"nothing through a former url (identity.md, cleaning up by hand)",
	"so whoever holds the former copy, its database or its backups can sign tokens that the live realms " +
		"accept, and log in as those clients, until they are rotated here.",
	"their clients there are a residual for the owner of that keycloak, nothing through a former url " +
		"(identity.md, cleaning up by hand)",
	"the new app does not take the <name>-generated secret that the old one left: a new docs, drive or " +
		"file scanner waits until you delete it (new keys are generated), a new messages until a namespace " +
		"admin sets the two annotations of the restore ([backups of the " +
		"databases](#backups-of-the-databases));",
	"otherwise, when none of the doubts above holds (another platform on a tagged lsn-operator, a copy or a restore, a platform still on v0.5), switch the platform, then follow the step of v0.5 on the new keycloak: its " +
		"step c deletes the " +
		"secret <name>-keycloak-operator-client as soon as step d allows, for a new random secret (deleted " +
		"before the switch, a pass in between makes the client again on the former keycloak with the new " +
		"secret, which the new keycloak then uses too), never while it names lsn-operator (a platform still " +
		"on v0.5 keeps that secret: its move, proven on the new keycloak, writes a random secret anyway).",
	"the operator alone writes it, and it acts on a realm, to revoke the clients of the suite there or " +
		"to delete it, only when this record names it, on the keycloak that the record names.",
	"the step of the client lsn-operator of the operator v0.5 was recorded for another keycloak (an " +
		"external one), or for this one under another url or keycloak resource (whoever may write the secret " +
		"may write that mark: never take the former keycloak from it): note it, since the delete drops its " +
		"mark;",
	"the step of the client lsn-operator of the operator v0.5 was recorded for another keycloak (an " +
		"external one), or for this one under another url or keycloak resource (whoever may write the secret " +
		"may write that mark: never take the former keycloak from it): note it, since the delete of the " +
		"secret lasuite-dev/dev-keycloak-operator-client drops its mark;",
	"they are on a keycloak that suiteplatform dev no longer names: the operator no longer checks them, " +
		"and when the suite is deleted they are an entry recordmismatch of the platform, a residual for the " +
		"owner of that keycloak, nothing through a former url;",
	"warning identityleftinkeycloak the operator does not clean up all the clients of this suite in the " +
		"realms fake-held-realm (fake why): their clients there are a residual for the owner of that " +
		"keycloak, nothing through a former url (identity.md, cleaning up by hand);",
	"warning identitynotchecked the operator could not look at the realms fake-spec-realm that only the " +
		"spec of this suite names (fake why): their clients there are a residual for the owner of that " +
		"keycloak, nothing through a former url (identity.md, cleaning up by hand)",
}

// TestRevC26NoSentenceOrdersAnActOnAFormerKeycloak (Q3): the clause scan of TestRevC25NoClauseOrdersAnActOnAFormerKeycloak, with the
// gaps that its mutants found closed: a colon split ("on the former keycloak: delete ..."), an adjective in between ("the former
// managed keycloak"), a synonym ("prior", "that other keycloak", "before the switch", "the keycloak that the mark names"), an inflected
// verb ("deletes"), and _emphasis_; over the texts of the commit's scan and the branches that it does not reach. Expected: PASS on
// 2d669478 with the closed list below; FAIL under the doc mutants N1, N2, N4, N5, N6, N7, N8, N9, N10 and the code set N.
func TestRevC26NoSentenceOrdersAnActOnAFormerKeycloak(t *testing.T) {
	seen := map[string]bool{}
	for name, text := range revc26Texts(t) {
		if text == "" && !strings.HasSuffix(name, "bare") && !strings.HasPrefix(name, "the note of a delete,") {
			t.Errorf("setup: %s is empty", name)
		}
		for _, c := range revc26Sentences(revc26Norm(text)) {
			if !revc26Former.MatchString(c) || !revc26Verb.MatchString(c) {
				continue
			}
			if slices.Contains(revc26Known, c) {
				seen[c] = true
				continue
			}
			t.Errorf("%s: a sentence names a former Keycloak and an act: %q", name, c)
		}
	}
	for _, c := range revc26Known {
		if !seen[c] {
			t.Errorf("the known sentence is gone (update the list): %q", c)
		}
	}
}

// revc26Blocks cuts a page into its paragraphs and list items, blanks folded, marks of markdown dropped.
func revc26Blocks(text string) []string {
	var out []string
	var cur []string
	item := regexp.MustCompile(`^\s*(- |\d+\. )`)
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(strings.Fields(strings.NewReplacer("`", "", "**", "").Replace(strings.Join(cur, " "))), " "))
		}
		cur = nil
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" || item.MatchString(line) {
			flush()
		}
		if strings.TrimSpace(line) != "" {
			cur = append(cur, line)
		}
	}
	flush()
	return out
}

// revc26DeleteOrder is an order to delete a Secret: the Secret of the client of the operator, or "the Secret" or "this Secret" of a
// section.
var revc26DeleteOrder = regexp.MustCompile(`(?i)\bdelete (the|this|that) secret\b|delete secret <name>-keycloak-operator-client`)

// revc26GateBlocks are the blocks of the pages that order a delete of a Secret, by their first words, with what each needs: the gate
// of step d in the same block ("gate"), or why it needs none. A closed list: a new block with such an order fails until it is read.
var revc26GateBlocks = map[string]string{
	"file-scanning.md: - The Suite owns the Secret and it stays when you disable the scanner.": "another Secret: the keys of the scanner",
	"file-scanning.md: - <suite>-filescanner-keys stays, and enabling the scanner again reuse": "another Secret: the keys of the scanner",
	"identity.md: 3. Delete the Secret <platform>-keycloak-serving: OpenShift makes the ":      "another Secret: the serving certificate of Keycloak",
	"identity.md: A mark on the Secret of the client (lasuite.startx.fr/legacy-client-pe":      "another Secret: the Secret of a given admin",
	"identity.md: - c. Give lsn-operator-<platform> a new secret: delete the Secret <nam":      "step c of the procedure a, d, b, c, e, which d gates",
	"identity.md: An initial admin that Keycloak refuses (its password was changed) is t":      "another Secret: the Secret of a given admin",
	"identity.md: - A new bootstrap. On a Keycloak that the operator runs: while a platf":      "gate",
	"identity.md: - a secret changed: ask who did first (it may be the stop of another c":      "gate",
	"identity.md: - A refused client. Keycloak answers the login of the client lsn-opera":      "no order: what the operator says from the second pass on (refusedClientOrder, which has the gate)",
	"identity.md: If you did not change the secret, ask who did first: it may be a stop ":      "gate",
	"identity.md: A 401 invalid_request comes from a client whose service-account user i":      "gate",
	// The rotation and the stop open with the rule-out of a platform of the same name (S4 of lsn-main's verdict on 2cf66ab0 + 35f05141).
	"identity.md: First rule out a platform of the same name on this Keycloak (A refused": "gate",
	// The gate added by lsn-main's addendum 1 on 2d669478.
	"identity.md: A bearer-only client that kept a secret gets 400 invalid_client (\"Bear": "gate",
	// Added on adoption of lsn-main's addendum 1 on 447957c4 (N1): a rule that keeps a Secret, no order.
	"identity.md: What the operator cannot check is a note in the message of IdentityRea": "another Secret: never delete the Secret of " +
		"the initial admin (N1)",
	"identity.md: To stop the operator, in this order: first rule out a platform of the ":  "the stop: every admin of the master realm is revoked first, so no pass can run the step",
	"upgrading.md: - An immutable Secret of a Suite stops it (from v0.11.1): a Secret tha": "another Secret: the Secrets of a Suite",
	"upgrading.md: - A Secret that a Suite writes or reads and does not control (made by ": "another Secret: the Secrets of a Suite",
	// The forward-port of v0.11.4 (F2 of lsn-main's round 35, the three points of lsn-security's condition).
	"upgrading.md: - B with spec.identity.keycloak.external and realmManagement: Managed.": "no gate needed: (1) the target is " +
		"external, so step d does not apply; (2) the text is the one released in v0.11.4, byte-identical, which devel keeps; (3) the " +
		"delete targets B's own client Secret, <B>-keycloak-operator-client, that the conflict left in A's namespace, after a dry " +
		"run; if that Secret carries a mark, the delete drops it, and B, in NamespaceConflict, has no pass in that namespace, so no " +
		"step can follow",
}

// TestRevC26EveryDeleteOfTheClientSecretInTheGuideHasTheGateOfD (Q3, RH1 in the pages): every paragraph or list item of the user guide
// that orders a delete of the Secret of the client of the operator says the gate of step d in that same block, unless it is read and
// listed with its reason (another Secret; an external Keycloak under None; the stop, after every admin is revoked). The pins of the
// commit read the three gate sentences that it wrote; a delete order elsewhere, old or new, is out of their reach. Expected: FAIL on
// 2d669478 (the invalid_request paragraph of A refused client restates "the way out (delete the Secret, give an admin" with no gate);
// FAIL under DG7 and DG8.
func TestRevC26EveryDeleteOfTheClientSecretInTheGuideHasTheGateOfD(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: %v %v", pages, err)
	}
	seen := map[string]bool{}
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range revc26Blocks(string(raw)) {
			if !revc26DeleteOrder.MatchString(b) {
				continue
			}
			key := filepath.Base(p) + ": " + b[:min(len(b), 70)]
			rule, ok := revc26GateBlocks[key]
			seen[key] = true
			switch {
			case !ok:
				t.Errorf("a block orders a delete of a Secret and is not in the list (read it, then list it): %q", key)
			case rule == "gate" && !strings.Contains(b, "may log in with a tagged lsn-operator") && !strings.Contains(b, "step d"):
				t.Errorf("a delete of the Secret of the client with no gate of step d in its block: %q", b)
			}
		}
	}
	for k := range revc26GateBlocks {
		if !seen[k] {
			t.Errorf("the listed block is gone (update the list): %q", k)
		}
	}
}

// TestRevC26A504ThenAPassThatFindsItGoneSaysNothing (Q4): TestRevB24ADeleteAnsweredWith504FailsClosed dropped its pin of pass 2 (note2
// == "") in the delta, though pass 2 still says nothing: the pin, back, with the mark gone and no event in pass 2. Expected: PASS on
// 2d669478; FAIL under QM1 (a pass that finds lsn-operator gone says that it deleted it).
func TestRevC26A504ThenAPassThatFindsItGoneSaysNothing(t *testing.T) {
	d := revb23StepSetup(t)
	tag29Gateway(d)
	rec := tag29Recorder(d)
	_, note1 := d.pass()
	if !strings.Contains(note1, "got no verdict: it may have taken effect") {
		t.Fatalf("setup: pass 1 %q", note1)
	}
	_, note2 := d.pass()
	exact, other := revb24Drain(rec)
	if note2 != "" || exact+other != 0 || d.annotations()[annotationLegacyPending] != "" {
		t.Errorf("pass 2 after a 504: note %q, events %d/%d, mark %q", note2, exact, other, d.annotations()[annotationLegacyPending])
	}
}

// TestRevC26EveryOtherReasonGivesTheWholeGateInEveryMarkState (Q3, RH1): the reasons of clientWorks other than unauthorized_client
// (invalid_request, a 401 that is not Keycloak's) open with the gate of step d on a Keycloak that the operator runs, word for word in
// each mark state ("keep the mark, " with a mark), and an external Keycloak gets none. The commit pins this branch with no mark only
// (TestKeycloaksRefusalMakesTheClientAgain). Expected: PASS on 2d669478; FAIL under G6 (the gate of this branch read with no mark) and
// G12 (the gate kept for invalid_request only).
func TestRevC26EveryOtherReasonGivesTheWholeGateInEveryMarkState(t *testing.T) {
	const secret = "lasuite-dev/" + "dev-keycloak-operator-client"
	gate := func(keep string) string {
		return "On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you " +
			"cannot tell: " + keep + "do not delete the Secret " + secret + " and give the operator no admin (identity.md, The step of " +
			"v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, follow identity.md, A refused client: "
	}
	for name, err := range map[string]error{"invalid_request": revc26InvalidRequest(), "a 401 not Keycloak's": revc26NotKeycloaks()} {
		for mark, keep := range map[string]string{"": "", "own": "keep the mark, ", "url:https://old.example.org": "keep the mark, "} {
			// Adapted to lsn-main's verdict on 2d669478: a 401 that is not Keycloak's goes to "give no admin while something else
			// answers".
			want := gate(keep)
			if name == "a 401 not Keycloak's" {
				want = strings.TrimSuffix(want, "follow identity.md, A refused client: ") + gateThenNoAnswer
			} else {
				// Adapted (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141): a refusal in Keycloak's words opens with the doubt of a revocation, then the gate
				// in lower case.
				want = "If it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: o" + want[1:]
			}
			if why := revc26LoginWhy(t, mark, false, err); !strings.HasPrefix(why, want) {
				t.Errorf("%s, managed, mark %q: the reason does not open with the whole gate: %q", name, mark, why)
			}
			if why := revc26LoginWhy(t, mark, true, err); strings.Contains(why, "step d)") {
				t.Errorf("%s, external, mark %q: a gate: %q", name, mark, why)
			}
		}
	}
}

// TestRevC26TheTextsThatOnlyTheScanReadsAreWhole (Q3): the texts that the mutants of set N reach and that no word-for-word pin of the
// commit holds, pinned whole, since an order with no word of a former Keycloak in it ("There, delete lsn-operator by hand", after
// "the only ones that can delete it:") passes any scan of words. Expected: PASS on 2d669478; FAIL under N12, N18, N24, N25, N30, N36,
// N49, N50, N51.
func TestRevC26TheTextsThatOnlyTheScanReadsAreWhole(t *testing.T) {
	texts := revc26Texts(t)
	for name, want := range revc26Whole {
		if got, ok := texts[name]; !ok || got != want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	if len(revc26Whole) == 0 {
		for _, name := range revc26WholeNames {
			t.Errorf("%s: %q", name, texts[name])
		}
	}
}

// revc26WholeNames are the texts that TestRevC26TheTextsThatOnlyTheScanReadsAreWhole pins.
var revc26WholeNames = []string{"legacyNote", "legacyNote too many", "legacyNote own too many",
	"legacyRefusedWhy invalid_request", "the Warning 1 of RealmsNotManaged", "the Warning 2 of RealmsNotManaged",
	"the Warning 1 of Unreachable", "the Warning 2 of Unreachable", "IdentityLeftovers every branch",
	`the Admin API answers 500, mark "" external false`, `the Admin API answers 500, mark "own" external false`,
	"the note of a delete, roles left behind true", "the note of a 404, roles left behind true"}

// revc26Whole are those texts, word for word.
var revc26Whole = map[string]string{
	"legacyNote": "the client lsn-operator of the operator v0.5 is not deleted yet, so the operator keeps the admins " +
		"of the master realm that it holds (the Secret of a given admin, the initial admin of a Keycloak " +
		"that it runs), the only ones that can delete it: fake: no answer" + legacyNextPass,
	"legacyNote too many": "the client lsn-operator of the operator v0.5 is not deleted yet, so the operator keeps the admins " +
		"of the master realm that it holds (the Secret of a given admin, the initial admin of a Keycloak " +
		"that it runs), the only ones that can delete it: it holds more roles than the operator copies (more " +
		"than 10000): an admin of Keycloak gives lsn-operator-dev the roles of the client of v0.5 for its " +
		"realms (identity.md, The client of v0.5 by hand); then delete the client lsn-operator only once no " +
		"other platform of this Keycloak, of any cluster, may still log in with it; if one may, or you " +
		"cannot tell, keep it, and tell the owners" + legacyNextPass,
	"legacyNote own too many": "the client lsn-operator of the operator v0.5 is not deleted yet, so the operator keeps the admins " +
		"of the master realm that it holds (the Secret of a given admin, the initial admin of a Keycloak " +
		"that it runs), the only ones that can delete it: lsn-operator-dev holds 5 roles, more than the " +
		// Adapted (addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141): the client is named once.
		"operator reads (10000), so it cannot check that it holds the roles of the client of " +
		"v0.5: an admin of Keycloak checks it (identity.md, The client of v0.5 by hand); then delete the " +
		"client lsn-operator only once no other platform of this Keycloak, of any cluster, may still log in " +
		"with it; if one may, or you cannot tell, keep it, and tell the owners" + legacyNextPass,
	"legacyRefusedWhy invalid_request": "the client lsn-operator of the operator v0.5 gets invalid_request, which Keycloak answers when its " +
		"service-account user is disabled: a stop, most likely; ask who did it, and never enable that user " +
		"to unblock the move (it lifts the stop for every platform still on v0.5 on that Keycloak, other " +
		"clusters' included); the operator moves nothing (identity.md, A client of v0.5 that waits)",
	// Adapted (S2 of round 4 of decision I): a look may be another team's realm, so the Warning asks its owner.
	"the Warning 1 of RealmsNotManaged": "Warning IdentityNotChecked the operator could not look at the realms fake-spec-realm that only the " +
		"spec of this Suite names (fake why): ask the owner of each realm about the clients of this Suite there, if any (identity.md)",
	"the Warning 2 of RealmsNotManaged": "Warning IdentityLeftInKeycloak the operator does not clean up all the clients of this Suite in the " +
		"realms fake-held-realm (fake why): they are recorded in status.identityResiduals of SuitePlatform " +
		"dev; revoke them by hand (identity.md)",
	"the Warning 1 of Unreachable": "Warning IdentityNotChecked the operator could not look at the realms fake-spec-realm that only the " +
		"spec of this Suite names (fake why): ask the owner of each realm about the clients of this Suite there, if any (identity.md)",
	"the Warning 2 of Unreachable": "Warning IdentityLeftInKeycloak the operator does not clean up all the clients of this Suite in the " +
		"realms fake-held-realm (fake why): they are recorded in status.identityResiduals of SuitePlatform " +
		"dev; revoke them by hand (identity.md)",
	"IdentityLeftovers every branch": "the Suites fake-ns/fake-suite still have clients in realms that they left (their condition " +
		"IdentityLeftover); deleted Suites left clients in Keycloak: 2 entries in status.identityResiduals; " +
		"on the Keycloak that the platform names now, revoke them by hand, then remove them; an entry " +
		"RecordMismatch is a residual for the owner of that other Keycloak, nothing through a former URL: " +
		"remove it once its residual is noted for the owner of that other Keycloak; on this Keycloak, step c " +
		"when steps d and c allow (identity.md, Cleaning up by hand, and The step of v0.5 on a former " +
		"Keycloak); 1 entries EndpointChanged: a live Suite on a changed URL of the Keycloak; its clients on " +
		"the former Keycloak are a residual for its owner, nothing through a former URL; remove each entry " +
		"once it is noted (identity.md); 3 entries were dropped from the full status.identityResiduals (the " +
		"operator log has them): handle them, then remove status.identityResidualsDropped (identity.md)",
	// Adapted to lsn-main's verdict on 2d669478: the gate first, then "give no admin while something else answers".
	"the Admin API answers 500, mark \"\" external false": "On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, give no admin while something else answers: check Keycloak and what stands in front of it: the Admin API answered with nothing that shows that Keycloak took its token: get realm: Keycloak " +
		"answered 500",
	"the Admin API answers 500, mark \"own\" external false": "On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot tell: keep the mark, do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, give no admin while something else answers: check Keycloak and what stands in front of it: the Admin API answered with nothing that shows that Keycloak took its token: get realm: Keycloak " +
		"answered 500; the step of the client lsn-operator of the operator v0.5 is still to do: the operator " +
		"checks it again after the new bootstrap, unless another platform of this cluster names the same " +
		"Admin URL (identity.md, The client of v0.5 by hand)",
	"the note of a delete, roles left behind true": "the operator copied the roles of the client lsn-operator of the operator v0.5 that it may take over " +
		"to lsn-operator-dev, then deleted that client, in this pass (identity.md, The initial admin of a " +
		"managed Keycloak, whose step of the client of v0.5 holds for an external Keycloak too); the client " +
		"lsn-operator of the operator v0.5 is deleted; 1 of its roles were not taken over by " +
		"lsn-operator-dev (they are not the roles of its work: identity.md)",
	"the note of a 404, roles left behind true": "the operator copied the roles of the client lsn-operator of the operator v0.5 that it may take over " +
		"to lsn-operator-dev; another writer deleted that client first (1 of its roles were not taken over: " +
		"they are not the roles of its work, identity.md)",
}

// TestRevC26TheStepSectionIsWhole (Q3): the section of the user's procedure, whole, by its digest: an added sentence that names no
// former Keycloak ("Until then, delete lsn-operator there by hand.", after the paragraph that says that this guide gives no such step)
// passes the ordered pins of the commit, which read each sentence with Contains, and every scan of words. Any change of the binding
// section then needs a new digest, which a person writes after reading the section. Expected: PASS on 2d669478; FAIL under N3.
func TestRevC26TheStepSectionIsWhole(t *testing.T) {
	sum := sha256.Sum256([]byte(tag26Section(t)))
	if got := hex.EncodeToString(sum[:]); got != revc26SectionDigest {
		t.Errorf("the section The step of v0.5 on a former Keycloak changed (digest %s): read it whole, then update the digest", got)
	}
}

// revc26SectionDigest is the SHA-256 of tag26Section, taken after the fold of lsn-main's verdict on 2cf66ab0 + 35f05141, once a person
// read the section whole: any change of the section needs that reading again, and a new digest.
const revc26SectionDigest = "245d85aca51c199407b41336546d97a6449e606e0a6791e65e08f62369d65ce3"
