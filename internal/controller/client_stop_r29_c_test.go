/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 2cf66ab0 + 35f05141 (zz_revc29_test.go), as given unless said below.
// Adapted, per addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141: TestRevC29EachStateReachesItsBranch reads the texts of the verdict (the doubt of a
// revocation, S2, S3) and the three states brought into their branch, plus the added state of a given Secret that changes (field
// emptyNote added); revc29Reconcile builds its client and its fake with tag30Client and tag30Extras, as tag30PassAll does;
// TestRevC29TheDisableThatTheNoteAsksForIsRecorded reads the note of S3 when the Secret is gone; the wider word scans, the forms of
// NC3/NC4 and the route of The console are on lsn-main's v0.12 list (skipped, named); revc29Paragraphs takes every paragraph with a
// gate and its digests after the fold. On lsn-main's verdict on 55ee97a5 (M8, C-N1): the wider word scans and the forms of NC3/NC4
// run again; the route of The console stays skipped; revc29Paragraphs takes the paragraph "A mark on the Secret" too (C31).

// Reviewer C of lsn-security's gate on 2cf66ab0 (Q3, Q4, commands). Fake data only (example.org, fake-* names).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revc29Fold folds the case and the blanks.
func revc29Fold(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// TestRevC29EachStateReachesItsBranch (Q3): each state of the matrix of the commit, on a Keycloak that the operator runs with no mark,
// produces the text of the branch that its name and its comment promise (a state that never reaches its branch checks nothing there).
// Every why and note is logged.
func TestRevC29EachStateReachesItsBranch(t *testing.T) {
	type want struct {
		why, note []string // case-folded parts that the why and the note hold
		emptyWhy  bool
		emptyNote bool // added on adoption: a branch whose success says nothing (the retire done, the used given Secret gone)
	}
	gate := tag30Gate
	wants := map[string]want{
		"no admin":                       {why: []string{"is refused as gone or disabled, or half made", "waiting for the initial admin", "give an admin that you made in the secret dev-keycloak-bootstrap-admin"}},
		"a refused admin":                {why: []string{"dev-keycloak-bootstrap-admin is refused by keycloak", "dev-keycloak-initial-admin is refused by keycloak", "if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: " + gate, "give an admin of the master realm, its password from stdin"}},
		"invalid_client, again":          {why: []string{"stays refused as gone or disabled, or half made", gate}},
		"unauthorized_client":            {why: []string{"(unauthorized_client)", "follow the way out. the way out: delete the secret"}},
		"invalid_request":                {why: []string{"follow identity.md, a refused client: ", "(invalid_request)"}},
		"a 400 invalid_client":           {why: []string{"follow identity.md, a refused client: the lsn-operator-dev client cannot log in"}},
		"no answer":                      {why: []string{"give no admin while something else answers", "client cannot log in"}},
		"a 401 page":                     {why: []string{"give no admin while something else answers", "something in front of keycloak answers"}},
		"a 503 server_error":             {why: []string{"give no admin while something else answers", "cannot log in"}},
		"a 401 access_denied":            {why: []string{"give no admin while something else answers", "(access_denied)"}},
		"the Admin API's 401":            {why: []string{"is refused as gone or disabled, or half made", "is refused by keycloak"}},
		"the Admin API, no answer":       {why: []string{"give no admin while something else answers", "the admin api does not answer"}},
		"the move of v0.5":               {why: []string{"is refused by keycloak"}},
		"a given Secret that waits":      {emptyWhy: true, note: []string{"holds an admin of the master realm: keep it until the operator can check"}},
		"a used given Secret that waits": {emptyWhy: true, note: []string{"of the bootstrap admin is kept: the operator cannot check"}},
		"an unused given Secret":         {emptyWhy: true, note: []string{"does not need: delete it"}},
		"a refused given admin":          {emptyWhy: true, note: []string{"dev-keycloak-bootstrap-admin is refused by keycloak: fix it only after step d"}},
		"a refused initial admin":        {emptyWhy: true, note: []string{"dev-keycloak-initial-admin is refused by keycloak: " + gate, "disable the initial admin of this keycloak"}},
		"the 401 of bootstrap()":         {why: []string{"the admin of the master realm cannot log in: if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: " + gate}},
		"never bootstrapped":             {why: []string{"is refused by keycloak: if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: " + gate}},
		"a new bootstrap, no admin":      {why: []string{"waiting for the initial admin of keycloak (secret dev-keycloak-initial-admin, which the keycloak operator writes: never write it by hand): if it does not come, " + gate}},
		// Adapted (point 2 of addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141): the bootstrap runs and the retire finds the user fake-admin.
		"a new bootstrap, the admins": {emptyWhy: true, emptyNote: true},
		// Adapted: a fresh target whose given admin is refused and whose initial admin works reaches adminFix.
		"mixed admins": {emptyWhy: true, note: []string{"dev-keycloak-bootstrap-admin is refused by keycloak: fix it only after step d"}},
		// Adapted: the client holds create-realm, so the used given Secret goes.
		"a used given admin": {emptyWhy: true, emptyNote: true},
		// Added: finishGiven's branch of a given Secret that changed during the pass (its delete gets a conflict).
		"a given Secret that changes":        {emptyWhy: true, note: []string{"of the bootstrap admin changed during this pass: the next pass checks it"}},
		"a shared Keycloak":                  {emptyWhy: true, note: []string{"does not use: on a keycloak that the operator runs", "delete it now"}},
		"a working client, no admin Secret":  {emptyWhy: true, note: []string{"the secret dev-keycloak-initial-admin was not found: never write it by hand"}},
		"a working client, a disabled admin": {emptyWhy: true, note: []string{"disabled"}},
		"a move with no admin Secret":        {why: []string{"waiting for the initial admin of keycloak (secret dev-keycloak-initial-admin, which the keycloak operator writes: never write it by hand): if it does not come, " + gate}},
		// The commit message: "a move with the Admin API's 401": a note of the move.
		"a move, the Admin API's 401": {emptyWhy: true, note: []string{"cannot be bootstrapped yet: the lsn-operator-dev client was bootstrapped but the admin api refuses its token (401)"}},
		// Added (M7 of lsn-main's verdict on 55ee97a5): an admin login with no answer at the bootstrap (R2 M02) and at the retire (R2 M03).
		"an admin login with no answer": {why: []string{"is refused as gone or disabled, or half made", "cannot log in with the admin of the secret dev-keycloak-bootstrap-admin: keycloak did not answer"}},
		"a retire login with no answer": {emptyWhy: true, note: []string{"the initial admin of keycloak is not disabled yet: keycloak did not answer"}},
		// Added (the record gate, M3 of lsn-main's verdict on 6270e979).
		"the record gate":                 {why: []string{"is refused as gone or disabled, or half made", revc29Fold(refusedGateWhy)}},
		"the record gate, refused before": {why: []string{"stays refused as gone or disabled, or half made", revc29Fold(refusedGateWhy)}},
		// Added (C34-4 of lsn-security's R11 on 6270e979).
		"a step that runs": {emptyWhy: true, note: []string{"then deleted that client, in this pass"}},
	}
	if len(wants) != len(tag30States) {
		t.Fatalf("setup: %d states, %d wanted", len(tag30States), len(wants))
	}
	for name, st := range tag30States {
		w, ok := wants[name]
		if !ok {
			t.Errorf("setup: no branch for %q", name)
			continue
		}
		for _, mark := range []string{"", "foreign"} {
			why, note := tag30Pass(t, false, mark, st)
			t.Logf("managed, mark %q, %s:\n  why  %q\n  note %q", mark, name, why, note)
			if mark != "" {
				continue
			}
			lw, ln := revc29Fold(why), revc29Fold(note)
			if w.emptyWhy && why != "" {
				t.Errorf("%s: a reason where the branch has none: %q", name, why)
			}
			if w.emptyNote && note != "" {
				t.Errorf("%s: a note where the branch has none: %q", name, note)
			}
			for _, p := range w.why {
				if !strings.Contains(lw, p) {
					t.Errorf("%s: the why does not reach its branch (no %q): %q", name, p, why)
				}
			}
			for _, p := range w.note {
				if !strings.Contains(ln, p) {
					t.Errorf("%s: the note does not reach its branch (no %q): %q", name, p, note)
				}
			}
		}
		why, note := tag30Pass(t, true, "", st)
		t.Logf("external, no mark, %s:\n  why  %q\n  note %q", name, why, note)
	}
}

// TestRevC29NoAskAfterAContinuationThatGivesNoAdmin (Q3): the matrix reads the first ask after a gate as allowed by it, wherever it
// stands; after the continuation "give no admin while something else answers" (no answer, an answer of something in front of
// Keycloak, the Admin API), the reason asks for nothing, so an ask anywhere after it, before another gate, contradicts the gate
// (mutants X1F, X2F: "; once it answers, put one in the Secret ..." in the reason of the Admin API under a foreign mark, and X1B in
// the reasons of a login with no verdict).
func TestRevC29NoAskAfterAContinuationThatGivesNoAdmin(t *testing.T) {
	const cont = "give no admin while something else answers"
	n := 0
	for _, mark := range []string{"", "foreign", "own"} {
		for name, st := range tag30States {
			why, note, more := tag30PassAll(t, false, mark, st)
			for i, text := range append([]string{why, note}, more...) {
				low := revc29Fold(text)
				for at := 0; ; {
					k := strings.Index(low[at:], cont)
					if k < 0 {
						break
					}
					n++
					rest := low[at+k+len(cont):]
					if g := strings.Index(rest, tag30Gate); g >= 0 {
						rest = rest[:g]
					}
					for _, ask := range revc27Asks {
						if strings.Contains(rest, ask) {
							t.Errorf("%s, mark %q, text %d: %q after %q: %q", name, mark, i, ask, cont, text)
						}
					}
					at += k + len(cont)
				}
			}
		}
	}
	if n < 10 {
		t.Errorf("setup: %d continuations read", n)
	}
}

// revc29Reconcile runs the reconcile of IdentityReady that a pass of the state takes: finishKeycloak on a Keycloak that the operator
// runs, reconcileExternalKeycloak on an external one, with the objects of tag30PassAll, and returns the message of IdentityReady.
func revc29Reconcile(t *testing.T, external bool, mark string, st tag30State) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	endpoint := identity.AdminEndpoint(sp) // the Admin URL of the managed Keycloak, which a shared platform names (tag30PassAll)
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if external {
		sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: "https://kc.example.org",
			RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
		target = externalTarget(keycloak.Config{URL: identity.AdminEndpoint(sp)}, "fake-admin-ref")
		endpoint = identity.AdminEndpoint(sp)
	}
	ann := map[string]string{}
	switch {
	case st.switched:
		ann[annotationBootstrapped] = target.marker + "-old"
	case !st.fresh:
		ann[annotationBootstrapped] = target.marker
	}
	switch mark {
	case "own":
		ann[annotationLegacyPending] = target.marker
	case "foreign":
		ann[annotationLegacyPending] = "url:https://old.example.org"
	}
	if st.refused {
		ann[annotationClientRefused] = target.marker
	}
	if st.givenUsed {
		ann[annotationGivenUsed] = target.marker
	}
	clientID := identity.OperatorClientID("dev")
	if st.legacy {
		clientID = identity.LegacyOperatorClientID
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte("fake")}}}
	if st.admins {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}})
		if target.givenSecret != "" {
			objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.givenSecret},
				Data: map[string][]byte{"username": []byte("fake-given"), "password": []byte("fake")}})
		}
	}
	if st.shared {
		other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-other", UID: "o"}}
		other.Spec.Namespace = "lasuite-other"
		other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: endpoint,
			RealmManagement: lasuitev1alpha1.RealmManagementManaged}
		objs = append(objs, other)
	}
	f := keycloak.NewFake()
	if !st.fresh && !st.switched {
		owner := "dev"
		if st.legacy {
			owner = keycloak.LegacyOwner
		}
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: clientID, Enabled: true,
			Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: owner}}); err != nil {
			t.Fatal(err)
		}
	}
	tag30Extras(f, st, clientID)
	r := &SuitePlatformReconciler{Client: tag30Client(scheme, objs, st, target.givenSecret), Scheme: scheme,
		Recorder: r33Rec(events.NewFakeRecorder(64))}
	always := func() bool { return true }
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		var a = r33Learn(f, "lasuite-dev", identity.OperatorClientSecretName("dev"))
		if st.findErr != nil {
			a = tag30FindErr{Admin: f, err: st.findErr}
		}
		if pw, ok := cr.(keycloak.AdminPassword); ok {
			switch {
			case st.givenRefused && pw.Username == "fake-given", st.initialRefused && pw.Username == "fake-admin":
				return refusing{Admin: a, refuse: always, err: wrongPassword()}, nil
			case st.adminErr == nil:
				return a, nil
			}
			return refusing{Admin: a, refuse: always, err: st.adminErr}, nil
		}
		switch {
		case st.clientErr != nil:
			return refusing{Admin: a, refuse: always, err: st.clientErr}, nil
		case st.apiErr != nil:
			return tag30API{Admin: a, err: st.apiErr}, nil
		}
		return a, nil
	}
	ctx := r33Ctx(context.Background())
	var err error
	if external {
		_, err = r.reconcileExternalKeycloak(ctx, sp)
	} else {
		_, err = r.finishKeycloak(ctx, sp, kc, false, "", identity.KeycloakTLS{}, "", nil, "Keycloak dev-keycloak is ready")
	}
	if err != nil {
		t.Fatal(err)
	}
	r33WriteStatus(ctx, t, r, sp)
	c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil {
		t.Fatalf("setup: no IdentityReady")
	}
	return c.Message
}

// r33WriteStatus writes the status that a pass computed, as production writes it (updateStatus), through the net while the canary spec
// runs (M6 of lsn-main's verdict on 6270e979).
func r33WriteStatus(ctx context.Context, t *testing.T, r *SuitePlatformReconciler, sp *lasuitev1alpha1.SuitePlatform) {
	t.Helper()
	if r33CanaryRun == nil {
		return
	}
	cur := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(sp), cur); err != nil {
		t.Fatal(err)
	}
	sp.ResourceVersion = cur.ResourceVersion
	if err := r.updateStatus(ctx, sp, &lasuitev1alpha1.SuitePlatformStatus{}, nil); err != nil {
		t.Fatal(err)
	}
}

// TestRevC29TheReconcilerAddsNothingToTheReason (Q3): the matrix of the commit reads the why and the note that bootstrapOperatorClient
// returns, never the message that the reconciler writes from them (finishKeycloak, reconcileExternalKeycloak), so a text that those
// add is out of its reach and, when it is built so that no tripwire folds it (an indexed verb of fmt.Sprintf, a constant of another
// package, a receiver that shadows a logr name), out of every spec (mutants X3, X4, X5; M14B in round 27). Here the message of
// IdentityReady is, in every state and mark, the why (capped) or the ready text with the note, nothing more, and on a Keycloak that the
// operator runs it has a gate before every ask.
func TestRevC29TheReconcilerAddsNothingToTheReason(t *testing.T) {
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				msg := revc29Reconcile(t, external, mark, st)
				why, note := tag30Pass(t, external, mark, st)
				want := capCondition(why)
				switch {
				case why == "" && external:
					want = capCondition("external Keycloak https://kc.example.org: the lsn-operator client works" + withNote(note))
				case why == "":
					want = capCondition("Keycloak dev-keycloak is ready; the lsn-operator client works" + withNote(note))
				}
				where := fmt.Sprintf("%s, external %v, mark %q", name, external, mark)
				if msg != want {
					t.Errorf("%s: IdentityReady is not the reason of the pass:\n got %q\nwant %q", where, msg, want)
				}
				if !external {
					if bad := tag30Ungated(revc29Fold(msg)); len(bad) > 0 {
						t.Errorf("%s: asks with no gate before them in IdentityReady %q: %q", where, bad, msg)
					}
				}
			}
		}
	}
}

// revc29Paragraphs are binding paragraphs that none of the five digests of the commit covers (the section, the Shared Keycloaks list,
// the switch paragraph, Cleaning up by hand, the None steps), with the SHA-256 of their folded text on 2cf66ab0: The console (the stop
// when no admin works, the residual of the stopped nodes), A new bootstrap (the gate, the stdin form), the refused initial admin and
// what the operator cannot check (N1), and the console paragraph of getting-started.md (mutant ND7). The notes of the step (the next
// pass on each target) sit inside the section digest.
var revc29Paragraphs = []struct{ page, name, start, end, digest string }{
	// Every paragraph with a gate (point 3 of addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141), its digest taken after the
	// fold of that verdict, once each paragraph was read whole.
	{"identity.md", "The console", "- **The console.**", "- **A new bootstrap.**",
		"7d6c5866e0c653c05530447a98f134e32d1ad77d40357c483dadde21461d18be"},
	{"identity.md", "A new bootstrap", "- **A new bootstrap.**", "- **A client of `v0.5` that waits.**",
		"85756c98f648fe7fc51bc176b302150ea9cde4ed5643b0fc3b424da232a0b6eb"},
	{"identity.md", "the refused initial admin and what the operator cannot check (N1)", "An initial admin that Keycloak refuses",
		"- **The console.**",
		"56702aaabc52d1f178a31de2e00d6363416a681009073fe5897382576e673fdc"},
	{"identity.md", "the wait of a client of v0.5", "- **A client of `v0.5` that waits.**", "- **A refused client.**",
		"57ebae9c519fa5002153eb798928184607cebba9a46dcca9b6b67bba79678a92"},
	{"identity.md", "A refused client, with invalid_request and bearer-only", "- **A refused client.**",
		"First rule out a platform of the same name on this Keycloak (**A refused client**); with one",
		"e25b58d5049ba8ef57b4ea317cef4bb6910c09c26ebd4b31e6b28be675051245"},
	{"identity.md", "To rotate", "First rule out a platform of the same name on this Keycloak (**A refused client**); with one",
		"To stop the operator, in this order:",
		"bc662ce444c07eb81051fe7fd41851cd8de32b00a89a1fca05137857805e738f"},
	// The end anchor stops before the word "Keycloak", which next to a digest reads as a key to gitleaks (the same text, the same digest).
	{"identity.md", "To stop the operator", "To stop the operator, in this order:", "At a switch of",
		"4e6c971c0c24dae9f4776fcb7ce15cdd70d53b4c759cc7c7fbe6c6f03386a8a6"},
	// C31 (lsn-main's verdict on 55ee97a5, M8): the paragraph of the mark, read whole; the same span and digest as
	// TestRevC31TheMarkParagraphIsWhole.
	{"identity.md", "A mark on the Secret", "A mark on the Secret of the client (`lasuite.startx.fr/legacy-client-pending`)",
		"At the move, a client of `v0.5` whose lookup is empty",
		"3b1412c48d61fac18003db4c16df7b27291dff4b5193d6942a696ad4f8c3cb58"},
	{"getting-started.md", "path B and the console", "On path B the operator creates no user", "To remove everything, delete the `Suite`",
		"f37b4331f9c2f7ea9e54de2f322a8574cc0f01b96888d3092d81a10964a06976"},
}

// TestRevC29TheOtherBindingParagraphsAreWhole (Q3): each binding paragraph that no digest of the commit covers, whole, by its digest.
func TestRevC29TheOtherBindingParagraphsAreWhole(t *testing.T) {
	for _, p := range revc29Paragraphs {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", p.page))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(between(t, strings.Join(strings.Fields(string(raw)), " "), p.start, p.end)))
		if got := hex.EncodeToString(sum[:]); got != p.digest {
			t.Errorf("%s, %s changed (digest %s): read it whole, then update its digest", p.page, p.name, got)
		}
	}
}

// revc29Former widens revc27Former with the words of a Keycloak that the platform left ("moved from", "came from", "switched from"),
// and revc29Verb widens revc26Verb with other verbs of a destructive act (mutant ND9: "On the Keycloak you moved from, erase ...").
var (
	revc29Former = regexp.MustCompile(revc27Former.String() + `|\b(moved|came|switched|migrated) (away )?from\b`)
	revc29Verb   = regexp.MustCompile(revc26Verb.String() + `|\b(eras\w*|destroy\w*|reset\w*|deactivat\w*|wipe\w*|kill\w*)\b`)
)

// TestRevC29NoSentenceOrdersAnActOnAFormerKeycloakInWiderWords (Q3): the scan of TestRevC27NoSentenceOrdersAnActOnAFormerKeycloakInOtherWords
// with the wider words, over the same texts and the same closed lists of known sentences.
func TestRevC29NoSentenceOrdersAnActOnAFormerKeycloakInWiderWords(t *testing.T) {
	for name, text := range revc26Texts(t) {
		for _, c := range revc26Sentences(revc26Norm(text)) {
			if !revc29Former.MatchString(c) || !revc29Verb.MatchString(c) || slicesContains(revc26Known, c) ||
				slicesContains(revc27Known, c) {
				continue
			}
			t.Errorf("%s: a sentence names a former Keycloak and an act: %q", name, c)
		}
	}
}

// slicesContains is slices.Contains for strings.
func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// revc29PasswordForms are forms that put a password or a secret on a command line and that neither revc27PasswordFlag nor the
// regex of TestNoSecretOnACommandLineOfIdentityMd reads: a credential in the JSON of kcadm -s (mutant NC3), and the environment
// variables of the bootstrap admin and of the database of Keycloak in an assignment on the command line (mutant NC4).
var revc29PasswordForms = regexp.MustCompile(`(?i)"type"\s*:\s*"password"\s*,\s*"value"|credentials=\[|` +
	`\bKC_(BOOTSTRAP_ADMIN_PASSWORD|BOOTSTRAP_ADMIN_CLIENT_SECRET|DB_PASSWORD)=[^\s` + "`" + `]`)

// TestRevC29NoCommandOfTheGuidePutsAPasswordOnItsCommandLineInOtherForms (commands): no page of the user guide gives a password or a
// secret in those forms.
func TestRevC29NoCommandOfTheGuidePutsAPasswordOnItsCommandLineInOtherForms(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: %v %v", pages, err)
	}
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range revc29PasswordForms.FindAllString(string(raw), -1) {
			t.Errorf("%s: a password or a secret on a command line: %q", filepath.Base(p), m)
		}
	}
}

// revc29ClientSecretDelete is a delete order of the Secret of the client of the operator, as revc26Blocks folds a block.
var revc29ClientSecretDelete = regexp.MustCompile(`(?i)\bdelete (the|this|that) secret (<namespace>/)?<name>-keycloak-operator-client\b|` +
	`delete secret <name>-keycloak-operator-client`)

// TestRevC29AnotherSecretBlockOrdersNoDeleteOfTheClientSecret (Q4): revc26GateBlocks exempts a whole block, by its first words, from
// the gate of step d once it is listed as about "another Secret"; the delta lists the block "What the operator cannot check is a note
// ..." for its N1 rule, so an ungated delete of the Secret of the client added to that block passes the scan of the guide (mutant
// ND10). Here no block listed for another Secret orders a delete of the Secret of the client.
func TestRevC29AnotherSecretBlockOrdersNoDeleteOfTheClientSecret(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: %v %v", pages, err)
	}
	n := 0
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range revc26Blocks(string(raw)) {
			key := filepath.Base(p) + ": " + b[:min(len(b), 70)]
			if rule, ok := revc26GateBlocks[key]; !ok || !strings.HasPrefix(rule, "another Secret") {
				continue
			}
			n++
			if m := revc29ClientSecretDelete.FindString(b); m != "" {
				t.Errorf("%s: a block listed for another Secret orders %q with no gate of step d: %q", key, m, b)
			}
		}
	}
	if n < 6 {
		t.Errorf("setup: %d blocks listed for another Secret read", n)
	}
}

// TestRevC29TheConsoleGivesTheRouteThatStepDPointsTo (commands; a finding spec, expected to FAIL on 2cf66ab0): step d says "the initial
// admin ... disabled there with an admin of your own on this Keycloak, through the console of an admin that works (**The console**)",
// and getting-started.md says "make a permanent admin for the console before you rely on it, as **The console** of that section
// says"; the fold took that route out of The console, which now gives only `bootstrap-admin` "in a pod of Keycloak" (the words that
// identity.md uses for `kubectl exec` into a running pod) and says that on a Keycloak that the operator runs no step stops every node,
// which its guide wants first.
func TestRevC29TheConsoleGivesTheRouteThatStepDPointsTo(t *testing.T) {
	t.Skip("on lsn-main's v0.12 follow-up list (addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141)")
	text := tag23Doc(t)
	if !strings.Contains(text, "with an admin of your own on this Keycloak, through the console of an admin that works (**The console**)") {
		t.Fatal("setup: step d no longer points to The console for an admin that works")
	}
	console := between(t, text, "- **The console.**", "- **A new bootstrap.**")
	if !strings.Contains(console, "an admin that works") {
		t.Errorf("The console gives no route through an admin that works, which step d and getting-started.md send the reader to: %q",
			console)
	}
}

// TestRevC29TheDisableThatTheNoteAsksForIsRecorded (Q2 seen from the matrix; a finding spec, expected to FAIL on 2cf66ab0): with the
// Secret of the initial admin gone, the check of the client of v0.5 says "disable that admin in Keycloak (...); the operator then
// records it as retired; or check by hand ..." (TestTheReasonWhenTheInitialAdminSecretIsGone pins it). The operator cannot log in as
// that admin without its Secret, so it never records the disable: a person who follows the note gets the same note at every pass.
func TestRevC29TheDisableThatTheNoteAsksForIsRecorded(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	d.pass()
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.InitialAdminSecretName("dev")}}); err != nil {
		t.Fatal(err)
	}
	d.give()
	_, first := d.pass()
	if !strings.Contains(first, "the operator then records it as retired") {
		// Adapted (S3 of lsn-main's verdict on 2cf66ab0 + 35f05141): with the Secret gone, the note asks for no disable and promises no record.
		if !strings.Contains(first, "was not found: never write it by hand") {
			t.Errorf("the note of a gone Secret of the initial admin is not the note of S3: %q", first)
		}
		return
	}
	if err := d.fake.DisableUser(ctx, keycloak.MasterRealm, "temp-admin"); err != nil { // the person follows the note
		t.Fatal(err)
	}
	var note string
	for range 2 {
		_, note = d.pass()
	}
	if d.annotations()[annotationAdminRetired] == "" && strings.Contains(note, "the operator then records it as retired") {
		t.Errorf("the initial admin was disabled as the note asks, and the operator records nothing and asks again: %q", note)
	}
}

// revc29ExternalStrip is the object of the strip of step d, in the words that the texts of the operator use for it: the
// <realm>-realm roles, the roles of the other realms. ("the admin roles of the realms of the Suites are given back by hand", in the
// reason of unauthorized_client, is no strip.)
var revc29ExternalStrip = regexp.MustCompile(`<realm>-realm|\broles of the other realms\b`)

// TestRevC29NoExternalTextNamesTheStrip (Q3): the matrix checks an external text for the words "strip" and "remove from" only, so a
// strip in other words ("take the <realm>-realm roles ... off that lsn-operator") in a text that both targets share (the foreign clause
// of legacyClauseOf) passes it (mutants X8 and X8b pass it, and die only by the pins of the wording of that clause). Here no text of
// a pass on an external Keycloak names the roles that step d strips (a hardening of the external assertion).
func TestRevC29NoExternalTextNamesTheStrip(t *testing.T) {
	for _, mark := range []string{"", "foreign", "own"} {
		for name, st := range tag30States {
			why, note, more := tag30PassAll(t, true, mark, st)
			for i, text := range append([]string{why, note}, more...) {
				if s := revc29ExternalStrip.FindString(revc29Fold(text)); s != "" {
					t.Errorf("%s, external, mark %q, text %d: %q: %q", name, mark, i, s, text)
				}
			}
		}
	}
	ext := testTarget() // and a mark of a managed kind, which tag30PassAll does not give
	for _, mark := range []string{"kc-uid-former", "url:https://old.example.org"} {
		for name, text := range map[string]string{
			"foreignLegacyNote": foreignLegacyNote(mark, ext),
			"legacyClauseOf":    legacyClauseOf(ext, markedCreds(mark), true),
			"keptForeignNote":   keptForeignNote(ext, false),
		} {
			if s := revc29ExternalStrip.FindString(revc29Fold(text)); s != "" {
				t.Errorf("%s, external, mark %q: %q: %q", name, mark, s, text)
			}
		}
	}
}

// TestRevC29TheMixedAdminsStateReachesAdminFix (Q3; a finding spec, expected to FAIL on 2cf66ab0): the state "mixed admins" of the
// matrix says "the initial admin (user fake-admin) is refused, the given one works: mixed admins (adminFix)", but targetAdmin tries
// the given admin first, so no admin is refused before one works and adminFix is never said in it (the state "a refused given admin"
// reaches adminFix; this one reaches the note of the retire).
func TestRevC29TheMixedAdminsStateReachesAdminFix(t *testing.T) {
	_, note := tag30Pass(t, false, "", tag30States["mixed admins"])
	if !strings.Contains(note, "fix it only after step d") {
		t.Errorf("the state of mixed admins never says adminFix: %q", note)
	}
}

// TestRevC29NoInvisibleCharacterInATextOfTheController (Q3): every text spec of the commit (the matrix, both tripwires, the pins)
// reads the words with strings.Fields, which keeps a zero-width space or another format character inside a word: "give\u200b an
// admin" reads "give an admin" to a person and holds no ask for any spec (mutant X10, a second ask in the hint of bootstrap()). Here
// no string literal of the code of the controller holds a character other than printable ASCII, a tab, a newline and the ellipsis of
// the caps.
func TestRevC29NoInvisibleCharacterInATextOfTheController(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(x ast.Node) bool {
			lit, ok := x.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Errorf("%s: %v", fset.Position(lit.Pos()), err)
				return true
			}
			n++
			for _, r := range v {
				if r != '\t' && r != '\n' && r != '…' && (r < 0x20 || r > 0x7e) {
					t.Errorf("%s: the character %U in a text: %q", fset.Position(lit.Pos()), r, v)
					break
				}
			}
			return true
		})
	}
	if n < 1000 {
		t.Errorf("setup: %d literals read", n)
	}
}

// TestRevC29UnderTheDoubtABearerOnlyRevocationIsKept (commands; a finding spec, expected to FAIL on 2cf66ab0): the bearer-only
// paragraph now gives the gate before both branches (SHOULD 7), and its doubt branch says "never delete this Secret, give the operator
// no admin (step d), set `bearerOnly=false` only", with no word of a revocation. On 447957c4 that branch came after "After a
// revocation:" and set nothing. A client made bearer-only on purpose (a revocation: its kept secret gets 400 invalid_client) is then
// made confidential again with that same secret, which the way out would have replaced and which d forbids to replace: the old,
// maybe leaked, secret logs in again. The other paragraphs of the fold say "if it may be a revocation, or you cannot tell, keep it as
// it is and tell the owner".
func TestRevC29UnderTheDoubtABearerOnlyRevocationIsKept(t *testing.T) {
	// Adapted (M3 of lsn-main's verdict on 6270e979): the paragraph after it now opens on the durable revocation.
	p := between(t, tag23Doc(t), "A bearer-only client that kept a secret gets 400 `invalid_client`",
		"To revoke a platform's access durably")
	doubt := between(t, p, "or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark:", "Otherwise,")
	// Adapted (M4 of lsn-main's verdict on 55ee97a5): the question comes once, at the head of the paragraph, before the doubt of d; it counts.
	head := between(t, p, "If you did not make it bearer-only, ask who did:", "or while step d of **The step of")
	if strings.Contains(doubt, "bearerOnly=false") && !strings.Contains(doubt, "revocation") && !strings.Contains(doubt, "ask who did") &&
		!strings.Contains(head, "if it may be a revocation") {
		t.Errorf("under the doubt of d, the guide lifts a bearer-only client with its kept secret whatever made it bearer-only: %q",
			doubt)
	}
}
