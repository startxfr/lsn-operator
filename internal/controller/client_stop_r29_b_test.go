/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 2cf66ab0 + 35f05141 (zz_revb29_test.go), as given unless said below.
// Adapted, per addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141: the wire table reads a refusal after the doubt of a revocation (S6); the retired record
// reads the note of S3 when the Secret is gone; the newcomer notes read the prevention of MUST A.

// Reviewer B, gate on 2cf66ab0 (round 29, Q2 and the code side of Q3): keycloakRefusal on the wire, the failure notes and the gated
// texts at the longest names, and the note of a check whose initial admin Secret is gone. Fake data only (example.org, fake-* names,
// httptest on localhost).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb29Bodies are the bodies of the token endpoint: each code of the closed list of RFC 6749, a code outside it, Keycloak's error with
// a description, an empty body and a page.
var revb29Bodies = map[string]struct{ ctype, body, code string }{
	"invalid_request":         {"application/json", `{"error":"invalid_request"}`, "invalid_request"},
	"invalid_client":          {"application/json", `{"error":"invalid_client"}`, "invalid_client"},
	"invalid_grant":           {"application/json", `{"error":"invalid_grant"}`, "invalid_grant"},
	"unauthorized_client":     {"application/json", `{"error":"unauthorized_client"}`, "unauthorized_client"},
	"unsupported_grant_type":  {"application/json", `{"error":"unsupported_grant_type"}`, "unsupported_grant_type"},
	"invalid_scope":           {"application/json", `{"error":"invalid_scope"}`, "invalid_scope"},
	"access_denied":           {"application/json", `{"error":"access_denied"}`, "access_denied"},
	"temporarily_unavailable": {"application/json", `{"error":"temporarily_unavailable"}`, "temporarily_unavailable"},
	"server_error":            {"application/json", `{"error":"server_error"}`, "server_error"},
	"a code outside the list": {"application/json", `{"error":"fake_code"}`, ""},
	"invalid_request, described": {"application/json", `{"error":"invalid_request","error_description":"fake: user disabled"}`,
		"invalid_request"},
	"an empty body": {"application/json", ``, ""},
	"a page":        {"text/html", `<html>fake</html>`, ""},
}

// revb29Statuses are the statuses of the token endpoint that the wire matrix answers.
var revb29Statuses = []int{http.StatusFound, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound,
	http.StatusMethodNotAllowed, http.StatusConflict, http.StatusTooManyRequests, http.StatusInternalServerError,
	http.StatusNotImplemented, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout}

// revb29Refusal is Keycloak's own refusal of the client as it stands, as the fold defines it: a 401 invalid_request, a 400
// invalid_client or invalid_request.
func revb29Refusal(status int, code string) bool {
	switch status {
	case http.StatusUnauthorized:
		return code == "invalid_request"
	case http.StatusBadRequest:
		return code == "invalid_client" || code == "invalid_request"
	}
	return false
}

// TestRevB29TheRefusalOfTheLoginOnTheWire (Q2, keycloakRefusal): the real client of the operator (keycloak.New) logs in to a token
// endpoint on localhost that answers each status with each body. logsInCode says a refusal for Keycloak's own refusal only; the reason
// of clientWorks continues the gate with "follow identity.md, A refused client" then, and with "give no admin while something else
// answers" for any other reason, on a Keycloak that the operator runs; on an external one, no gate and no continuation.
// Expected on 2cf66ab0: PASS.
func TestRevB29TheRefusalOfTheLoginOnTheWire(t *testing.T) {
	var mu sync.Mutex
	status, body, ctype := 0, "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		s, b, c := status, body, ctype
		mu.Unlock()
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
			w.Header().Set("Content-Type", c)
			w.WriteHeader(s)
			_, _ = w.Write([]byte(b))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	r := &SuitePlatformReconciler{}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		return keycloak.New(keycloak.Config{URL: srv.URL}, cr)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake"}
	head := "On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you " +
		"cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, " +
		"The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, "
	ctx := context.Background()
	refusals, cases := 0, 0
	for _, st := range revb29Statuses {
		for name, b := range revb29Bodies {
			mu.Lock()
			status, body, ctype = st, b.body, b.ctype
			mu.Unlock()
			where := fmt.Sprintf("%d %s", st, name)
			cases++
			why, refusal, err := r.logsInCode(ctx, keycloak.Config{URL: srv.URL}, own)
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			want := revb29Refusal(st, b.code)
			if refusal != want {
				t.Errorf("%s: refusal %v, want %v (why %q)", where, refusal, want, why)
			}
			if why == errRefused || why == errWrongSecret {
				if refusal {
					t.Errorf("%s: a refusal flag with %q", where, why)
				}
				continue
			}
			if want {
				refusals++
			}
			cont := gateThenNoAnswer
			if want {
				cont = gateThenRefusal
			}
			creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
				Name: identity.OperatorClientSecretName("dev"), Annotations: map[string]string{}}}
			mt := managedTarget(sp, kc)
			mt.creds = creds
			mwhy, err := r.clientWorks(ctx, sp, mt, creds, own)
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			// Adapted (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141): a refusal opens with the doubt of a revocation, then the gate in lower case.
			mwant := head + cont
			if want {
				mwant = "If it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: o" +
					head[1:] + cont
			}
			if !strings.HasPrefix(mwhy, mwant) {
				t.Errorf("%s, managed: the gate does not continue with %q: %q", where, cont, mwhy)
			}
			et := externalTarget(keycloak.Config{URL: srv.URL}, "fake-admin-ref")
			et.creds = creds
			ewhy, err := r.clientWorks(ctx, sp, et, creds, own)
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			low := strings.ToLower(ewhy)
			for _, bad := range []string{tag30Gate, strings.ToLower(gateThenRefusal), strings.ToLower(gateThenNoAnswer), "strip"} {
				if strings.Contains(low, bad) {
					t.Errorf("%s, external: %q in %q", where, bad, ewhy)
				}
			}
		}
	}
	if refusals != 5 || cases != len(revb29Statuses)*len(revb29Bodies) {
		t.Errorf("setup: %d refusals (want 5: 401 invalid_request and 400 invalid_request, each plain and described, and 400 "+
			"invalid_client), %d cases", refusals, cases)
	}
}

// TestRevB29KeycloakRefusalOffTheWire (Q2, keycloakRefusal): the flags that the wire does not set: an answer that is not of the token
// endpoint, a probe with no answer, a wrapped error, a transport error, a code in another case.
// Expected on 2cf66ab0: PASS.
func TestRevB29KeycloakRefusalOffTheWire(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"nil": {nil, false},
		"a 401 invalid_request of the token endpoint": {&keycloak.Error{Status: 401, Login: true, LoginError: "invalid_request"}, true},
		"a 400 invalid_client, wrapped": {fmt.Errorf("fake: %w", &keycloak.Error{Status: 400, Login: true,
			LoginError: "invalid_client"}), true},
		"a 401 invalid_request, not of the token endpoint": {&keycloak.Error{Status: 401, LoginError: "invalid_request"}, false},
		"a 400 invalid_client, not of the token endpoint":  {&keycloak.Error{Status: 400, LoginError: "invalid_client"}, false},
		"a 401 invalid_request whose probe got no answer": {&keycloak.Error{Status: 401, Login: true, LoginError: "invalid_request",
			ProbeUnanswered: true}, false},
		"a 502 invalid_request": {&keycloak.Error{Status: 502, Login: true, LoginError: "invalid_request"}, false},
		"a 504 invalid_client":  {&keycloak.Error{Status: 504, Login: true, LoginError: "invalid_client"}, false},
		"a 403 invalid_request": {&keycloak.Error{Status: 403, Login: true, LoginError: "invalid_request"}, false},
		"a 500 invalid_client":  {&keycloak.Error{Status: 500, Login: true, LoginError: "invalid_client"}, false},
		"a 401 INVALID_REQUEST": {&keycloak.Error{Status: 401, Login: true, LoginError: "INVALID_REQUEST"}, false},
		"a 400 unauthorized_client": {&keycloak.Error{Status: 400, Login: true, LoginError: "unauthorized_client"},
			false},
		"a transport error": {keycloak.TransportError("log in", context.DeadlineExceeded), false},
	} {
		if got := keycloakRefusal(c.err); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// revb29Long is an answer of Keycloak at the bounds of its text (an op and a message of 256 bytes each, as wrap and Error cut them).
func revb29Long() error {
	return &keycloak.Error{Op: strings.Repeat("o", 1024), Status: http.StatusInternalServerError, Message: strings.Repeat("m", 256)}
}

// TestRevB29TheFailureNotesAtTheLongestNames (Q2, legacyNextPass): each failure note that keeps the mark, at the longest names (platform
// 253, namespace 63, the longest answers of Keycloak), joined as the pass joins them (the skipped admin, the clauses of a move) and
// written as setIdentity writes them: on a managed Keycloak after "Keycloak <name>-keycloak is ready; the lsn-operator client works", on
// an external one after a URL of 2048 bytes. The note is whole in the message and ends with legacyNextPass, once. The margins are
// logged. Expected on 2cf66ab0: PASS.
func TestRevB29TheFailureNotesAtTheLongestNames(t *testing.T) {
	ctx := context.Background()
	name, ns := dnsName253(), strings.Repeat("n", 63)
	own := identity.OperatorClientID(name)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	mt := managedTarget(sp, kc)
	url := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	errs := map[string]struct {
		ran bool
		err error
	}{
		"a 404 then a failed check":             {false, &legacyGoneUnchecked{err: revb29Long()}},
		"a failed check":                        {true, fmt.Errorf("the client lsn-operator of the operator v0.5 cannot be listed after its delete: %w", revb29Long())},
		"the same id":                           {false, &legacyStillListed{}},
		"no verdict":                            {false, &legacyNoVerdict{err: fmt.Errorf("delete the client lsn-operator of the operator v0.5: %w", revb29Long())}},
		"legacyNote, too many roles of its own": {false, &ownTooManyRoles{own: own, count: 1 << 30}},
		"legacyNote, too many roles to copy": {false, fmt.Errorf("give %s the roles of lsn-operator: %w", own,
			keycloak.ErrTooManyRoles)},
		"legacyNote, an answer": {false, fmt.Errorf("give %s the roles of lsn-operator: %w", own, revb29Long())},
	}
	skipped := "the admin of the Secret " + capText(mt.givenSecret) + " is refused by Keycloak: " + adminFix(mt)
	least, at := maxConditionMessage, ""
	for ename, e := range errs {
		note := legacyStepErrNote(ctx, own, e.ran, e.err)
		if strings.Count(note, legacyNextPass) != 1 || !strings.HasSuffix(note, legacyNextPass) {
			t.Errorf("%s: legacyNextPass not once at the end: %q", ename, note)
		}
		for where, msg := range map[string]string{
			"managed": "Keycloak " + identity.KeycloakName(name) + " is ready; the lsn-operator client works" +
				withNote(joinNotes(skipped, note)),
			"managed, a move": "Keycloak " + identity.KeycloakName(name) + " is ready; the lsn-operator client works" +
				withNote(joinNotes(goneLegacyClauses, joinNotes(skipped, note))),
			"external": "external Keycloak " + url + ": the lsn-operator client works" + withNote(note),
		} {
			capped := capCondition(msg)
			end := strings.Index(capped, note)
			if end < 0 {
				t.Errorf("%s, %s: the note is cut (%d bytes)", ename, where, len(msg))
				continue
			}
			end += len(note)
			t.Logf("%s, %s: the note ends at %d of %d", ename, where, end, maxConditionMessage)
			if m := maxConditionMessage - end; m < least {
				least, at = m, ename+", "+where
			}
		}
	}
	t.Logf("the least margin: %d bytes (%s)", least, at)
}

// TestRevB29TheGatedTextsAtTheLongestNames (Q2, lengths): the reasons and notes of the states that ask for an admin, at the longest
// names, in every mark state, on a Keycloak that the operator runs: none is cut by capCondition, every gate is whole (its head and its
// end) and the last clause of each text is there. The lengths are logged.
// Expected on 2cf66ab0: PASS.
func TestRevB29TheGatedTextsAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	worlds := map[string]revb27World{
		"first refused pass, no admin Secret":  {bootstrapped: true, clientErr: invalidClient()},
		"second refused pass, no admin Secret": {bootstrapped: true, refused: true, clientErr: invalidClient()},
		"second refused pass, admins refused": {bootstrapped: true, refused: true, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()},
		"second refused pass, legacy Secret refused": {bootstrapped: true, refused: true, clientErr: invalidClient(), initial: true,
			given: true, initialErr: disabledAccount(), givenErr: wrongPassword()},
		"unauthorized_client, no admin Secret": {bootstrapped: true, clientErr: unauthorizedClient()},
		"invalid_request": {bootstrapped: true, clientErr: &keycloak.Error{Op: strings.Repeat("o", 300), Status: 401, Login: true,
			LoginError: "invalid_request"}, initial: true, given: true},
		"a move, no admin Secret":                {legacySecret: true, clientErr: invalidClient()},
		"the check's restore, the initial admin": {bootstrapped: true, initial: true, given: true, initialErr: wrongPassword()},
		"an unused given Secret":                 {bootstrapped: true, retired: true, given: true},
	}
	most, at := 0, ""
	for wname, w := range worlds {
		for _, mark := range revb27AllMarks {
			w.name, w.ns, w.mark = name, ns, mark
			why, note := revb27Run(t, w)
			for kind, text := range map[string]string{"why": why, "note": note} {
				if text == "" {
					continue
				}
				msg := text
				if kind == "note" {
					msg = "Keycloak " + identity.KeycloakName(name) + " is ready; the lsn-operator client works" + withNote(text)
				}
				key := wname + ", mark " + mark + ", " + kind
				t.Logf("%s: %d of %d bytes", key, len(msg), maxConditionMessage)
				if len(msg) > most {
					most, at = len(msg), key
				}
				capped := capCondition(msg)
				if capped != msg {
					t.Errorf("%s: cut by capCondition (%d bytes): ...%q", key, len(msg), msg[max(0, maxConditionMessage-200):])
				}
				low := revb27Fold(capped)
				if n := strings.Count(low, tag30Gate); n != strings.Count(low, tag30GateEnd) {
					t.Errorf("%s: %d gate heads and %d gate ends", key, n, strings.Count(low, tag30GateEnd))
				}
			}
		}
	}
	t.Logf("the longest message: %s, %d of %d bytes (margin %d)", at, most, maxConditionMessage, maxConditionMessage-most)
}

// TestRevB29ARetiredRecordThatCannotCome (Q2, the second targetAdmin text): the check of D3 finds the Secret of the initial admin gone
// (a person deleted it), and an unused bootstrap-admin Secret is there (finishGiven says the reason of the check). Its note tells the person to "disable that admin in Keycloak ...; the operator then records it as retired",
// while the note of the retire of the same pass says that, with that Secret gone, the operator cannot check that the initial admin is
// disabled. A person who disables it gets no record at the next pass, and the same note again.
// Expected on 2cf66ab0: FAIL (the record that the note promises never comes).
func TestRevB29ARetiredRecordThatCannotCome(t *testing.T) {
	d := newD3(t)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	if err := d.c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.InitialAdminSecretName("dev")}}); err != nil {
		t.Fatal(err)
	}
	d.give() // an unused bootstrap-admin Secret: finishGiven carries the reason of the check (with none, no note says it)
	why, note := d.pass()
	t.Logf("pass 1: why %q, note %q", why, note)
	const promise = "the operator then records it as retired"
	if why != "" || !strings.Contains(note, promise) {
		// Adapted (S3 of lsn-main's verdict on 2cf66ab0 + 35f05141): with the Secret gone, the note asks for no disable and promises no record.
		if why != "" || !strings.Contains(note, "was not found: never write it by hand") {
			t.Errorf("the note of a gone Secret of the initial admin is not the note of S3: %q %q", why, note)
		}
		return
	}
	// The person disables the initial admin in Keycloak, as the note says.
	if err := d.fake.DisableUser(ctx, keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	d.initial = true // and Keycloak refuses it as a disabled account from now on
	why, note = d.pass()
	t.Logf("pass 2: why %q, note %q", why, note)
	if d.annotations()[annotationAdminRetired] == "" && strings.Contains(note, promise) {
		t.Errorf("the note promises a record of the retire that no pass can write with the Secret of the initial admin gone: %q", note)
	}
}

// TestRevB29TheNewcomerNoteSaysHowToPreventTheNextPassOnAnExternalKeycloak (Q2, legacyNextPass): the notes of a step that keeps the mark
// say what the next pass does with the admins that the operator holds; on an external Keycloak legacyNextPass adds that it acts within
// minutes with the admin of adminSecretRef, so the person stops the operator first, then tells the owner (lsn-security's addendum 1 on
// 447957c4: "tell" alone comes after the fact). The note of a newcomer (another tagged lsn-operator under another id) says that the next
// pass copies its roles and deletes it, the same act, with "on an external one, tell its owner" only.
// Expected on 2cf66ab0: FAIL for the two newcomer notes; PASS for the five notes of legacyNextPass.
func TestRevB29TheNewcomerNoteSaysHowToPreventTheNextPassOnAnExternalKeycloak(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		ran bool
		err error
	}{
		"a newcomer after the delete of this pass": {true, &legacyNewcomer{outside: 2}},
		"a newcomer after another writer's delete": {false, &legacyNewcomer{}},
		"the same id":               {false, &legacyStillListed{}},
		"no verdict":                {false, &legacyNoVerdict{err: revb29Long()}},
		"a 404 then a failed check": {false, &legacyGoneUnchecked{err: revb29Long()}},
		"a failed check":            {true, revb29Long()},
		"legacyNote":                {false, revb29Long()},
	} {
		note := legacyStepErrNote(ctx, "lsn-operator-dev", c.ran, c.err)
		if !strings.Contains(note, "the next pass") {
			t.Fatalf("setup: %s: %q", name, note)
		}
		// Adapted (MUST A of lsn-main's verdict on 2cf66ab0 + 35f05141): the prevention is the delete of this platform's Secret.
		if !strings.Contains(note, "on an external one, it acts there too, within minutes, with the admin of adminSecretRef: to "+
			"prevent it, delete this platform's Secret <adminSecretRef> first") {
			t.Errorf("%s: the next pass acts on an external Keycloak with no word of how to prevent it: %q", name, note)
		}
	}
}

// TestRevB29TheRefusedOrderOnAnExternalKeycloakKeepsTheRevocation (Q2, refusedClientOrder): the new clause "if it may be a revocation,
// or you cannot tell, keep it as it is and tell the owner; " is followed, on an external Keycloak, by adminAsk's alone text "then delete
// the Secret <ns>/<name> first, for a new random secret, with the admin of the Secret ... working": read in order, keep it, tell the
// owner, then delete the Secret, whose new bootstrap sets the client enabled again (bootstrap: Enabled true) and undoes the revocation.
// The managed text puts the gate between them. Expected on 2cf66ab0: FAIL on the external target (the text is logged).
func TestRevB29TheRefusedOrderOnAnExternalKeycloakKeepsTheRevocation(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
		Annotations: map[string]string{}}}
	for name, tg := range map[string]bootstrapTarget{"external": testTarget(), "managed": tag32Managed()} {
		tg.creds = creds
		order := refusedClientOrder(sp, tg, creds, own)
		t.Logf("%s: %q", name, order)
		// Repointed on revocationStop (B-F3 of lsn-security's round on 55ee97a5), then on refusedRevocationStop (F4 of lsn-main's
		// verdict on 11809675): the stop under the doubt comes first, and every delete of the order comes after its "if not".
		i := strings.Index(order, refusedRevocationStop(tg))
		if i < 0 || strings.Contains(order[:i], "delete the") {
			t.Errorf("%s: the delete that undoes a revocation is not behind the stop of revocationStop: %q", name, order)
		}
	}
}
