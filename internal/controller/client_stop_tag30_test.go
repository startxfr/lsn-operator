/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Specs of lsn-main's verdict on 2d669478, with lsn-security's view: the gate of step d made systematic (adminAsk), the state matrix
// of its effect, the tripwire of the source, the MUST of the platform of the same name, and the binding sentences. Fake data only
// (example.org, fake-* names).

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// tag30API is the Admin of the client of the operator whose Admin API answers err, after a login that works.
type tag30API struct {
	keycloak.Admin
	err error
}

func (a tag30API) GetRealm(ctx context.Context, realm string) (*keycloak.Realm, error) {
	return nil, a.err
}

// tag30FindErr is an admin whose lookup of the clients of the master realm answers err: no answer (the check of the client of v0.5
// cannot conclude), or a 401 (the 401 of bootstrap()).
type tag30FindErr struct {
	keycloak.Admin
	err error
}

func (a tag30FindErr) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	return nil, a.err
}

// tag30State is one state of a pass: what Keycloak answers to the client of the operator and to the admins, which Secrets are there.
type tag30State struct {
	clientErr    error // the login of the client of the operator; nil: it logs in
	apiErr       error // the Admin API of the client of the operator, once it logs in; nil: it answers
	adminErr     error // the login of every admin; nil: it works
	givenRefused bool  // the given admin (user fake-given) is refused, the initial admin works
	admins       bool  // the Secrets of the admins are there (the initial admin and the given one, or adminSecretRef)
	refused      bool  // the client was refused in an earlier pass (the order to delete the Secret first)
	legacy       bool  // the Secret of the client names lsn-operator (a platform still on v0.5: the move)
	findErr      error // what the lookups of the clients of the master realm answer to an admin; nil: they answer
	givenUsed    bool  // the given Secret was used by a bootstrap (finishGiven's note (1) while the check cannot conclude)
	fresh        bool  // a target that was never bootstrapped: no record on the Secret, no client in Keycloak
	// The states that lsn-main's addendum 1 on 447957c4 adds.
	switched       bool // a new bootstrap after a switch: the Secret is recorded for another Keycloak, which has no client here
	initialRefused bool // the initial admin (user fake-admin) is refused, the given one works: mixed admins (adminFix)
	shared         bool // another platform of the cluster names the same Admin URL: a shared Keycloak (finishGiven)
	// The fields that bring a state into its branch (point 2 of addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141).
	createRealm  bool // the client of the operator holds create-realm in master (a used given admin can go)
	initialUser  bool // the master realm holds the user fake-admin (the retire of the initial admin finds it)
	givenChanged bool // the given Secret changes during the pass: its delete gets a conflict (finishGiven)
	// A tagged lsn-operator of v0.5 in the master realm, with the roles of a realm of another platform: the step of v0.5 runs and the
	// SuitePlatform reconciler records its event (C34-4 of lsn-security's R11 on 6270e979: the event sink of the canary net).
	legacyThere bool
}

var tag30States = map[string]tag30State{
	"no admin":                       {clientErr: invalidClient()},
	"a refused admin":                {clientErr: invalidClient(), admins: true, adminErr: wrongPassword()},
	"invalid_client, again":          {clientErr: invalidClient(), admins: true, adminErr: wrongPassword(), refused: true},
	"unauthorized_client":            {clientErr: unauthorizedClient(), admins: true},
	"invalid_request":                {clientErr: &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "invalid_request"}, admins: true},
	"a 400 invalid_client":           {clientErr: &keycloak.Error{Op: "log in", Status: 400, Login: true, LoginError: "invalid_client"}, admins: true},
	"no answer":                      {clientErr: keycloak.TransportError("log in", context.DeadlineExceeded), admins: true},
	"a 401 page":                     {clientErr: &keycloak.Error{Op: "log in", Status: 401, Login: true}, admins: true},
	"a 503 server_error":             {clientErr: &keycloak.Error{Op: "log in", Status: 503, Login: true, LoginError: "server_error"}, admins: true},
	"a 401 access_denied":            {clientErr: &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "access_denied"}, admins: true},
	"the Admin API's 401":            {apiErr: &keycloak.Error{Op: "get realm", Status: 401, JSONBody: true, KeycloakError: "HTTP 401 Unauthorized"}, admins: true, adminErr: wrongPassword()},
	"the Admin API, no answer":       {apiErr: keycloak.TransportError("get realm", context.DeadlineExceeded), admins: true},
	"the move of v0.5":               {legacy: true, clientErr: invalidClient(), admins: true, adminErr: wrongPassword()},
	"a given Secret that waits":      {admins: true, findErr: keycloak.TransportError("find client", context.DeadlineExceeded)},
	"a used given Secret that waits": {admins: true, givenUsed: true, findErr: keycloak.TransportError("find client", context.DeadlineExceeded)},
	"an unused given Secret":         {admins: true},
	// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): a client recorded on this target and refused writes nothing,
	// so the two states that reach bootstrap() are new bootstraps (switched) instead.
	"a refused given admin":   {switched: true, clientErr: invalidClient(), admins: true, givenRefused: true},
	"a refused initial admin": {admins: true, adminErr: wrongPassword()},
	"the 401 of bootstrap()":  {switched: true, clientErr: invalidClient(), admins: true, findErr: &keycloak.Error{Op: "find client", Status: 401}},
	"never bootstrapped":      {fresh: true, clientErr: invalidClient(), admins: true, adminErr: wrongPassword()},
	// lsn-main's addendum 1 on 447957c4.
	"a new bootstrap, no admin":          {switched: true, clientErr: invalidClient()},
	"a new bootstrap, the admins":        {switched: true, clientErr: invalidClient(), admins: true, initialUser: true},
	"mixed admins":                       {fresh: true, clientErr: invalidClient(), admins: true, givenRefused: true, initialUser: true},
	"a used given admin":                 {admins: true, givenUsed: true, createRealm: true, initialUser: true},
	"a given Secret that changes":        {admins: true, givenUsed: true, createRealm: true, initialUser: true, givenChanged: true},
	"a shared Keycloak":                  {admins: true, shared: true},
	"a working client, no admin Secret":  {},
	"a working client, a disabled admin": {admins: true, adminErr: disabledAccount()},
	"a move with no admin Secret":        {legacy: true, clientErr: invalidClient()},
	"a move, the Admin API's 401":        {legacy: true, apiErr: &keycloak.Error{Op: "get realm", Status: 401}, admins: true},
	// M7 of lsn-main's verdict on 55ee97a5 (R2 M02, M03): an admin login with no answer, at the bootstrap and at the retire.
	"an admin login with no answer": {clientErr: invalidClient(), admins: true,
		adminErr: keycloak.TransportError("log in", context.DeadlineExceeded)},
	"a retire login with no answer": {admins: true, initialUser: true,
		adminErr: keycloak.TransportError("log in", context.DeadlineExceeded)},
	// The record gate (M3 of lsn-main's verdict on 6270e979): a client recorded as refused, an admin that works, nothing written.
	"the record gate": {clientErr: invalidClient(), admins: true},
	// The step of v0.5 runs (the check of D3 on a Keycloak that the operator runs, the mark of this target on an external one).
	"a step that runs":                {admins: true, initialUser: true, legacyThere: true},
	"the record gate, refused before": {clientErr: invalidClient(), admins: true, refused: true},
}

// tag30Pass runs one pass of the reconcile of the client of the operator and returns its why and its note.
func tag30Pass(t *testing.T, external bool, mark string, st tag30State) (string, string) {
	t.Helper()
	why, note, _ := tag30PassAll(t, external, mark, st)
	return why, note
}

// tag30PassAll is tag30Pass, with the condition message that the reconciler writes and the events of the pass.
func tag30PassAll(t *testing.T, external bool, mark string, st tag30State) (string, string, []string) {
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
		other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(sp),
			RealmManagement: lasuitev1alpha1.RealmManagementManaged}
		objs = append(objs, other)
	}
	f := keycloak.NewFake()
	if !st.fresh && !st.switched {
		// Tagged by its owner (lsn-main's addendum 1 on 447957c4): an untagged client stopped every state where an admin works at
		// "did not create", before adminFix and the hints.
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
	rec := events.NewFakeRecorder(64)
	r := &SuitePlatformReconciler{Client: tag30Client(scheme, objs, st, target.givenSecret), Scheme: scheme, Recorder: r33Rec(rec)}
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
	// The context of the canary spec, whose logger records (C34-6 of lsn-security's R11 on 6270e979: this harness logged nowhere).
	why, note, err := r.bootstrapOperatorClient(r33Ctx(context.Background()), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	// The condition message, as the reconciler writes it: the reason alone, or the ready text with the note.
	msg := capCondition(why)
	if why == "" {
		msg = capCondition("Keycloak is ready; the lsn-operator client works" + withNote(note))
	}
	out := []string{msg}
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	return why, note, out
}

// tag30Gate is the head of the gate of step d, case folded.
const tag30Gate = "on a keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or " +
	"you cannot tell:"

// tag30GateEnd is the end of the gate of step d, case folded: what comes after it is the ask that the gate allows.
const tag30GateEnd = "step d); otherwise, after the strip of step d, "

// tag30Asks are the asks that a gate must come before, case folded (lsn-main's verdicts on 2d669478 and 8b26bd37).
var tag30Asks = []string{"give an admin", "delete the secret lasuite-dev/dev-keycloak-operator-client", "a bootstrap-admin secret",
	"an admin of the master realm is needed", "restore the admin", "restore the initial admin", "follow identity.md, a refused client",
	// The variants of lsn-main's addendum 1 on 447957c4.
	"put an admin", "an admin of the master realm in the secret", "remove the secret",
	// W1 of lsn-security's round on 447957c4 survived the matrix: an ask with "one" for the admin.
	"put one in the secret"}

// tag30Ungated returns the asks of low (case folded) that no gate of step d covers: an ask needs a gate before it, and a second ask in
// a later clause (after "; " or ". ") needs a gate of its own. The asks inside a gate (its "do not delete the Secret") are the gate.
func tag30Ungated(low string) []string {
	type span struct{ from, to int }
	var gates []span
	for i := 0; ; {
		k := strings.Index(low[i:], tag30Gate)
		if k < 0 {
			break
		}
		g := i + k
		e := strings.Index(low[g:], tag30GateEnd)
		end := g + len(tag30Gate)
		if e >= 0 {
			end = g + e + len(tag30GateEnd)
		}
		gates = append(gates, span{g, end})
		i = end
	}
	type ask struct {
		at   int
		what string
	}
	var asks []ask
	for _, key := range tag30Asks {
		for i := 0; ; {
			k := strings.Index(low[i:], key)
			if k < 0 {
				break
			}
			at := i + k
			inside := false
			for _, g := range gates {
				inside = inside || at >= g.from && at < g.to
			}
			if !inside {
				asks = append(asks, ask{at, key})
			}
			i = at + len(key)
		}
	}
	slices.SortFunc(asks, func(a, b ask) int { return a.at - b.at })
	var bad []string
	for n, a := range asks {
		last := -1
		for _, g := range gates {
			if g.to <= a.at {
				last = g.to
			}
		}
		if last < 0 {
			bad = append(bad, a.what)
			continue
		}
		for _, b := range asks[:n] {
			if b.at >= last && (strings.Contains(low[b.at:a.at], "; ") || strings.Contains(low[b.at:a.at], ". ")) {
				bad = append(bad, a.what+" (a second ask after "+b.what+" with no gate of its own)")
				break
			}
		}
	}
	return bad
}

// TestTheGateOfDComesBeforeEveryAskInEveryState (the effect spec of lsn-main's verdicts on 2d669478 and 8b26bd37): every why, note,
// condition message and event of a pass, on a managed and on an external Keycloak, with no mark, a foreign mark and the mark of this
// target, in every state of the client. On a Keycloak that the operator runs, every ask has a gate of step d before it, a fix of an
// admin Secret waits for step d, a kept given admin goes under the doubt of d, and with a mark every gate keeps it; on an external one,
// no gate, and nothing is stripped.
func TestTheGateOfDComesBeforeEveryAskInEveryState(t *testing.T) {
	asked := 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				why, note, more := tag30PassAll(t, external, mark, st)
				texts := map[string]string{"why": why, "note": note}
				for i, m := range more {
					texts[fmt.Sprintf("message %d", i)] = m
				}
				for kind, text := range texts {
					low := strings.ToLower(strings.Join(strings.Fields(text), " "))
					where := name + ", external " + strconv.FormatBool(external) + ", mark " + mark + ", " + kind
					if external {
						// "strip nothing from lsn-operator here" is the binding external text of the foreign note: what it says is
						// that nothing is stripped (the MUST of lsn-main's verdict on 8b26bd37).
						ext := strings.ReplaceAll(low, "strip nothing from lsn-operator here", "")
						for _, bad := range []string{tag30Gate, "fix it only after step d", "strip", "remove from"} {
							if strings.Contains(ext, bad) {
								t.Errorf("%s: %q on an external Keycloak: %q", where, bad, text)
							}
						}
						continue
					}
					for _, ask := range tag30Asks {
						if strings.Contains(low, ask) {
							asked++
							break
						}
					}
					if bad := tag30Ungated(low); len(bad) > 0 {
						t.Errorf("%s: asks with no gate of step d before them %q: %q", where, bad, text)
					}
					if strings.Contains(low, "fix") && !strings.Contains(low, "fix it only after step d of identity.md") &&
						!strings.Contains(low, "never fix it while step d") {
						t.Errorf("%s: a fix that does not wait for step d: %q", where, text)
					}
					if strings.Contains(low, "keep it until the operator can check") && !strings.Contains(low, "unless step d of "+
						"identity.md, the step of v0.5 on a former keycloak, gives the operator no admin here: then delete it (step d)") {
						t.Errorf("%s: a kept given admin with no step d: %q", where, text)
					}
					if mark != "" && strings.Count(low, tag30Gate) != strings.Count(low, tag30Gate+" keep the mark, do not delete") {
						t.Errorf("%s: a gate that does not keep the mark: %q", where, text)
					}
				}
			}
		}
	}
	if asked < 30 {
		t.Errorf("setup: only %d texts with an ask on a managed Keycloak", asked)
	}
}

// TestTheUngatedAskFinderFindsWhatItShould (the finder of the matrix): an ask with no gate, a second ask in a later clause after a
// gated one, and the controls.
func TestTheUngatedAskFinderFindsWhatItShould(t *testing.T) {
	const gate = tag30Gate + " do not delete the secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin " +
		"(identity.md, the step of v0.5 on a former keycloak, " + tag30GateEnd
	for text, want := range map[string]int{
		"give an admin of the master realm":                                        1,
		gate + "give an admin of the master realm":                                 0,
		gate + "give an admin of the master realm; restore the initial admin":      1,
		gate + "give an admin; " + gate + "restore the initial admin":              0,
		gate + "follow identity.md, a refused client: give an admin in the secret": 0,
	} {
		if got := tag30Ungated(text); len(got) != want {
			t.Errorf("%q: %d ungated asks %q, want %d", text, len(got), got, want)
		}
	}
}

// TestTheGateAtTheLongestNamesWithAForeignMark (the measure of lsn-main's verdict on 2d669478): the reason of unauthorized_client,
// the refused order and the hint at the longest names with a foreign mark: whole within the cap of a condition, the gate first.
func TestTheGateAtTheLongestNamesWithAForeignMark(t *testing.T) {
	ns := strings.Repeat("n", 63)
	why := revb25UnauthorizedWhy(t, dnsName253(), ns, "", "url:https://old.example.org")
	t.Logf("unauthorized_client, longest names, a foreign mark: %d of %d bytes", len(why), maxConditionMessage)
	// Whole: the foreign clause and the last pointer of the reason are there (no cut by capCondition).
	if !strings.Contains(why, "keep the mark, do not delete the Secret "+ns+"/"+identity.OperatorClientSecretName(dnsName253())) ||
		!strings.Contains(why, "here, or you cannot tell (identity.md, The step of v0.5 on a former Keycloak). For a bearer-only") ||
		!strings.HasSuffix(why, "(identity.md, A refused client)") || len(why) > maxConditionMessage {
		t.Errorf("the reason at the longest names: %q", why)
	}
	long := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: dnsName253()},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	tg := managedTarget(long, kc)
	creds := markedCreds("url:https://old.example.org")
	tg.creds = creds
	refused := "the admin of the Secret " + tg.givenSecret + " is refused by Keycloak; the admin of the Secret " + tg.adminSecret +
		" is refused by Keycloak: " + tg.hint()
	msg := capCondition(refusedClientOrder(long, tg, creds, keycloak.ClientCredentials{ClientID: identity.OperatorClientID(dnsName253())}) +
		refused)
	t.Logf("the second refused pass, longest names, a foreign mark: %d of %d bytes", len(msg), maxConditionMessage)
	if strings.Count(msg, "keep the mark, do not delete the Secret") != 2 || !strings.HasSuffix(msg, "ADR-0025)") {
		t.Errorf("the second refused pass at the longest names: %q", msg)
	}
}

// tag30Allowed are the texts that hold an ask word and sit outside adminAsk, exact: the file, the declaration (a function, or one
// name of a const or var block) and the folded text, each with its reason (lsn-main's rulings on 2d669478 and 8b26bd37).
var tag30Allowed = map[[3]string]string{
	{"suiteplatform_bootstrap.go", "annotationGivenUsed", "lasuite.startx.fr/bootstrap-admin-used"}: "the name of an annotation, no text for a person",
	{"suiteplatform_bootstrap.go", "adminClause", "with the admin of the secret x working, its password from stdin (never a " +
		"bootstrap-admin secret on this keycloak)"}: "the external branch, which forbids a bootstrap-admin Secret",
	{"suiteplatform_bootstrap.go", "finishGiven", "delete the secret x of the bootstrap admin that was used: x"}: "the error of a " +
		"failed delete of the given Secret, no order",
	{"suiteplatform_bootstrap.go", "stepDGate", "on a keycloak that the operator runs, while another platform may log in with a " +
		"tagged lsn-operator here, or you cannot tell: xdo not delete the secret x and give the operator no admin (identity.md, the " +
		"step of v0.5 on a former keycloak, step d); otherwise, after the strip of step d,"}: "the gate itself, the head of adminAsk: " +
		"it forbids the delete",
}

// tag30Verb is a format verb of fmt.
var tag30Verb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z]`)

// tag30Folder folds the string expressions of the code of the controller: literals, their concatenations, the string constants of the
// package, and fmt.Sprintf/Errorf with their constant arguments in place of the verbs; what is not constant is "x".
type tag30Folder struct{ consts map[string]ast.Expr }

func (f tag30Folder) fold(e ast.Expr, depth int) string {
	if depth > 50 {
		return "x"
	}
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			if s, err := strconv.Unquote(v.Value); err == nil {
				return s
			}
		}
	case *ast.ParenExpr:
		return f.fold(v.X, depth+1)
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			return f.fold(v.X, depth+1) + f.fold(v.Y, depth+1)
		}
	case *ast.Ident:
		if c, ok := f.consts[v.Name]; ok {
			return f.fold(c, depth+1)
		}
	case *ast.SelectorExpr:
		if v.Sel.Name == "LegacyOperatorClientID" {
			return "lsn-operator"
		}
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Errorf") && len(v.Args) > 0 {
			format := f.fold(v.Args[0], depth+1)
			args := v.Args[1:]
			return tag30Verb.ReplaceAllStringFunc(format, func(string) string {
				if len(args) == 0 {
					return "x"
				}
				a := f.fold(args[0], depth+1)
				args = args[1:]
				return a
			})
		}
	}
	return "x"
}

// tag30Norm folds the case and the blanks, and writes every remaining verb as x.
func tag30Norm(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(tag30Verb.ReplaceAllString(s, "x")), " "))
}

// tag30Parsed is a file of the code of the controller, parsed.
type tag30Parsed struct {
	name string
	file *ast.File
	fset *token.FileSet
}

// tag30Parse parses the code of the controller (no spec) and gathers its string constants.
func tag30Parse(t *testing.T) ([]tag30Parsed, tag30Folder) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var all []tag30Parsed
	f := tag30Folder{consts: map[string]ast.Expr{}}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, tag30Parsed{name, file, fset})
		for _, u := range tag30Units(file.Decls, token.CONST) {
			f.consts[u.name] = u.node.(ast.Expr)
		}
	}
	return all, f
}

// tag30Unit is a declaration read on its own: a function, or one name of a const or var block (one key per name).
type tag30Unit struct {
	name string
	node ast.Node
}

// tag30Units are the units of decls; with only set, the names of that kind of block only.
func tag30Units(decls []ast.Decl, only token.Token) []tag30Unit {
	var units []tag30Unit
	for _, decl := range decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if only == token.ILLEGAL {
				units = append(units, tag30Unit{d.Name.Name, d})
			}
		case *ast.GenDecl:
			if only != token.ILLEGAL && d.Tok != only {
				continue
			}
			for _, sp := range d.Specs {
				if v, ok := sp.(*ast.ValueSpec); ok {
					for i, n := range v.Names {
						if i < len(v.Values) {
							units = append(units, tag30Unit{n.Name, v.Values[i]})
						}
					}
				}
			}
		}
	}
	return units
}

// tag30Whole tells whether e, under parent, is a largest string expression: a part of a concatenation or of a Sprintf is read with
// its whole.
func tag30Whole(e ast.Node, parent ast.Node) bool {
	if b, ok := parent.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return false
	}
	if c, ok := parent.(*ast.CallExpr); ok {
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Errorf") {
			return false
		}
	}
	switch e.(type) {
	case *ast.BasicLit, *ast.BinaryExpr, *ast.CallExpr:
		return true
	}
	return false
}

// tag30Inspect calls visit on every largest string expression of node, with its stack of ancestors.
func tag30Inspect(node ast.Node, visit func(e ast.Expr, stack []ast.Node)) {
	var stack []ast.Node
	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		var parent ast.Node
		if len(stack) > 1 {
			parent = stack[len(stack)-2]
		}
		if e, ok := n.(ast.Expr); ok && tag30Whole(e, parent) {
			visit(e, stack)
		}
		return true
	})
}

// TestEveryAskOfAnAdminGoesThroughAdminAsk (the tripwire of lsn-main's verdicts on 2d669478 and 8b26bd37): every string expression of
// the code of the controller, folded (concatenations, constants, Sprintf), that holds "bootstrap-admin", "delete the Secret" or "give
// an admin" is an argument of adminAsk or adminAskFirst, the message of a log line on a logr receiver, or an exact entry of
// tag30Allowed.
func TestEveryAskOfAnAdminGoesThroughAdminAsk(t *testing.T) {
	all, f := tag30Parse(t)
	seen := map[[3]string]bool{}
	checked := 0
	for _, p := range all {
		for _, u := range tag30Units(p.file.Decls, token.ILLEGAL) {
			logrs := tag30Logrs(u.node)
			tag30Inspect(u.node, func(e ast.Expr, stack []ast.Node) {
				text := tag30Norm(f.fold(e, 0))
				if !strings.Contains(text, "bootstrap-admin") && !strings.Contains(text, "delete the secret") &&
					!strings.Contains(text, "give an admin") {
					return
				}
				checked++
				key := [3]string{p.name, u.name, text}
				switch _, allowed := tag30Allowed[key]; {
				case tag30InAsk(stack), tag30InLog(stack, logrs):
				case allowed:
					seen[key] = true
				default:
					t.Errorf("%s: an ask outside adminAsk: %q (%s %s)", p.fset.Position(e.Pos()), text, p.name, u.name)
				}
			})
		}
	}
	for key := range tag30Allowed {
		if !seen[key] {
			t.Errorf("the allowlist entry %q matches no text: remove it", key)
		}
	}
	if checked < 8 {
		t.Errorf("setup: %d texts checked", checked)
	}
}

// tag30InAsk tells a node whose ancestors hold a call of adminAsk or adminAskFirst with the node in its arguments.
func tag30InAsk(stack []ast.Node) bool {
	for i := len(stack) - 2; i >= 0; i-- {
		call, ok := stack[i].(*ast.CallExpr)
		if !ok {
			continue
		}
		if id, ok := call.Fun.(*ast.Ident); ok && (id.Name == "adminAsk" || id.Name == "adminAskFirst") {
			for _, arg := range call.Args {
				if arg == stack[i+1] {
					return true
				}
			}
		}
	}
	return false
}

// tag30Logrs are the names that a declaration assigns from logf.FromContext: the logr receivers of its log lines.
func tag30Logrs(n ast.Node) map[string]bool {
	out := map[string]bool{}
	ast.Inspect(n, func(x ast.Node) bool {
		if a, ok := x.(*ast.AssignStmt); ok && len(a.Lhs) == 1 && len(a.Rhs) == 1 {
			if id, ok := a.Lhs[0].(*ast.Ident); ok && tag30IsFromContext(a.Rhs[0]) {
				out[id.Name] = true
			}
		}
		return true
	})
	return out
}

// tag30IsFromContext tells the call logf.FromContext(...).
func tag30IsFromContext(e ast.Expr) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "FromContext" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "logf"
}

// tag30InLog tells the message of a log line on a logr receiver (logf.FromContext(ctx), or a name assigned from it): never a text that
// a person reads as an order in a condition or an event.
func tag30InLog(stack []ast.Node, logrs map[string]bool) bool {
	if len(stack) < 2 {
		return false
	}
	call, ok := stack[len(stack)-2].(*ast.CallExpr)
	if !ok {
		return false
	}
	// The message: the first argument of Info, the second of Error (after the error).
	msg := 0
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" {
		msg = 1
	}
	if len(call.Args) <= msg || call.Args[msg] != stack[len(stack)-1] {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Info" && sel.Sel.Name != "Error") {
		return false
	}
	if tag30IsFromContext(sel.X) {
		return true
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && logrs[id.Name]
}

// TestTheTag30CodeTexts (the MUST, S2, the NITs of lsn-main's verdict on 2d669478): word for word.
func TestTheTag30CodeTexts(t *testing.T) {
	why := revb25UnauthorizedWhy(t, "dev", "lasuite-dev", "", "")
	for _, want := range []string{
		"First rule out a platform of the same name on this Keycloak: with one, or when you cannot tell, the way out moves " +
			"the refusal to the other one: stop, and tell the owners of both;",
		"(it may be a stop); if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a Keycloak that the operator runs, while another platform may log in with a " +
			"tagged lsn-operator " +
			"here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no " +
			"admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, follow the way out. The way out: delete " +
			"the Secret lasuite-dev/dev-keycloak-operator-client",
	} {
		if !strings.Contains(why, want) {
			t.Errorf("no %q in %q", want, why)
		}
	}
	if strings.Contains(strings.ToLower(why), "rename or remove one of them") {
		t.Errorf("the former way of a platform of the same name: %q", why)
	}
	for name, c := range map[string]struct {
		st   tag30State
		want string
	}{
		"no answer": {tag30States["no answer"], "On a Keycloak that the operator runs, while another platform may log in with a " +
			"tagged lsn-operator here, or you cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give " +
			"the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, give no admin while " +
			"something else answers: check Keycloak and what stands in front of it: the lsn-operator-dev client cannot log in:"},
		"invalid_request": {tag30States["invalid_request"], "step d); otherwise, after the strip of step d, follow identity.md, A refused client: the " +
			"lsn-operator-dev client gets a 401 with the OAuth 2.0 code (invalid_request)"},
		"a 400 invalid_client": {tag30States["a 400 invalid_client"], "step d); otherwise, after the strip of step d, follow identity.md, A refused client: " +
			"the lsn-operator-dev client cannot log in:"},
		"the Admin API, no answer": {tag30States["the Admin API, no answer"], "step d); otherwise, after the strip of step d, give no admin while something " +
			"else answers: check Keycloak and what stands in front of it: the Admin API does not answer:"},
	} {
		why, _ := tag30Pass(t, false, "", c.st)
		// A refusal in Keycloak's words opens with the doubt of a revocation, then the gate (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141).
		head := "On a Keycloak"
		if strings.Contains(c.want, "A refused client") {
			head = "If it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a Keycloak"
		}
		if !strings.HasPrefix(why, head) || !strings.Contains(why, c.want) {
			t.Errorf("%s: %q", name, why)
		}
	}
	// The kept given admin (note (2)), and the fix of a refused admin Secret (4): word for word.
	_, note := tag30Pass(t, false, "", tag30States["a given Secret that waits"])
	if !strings.Contains(note, "holds an admin of the master realm: keep it until the operator can check that the client "+
		"lsn-operator of the operator v0.5 is gone") || !strings.Contains(note, ", unless step d of identity.md, The step of v0.5 on a "+
		"former Keycloak, gives the operator no admin here: then delete it (step d)") {
		t.Errorf("the note of a given admin that waits: %q", note)
	}
	if got := adminFix(managedTarget(&lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}, revA24KC())); got !=
		"fix it only after step d of identity.md, The step of v0.5 on a former Keycloak, allows; otherwise delete it" {
		t.Errorf("adminFix managed: %q", got)
	}
	if got := adminFix(testTarget()); got != "fix or delete it" {
		t.Errorf("adminFix external: %q", got)
	}
	// F15, sharedLegacyNote, the foreign clause.
	if !strings.Contains(sharedLegacyNote, "check by hand whether it is gone") {
		t.Errorf("sharedLegacyNote: %q", sharedLegacyNote)
	}
	if c := legacyClauseOf(testTarget(), markedCreds("url:https://old.example.org"), false); !strings.Contains(c,
		"give no admin while another platform may log in with a tagged lsn-operator here, or you cannot tell (identity.md") {
		t.Errorf("the foreign clause: %q", c)
	}
}

// tag30Redirect answers the delete of lsn-operator with a 302, and deletes nothing.
type tag30Redirect struct {
	keycloak.Admin
	f   *keycloak.Fake
	err error
}

func (a tag30Redirect) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		return a.err
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestADeleteWithNoVerdictAtEveryAnswer (R2 N4 of lsn-main's verdict on 2d669478): a 3xx and a transport error at the delete are no
// verdict, like a 5xx; a 403 is a refusal, and keeps the former note.
func TestADeleteWithNoVerdictAtEveryAnswer(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"a 302":           {&keycloak.Error{Op: "delete client", Status: http.StatusFound}, "got no verdict: it may have taken effect"},
		"no answer":       {keycloak.TransportError("delete client", context.DeadlineExceeded), "got no verdict: it may have taken effect"},
		"a 403 (control)": {&keycloak.Error{Op: "delete client", Status: http.StatusForbidden}, "of the operator v0.5 is not deleted yet"},
	} {
		t.Run(name, func(t *testing.T) {
			d := revb23StepSetup(t)
			tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin { return tag30Redirect{Admin: a, f: d.fake, err: c.err} })
			rec := tag29Recorder(d)
			tg := managedTarget(d.sp, d.kc)
			_, note := d.pass()
			exact, other := revb24Drain(rec)
			if !strings.Contains(note, c.want) || exact+other != 0 {
				t.Errorf("note %q, events %d/%d", note, exact, other)
			}
			if a := d.annotations(); a[annotationLegacyPending] != tg.marker || a[annotationAdminRetired] != "" {
				t.Errorf("not fail closed: %v", a)
			}
		})
	}
}

// TestANewcomerCountsTheRolesNotTakenOver (R2 N1 of lsn-main's verdict on 2d669478): the deleted lsn-operator held a role outside the
// list; another lsn-operator appears after its delete: the note keeps the count.
func TestANewcomerCountsTheRolesNotTakenOver(t *testing.T) {
	d := revb23StepSetup(t)
	ctx := r33Ctx(context.Background())
	old := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	user, err := d.fake.ServiceAccountUserID(ctx, keycloak.MasterRealm, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.fake.AddClientRoles(ctx, keycloak.MasterRealm, user, keycloak.MasterRealmClient, "view-users"); err != nil {
		t.Fatal(err)
	}
	tag29Newcomer(d)
	_, note := d.pass()
	if !strings.Contains(note, "another client lsn-operator appeared since, under another id (1 of the roles of the deleted client "+
		"were not taken over: they are not the roles of its work, identity.md); the mark stays, and if v0.5 tagged it,") {
		t.Errorf("the note of a newcomer: %q", note)
	}
}

// TestTheTag30DocSentences (the MUST, S1-S7 and the NITs of lsn-main's verdict on 2d669478): word for word.
func TestTheTag30DocSentences(t *testing.T) {
	text := tag23Doc(t)
	// The nodes (lsn-main's addendum 1 on 447957c4): step d and The console.
	const s3 = "Stopping every node stops Keycloak for every platform that uses it: get their owners' word first; on a Keycloak that the " +
		"operator runs, the operator keeps at least 1 instance, so this guide has no supported step to stop every node there: that " +
		"route is a residual for v0.12."
	const tail = "the mark stays, and if v0.5 tagged it, the next pass copies its roles and deletes it with the admins that the " +
		"operator holds: on a Keycloak that the operator runs, while another platform may log in with it, or you cannot tell, give " +
		"the operator no admin now (step d of **The step of `v0.5` on a former Keycloak**); " +
		"on an external one, it acts there too, within minutes, with the admin of `adminSecretRef`: to prevent it, delete this platform's Secret `<adminSecretRef>` first (dry run first; it changes nothing in Keycloak, and the step cannot run without that admin); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound; then tell the owner of that Keycloak, who decides; give it back (the stdin form of **A refused client**) only once that owner decides that the step may run there (**Shared Keycloaks**, above)."
	for want, n := range map[string]int{s3: 2, tail: 2} {
		if got := strings.Count(text, want); got != n {
			t.Errorf("%d times, want %d: %q", got, n, want)
		}
	}
	for _, want := range []string{
		// The MUST.
		"First rule out a platform of the same name on this Keycloak. With a platform of the same name on this Keycloak, or when " +
			"you cannot tell, the way out moves the refusal to the other one: stop, and tell the owners of both; on a Keycloak that the operator runs, that " +
			"platform is another cluster's: its owner renames or removes theirs; never delete or re-create this SuitePlatform for it " +
			"(that deletes its Keycloak and, with a managed database, its realms and users), and never another platform's.",
		"1. rule out a platform of the same name there: it uses that same client; with one, or if you cannot tell, stop here, and " +
			"tell the owners of " +
			"both; never remove or rename another platform yourself;",
		// S1.
		"do not switch it, tell the owners and stop there. Otherwise, when none of the doubts above holds (another platform on a tagged `lsn-operator`, a copy or a restore, a platform still on `v0.5`), switch the platform, then " +
			"follow",
		// S4, S5, S6, S7.
		"or checks that `lsn-operator-<platform>` holds them; then delete the client `lsn-operator` only once no other platform of " +
			"this Keycloak, of any cluster, may still log in with it; if one may, or you cannot tell, keep it, and tell the owners.",
		"Fix or delete that Secret; never fix it while step d of **The step of `v0.5` on a former Keycloak** gives the operator no " +
			"admin: there, delete it (step d).",
		"never a password changed in Keycloak only), unless another platform or a person uses it, or you cannot tell: tell " +
			"its owner (on an external Keycloak, offer it to its owner);",
		"the operator does not check the client of `v0.5` again by itself, until step c deletes the Secret of the client (**The " +
			"step of `v0.5` on a former Keycloak**):",
		// The NITs.
		"(its step c); keep the mark, and tell the owners. Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), if the client of the operator is deleted",
		"give the operator no admin (step d). Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way out:",
		"the operator running on: on a Keycloak that the operator runs,",
		"names the same Admin URL; then check it by hand (**The client of `v0.5` by hand**).",
		"Otherwise, on a Keycloak that the operator runs, remove from that `lsn-operator`, on that Keycloak only, at its own address (never through an address that still " +
			"reaches the Keycloak that the platform leaves), the `<realm>-realm` roles",
		"if another `lsn-operator` is listed then, under another id, the note says so too, and " + tail,
		"and when a later pass finds it gone (a stale read), no event ever says that this pass deleted it;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, f := range []string{"identity.md", "upgrading.md", "onboarding.md"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(raw)), "rename or remove one of them") {
			t.Errorf("%s still says to rename or remove one of them", f)
		}
	}
}

// TestAMoveWithANewcomerSaysWhatRan (R2 N2, R1 N9 of lsn-main's verdict on 2d669478): in the pass of a plain move from lsn-operator,
// whose message has no note of the step, another lsn-operator that appears after the delete comes with what ran, once, and the event.
func TestAMoveWithANewcomerSaysWhatRan(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "")
	tag29Newcomer(d)
	rec := tag29Recorder(d)
	_, note := d.pass()
	exact, other := revb24Drain(rec)
	want := stepRanNote("lsn-operator-dev") + "; another client lsn-operator appeared since, under another id" + newcomerTail
	if !strings.Contains(note, want) || strings.Count(note, stepRanNote("lsn-operator-dev")) != 1 {
		t.Errorf("the note of a move with a newcomer:\n got %q\nwant it to hold %q once", note, want)
	}
	if exact != 1 || other != 0 {
		t.Errorf("events LegacyClientStepRan: %d/%d, want 1", exact, other)
	}
}

// TestTheTag31DocSentences (lsn-main's addendum 1 on 2d669478): the sentences that no adopted spec pins word for word.
func TestTheTag31DocSentences(t *testing.T) {
	text := tag23Doc(t)
	const gate = "on a Keycloak that the operator runs, while another platform may log in with a tagged `lsn-operator` there, or you " +
		"cannot tell, or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, and " +
		"give the operator no admin (step d)"
	for want, n := range map[string]int{
		// S3, added: no admin, and the database password of a bootstrap-admin pod.
		// Step d keeps the unscoped stop; The console says it under the doubt of step d (lsn-main's ruling on 2cf66ab0).
		"On a Keycloak that the operator runs, if no admin works, keep the mark, give no admin, tell the owners and stop.": 1,
		"Under the doubt of step d of **The step of `v0.5` on a former Keycloak**, on a Keycloak that the operator runs, if no " +
			"admin works, keep the mark, give no admin, tell the owners and stop.": 1,
		"Under the doubt of d, on a Keycloak that the operator runs, if no admin works": 0,
		"only when no admin works": 0,
		// N1: the Secret of the initial admin is never written by hand.
		"Put its new password in the Secret `<name>-keycloak-initial-admin`": 0,
		"never write it by hand: it is the Keycloak operator's.":             1,
		"on an external one, it acts there too, within minutes, with the admin of `adminSecretRef`: to prevent it, delete this platform's Secret `<adminSecretRef>` first (dry run first; it changes nothing in Keycloak, and the step cannot run without that admin); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound; then tell the owner of that Keycloak, who decides; give it back (the stdin form of **A refused client**) only once that owner decides that the step may run there.": 1,
		// The short form of the line above in the S-4 sentence of A refused client (lsn-main's round 35, its choice B): pinned next to
		// it, so that a later edit of one shows here with the other.
		"on an external one whose step of v0.5 is still to do, first delete this platform's Secret `<adminSecretRef>` (dry run first; " +
			"take out of there whatever makes it again; check that it stays gone) and give it back only once the owner of that " +
			"Keycloak decides; then regenerate it in Keycloak before you enable the client": 1,
		"Where a pod of the Keycloak image runs `bootstrap-admin`, the password of the database comes from its Secret through " +
			"`secretKeyRef`, never on a command line.": 2,
		// The gate in the paragraphs of invalid_request and of a bearer-only client.
		"on their word, this way: " + gate + "; otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), first the way out": 1,
		// The bearer-only paragraph: the gate before both branches (SHOULD 7 of lsn-main's verdict on 8b26bd37).
		"or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, give the " +
			"operator no admin (step d), set `bearerOnly=false` only once no admin of the operator logs in (step d with no " +
			"residual); while one may, keep it as it is, tell the owners and stop there. Otherwise, after the strip of step d on a Keycloak that " +
			"the operator runs (on an external one, nothing is stripped), after a revocation, whoever made it, or on their " +
			"word, in this order, so that the client is never enabled, confidential and holding the kept secret at once (the " +
			"operator writes nothing to a bearer-only client, so the way out alone clears nothing): disable the client, then set " +
			"`bearerOnly=false` as above, then regenerate its secret in Keycloak (never a read of it), then enable it, then use the " +
			"way out": 1, // adapted (RA35-3 of lsn-main's verdict on 55de9219)
		// RA26-4 in the doc gates.
		// The strip names its scope at every doc gate (the MUST of lsn-main's verdict on 8b26bd37).
		"Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped),": 5,
		"otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped),": 1,
		"after the strip of step d,": 0,
	} {
		if got := strings.Count(text, want); got != n {
			t.Errorf("%d times, want %d: %q", got, n, want)
		}
	}
	// Every "first the way out (" of the guide comes right after the gate and the strip (the survivor D110-gate-invalid: a block
	// with a gate could hold a second, ungated way out).
	// The bearer-only paragraph gives the gate before both branches (SHOULD 7 of lsn-main's verdict on 8b26bd37); adapted (RA35-3 of
	// lsn-main's verdict on 55de9219): its branch of a revocation now ends on the way out, after the enable, so one "first the way out"
	// is left, the one of invalid_request.
	if n, gated := strings.Count(text, "first the way out ("), strings.Count(text, "; otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), first the way out ("); n != gated || n != 1 {
		t.Errorf("%d \"first the way out\" in identity.md, %d after the gate; want 1 and 1", n, gated)
	}
	for _, want := range []string{
		"If the check after that `404` fails, the note still says that the roles were copied, and the mark and the admins stay.",
		"Disable the initial admin of this Keycloak: check in the master realm that it is that user (the Secret " +
			"`<name>-keycloak-initial-admin` names it, and whoever may write Secrets may change that name); if a person or " +
			"another platform may use it, or you cannot tell, keep it and tell its owner; otherwise disable it (with an admin " +
			"that you made: **The console**), and the operator then records it as retired; never delete the Secret " +
			"`<name>-keycloak-initial-admin`, and never write it by hand: it is the Keycloak operator's.",
		"Then do not rotate; to cut a secret that may have leaked, regenerate it in Keycloak and keep this Secret (**To stop the " +
			"operator**).",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// tag30Margin is the room that the longest reasons keep under the cap of a condition (lsn-main's ruling (a) on 8b26bd37): a 1-byte
// margin breaks at the next edit.
const tag30Margin = 128

// TestTheLongestReasonsKeepAMargin (lsn-main's ruling (a) on 8b26bd37): at the longest names (a platform of 253 bytes, a namespace of
// 63) with a foreign mark, the reason of unauthorized_client and the second refused pass stay whole under the cap. Both are the why
// of a real pass (lsn-security's NIT on 447957c4: the refused pass with refusedBefore and every admin Secret refused). Changed by
// lsn-main's ruling (a) on F4 of its verdict on 11809675: the platform reason must be whole (a margin of 0 at least; 56 since F4);
// the binding margin is S1(b), every safety clause 128 bytes before the cut in the Suite copy (R2's length spec and
// TestTheSafetyClausesSurviveTheCopyInASuite).
func TestTheLongestReasonsKeepAMargin(t *testing.T) {
	ns, mark := strings.Repeat("n", 63), "url:https://old.example.org"
	for name, text := range map[string]string{
		"unauthorized_client": revb25UnauthorizedWhy(t, dnsName253(), ns, "", mark),
		"the second refused pass": revb26Pass(t, dnsName253(), ns, "", mark, revb26Login(http.StatusUnauthorized, "invalid_client"),
			true, true),
	} {
		t.Logf("%s, longest names, a foreign mark: %d of %d bytes, margin %d", name, len(text), maxConditionMessage,
			maxConditionMessage-len(text))
		if !strings.Contains(text, "keep the mark, do not delete the Secret") || strings.HasSuffix(text, "…") {
			t.Errorf("setup: %s is not the reason of a refused client with its gate, whole: %.300q", name, text)
		}
		if len(text) > maxConditionMessage || capCondition(text) != text {
			t.Errorf("%s is cut at the longest names: %d bytes over a cap of %d", name, len(text), maxConditionMessage)
		}
	}
}

// tag32Managed is the target of a Keycloak that the operator runs for the platform dev, for the texts that differ by target.
func tag32Managed() bootstrapTarget {
	return managedTarget(&lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}, revA24KC())
}

// TestTheForeignNoteNamesItsScope (the MUST of lsn-main's verdict on 8b26bd37): the note of a mark of another Keycloak, word for word,
// on a Keycloak that the operator runs (the strip of step d) and on an external one (strip nothing); and whole in the message of
// IdentityReady at the longest names: a platform of 253 bytes on a managed Keycloak, a URL of 2048 bytes on an external one.
func TestTheForeignNoteNamesItsScope(t *testing.T) {
	const head = "the step of the client lsn-operator of the operator v0.5 was recorded for another Keycloak (an external one), or " +
		"for this one under another URL or Keycloak resource; the operator does not act on it here, and retires no admin until the " +
		"mark goes; whoever may write the Secret may write that mark: never take the former Keycloak from it. What a former " +
		"Keycloak holds is a residual for its owner: nothing through a former URL. On this Keycloak (identity.md, The step of v0.5 " +
		"on a former Keycloak): note the mark; "
	const tail = "give lsn-operator-<platform> a new secret by the delete of the Secret of the client of the operator, which drops " +
		"the mark, never while it names lsn-operator; then the client lsn-operator of v0.5 here (identity.md, The client of v0.5 by " +
		"hand)"
	mark := "url:https://old.example.org"
	for name, c := range map[string]struct {
		t    bootstrapTarget
		want string
	}{
		"managed": {tag32Managed(), head + "on a Keycloak that the operator runs, if another platform may log in with a tagged " +
			"lsn-operator here, or you cannot tell, give the operator no admin, keep the mark, tell the owners and stop there (step " +
			"d); otherwise, after the strip of step d (remove from that lsn-operator the <realm>-realm roles of the realms that the " +
			"records of this platform's Suites do not name; no other platform logs in with it), " + tail},
		"external": {testTarget(), head + "strip nothing from lsn-operator here (it may be another platform's: tell its owner); " +
			tail},
	} {
		if got := foreignLegacyNote(mark, c.t); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
	url := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	ext := externalTarget(keycloak.Config{URL: url}, strings.Repeat("s", 253))
	sp, mgd := revb24Managed()
	for name, c := range map[string]struct {
		t      bootstrapTarget
		prefix string
	}{
		"external, a URL of 2048 bytes": {ext, "external Keycloak " + url + ": the lsn-operator client works"},
		"managed, the longest names":    {mgd, "Keycloak " + identity.KeycloakName(sp.Name) + " is ready; the lsn-operator client works"},
	} {
		note := foreignLegacyNote(mark, c.t)
		msg := capCondition(c.prefix + withNote(note))
		t.Logf("%s: the foreign note ends at %d of %d", name, strings.Index(msg, note)+len(note), maxConditionMessage)
		if !strings.Contains(msg, note) {
			t.Errorf("%s: the foreign note is cut: %d bytes", name, len(c.prefix+withNote(note)))
		}
	}
}

// TestTheFailureNotesSayTheNextPassOnce (SHOULD 8 of lsn-main's verdict on 8b26bd37): each failure note that keeps the mark ends with
// what the next pass does, once, word for word: a 404 then a failed check, a failed check, the same id, no verdict, and legacyNote.
func TestTheFailureNotesSayTheNextPassOnce(t *testing.T) {
	const next = "; the next pass runs the step again on any lsn-operator that v0.5 tagged, with the admins that the operator " +
		"holds: on a Keycloak that the operator runs, while another platform may log in with it, or you cannot tell, give the " +
		"operator no admin now (identity.md, The step of v0.5 on a former Keycloak, step d); on an external one, " +
		"it acts there too, within minutes, with the admin of adminSecretRef: to prevent it, delete this platform's Secret <adminSecretRef> first (dry run first; it changes nothing in Keycloak); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound; tell the owner of that Keycloak, who decides; give it back (the stdin form, identity.md, A refused client) only once that owner decides that the step may run there"
	if legacyNextPass != next {
		t.Errorf("legacyNextPass:\n got %q\nwant %q", legacyNextPass, next)
	}
	notes := map[string]string{"legacyNote": legacyNote(context.Background(), "lsn-operator-dev", errors.New("fake: no answer"))}
	for name, admin := range map[string]func(*d3){
		"a 404 then a failed check": func(d *d3) {
			gone, failed := false, false
			tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin {
				return revb26GoneThenCheckFails{Admin: a, f: d.fake, gone: &gone, failed: &failed}
			})
		},
		"a failed check": func(d *d3) { revb24CheckFails(d) },
		"the same id":    tag29SameID,
		"no verdict":     tag29Gateway,
	} {
		d := revb23StepSetup(t)
		admin(d)
		_, notes[name] = d.pass()
	}
	for name, note := range notes {
		if strings.Count(note, next) != 1 || !strings.HasSuffix(note, next) {
			t.Errorf("%s: the next pass said %d times, or not at the end: %q", name, strings.Count(note, next), note)
		}
	}
}

// tag30Extras adds to the fake Keycloak what a state needs to reach its branch: create-realm for the client of the operator, the user
// of the initial admin (point 2 of addendum 1 of lsn-main's verdict on 2cf66ab0 + 35f05141).
func tag30Extras(f *keycloak.Fake, st tag30State, clientID string) {
	if st.createRealm && f.ClientByClientID(keycloak.MasterRealm, clientID) != nil {
		grantRoles(f, clientID)
	}
	if st.initialUser {
		f.AddUser(keycloak.MasterRealm, "fake-admin")
	}
	if st.legacyThere {
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake-legacy", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err == nil {
			grantRoles(f, identity.LegacyOperatorClientID, "fake-other-platform-realm")
		}
	}
}

// tag30Client is the client of the reconciler of a state: with givenChanged, the delete of the given Secret gets a conflict, as when
// that Secret changed during the pass (finishGiven).
func tag30Client(scheme *runtime.Scheme, objs []client.Object, st tag30State, given string) client.Client {
	// The status subresource of a SuitePlatform: the canary spec writes it through the net (M6 of lsn-main's verdict on 6270e979).
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{})
	if st.givenChanged && given != "" {
		b = b.WithInterceptorFuncs(interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object,
			opts ...client.DeleteOption) error {
			if obj.GetName() == given {
				return apierrors.NewConflict(corev1.Resource("secrets"), given, errors.New("fake: changed during the pass"))
			}
			return c.Delete(ctx, obj, opts...)
		}})
	}
	return r33Wrap(b.Build()) // the canary spec of round 33 masks the Secrets read and scans the writes
}
