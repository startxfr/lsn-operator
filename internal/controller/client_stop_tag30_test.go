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
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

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

// tag30FindFails is an admin whose lookup of the clients of the master realm gets no answer: the check of the client of v0.5 cannot
// conclude.
type tag30FindFails struct{ keycloak.Admin }

func (a tag30FindFails) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	return nil, keycloak.TransportError("find client", context.DeadlineExceeded)
}

// tag30State is one state of a pass: what Keycloak answers to the client of the operator and to the admins, which Secrets are there.
type tag30State struct {
	clientErr error // the login of the client of the operator; nil: it logs in
	apiErr    error // the Admin API of the client of the operator, once it logs in; nil: it answers
	adminErr  error // the login of an admin; nil: it works
	admins    bool  // the Secrets of the admins are there (the initial admin and the given one, or adminSecretRef)
	refused   bool  // the client was refused in an earlier pass (the order to delete the Secret first)
	legacy    bool  // the Secret of the client names lsn-operator (a platform still on v0.5: the move)
	findFails bool  // the lookup of lsn-operator gets no answer (the check of the client of v0.5 cannot conclude)
}

var tag30States = map[string]tag30State{
	"no admin":                  {clientErr: invalidClient()},
	"a refused admin":           {clientErr: invalidClient(), admins: true, adminErr: wrongPassword()},
	"invalid_client, again":     {clientErr: invalidClient(), admins: true, adminErr: wrongPassword(), refused: true},
	"unauthorized_client":       {clientErr: unauthorizedClient(), admins: true},
	"invalid_request":           {clientErr: &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "invalid_request"}, admins: true},
	"a 400 invalid_client":      {clientErr: &keycloak.Error{Op: "log in", Status: 400, Login: true, LoginError: "invalid_client"}, admins: true},
	"no answer":                 {clientErr: keycloak.TransportError("log in", context.DeadlineExceeded), admins: true},
	"a 401 page":                {clientErr: &keycloak.Error{Op: "log in", Status: 401, Login: true}, admins: true},
	"the Admin API's 401":       {apiErr: &keycloak.Error{Op: "get realm", Status: 401, JSONBody: true, KeycloakError: "HTTP 401 Unauthorized"}, admins: true, adminErr: wrongPassword()},
	"the Admin API, no answer":  {apiErr: keycloak.TransportError("get realm", context.DeadlineExceeded), admins: true},
	"the move of v0.5":          {legacy: true, clientErr: invalidClient(), admins: true, adminErr: wrongPassword()},
	"a given Secret that waits": {admins: true, findFails: true},
}

// tag30Pass runs one pass of the reconcile of the client of the operator and returns its why and its note.
func tag30Pass(t *testing.T, external bool, mark string, st tag30State) (string, string) {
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
	ann := map[string]string{annotationBootstrapped: target.marker}
	switch mark {
	case "own":
		ann[annotationLegacyPending] = target.marker
	case "foreign":
		ann[annotationLegacyPending] = "url:https://old.example.org"
	}
	if st.refused {
		ann[annotationClientRefused] = target.marker
	}
	clientID := identity.OperatorClientID("dev")
	if st.legacy {
		clientID = identity.LegacyOperatorClientID
	}
	admin := map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte("fake")}}}
	if st.admins {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.adminSecret}, Data: admin})
		if target.givenSecret != "" {
			objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.givenSecret},
				Data: admin})
		}
	}
	f := keycloak.NewFake()
	if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: clientID, Enabled: true,
		Secret: "fake", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	always := func() bool { return true }
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		var a keycloak.Admin = f
		if st.findFails {
			a = tag30FindFails{Admin: f}
		}
		if _, ok := cr.(keycloak.AdminPassword); ok {
			if st.adminErr == nil {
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
	why, note, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why, note
}

// tag30Gate is the head of the gate of step d, case folded.
const tag30Gate = "on a keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or " +
	"you cannot tell:"

// tag30Asks are the asks that the gate must come before, case folded: an admin, the delete of the Secret of the client, a
// bootstrap-admin Secret to make (lsn-main's ruling on 2d669478).
var tag30Asks = []string{"give an admin", "delete the secret lasuite-dev/dev-keycloak-operator-client", "a bootstrap-admin secret"}

// TestTheGateOfDComesBeforeEveryAskInEveryState (the effect spec of lsn-main's verdict on 2d669478): every why and note of a pass,
// on a managed and on an external Keycloak, with no mark, a foreign mark and the mark of this target, in every state of the client.
// On a Keycloak that the operator runs, a text that asks for an admin or for the delete of the Secret of the client has the gate before
// its first ask, a fix of an admin Secret waits for step d, and a kept given admin goes under the doubt of d; on an external one, no
// gate.
func TestTheGateOfDComesBeforeEveryAskInEveryState(t *testing.T) {
	asked := 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				why, note := tag30Pass(t, external, mark, st)
				for kind, text := range map[string]string{"why": why, "note": note} {
					low := strings.ToLower(strings.Join(strings.Fields(text), " "))
					where := name + ", external " + strconv.FormatBool(external) + ", mark " + mark + ", " + kind
					gate := strings.Index(low, tag30Gate)
					if external {
						if gate >= 0 || strings.Contains(low, "fix it only after step d") {
							t.Errorf("%s: a gate of step d on an external Keycloak: %q", where, text)
						}
						continue
					}
					first := -1
					for _, ask := range tag30Asks {
						if i := strings.Index(low, ask); i >= 0 && (first < 0 || i < first) {
							first = i
						}
					}
					if first >= 0 {
						asked++
						if gate < 0 || gate > first {
							t.Errorf("%s: an ask with no gate of step d before it: %q", where, text)
						}
					}
					// With a mark, every gate names it (the Secret that the pass read: t.creds).
					if mark != "" && strings.Count(low, tag30Gate) != strings.Count(low, tag30Gate+" keep the mark, do not delete") {
						t.Errorf("%s: a gate that does not keep the mark: %q", where, text)
					}
					if strings.Contains(low, "fix") && !strings.Contains(low, "fix it only after step d of identity.md") &&
						!strings.Contains(low, "never fix it while step d") {
						t.Errorf("%s: a fix that does not wait for step d: %q", where, text)
					}
					if strings.Contains(low, "keep it until the operator can check") && !strings.Contains(low, "unless step d of "+
						"identity.md, the step of v0.5 on a former keycloak, gives the operator no admin here: then delete it (step d)") {
						t.Errorf("%s: a kept given admin with no step d: %q", where, text)
					}
				}
			}
		}
	}
	if asked < 10 {
		t.Errorf("setup: only %d texts with an ask on a managed Keycloak", asked)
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

// tag30Allowed are the literals that hold an ask word and sit outside adminAsk, each with its reason (lsn-main's ruling on
// 2d669478). The key is the file and the enclosing declaration.
var tag30Allowed = map[string]string{
	"suiteplatform_bootstrap.go annotationGivenUsed": "the name of an annotation, no text for a person",
	"suiteplatform_bootstrap.go adminClause":         "its external branch forbids a bootstrap-admin Secret; its managed branch is used after adminAsk only",
	"suiteplatform_bootstrap.go finishGiven":         "the error of a failed delete of the given Secret, no order",
	"suiteplatform_bootstrap.go stepDGate":           "the gate itself, the head of adminAsk: it forbids the delete",
}

// TestEveryAskOfAnAdminGoesThroughAdminAsk (the tripwire of lsn-main's verdict on 2d669478): every string literal of the code of the
// controller that holds "bootstrap-admin", "delete the Secret" or "give an admin" is an argument of adminAsk or adminAskFirst, a log
// line, or in tag30Allowed with its reason.
func TestEveryAskOfAnAdminGoesThroughAdminAsk(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			declName := ""
			switch d := decl.(type) {
			case *ast.FuncDecl:
				declName = d.Name.Name
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					if v, ok := sp.(*ast.ValueSpec); ok && len(v.Names) > 0 {
						declName = v.Names[0].Name
					}
				}
			}
			var stack []ast.Node
			ast.Inspect(decl, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					value = lit.Value
				}
				low := strings.ToLower(value)
				if !strings.Contains(low, "bootstrap-admin") && !strings.Contains(low, "delete the secret") &&
					!strings.Contains(low, "give an admin") {
					return true
				}
				checked++
				if tag30InAsk(stack) || tag30InLog(stack) {
					return true
				}
				key := name + " " + declName
				if _, ok := tag30Allowed[key]; ok {
					seen[key] = true
					return true
				}
				t.Errorf("%s: %q holds an ask outside adminAsk (%s)", fset.Position(lit.Pos()), value, key)
				return true
			})
		}
	}
	for key := range tag30Allowed {
		if !seen[key] {
			t.Errorf("the allowlist entry %q matches no literal: remove it", key)
		}
	}
	if checked < 8 {
		t.Errorf("setup: %d literals checked", checked)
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

// tag30InLog tells a literal that is the message of a log line (Info or Error of a logger): never a text that a person reads as an
// order in a condition or an event.
func tag30InLog(stack []ast.Node) bool {
	if len(stack) < 2 {
		return false
	}
	call, ok := stack[len(stack)-2].(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && (sel.Sel.Name == "Info" || sel.Sel.Name == "Error")
}

// TestTheTag30CodeTexts (the MUST, S2, the NITs of lsn-main's verdict on 2d669478): word for word.
func TestTheTag30CodeTexts(t *testing.T) {
	why := revb25UnauthorizedWhy(t, "dev", "lasuite-dev", "", "")
	for _, want := range []string{
		"With a platform of the same name on this Keycloak, the way out moves the refusal to the other one: stop, and tell the " +
			"owners of both; on a Keycloak that the operator runs, that platform is another cluster's: its owner renames or removes " +
			"theirs; never delete or re-create this SuitePlatform for it (that deletes its Keycloak and, with a managed database, its " +
			"realms and users), and never another platform's.",
		"(it may be a stop). On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator " +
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
		if !strings.HasPrefix(why, "On a Keycloak") || !strings.Contains(why, c.want) {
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
	ctx := context.Background()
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
	const s3 = "On a Keycloak that the operator runs, stopping every node stops Keycloak for every platform that uses it, and the " +
		"operator starts a node again: never stop it for this while another platform may use it, or you cannot tell; then keep the " +
		"mark, give no bootstrap-admin Secret, tell the owners and stop."
	const tail = "the mark stays, and if v0.5 tagged it, the next pass copies its roles and deletes it with the admins that the " +
		"operator holds: on a Keycloak that the operator runs, while another platform may log in with it, or you cannot tell, give " +
		"the operator no admin now (identity.md, The step of v0.5 on a former Keycloak, step d); on an external one, tell its owner (Shared Keycloaks, above: move one cluster at a time, and tell the owner)."
	for want, n := range map[string]int{s3: 2, tail: 2} {
		if got := strings.Count(text, want); got != n {
			t.Errorf("%d times, want %d: %q", got, n, want)
		}
	}
	for _, want := range []string{
		// The MUST.
		"First rule out a platform of the same name on this Keycloak. With a platform of the same name on this Keycloak, the way " +
			"out moves the refusal to the other one: stop, and tell the owners of both; on a Keycloak that the operator runs, that " +
			"platform is another cluster's: its owner renames or removes theirs; never delete or re-create this SuitePlatform for it " +
			"(that deletes its Keycloak and, with a managed database, its realms and users), and never another platform's.",
		"1. rule out a platform of the same name there: it uses that same client; with one, stop here, and tell the owners of " +
			"both; never remove or rename another platform yourself;",
		// S1.
		"do not switch it, tell the owners and stop there. Otherwise, when none of these doubts holds, switch the platform, then " +
			"follow",
		// S4, S5, S6, S7.
		"or checks that `lsn-operator-<platform>` holds them; then delete the client `lsn-operator` only once no other platform of " +
			"this Keycloak, of any cluster, may still log in with it; if one may, or you cannot tell, keep it, and tell the owners.",
		"Fix or delete that Secret; never fix it while step d of **The step of `v0.5` on a former Keycloak** gives the operator no " +
			"admin: there, delete it (step d).",
		"never a password changed in Keycloak only), unless another platform or a person uses it, or you cannot tell: tell " +
			"its owner (on an external Keycloak, offer it to its owner);",
		"the operator does not check the client of `v0.5` again by itself, until step c deletes the Secret of the client (a new " +
			"bootstrap clears that record):",
		// The NITs.
		"(its step c); keep the mark, and tell the owners. Otherwise, after the strip of step d, if the client of the operator is deleted",
		"give the operator no admin (step d). Otherwise, after the strip of step d, the way out:",
		"the operator running on: on a Keycloak that the operator runs,",
		"names the same Admin URL; then check it by hand (**The client of `v0.5` by hand**).",
		"Otherwise, remove from that `lsn-operator`, on that Keycloak only, at its own address (never through an address that still " +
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
		"On a Keycloak that the operator runs, if no admin works, keep the mark, give no admin, tell the owners and stop.": 2,
		"Where a pod of the Keycloak image runs `bootstrap-admin`, the password of the database comes from its Secret through " +
			"`secretKeyRef`, never on a command line.": 2,
		// The gate in the paragraphs of invalid_request and of a bearer-only client.
		"After a revocation: " + gate + "; otherwise, after the strip of step d, first the way out": 2,
		// RA26-4 in the doc gates.
		"Otherwise, after the strip of step d,": 4,
	} {
		if got := strings.Count(text, want); got != n {
			t.Errorf("%d times, want %d: %q", got, n, want)
		}
	}
	// Every "first the way out (" of the guide comes right after the gate and the strip (the survivor D110-gate-invalid: a block
	// with a gate could hold a second, ungated way out).
	if n, gated := strings.Count(text, "first the way out ("), strings.Count(text, "; otherwise, after the strip of step d, first the way out ("); n != gated || n != 2 {
		t.Errorf("%d \"first the way out\" in identity.md, %d after the gate; want 2 and 2", n, gated)
	}
	for _, want := range []string{
		"If the check after that `404` fails, the note still says that the roles were copied, and the mark and the admins stay.",
		"Put its new password in the Secret `<name>-keycloak-initial-admin` (its password from stdin, as in **A new bootstrap**), or " +
			"disable it in Keycloak;",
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
// 63) with a foreign mark, the reason of unauthorized_client and the second refused pass keep tag30Margin bytes under the cap.
func TestTheLongestReasonsKeepAMargin(t *testing.T) {
	ns := strings.Repeat("n", 63)
	why := revb25UnauthorizedWhy(t, dnsName253(), ns, "", "url:https://old.example.org")
	long := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: dnsName253()},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	tg := managedTarget(long, kc)
	creds := markedCreds("url:https://old.example.org")
	tg.creds = creds
	refused := "the admin of the Secret " + tg.givenSecret + " is refused by Keycloak; the admin of the Secret " + tg.adminSecret +
		" is refused by Keycloak: " + tg.hint()
	second := refusedClientOrder(long, tg, creds, keycloak.ClientCredentials{ClientID: identity.OperatorClientID(dnsName253())}) +
		refused
	for name, text := range map[string]string{"unauthorized_client": why, "the second refused pass": second} {
		t.Logf("%s, longest names, a foreign mark: %d of %d bytes, margin %d", name, len(text), maxConditionMessage,
			maxConditionMessage-len(text))
		if maxConditionMessage-len(text) < tag30Margin {
			t.Errorf("%s keeps %d bytes under the cap at the longest names, want %d at least", name, maxConditionMessage-len(text),
				tag30Margin)
		}
	}
}
