/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 447957c4 (zz_revc27_test.go), as given unless said below.
// Adapted anchor: tag30InLog now takes the names bound to logf.FromContext in the enclosing function; the tripwire spec passes
// those of the innermost function declaration of the stack (revc27Logrs), in place of the one-argument call. revc27Allowed
// drops the entry of targetAdmin without the given admin: N1 of lsn-main's addendum 1 removed that restore, and its text
// is now inside adminAsk (4 entries left); one entry is added for pendingWhy (M2 of lsn-main's verdict on 55ee97a5). revc27Units hands the fold of a format and the test of a chain to revc27Format and
// revc27InChain (gocyclo), with no change of what they read.

// Reviewer C of lsn-security's gate on 8b26bd37 (Q3, Q4, commands). Fake data only (example.org, fake-* names).

import (
	"context"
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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revc27Asks are the asks of the matrix of the commit (tag30Asks) and their variants that it does not read: an admin put in the
// Secret without "give", a restore of the initial admin, a remove of the Secret of the client.
var revc27Asks = append(slices.Clone(tag30Asks), "an admin of the master realm in the secret", "put an admin",
	"restore the initial admin", "remove the secret lasuite-dev/dev-keycloak-operator-client")

// revc27LookupRefused is an admin that logs in, and whose lookup of the client of the operator gets a 401 (bootstrap() then says
// "the admin of the master realm cannot log in: " + hint).
type revc27LookupRefused struct{ keycloak.Admin }

func (a revc27LookupRefused) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	return nil, &keycloak.Error{Op: "find client", Status: http.StatusUnauthorized}
}

// revc27Pass is one pass of a managed or external target whose admins log in and whose lookup of the client gets a 401. recorded
// says that the client was bootstrapped on this target and is now refused as gone (invalid_client); else the Secret was bootstrapped
// on another Keycloak resource (a switch: a new bootstrap).
func revc27Pass(t *testing.T, external bool, mark string, recorded bool) string {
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
	if !recorded {
		ann[annotationBootstrapped] = "fake-former-kc-uid"
	}
	switch mark {
	case "own":
		ann[annotationLegacyPending] = target.marker
	case "foreign":
		ann[annotationLegacyPending] = "url:https://old.example.org"
	}
	admin := map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID("dev")), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.adminSecret}, Data: admin}}
	if target.givenSecret != "" {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: target.givenSecret}, Data: admin})
	}
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); ok {
			return revc27LookupRefused{Admin: f}, nil
		}
		return refusing{Admin: f, refuse: func() bool { return true }, err: invalidClient()}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// TestRevC27TheGateComesBeforeEveryAskInTheStatesThatTheMatrixLacks (Q3): the effect matrix of the commit has no state where an admin
// logs in and the lookup of the client then gets a 401, and no state of a new bootstrap (a Secret bootstrapped on another Keycloak
// resource): the hint that bootstrap() says there is out of its reach, and so is any ask that a change writes there. Here, in those
// states, on a Keycloak that the operator runs, the gate comes before the first ask (the asks of the commit and their variants); on an
// external one, no gate. Expected: PASS on 8b26bd37; FAIL under M10, M11 and M16 (an ungated ask in that hint).
func TestRevC27TheGateComesBeforeEveryAskInTheStatesThatTheMatrixLacks(t *testing.T) {
	asked := 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for _, recorded := range []bool{true, false} {
				why := revc27Pass(t, external, mark, recorded)
				low := strings.ToLower(strings.Join(strings.Fields(why), " "))
				where := "external " + strconv.FormatBool(external) + ", mark " + mark + ", recorded " + strconv.FormatBool(recorded)
				// Adapted (RA33-1 of round 32): on an external Keycloak with this target's mark, afterMark keeps the statement only.
				// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): a recorded client writes nothing and never reaches
				// bootstrap(), so the recorded states give the text of the gate, whose asks are checked in the same way.
				if recorded && !strings.Contains(why, refusedGateWhy) ||
					!recorded && !strings.Contains(low, "the admin of the master realm cannot log in") {
					t.Fatalf("setup, %s: not the hint of bootstrap() (or the gate, recorded): %q", where, why)
				}
				gate := strings.Index(low, tag30Gate)
				if external {
					if gate >= 0 {
						t.Errorf("%s: a gate on an external Keycloak: %q", where, why)
					}
					continue
				}
				first := -1
				for _, ask := range revc27Asks {
					if i := strings.Index(low, ask); i >= 0 && (first < 0 || i < first) {
						first = i
					}
				}
				if first < 0 {
					t.Errorf("%s: no ask in the hint of bootstrap(): %q", where, why)
					continue
				}
				asked++
				if gate < 0 || gate > first {
					t.Errorf("%s: an ask with no gate of step d before it: %q", where, why)
				}
				if mark != "" && !strings.Contains(low, tag30Gate+" keep the mark, do not delete") {
					t.Errorf("%s: a gate that does not keep the mark: %q", where, why)
				}
			}
		}
	}
	if asked != 6 {
		t.Errorf("setup: %d managed texts with an ask, want 6", asked)
	}
}

// revc27Unit is a text of the source as a person reads it: a chain of + folded (a literal kept, any other operand "\x00"), or the
// format of a fmt.Sprintf or fmt.Errorf with its literal arguments put in.
type revc27Unit struct {
	file  string
	text  string
	pos   token.Pos
	stack []ast.Node
}

// revc27Fold folds the chain of + under e: literals kept, any other operand "\x00"; consumed gets the literals that it read.
func revc27Fold(e ast.Expr, consumed map[*ast.BasicLit]bool) string {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return revc27Fold(x.X, consumed)
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return revc27Fold(x.X, consumed) + revc27Fold(x.Y, consumed)
		}
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			consumed[x] = true
			v, err := strconv.Unquote(x.Value)
			if err != nil {
				return x.Value
			}
			return v
		}
	}
	return "\x00"
}

// revc27Verb is a verb of a format.
var revc27Verb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z]`)

// revc27Units returns every text of the non-test files of this package.
func revc27Units(t *testing.T) []revc27Unit {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []revc27Unit
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		consumed := map[*ast.BasicLit]bool{}
		formats := map[ast.Expr]bool{} // the chains folded as the format of a call
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			parentIsChain := revc27InChain(stack)
			switch x := n.(type) {
			case *ast.CallExpr:
				if text, ok := revc27Format(x, consumed, formats); ok {
					out = append(out, revc27Unit{text: text, pos: x.Pos(), stack: slices.Clone(stack)})
				}
			case *ast.BinaryExpr:
				if x.Op == token.ADD && !parentIsChain && !formats[x] {
					text := revc27Fold(x, map[*ast.BasicLit]bool{})
					if strings.Trim(text, "\x00") != "" {
						revc27Fold(x, consumed)
						out = append(out, revc27Unit{text: text, pos: x.Pos(), stack: slices.Clone(stack)})
					}
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && !consumed[x] && !parentIsChain {
					v, err := strconv.Unquote(x.Value)
					if err != nil {
						v = x.Value
					}
					out = append(out, revc27Unit{text: v, pos: x.Pos(), stack: slices.Clone(stack)})
				}
			}
			return true
		})
		for i := range out {
			if out[i].file == "" {
				out[i].file = name
			}
		}
	}
	return out
}

// revc27AskWord is an ask, or the word of one, in any case: the words of the tripwire of the commit and their variants.
var revc27AskWord = regexp.MustCompile(`(?i)bootstrap-admin|delete the secret|give an admin|give (a|the) admin|remove the secret|` +
	`delete secret|an admin of the master realm in the secret|put an admin|restore the (initial )?admin`)

// revc27Allowed are the texts with an ask word that sit outside adminAsk, by their file and whole folded text ("\x00" for an operand
// that is not a literal), each with its reason: a closed list, word for word, that a change of the text reopens.
var revc27Allowed = map[string]string{
	"suiteplatform_bootstrap.go: lasuite.startx.fr/bootstrap-admin-used": "the value of annotationGivenUsed: no text for a person",
	"suiteplatform_bootstrap.go: on a Keycloak that the operator runs, while another platform may log in with a tagged <x> here, or " +
		"you cannot tell: <x>do not delete the Secret <x> and give the operator no admin (identity.md, The step of v0.5 on a former " +
		"Keycloak, step d); otherwise, after the strip of step d, ": "stepDGate: the gate itself, which forbids the delete",
	"suiteplatform_bootstrap.go: with the admin of the Secret <x> working, its password from stdin (never a bootstrap-admin Secret on " +
		"this Keycloak)": "adminClause on an external Keycloak: it forbids a bootstrap-admin Secret",
	"suiteplatform_bootstrap.go: delete the Secret <x> of the bootstrap admin that was used: <x>": "finishGiven: the error of a failed " +
		"delete of the given Secret, no order",
	// The entry of pendingWhy (M2 of lsn-main's verdict on 55ee97a5) is gone: since F1 of its verdict on 11809675 its tail holds no
	// ask word (the lever, then the give-back on the owner's decision).
}

// TestRevC27TheTripwireFoldsTheTextsAndKeysEachOne (Q3): the tripwire of the commit reads one literal at a time and keys its allowlist
// by the enclosing declaration; an ask split over two literals ("give " + "an admin"), built by fmt.Sprintf, written in a variant
// ("remove the Secret", "put an admin"), added in an allowlisted declaration (finishGiven), or held by a constant of a group whose last
// name is allowlisted, passes it. Here every text of the source is folded (a chain of +, the format of a fmt.Sprintf or fmt.Errorf with
// its literal arguments), read for the words and their variants, and is either inside a call of adminAsk or adminAskFirst, a log
// line, or listed whole in revc27Allowed. Expected: PASS on 8b26bd37 with the list below; FAIL under H1, H2, H3, H4, M10, M12, M13,
// M14, M14B, M15, M16, M18, M18B.
func TestRevC27TheTripwireFoldsTheTextsAndKeysEachOne(t *testing.T) {
	seen := map[string]bool{}
	checked := 0
	for _, u := range revc27Units(t) {
		file, text := u.file, u.text
		if !revc27AskWord.MatchString(text) {
			continue
		}
		checked++
		if tag30InAsk(u.stack) || tag30InLog(u.stack, revc27Logrs(u.stack)) {
			continue
		}
		key := file + ": " + strings.ReplaceAll(text, "\x00", "<x>")
		if _, ok := revc27Allowed[key]; ok {
			seen[key] = true
			continue
		}
		t.Errorf("an ask outside adminAsk, not listed: %q", key)
	}
	for k := range revc27Allowed {
		if !seen[k] {
			t.Errorf("the listed text is gone (update the list): %q", k)
		}
	}
	if checked < 8 {
		t.Errorf("setup: %d texts checked", checked)
	}
}

// TestRevC27TheReasonsOfTheAdminAPIKeepTheWholeGateInEveryMarkState (Q3, Q4): the reasons of the Admin API (a 500, a 503, a 401
// page, no answer) open with the whole gate of step d on a Keycloak that the operator runs, in each mark state, foreign included, then
// "give no admin while something else answers", and say no verb before it; an external Keycloak gets none. The commit pins this
// branch with no mark and with the mark of this target only (TestTheTag30CodeTexts, TestRevC26TheTextsThatOnlyTheScanReadsAreWhole),
// and the adopted spec of reviewer B now drops what comes before the gate. Expected: PASS on 8b26bd37; FAIL under M5, M18 and M18B.
func TestRevC27TheReasonsOfTheAdminAPIKeepTheWholeGateInEveryMarkState(t *testing.T) {
	const secret = "lasuite-dev/dev-keycloak-operator-client"
	gate := func(keep string) string {
		return "On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you " +
			"cannot tell: " + keep + "do not delete the Secret " + secret + " and give the operator no admin (identity.md, The step of " +
			"v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, give no admin while something else answers: " +
			"check Keycloak and what stands in front of it: "
	}
	for name, err := range map[string]error{
		"a 500":      &keycloak.Error{Op: "get realm", Status: http.StatusInternalServerError},
		"a 503":      &keycloak.Error{Op: "get realm", Status: http.StatusServiceUnavailable},
		"a 401 page": &keycloak.Error{Op: "get realm", Status: http.StatusUnauthorized},
		"no answer":  keycloak.TransportError("get realm", context.DeadlineExceeded),
	} {
		for mark, keep := range map[string]string{"": "", "own": "keep the mark, ", "url:https://old.example.org": "keep the mark, "} {
			if why := revc26AdminAPIWhy(t, mark, false, err); !strings.HasPrefix(why, gate(keep)) {
				t.Errorf("%s, managed, mark %q: the reason does not open with the whole gate: %q", name, mark, why)
			}
			if why := revc26AdminAPIWhy(t, mark, true, err); strings.Contains(why, "step d)") || why == "" {
				t.Errorf("%s, external, mark %q: a gate, or no reason: %q", name, mark, why)
			}
		}
	}
}

// revc27Former is the former Keycloak of revc26Former, with the words that the fold brought or that it does not hold: "the Keycloak
// that the platform leaves" (S9), "original", "the Keycloak that the records name", "before the move".
var revc27Former = regexp.MustCompile(revc26Former.String() + `|\bthe keycloak that the platform (leaves|left)\b|` +
	`\boriginal (keycloak|url|server|address)\b|\bthe keycloak that the records? names?\b|\bbefore the move\b`)

// revc27Known are the sentences that "before the move" adds, read one by one: the move of the client of v0.5, not a switch.
var revc27Known = []string{
	"it reads the roles of both clients once, gives only what is missing (client by client), and checks, on two whole reads, that its " +
		"own client holds them all, before the move and again right before the delete: otherwise the client of v0.5 is kept, and the " +
		"message says how many roles are missing.",
	"never restore a secret from before the move: while the client of v0.5 logs in, the operator runs on it again.",
}

// TestRevC27NoSentenceOrdersAnActOnAFormerKeycloakInOtherWords (Q3): the scan of TestRevC26NoSentenceOrdersAnActOnAFormerKeycloak with
// those words, over the same texts and with the same closed list of known sentences. Expected: PASS on 8b26bd37; FAIL under ND2, ND4
// and the moved ND1, ND3.
func TestRevC27NoSentenceOrdersAnActOnAFormerKeycloakInOtherWords(t *testing.T) {
	for name, text := range revc26Texts(t) {
		for _, c := range revc26Sentences(revc26Norm(text)) {
			if !revc27Former.MatchString(c) || !revc26Verb.MatchString(c) || slices.Contains(revc26Known, c) ||
				slices.Contains(revc27Known, c) {
				continue
			}
			t.Errorf("%s: a sentence names a former Keycloak and an act: %q", name, c)
		}
	}
}

// TestRevC27LogTheCellsOfTheMatrix (Q3, a log only): for each cell of the matrix of the commit, whether its why or note holds an
// ask of tag30Asks, an ask of revc27Asks, and the gate. It always passes.
func TestRevC27LogTheCellsOfTheMatrix(t *testing.T) {
	cells, withAsk, withVariant, withGate := 0, 0, 0, 0
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "foreign", "own"} {
			for name, st := range tag30States {
				why, note := tag30Pass(t, external, mark, st)
				for kind, text := range map[string]string{"why": why, "note": note} {
					if text == "" {
						continue
					}
					cells++
					low := strings.ToLower(strings.Join(strings.Fields(text), " "))
					a, v := false, false
					for _, ask := range tag30Asks {
						a = a || strings.Contains(low, ask)
					}
					for _, ask := range revc27Asks {
						v = v || strings.Contains(low, ask)
					}
					g := strings.Contains(low, tag30Gate)
					if a {
						withAsk++
					}
					if v {
						withVariant++
					}
					if g {
						withGate++
					}
					t.Logf("external %v, mark %q, %s, %s: ask %v, ask or variant %v, gate %v, %d bytes", external, mark, name, kind, a, v, g,
						len(text))
				}
			}
		}
	}
	t.Logf("non-empty texts %d, with an ask %d, with an ask or a variant %d, with a gate %d", cells, withAsk, withVariant, withGate)
}

// revc27PasswordFlag is a password or a secret given with its value on a command line.
var revc27PasswordFlag = regexp.MustCompile(`(?i)--(db-|bootstrap-admin-|new-)?password(=|\s+)[^\s` + "`" + `|]|--(client-)?secret(=|\s+)[^\s` +
	"`" + `|]|--from-literal=password=|--db-password\b`)

// TestRevC27NoCommandOfTheGuidePutsAPasswordOnItsCommandLine (commands): the fold adds the rule that the password of the database of a
// bootstrap-admin pod comes from its Secret through secretKeyRef, never on a command line, and the commit pins that sentence; nothing
// fails when a page then gives such a command beside it (mutant NC1: "--db-password <password>" on the command line of
// bootstrap-admin). Here no page of the user guide gives a password or a secret with its value on a command line. Expected: PASS on
// 8b26bd37; FAIL under NC1 and NC2.
func TestRevC27NoCommandOfTheGuidePutsAPasswordOnItsCommandLine(t *testing.T) {
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: %v %v", pages, err)
	}
	for _, p := range pages {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range revc27PasswordFlag.FindAllString(string(raw), -1) {
			t.Errorf("%s: a password or a secret on a command line: %q", filepath.Base(p), m)
		}
	}
}

// revc27Logrs is tag30Logrs of the innermost function declaration of the stack (none outside a function). Added on adoption.
func revc27Logrs(stack []ast.Node) map[string]bool {
	for i := len(stack) - 1; i >= 0; i-- {
		if f, ok := stack[i].(*ast.FuncDecl); ok {
			return tag30Logrs(f)
		}
	}
	return map[string]bool{}
}

// revc27InChain tells whether the node on top of the stack is an operand of a chain of +, directly or in parentheses. Split out of
// revc27Units on adoption (gocyclo), unchanged.
func revc27InChain(stack []ast.Node) bool {
	if len(stack) < 2 {
		return false
	}
	if b, ok := stack[len(stack)-2].(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return true
	}
	if _, ok := stack[len(stack)-2].(*ast.ParenExpr); ok && len(stack) >= 3 {
		if b, ok := stack[len(stack)-3].(*ast.BinaryExpr); ok && b.Op == token.ADD {
			return true
		}
	}
	return false
}

// revc27Format folds a call of fmt.Sprintf or fmt.Errorf: its format, with each verb replaced by its literal argument ("\x00" for any
// other operand); formats gets the format, consumed the literals that it read. Split out of revc27Units on adoption (gocyclo),
// unchanged.
func revc27Format(x *ast.CallExpr, consumed map[*ast.BasicLit]bool, formats map[ast.Expr]bool) (string, bool) {
	sel, ok := x.Fun.(*ast.SelectorExpr)
	if !ok || len(x.Args) == 0 {
		return "", false
	}
	if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "fmt" || (sel.Sel.Name != "Sprintf" && sel.Sel.Name != "Errorf") {
		return "", false
	}
	formats[x.Args[0]] = true
	format := revc27Fold(x.Args[0], consumed)
	args := x.Args[1:]
	i := 0
	return revc27Verb.ReplaceAllStringFunc(format, func(v string) string {
		if v == "%%" {
			return "%"
		}
		s := "\x00"
		if i < len(args) {
			if lit, ok := args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				consumed[lit] = true
				if u, err := strconv.Unquote(lit.Value); err == nil {
					s = u
				}
			}
		}
		i++
		return s
	}), true
}
