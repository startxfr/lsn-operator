/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 447957c4 (zz_revb27_test.go), as given unless said below.
// Extended: three rows of TestRevB27AnOAuthCodeOnAnAnswerOfNoServiceIsNoRefusal (lsn-main's ruling on 2cf66ab0), marked there.
// Adapted (lsn-main's verdict on 2cf66ab0 + 35f05141): a refusal of that table opens with the doubt of a revocation (S6), then the gate in lower case; in
// TestRevB27TheRestoreOfTheCheckGoesThroughTheGate, the state of the gone Secret asks for nothing any more (S3): it is read apart,
// for the note of S3 and no ask.

// Reviewer B, gate on 8b26bd37 (round 27, Q2): the asks of an admin on a Keycloak that the operator runs, in the states that the matrix
// of TestTheGateOfDComesBeforeEveryAskInEveryState does not reach, the continuation of the gate on the wire, and the texts at the
// longest names. Fake data only (example.org, fake-* names, httptest on localhost).

import (
	"context"
	"net/http"
	"net/http/httptest"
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

// revb27Admin is an Admin whose login answers loginErr, whose FindClient answers findErr (for findOnly, or for every clientId when
// findOnly is ""), and whose GetRealm answers realmErr.
type revb27Admin struct {
	keycloak.Admin
	loginErr, findErr, realmErr error
	findOnly                    string
}

func (a revb27Admin) Login(ctx context.Context) error {
	if a.loginErr != nil {
		return a.loginErr
	}
	return a.Admin.Login(ctx)
}

func (a revb27Admin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if a.findErr != nil && (a.findOnly == "" || a.findOnly == clientID) {
		return nil, a.findErr
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

func (a revb27Admin) GetRealm(ctx context.Context, realm string) (*keycloak.Realm, error) {
	if a.realmErr != nil {
		return nil, a.realmErr
	}
	return a.Admin.GetRealm(ctx, realm)
}

// revb27World is one state of a pass, beyond tag30States.
type revb27World struct {
	name, ns             string
	mark                 string // "", "own", "foreign"
	bootstrapped         bool   // the client is recorded on this Keycloak
	retired, givenUsed   bool   // the annotations of the retire and of a used given admin
	refused              bool   // the client was refused in an earlier pass
	legacySecret         bool   // the Secret of the client names lsn-operator (a platform still on v0.5)
	initial, given       bool   // the Secrets of the initial admin and of a given admin are there
	initialErr, givenErr error  // the login of each admin
	adminFindErr         error  // FindClient of the own client id by an admin (bootstrap)
	clientErr, apiErr    error  // the login and the Admin API of the client of the Secret
	taggedLegacy         bool   // a tagged lsn-operator in master
}

// revb27Run runs one pass of the reconcile of the client of the operator on a Keycloak that the operator runs.
func revb27Run(t *testing.T, w revb27World) (string, string) {
	t.Helper()
	if w.name == "" {
		w.name, w.ns = "dev", "lasuite-dev"
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: w.name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: w.ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	ann := map[string]string{}
	if w.bootstrapped {
		ann[annotationBootstrapped] = target.marker
	}
	if w.retired {
		ann[annotationAdminRetired] = target.marker
	}
	if w.givenUsed {
		ann[annotationGivenUsed] = target.marker
	}
	if w.refused {
		ann[annotationClientRefused] = target.marker
	}
	switch w.mark {
	case "own":
		ann[annotationLegacyPending] = target.marker
	case "foreign":
		ann[annotationLegacyPending] = "url:https://old.example.org"
	}
	clientID := identity.OperatorClientID(w.name)
	if w.legacySecret {
		clientID = identity.LegacyOperatorClientID
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: w.ns,
		Name: identity.OperatorClientSecretName(w.name), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte("fake")}}}
	if w.initial {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: w.ns, Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-initial"), "password": []byte("fake")}})
	}
	if w.given {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: w.ns, Name: target.givenSecret, UID: "given-1"},
			Data: map[string][]byte{"username": []byte("fake-given"), "password": []byte("fake")}})
	}
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-initial")
	f.AddUser(keycloak.MasterRealm, "fake-given")
	if !w.legacySecret {
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: clientID, Enabled: true,
			Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: w.name}}); err != nil {
			t.Fatal(err)
		}
	}
	if w.taggedLegacy || w.legacySecret {
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
			ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
	}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if a, ok := cr.(keycloak.AdminPassword); ok {
			e := w.givenErr
			if a.Username == "fake-initial" {
				e = w.initialErr
			}
			return revb27Admin{Admin: f, loginErr: e, findErr: w.adminFindErr, findOnly: identity.OperatorClientID(w.name)}, nil
		}
		return revb27Admin{Admin: f, loginErr: w.clientErr, realmErr: w.apiErr}, nil
	}
	why, note, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why, note
}

// revb27Fold is a text case folded, blanks made one.
func revb27Fold(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

// revb27Asks are the asks of an admin, wider than tag30Asks: the variants that the operator writes today.
var revb27Asks = []string{"give an admin", "restore the initial admin", "restore the admin of the master realm",
	"an admin of the master realm is needed", "delete the secret lasuite-dev/dev-keycloak-operator-client", "a bootstrap-admin secret"}

// revb27FirstAsk is the index of the first ask in low, or -1.
func revb27FirstAsk(low string) (int, string) {
	first, which := -1, ""
	for _, ask := range revb27Asks {
		if i := strings.Index(low, ask); i >= 0 && (first < 0 || i < first) {
			first, which = i, ask
		}
	}
	return first, which
}

// revb27OutsideTheMatrix runs the states given in the mark states given, and says every ask of an admin with no gate of step d (the
// head of stepDGate) before it.
func revb27OutsideTheMatrix(t *testing.T, states map[string]revb27World, marks map[string][]string) {
	t.Helper()
	for name, w := range states {
		for _, mark := range marks[name] {
			w.mark = mark
			why, note := revb27Run(t, w)
			asked := false
			for kind, text := range map[string]string{"why": why, "note": note} {
				low := revb27Fold(text)
				first, which := revb27FirstAsk(low)
				if first < 0 {
					continue
				}
				asked = true
				if gate := strings.Index(low, tag30Gate); gate < 0 || gate > first {
					t.Errorf("%s, mark %q, %s: the ask %q with no gate of step d before it: %q", name, mark, kind, which, text)
				}
			}
			if !asked {
				t.Errorf("setup: %s, mark %q: no ask in why %q, note %q", name, mark, why, note)
			}
		}
	}
}

var revb27AllMarks = []string{"", "own", "foreign"}

// TestRevB27TheHintOfBootstrapHasTheGateInEveryMarkState (Q2, bootstrap()'s use of t.hint()): the client is refused (recorded), the
// initial admin logs in, and its lookup of the client gets a 401: bootstrap() says the hint, with the gate (and "keep the mark" with a
// mark). No state of tag30States reaches it. Expected on 8b26bd37: PASS; FAIL under the mutants B1 (the hint of bootstrap without its
// gate) and B2 (the hint of bootstrap read with no mark).
func TestRevB27TheHintOfBootstrapHasTheGateInEveryMarkState(t *testing.T) {
	w := revb27World{bootstrapped: true, clientErr: invalidClient(), initial: true,
		adminFindErr: &keycloak.Error{Op: "find client", Status: http.StatusUnauthorized}}
	revb27OutsideTheMatrix(t, map[string]revb27World{"bootstrap's 401": w}, map[string][]string{"bootstrap's 401": revb27AllMarks})
	for _, mark := range []string{"own", "foreign"} {
		w.mark = mark
		if why, _ := revb27Run(t, w); strings.Count(revb27Fold(why), tag30Gate) != strings.Count(revb27Fold(why), tag30Gate+" keep the mark,") {
			t.Errorf("bootstrap's 401, mark %q: a gate that does not keep the mark: %q", mark, why)
		}
	}
}

// TestRevB27TheRestoreOfTheCheckGoesThroughTheGate (Q2, targetAdmin with withGiven false): the client works, the retire is due, an
// unused given Secret is there, and the initial admin is refused (or its Secret is gone): the check of D3 tries the initial admin alone,
// and its reason asks to restore it with an inline "unless step d ... gives the operator no admin here", not through adminAsk: no doubt
// of d in its words, no strip of d, and an ask that neither the tripwire (no word of its list) nor the matrix (no such state) sees.
// Expected on 8b26bd37: FAIL.
func TestRevB27TheRestoreOfTheCheckGoesThroughTheGate(t *testing.T) {
	states := map[string]revb27World{
		"the check's restore, the initial admin refused": {bootstrapped: true, initial: true, given: true, initialErr: wrongPassword()},
	}
	marks := map[string][]string{} // the check of D3 runs only with no mark
	for name := range states {
		marks[name] = []string{""}
	}
	revb27OutsideTheMatrix(t, states, marks)
	// Its Secret gone: nothing names the initial admin, so no disable and no ask (S3 of lsn-main's verdict on 2cf66ab0 + 35f05141).
	_, note := revb27Run(t, revb27World{bootstrapped: true, given: true})
	if !strings.Contains(note, "was not found: never write it by hand") {
		t.Errorf("the check's restore, its Secret gone: no note of S3: %q", note)
	}
	for _, ask := range tag30Asks {
		if strings.Contains(strings.ToLower(note), ask) {
			t.Errorf("the check's restore, its Secret gone: the ask %q: %q", ask, note)
		}
	}
}

// TestRevB27AnAdminThatIsNeededHasTheGate (Q2, the step note under this target's mark, the move): "waiting for the initial admin of
// Keycloak (Secret ...): an admin of the master realm is needed" is an ask of an admin with no gate, (a) in the step note under this
// target's mark (the addendum's RA26-5: gated only when the initial admin Secret is there and refused, through the hint), for instance
// once a person deleted the Secrets of the admins to give the operator none; (b) in a move from lsn-operator on a Keycloak that the
// operator runs, in every mark state. Expected on 8b26bd37: FAIL.
func TestRevB27AnAdminThatIsNeededHasTheGate(t *testing.T) {
	states := map[string]revb27World{
		"the step note under this target's mark, no admin Secret": {bootstrapped: true, taggedLegacy: true},
		"a move waiting for the initial admin":                    {legacySecret: true, clientErr: invalidClient()},
	}
	revb27OutsideTheMatrix(t, states, map[string][]string{
		"the step note under this target's mark, no admin Secret": {"own"},
		"a move waiting for the initial admin":                    revb27AllMarks,
	})
}

// revb27WireWhy is the reason of a pass on a platform whose recorded client logs in to a token endpoint on localhost that answers
// status with body (the real client of the operator, keycloak.New).
func revb27WireWhy(t *testing.T, status int, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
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
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationBootstrapped: target.marker}},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-dev"), keyClientSecret: []byte("fake")}}).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		return keycloak.New(keycloak.Config{URL: srv.URL}, cr)
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// TestRevB27AnOAuthCodeOnAnAnswerOfNoServiceIsNoRefusal (Q2, the refusal flag of logsInCode): the token endpoint answers with no
// service, but with a JSON body whose "error" is a code of the closed list (temporarily_unavailable and server_error say that the
// server cannot serve; a gateway may put any code in its own 502). That is no refusal in Keycloak's own words: the gate must continue
// with "give no admin while something else answers", never "follow identity.md, A refused client" (whose way out deletes the Secret
// and gives an admin). Controls: a 400 invalid_client and a 401 invalid_request keep "A refused client".
// Expected on 8b26bd37: FAIL for the three answers of no service (logsInCode: refusal = keycloak.LoginCode(err) != "", whatever the
// status); PASS for the controls.
func TestRevB27AnOAuthCodeOnAnAnswerOfNoServiceIsNoRefusal(t *testing.T) {
	head := "On a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you " +
		"cannot tell: do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, " +
		"The step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, "
	for name, c := range map[string]struct {
		status  int
		body    string
		refusal bool
	}{
		"a 503 temporarily_unavailable":       {http.StatusServiceUnavailable, `{"error":"temporarily_unavailable"}`, false},
		"a 500 server_error":                  {http.StatusInternalServerError, `{"error":"server_error"}`, false},
		"a 502 of a gateway, invalid_request": {http.StatusBadGateway, `{"error":"invalid_request"}`, false},
		"a 400 invalid_client (control)":      {http.StatusBadRequest, `{"error":"invalid_client"}`, true},
		"a 401 invalid_request (control)":     {http.StatusUnauthorized, `{"error":"invalid_request"}`, true},
		// Added on adoption (lsn-main's ruling on 2cf66ab0): the mutant C130-refusal-401-any (any code of a 401 is a refusal)
		// survived; no row had a 401 with another code, or a 400 with a code outside the list.
		"a 401 access_denied":          {http.StatusUnauthorized, `{"error":"access_denied"}`, false},
		"a 401 invalid_grant":          {http.StatusUnauthorized, `{"error":"invalid_grant"}`, false},
		"a 400 unsupported_grant_type": {http.StatusBadRequest, `{"error":"unsupported_grant_type"}`, false},
	} {
		why := revb27WireWhy(t, c.status, c.body)
		t.Logf("%s: %q", name, why)
		want := head + gateThenNoAnswer
		if c.refusal {
			want = "If it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: o" + head[1:] +
				gateThenRefusal
		}
		if !strings.HasPrefix(why, want) {
			t.Errorf("%s: the gate does not continue as it should (want %q):\n%q", name, want[len(head):], why)
		}
	}
}

// TestRevB27AnUnusedGivenAdminKeptUnderTheDoubtNamesStepD (Q2, finishGiven): on a Keycloak that the operator runs, the check of D3
// cannot conclude because the initial admin is disabled, and an unused bootstrap-admin Secret is there. The note tells the person to
// check lsn-operator by hand "before you delete it": under the doubt of step d (a tagged lsn-operator that another platform may log in
// with), that keeps an admin of the master realm for the operator, which step d forbids ("no Secret <name>-keycloak-bootstrap-admin
// ... delete one that is there"). The kept given admin of the other branch got "unless step d ...: then delete it (step d)"; this one did
// not. The second part shows what the kept admin does: the next pass where the client of the operator is refused as gone uses it, and
// the step of D3 copies the realm roles of that lsn-operator and deletes it, with no text in between.
// Expected on 8b26bd37: FAIL (the note); the mechanism part PASSES.
func TestRevB27AnUnusedGivenAdminKeptUnderTheDoubtNamesStepD(t *testing.T) {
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
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm") // the realm of another platform
	d.give()                                                          // a bootstrap-admin Secret that the operator did not use
	d.initial = true                                                  // the initial admin is disabled (d.plain false)
	_, note := d.pass()
	t.Logf("pass 1 note: %q", note)
	kept := false
	for _, part := range strings.Split(note, "; ") {
		if strings.Contains(part, "holds an admin of the master realm that the operator does not use") {
			kept = true
			if !strings.Contains(part, "step d") {
				t.Errorf("an unused given admin kept on a Keycloak that the operator runs with no step d: %q", part)
			}
		}
	}
	if !kept || !d.given() {
		t.Fatalf("setup: the note of an unused given admin is not there (given %v): %q", d.given(), note)
	}
	// The mechanism: the client of the operator is refused as gone at a later pass.
	d.own = true
	d.fake.RemoveClient(keycloak.MasterRealm, "lsn-operator-dev")
	why, note2 := d.pass()
	t.Logf("pass 2: why %q, note %q", why, note2)
	// Adapted and inverted (the record gate, M3 of lsn-main's verdict on 6270e979): the gone client is recorded as refused and the
	// kept admin makes nothing, so the step does not run on the tagged lsn-operator.
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil || !strings.Contains(why, refusedGateWhy) {
		t.Errorf("mechanism: the kept admin was used under the record: lsn-operator gone, why %q", why)
	}
}

// TestRevB27TheTextsAtTheLongestNamesKeepTheirStdinAndTheirGate (Q2, lengths): the reasons and notes of the states of the matrix and of
// revb27, at the longest names (platform 253, namespace 63), in every mark state, on a Keycloak that the operator runs: none is cut by
// capCondition, so every ask of an admin keeps its gate before it and its "never in --from-literal" after it. The lengths are logged.
// Expected on 8b26bd37: PASS (it measures the margins).
func TestRevB27TheTextsAtTheLongestNamesKeepTheirStdinAndTheirGate(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	worlds := map[string]revb27World{
		"first refused pass, admins refused": {bootstrapped: true, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()},
		"second refused pass, admins refused": {bootstrapped: true, refused: true, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()},
		"unauthorized_client": {bootstrapped: true, clientErr: unauthorizedClient(), initial: true, given: true},
		"bootstrap's 401": {bootstrapped: true, clientErr: invalidClient(), initial: true,
			adminFindErr: &keycloak.Error{Op: "find client", Status: http.StatusUnauthorized}},
		"move, admins refused": {legacySecret: true, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()},
		"a skipped given admin": {bootstrapped: true, initial: true, given: true, givenErr: wrongPassword(), taggedLegacy: true},
	}
	longest := map[string]int{}
	for wname, w := range worlds {
		for _, mark := range []string{"", "own", "foreign"} {
			w.name, w.ns, w.mark = name, ns, mark
			why, note := revb27Run(t, w)
			for kind, text := range map[string]string{"why": why, "note": note} {
				if text == "" {
					continue
				}
				capped := capCondition(text)
				key := wname + ", mark " + mark + ", " + kind
				longest[key] = len(text)
				t.Logf("%s: %d of %d bytes", key, len(text), maxConditionMessage)
				low := revb27Fold(capped)
				for i := 0; ; {
					j := strings.Index(low[i:], "give an admin of the master realm in the secret")
					if j < 0 {
						break
					}
					j += i
					if !strings.Contains(low[j:], "never in --from-literal") {
						t.Errorf("%s: an ask whose stdin clause is cut: ...%q", key, capped[max(0, len(capped)-300):])
					}
					if g := strings.LastIndex(low[:j], tag30Gate); g < 0 {
						t.Errorf("%s: an ask with no gate before it", key)
					}
					i = j + 1
				}
				if strings.HasSuffix(capped, "…") {
					t.Errorf("%s: cut by capCondition (%d bytes): ...%q", key, len(text), capped[max(0, len(capped)-200):])
				}
			}
		}
	}
	max1, at := 0, ""
	for k, n := range longest {
		if n > max1 {
			max1, at = n, k
		}
	}
	t.Logf("the longest text: %s, %d of %d bytes", at, max1, maxConditionMessage)
}
