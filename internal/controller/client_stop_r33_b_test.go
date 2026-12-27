/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer B, round 33 (ba70be87..514aebfa, the code: branches and lengths), read-only tree
// of reviewer B, file zz_revb33_test.go; B33-a of its addendum to lsn-main's round-32
// verdict. Fake data only (example.org, TEST-NET, httptest on 127.0.0.1, fake-* names). Adapted anchors:
//   - revb33Gate opens with the person clause of B-2 (lsn-main's round-32 verdict);
//   - TestRevB33TheUntaggedTextOnEveryTargetAndMark looks for step d and the mark on an external Keycloak in the untagged text only
//     (after "(the platform waits); "): refusedRevocationStop on an external Keycloak names step d since F4 of round 31;
//   - TestRevB33TheUntaggedTextOnEveryTargetAndMark wants, on an external Keycloak with this target's mark and no record, the stop of
//     the mark after the untagged text (B33-a);
//   - TestRevB33PathsThatSkipAfterMark asserts the lever of F1 in pass 1 of both paths, and that pass 2 ran no step.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb33Lever is the lever of F1 and F4 on an external Keycloak, as both texts open it.
const revb33Lever = "delete this platform's Secret <adminSecretRef>"

type revb33Case struct {
	admin  map[string][]byte
	answer *revb32Answer
	mode   string // "", "closed", "tls"
}

// revb33Cases are the 20 answers of TestRevB32PendingWhyOnEveryAnswerOfTheAdminLogin.
func revb33Cases() map[string]revb33Case {
	user := map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}
	noUser := map[string][]byte{"password": []byte("fake")}
	ig := func(d string) string { return `{"error":"invalid_grant","error_description":"` + d + `"}` }
	code := func(c string) string { return `{"error":"` + c + `","error_description":"fake"}` }
	return map[string]revb33Case{
		"Secret not found":                  {},
		"no username, 401 invalid_grant":    {admin: noUser, answer: &revb32Answer{401, ig("Invalid user credentials"), ""}},
		"no username, 400 invalid_request":  {admin: noUser, answer: &revb32Answer{400, code("invalid_request"), ""}},
		"empty Secret, 401 invalid_grant":   {admin: map[string][]byte{}, answer: &revb32Answer{401, ig("Invalid user credentials"), ""}},
		"refused, 401 invalid_grant":        {admin: user, answer: &revb32Answer{401, ig("Invalid user credentials"), ""}},
		"disabled, 400 Account disabled":    {admin: user, answer: &revb32Answer{400, ig("Account disabled"), ""}},
		"400 invalid_grant, another reason": {admin: user, answer: &revb32Answer{400, ig("Account is not fully set up"), ""}},
		"400 unauthorized_client":           {admin: user, answer: &revb32Answer{400, code("unauthorized_client"), ""}},
		"401 unauthorized_client":           {admin: user, answer: &revb32Answer{401, code("unauthorized_client"), ""}},
		"401 invalid_client":                {admin: user, answer: &revb32Answer{401, code("invalid_client"), ""}},
		"403 access_denied":                 {admin: user, answer: &revb32Answer{403, code("access_denied"), ""}},
		"401 page":                          {admin: user, answer: &revb32Answer{401, "<html>fake</html>", ""}},
		"500":                               {admin: user, answer: &revb32Answer{500, code("unknown_error"), ""}},
		"503":                               {admin: user, answer: &revb32Answer{503, "fake", ""}},
		"504":                               {admin: user, answer: &revb32Answer{504, "", ""}},
		"302":                               {admin: user, answer: &revb32Answer{302, "", "http://192.0.2.1/"}},
		"200 with no token":                 {admin: user, answer: &revb32Answer{200, `{"access_token":""}`, ""}},
		"200 not JSON":                      {admin: user, answer: &revb32Answer{200, "<html>fake</html>", ""}},
		"no answer":                         {admin: user, mode: "closed"},
		"TLS not trusted":                   {admin: user, mode: "tls"},
	}
}

// revb33Server starts the token endpoint of c on 127.0.0.1 and returns its URL (closed at once for "closed").
func revb33Server(t *testing.T, c revb33Case) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a := c.answer
		if a == nil {
			a = &revb32Answer{500, "", ""}
		}
		if a.location != "" {
			w.Header().Set("Location", a.location)
		}
		if strings.HasPrefix(a.body, "{") {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	})
	var srv *httptest.Server
	if c.mode == "tls" {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	if c.mode == "closed" {
		srv.Close()
	} else {
		t.Cleanup(srv.Close)
	}
	return srv.URL
}

// revb33Refused runs bootstrapOperatorClient on an external Keycloak whose own client is recorded and refused (invalid_client): the
// first refused pass (refusedBefore false) or the second; mark "", "own" or "foreign"; the admin of adminSecretRef logs in through the
// real client of internal/keycloak to adminURL (no Secret when adminData is nil). It returns the reason as setIdentity writes it.
func revb33Refused(t *testing.T, name, ns, ref, mark string, adminData map[string][]byte, adminURL string, refusedBefore bool) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, ref)
	ann := map[string]string{annotationBootstrapped: target.marker}
	if refusedBefore {
		ann[annotationClientRefused] = target.marker
	}
	switch mark {
	case "own":
		ann[annotationLegacyPending] = target.marker
	case "foreign":
		ann[annotationLegacyPending] = "url:https://old.example.org"
	}
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
		Annotations: ann}, Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}}}
	if adminData != nil {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: ref}, Data: adminData})
	}
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if ap, ok := cr.(keycloak.AdminPassword); ok {
			return keycloak.New(keycloak.Config{URL: adminURL, Timeout: 5 * time.Second}, ap)
		}
		return revb27Admin{Admin: f, loginErr: invalidClient()}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return capCondition(why)
}

// revb33OtherwiseAsks returns, for each "otherwise" of text, the asks of revb32Asks in its clause (up to the next "; " or the end).
func revb33OtherwiseAsks(text string) []string {
	low := revb27Fold(text)
	var out []string
	for i := 0; ; {
		k := strings.Index(low[i:], "otherwise")
		if k < 0 {
			return out
		}
		at := i + k
		i = at + len("otherwise")
		seg := low[i:]
		if e := strings.Index(seg, "; "); e >= 0 {
			seg = seg[:e]
		}
		for _, ask := range revb32Asks {
			if strings.Contains(seg, ask) {
				out = append(out, ask+" in \"otherwise"+seg+"\"")
			}
		}
	}
}

// TestRevB33BothPathsOnEveryAnswer (Q2): on an external Keycloak with the mark of this target, each of the 20 real answers of the
// token endpoint (refused and not found among them) through the step's branch (pendingWhy) and through the first and second refused
// passes (afterMark): after the last stop, no ask; no "otherwise" leads to an ask; on the refused passes the first lever comes before
// the first ask after the head. The count of the lever is logged per path, and the texts of six answers are logged whole.
func TestRevB33BothPathsOnEveryAnswer(t *testing.T) {
	show := map[string]bool{"Secret not found": true, "refused, 401 invalid_grant": true, "503": true, "no answer": true,
		"TLS not trusted": true, "401 unauthorized_client": true}
	counts := map[string]map[int]int{"step": {}, "first": {}, "second": {}}
	for name, c := range revb33Cases() {
		t.Run(name, func(t *testing.T) {
			url := revb33Server(t, c)
			cond, there := revb32ExternalStepPass(t, "https://kc.example.org", c.admin, url)
			if cond == nil || !there {
				t.Fatalf("setup: the step's branch: %+v, lsn-operator there %v", cond, there)
			}
			texts := map[string]string{
				"step":   cond.Message,
				"first":  revb33Refused(t, "fake-dev", "lasuite-fake-dev", "fake-admin-ref", "own", c.admin, url, false),
				"second": revb33Refused(t, "fake-dev", "lasuite-fake-dev", "fake-admin-ref", "own", c.admin, url, true),
			}
			for path, text := range texts {
				n := strings.Count(text, revb33Lever)
				counts[path][n]++
				var rest string
				if path == "step" {
					i := strings.LastIndex(text, externalAdminLever)
					if i < 0 || !strings.HasSuffix(text, externalAdminLever) {
						t.Errorf("%s: pendingWhy's lever is not the end: %q", path, text)
						continue
					}
				} else {
					i := strings.Index(text, legacyDeleteOnceStop+"; otherwise, ")
					if i < 0 || strings.Count(text, legacyDeleteOnceStop) != 1 {
						t.Errorf("%s: the stop of the mark is not there once, joined by otherwise: %q", path, text)
						continue
					}
					rest = text[i+len(legacyDeleteOnceStop):]
					low := revb27Fold(rest)
					for _, ask := range revb32Asks {
						if strings.Contains(low, ask) {
							t.Errorf("%s: %q after the stop of the mark: %q", path, ask, rest)
						}
					}
					// The first lever (refusedRevocationStop's) comes before the first ask after the head.
					head := strings.Index(text, "ask who did; ")
					lever := strings.Index(text, revb33Lever)
					if head < 0 || lever < 0 {
						t.Errorf("%s: no head or no lever: %q", path, text)
						continue
					}
					after := revb27Fold(text[head+len("ask who did; ") : lever])
					// Adapted (E, M3 of lsn-main's verdict on 6270e979): "to keep it out, disable it instead" in stoppedNever, lsn-main's
					// wording, is the choice of the owner of the revocation (disable rather than delete the client of this platform),
					// no ask of an admin or a restore.
					after = strings.ReplaceAll(after, revb27Fold("(to keep it out, disable it instead)"), "")
					for _, ask := range revb32Asks {
						if strings.Contains(after, ask) {
							t.Errorf("%s: %q before the first lever: %q", path, ask, after)
						}
					}
				}
				for _, a := range revb33OtherwiseAsks(text) {
					t.Errorf("%s: an otherwise leads to an ask: %s", path, a)
				}
				if show[name] {
					t.Logf("%s (%d bytes, lever x%d): %s", path, len(text), n, text)
				}
			}
		})
	}
	t.Logf("lever counts per path (count: answers): %v", counts)
}

// TestRevB33AfterMarkOnWhysThatPendingStatementDoesNotStrip (Q2): afterMark with the clause of the mark of this target on an external
// Keycloak, on reasons built by hand in the forms that targetAdmin gives there and in forms that it never gives there. Each output is
// logged with the asks left in it.
func TestRevB33AfterMarkOnWhysThatPendingStatementDoesNotStrip(t *testing.T) {
	ext := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-fake-dev", Name: "fake-dev-keycloak-operator-client",
		Annotations: map[string]string{annotationLegacyPending: ext.marker}}}
	ext.creds = creds
	clause := legacyClauseOf(ext, creds, true)
	if !strings.HasSuffix(clause, legacyDeleteOnceStop) {
		t.Fatalf("setup: the clause does not end with the stop: %q", clause)
	}
	for name, c := range map[string]struct {
		why       string
		reachable bool // targetAdmin gives this form on an external Keycloak
	}{
		"the wait":            {"waiting for the admin of the external Keycloak (Secret fake-admin-ref): an admin of the master realm is needed", true},
		"refused":             {"the admin of the Secret fake-admin-ref is refused by Keycloak: " + ext.hint(), true},
		"no answer":           {"cannot log in with the admin of the Secret fake-admin-ref: Keycloak did not answer (the operator log has the error)", true},
		"TLS":                 {"cannot log in with the admin of the Secret fake-admin-ref: the operator refuses the TLS of Keycloak: its certificate is not trusted or does not match (the operator log has the error)", true},
		"5xx":                 {"cannot log in with the admin of the Secret fake-admin-ref: log in to the master realm: Keycloak answered 503", true},
		"unauthorized_client": {"cannot log in with the admin of the Secret fake-admin-ref: log in to the master realm: Keycloak answered 400: unauthorized_client", true},
		"the hint alone":      {ext.hint(), false},
		// Corrected (C33-F5 of lsn-main's R1 on round 33): the wrap of RA33-1 reaches it, through case (iii) of refusedPassWhy (an
		// unrecorded pass on an external Keycloak with the mark of this target), so no ask may be left in it either.
		"bootstrap's 401":   {"the admin of the master realm cannot log in: " + ext.hint() + ": find client x in realm master: Keycloak answered 401", true},
		"the need, not end": {"x: an admin of the master realm is needed; restore it", false},
	} {
		out := afterMark(ext, clause, c.why)
		var left []string
		for _, ask := range revb32Asks {
			if strings.Contains(revb27Fold(out), ask) {
				left = append(left, ask)
			}
		}
		t.Logf("%s (reachable on external: %v): asks left %v: %q", name, c.reachable, left, out)
		if c.reachable && len(left) > 0 {
			t.Errorf("%s: an ask is left after the stop: %v", name, left)
		}
	}
	// A Keycloak that the operator runs never gets the strip, whatever the clause.
	kc := ext
	kc.givenSecret = "fake-given"
	if got := afterMark(kc, clause, "x: "+revocationStop+"y"); got != "x: "+revocationStop+"y" {
		t.Errorf("managed: afterMark changed the reason: %q", got)
	}
}

// revb33Gate is untaggedGate's text on a Keycloak that the operator runs.
func revb33Gate(mark bool) string {
	keep := ""
	if mark {
		keep = "keep the mark, "
	}
	return "if no person or other platform may use it: on a Keycloak that the operator runs, while another platform may log in with a " +
		"tagged lsn-operator here, or you cannot tell: " + keep + "keep it and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); " +
		"otherwise, after the strip of step d, "
}

// TestRevB33TheUntaggedTextOnEveryTargetAndMark (Q3): bootstrap's text of an untagged client of the same name, through
// bootstrapOperatorClient, on both targets, with no mark, this target's mark and a foreign one, fresh and in a refused pass: on a
// Keycloak that the operator runs the gate ends right before "remove it", with "keep the mark, " exactly when a mark is set (any
// value); on an external one "otherwise remove it" byte for byte, with no step d and no mark. Each text is logged whole.
func TestRevB33TheUntaggedTextOnEveryTargetAndMark(t *testing.T) {
	const tail = "remove it (tagging it would make the operator take it over, with its roles)"
	for _, external := range []bool{false, true} {
		for _, mark := range []string{"", "own", "foreign"} {
			for _, refused := range []bool{false, true} {
				w := revB31World{external: external, adminRef: "fake-admin-ref", mark: mark, initial: true, untagged: true}
				if refused {
					w.bootstrapped, w.refused, w.clientErr = true, true, invalidClient()
				}
				why, _ := revB31Pass(t, "dev", "lasuite-dev", w)
				at := "external " + map[bool]string{false: "no", true: "yes"}[external] + ", mark " + mark + ", refused " +
					map[bool]string{false: "no", true: "yes"}[refused]
				t.Logf("%s: %s", at, why)
				want := "keep it and tell its owner (the platform waits); otherwise " + tail
				if !external {
					want = "keep it and tell its owner (the platform waits); " + revb33Gate(mark != "") + tail
				}
				switch {
				case refused:
					// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): a refused pass writes nothing and never reaches
					// bootstrap() and its untagged text; it gives the text of the gate.
					if !strings.Contains(why, refusedGateWhy) || strings.Contains(why, tail) {
						t.Errorf("%s: not the text of the gate: %q", at, why)
					}
				case external && mark == "own" && !refused:
					// B33-a: neither recorded nor refused, on an external Keycloak with this target's mark: the clause of the mark
					// first, which ends on the lever of F1, then "; otherwise, " and the untagged text (M1 of lsn-main's verdict on
					// 6270e979: "remove it" after the lever only).
					if !strings.HasPrefix(why, "the step of the client lsn-operator") ||
						!strings.Contains(why, legacyDeleteOnceStop+"; otherwise, the master realm has a client ") ||
						!strings.HasSuffix(why, want) {
						t.Errorf("%s: not the stop of the mark then the untagged text: %q", at, why)
					}
				case !strings.HasSuffix(why, want):
					t.Errorf("%s: not the text of its target: %q", at, why)
				}
				tailAt := strings.LastIndex(why, "(the platform waits); ")
				if external && tailAt >= 0 && (strings.Contains(why[tailAt:], "step d") || strings.Contains(why[tailAt:], "keep the mark")) {
					t.Errorf("%s: step d or the mark on an external Keycloak: %q", at, why)
				}
				if !external && mark == "" && strings.Contains(why, "keep the mark") {
					t.Errorf("%s: keep the mark with no mark: %q", at, why)
				}
			}
		}
	}
}

// TestRevB33ExternalUntaggedRemoveThenTheStepRuns (Q3, the comment of untaggedGate: "An external Keycloak runs no step after it"): an
// external Keycloak with the mark of this target, its own client refused and an untagged client of the same name; the admin of
// adminSecretRef works. Pass 1 says "otherwise remove it"; the reader removes the untagged client; pass 2 makes the client and the
// step runs on lsn-operator. Logged, not asserted: the external text is the text of before (byte for byte) and the step with a working
// admin is the design on an external Keycloak. Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the Secret is not
// recorded on this target (recorded for a former URL), since a recorded refused client never reaches bootstrap() and its untagged text.
func TestRevB33ExternalUntaggedRemoveThenTheStepRuns(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns := "fake-dev", "lasuite-fake-dev"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	own := identity.OperatorClientID(name)
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
		Annotations: map[string]string{annotationBootstrapped: "url:https://kc-former.example.org", annotationLegacyPending: target.marker}},
		Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "fake-admin-ref"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}}
	ctx := context.Background()
	f := keycloak.NewFake()
	untaggedID, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake-other",
		ServiceAccountsEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(f, identity.LegacyOperatorClientID, "fake-other-cluster-realm") // the roles of a realm of another cluster
	refuseOwn := true
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); !ok && refuseOwn {
			return revb27Admin{Admin: f, loginErr: invalidClient()}, nil
		}
		return f, nil
	}
	why, note, err := r.bootstrapOperatorClient(ctx, sp, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pass 1: why %q; note %q", why, note)
	if !strings.Contains(why, "(the platform waits); otherwise remove it") {
		t.Fatalf("setup: not the untagged text: %q", why)
	}
	if err := f.DeleteClient(ctx, keycloak.MasterRealm, untaggedID); err != nil { // the reader follows "otherwise remove it"
		t.Fatal(err)
	}
	refuseOwn = false
	why, note, err = r.bootstrapOperatorClient(ctx, sp, target)
	if err != nil {
		t.Fatal(err)
	}
	ran := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	t.Logf("pass 2: why %q; the step ran (lsn-operator deleted): %v; note %q", why, ran, note)
}

// TestRevB33TheRefusedPassesAtTheLongestNames (Q4): both refused passes on both targets, every mark, the admins refused, not there,
// or failing with the longest 500, at a platform of 253 bytes, a namespace of 63 and an adminSecretRef of 14, 253 and 3800 bytes: the
// platform condition is whole, and every safety clause (tag44Safety, the stdin clause, the keep of the mark, refusedRevocationStop
// whole, legacyDeleteOnceStop whole with its lever) ends in the copy of a Suite (prefix 298) at least tag30Margin bytes before the cap.
// The least margins are logged.
func TestRevB33TheRefusedPassesAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	prefix := "the Keycloak of SuitePlatform " + name + " is not ready: "
	if len(prefix) != tag44SuitePrefix {
		t.Fatalf("setup: prefix %d", len(prefix))
	}
	limit := maxConditionMessage - tag30Margin
	long500 := &keycloak.Error{Op: strings.Repeat("o", 1024), Status: http.StatusInternalServerError, Message: strings.Repeat("m", 256)}
	type row struct {
		key, clause string
		margin      int
		platform    int
	}
	var rows []row
	leastPlatform, leastPlatformAt := maxConditionMessage, ""
	leastExt, leastExtAt := maxConditionMessage, ""
	for _, external := range []bool{true, false} {
		refs := []string{"fake-admin-ref", dnsName253(), strings.Repeat("s", 3800)}
		if !external {
			refs = []string{""}
		}
		for _, ref := range refs {
			for _, second := range []bool{false, true} {
				for _, mark := range []string{"", "own", "foreign"} {
					for _, admins := range []string{"refused", "none", "500"} {
						w := revB31World{external: external, adminRef: ref, mark: mark, bootstrapped: true, refused: second,
							clientErr: invalidClient()}
						switch admins {
						case "refused":
							w.initial, w.given, w.initialErr, w.givenErr = true, true, wrongPassword(), wrongPassword()
						case "500":
							w.initial, w.given, w.initialErr, w.givenErr = true, true, long500, long500
						}
						why, _ := revB31Pass(t, name, ns, w)
						kind := "managed"
						tg := bootstrapTarget{givenSecret: "x"}
						if external {
							kind, tg = "external", bootstrapTarget{}
						}
						key := kind + ", ref " + strconv.Itoa(len(ref)) + ", pass " +
							map[bool]string{false: "1", true: "2"}[second] + ", mark " + mark + ", admins " + admins
						if capCondition(why) != why {
							t.Errorf("%s: the platform condition is cut: %d bytes", key, len(why))
						}
						if p := maxConditionMessage - len(why); p < leastPlatform {
							leastPlatform, leastPlatformAt = p, key
						}
						if p := maxConditionMessage - len(why); external && p < leastExt {
							leastExt, leastExtAt = p, key
						}
						safety := revB31Safety()
						safety["refusedRevocationStop"] = regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(refusedRevocationStop(tg))))
						safety["legacyDeleteOnceStop"] = regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(legacyDeleteOnceStop)))
						low := strings.ToLower(why)
						if !strings.Contains(low, strings.ToLower(refusedRevocationStop(tg))) {
							t.Errorf("%s: no refusedRevocationStop: %q", key, why)
						}
						if external && mark == "own" && !strings.Contains(why, legacyDeleteOnceStop) {
							t.Errorf("%s: no stop of the mark: %q", key, why)
						}
						for clause, re := range safety {
							for _, m := range re.FindAllStringIndex(low, -1) {
								end := tag44SuitePrefix + m[1]
								rows = append(rows, row{key: key, clause: clause, margin: limit - end, platform: maxConditionMessage - len(why)})
								if end > limit {
									t.Errorf("%s: %s ends at %d in the copy of a Suite, past %d", key, clause, end, limit)
								}
							}
						}
					}
				}
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].margin < rows[j].margin })
	for i, r := range rows {
		if i >= 12 {
			break
		}
		t.Logf("margin over the reserve %4d: %s (%s), platform margin %d", r.margin, r.key, r.clause, r.platform)
	}
	least := map[string]row{}
	for _, r := range rows {
		if l, ok := least[r.clause]; !ok || r.margin < l.margin {
			least[r.clause] = r
		}
	}
	for clause, r := range least {
		t.Logf("least margin of %q: %d at %s", clause, r.margin, r.key)
	}
	t.Logf("least platform margin: %d at %s; on an external Keycloak: %d at %s", leastPlatform, leastPlatformAt, leastExt, leastExtAt)
}

// TestRevB33PathsThatSkipAfterMark (Q2, beyond the two refused passes): an external Keycloak with the mark of this target, (a) a
// refused pass where the admin of adminSecretRef logs in but bootstrap's lookup gets a 401 (a gateway's), so bootstrapWith's reason is
// returned as it is (bs:157-158); then the gateway answers and nobody acted; (b) a pass that is neither recorded nor refused (the
// annotation client-refused removed by a person, which identity.md calls safe), the admin refused (bs:149). Logged: whether each text
// names the lever, whether it asks for a restore, and whether the next pass ran the step.
func TestRevB33PathsThatSkipAfterMark(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns := "fake-dev", "lasuite-fake-dev"
	own := identity.OperatorClientID(name)
	for _, c := range []string{"bootstrap 401 in a refused pass", "neither recorded nor refused"} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
		target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
		ann := map[string]string{annotationLegacyPending: target.marker}
		if c == "bootstrap 401 in a refused pass" {
			ann[annotationBootstrapped] = target.marker
		}
		objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
			Annotations: ann}, Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "fake-admin-ref"},
				Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}}
		ctx := context.Background()
		f := keycloak.NewFake()
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
			t.Fatal(err)
		}
		grantRoles(f, identity.LegacyOperatorClientID, "fake-other-cluster-realm")
		first := true
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
		r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
			_, isAdmin := cr.(keycloak.AdminPassword)
			switch {
			case !isAdmin && first:
				return revb27Admin{Admin: f, loginErr: invalidClient()}, nil
			case isAdmin && first && c == "bootstrap 401 in a refused pass":
				return revb27Admin{Admin: f, findErr: revB31Long401(), findOnly: own}, nil
			case isAdmin && first:
				return revb27Admin{Admin: f, loginErr: wrongPassword()}, nil
			}
			return f, nil
		}
		why, _, err := r.bootstrapOperatorClient(ctx, sp, target)
		if err != nil {
			t.Fatal(err)
		}
		why = capCondition(why)
		lever := strings.Contains(why, revb33Lever)
		t.Logf("%s, pass 1: lever %v, restore %v: %s", c, lever, strings.Contains(why, "restore the admin"), why)
		first = false // the gateway answers, or the admin is restored as the text asks
		why, note, err := r.bootstrapOperatorClient(ctx, sp, target)
		if err != nil {
			t.Fatal(err)
		}
		ran := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		t.Logf("%s, pass 2: the step ran (lsn-operator deleted): %v; why %q; note %q", c, ran, why, capBytes(note, 200))
		if !lever {
			t.Errorf("%s: the text of pass 1 names no lever (F1)", c)
		}
		if ran && !lever {
			t.Errorf("%s: the text of pass 1 named no lever (F1) and the next pass ran the step on lsn-operator", c)
		}
	}
}
