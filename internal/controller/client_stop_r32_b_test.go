/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 11809675 (zz_revb32_test.go), as given unless said below.
// Adapted: revb32Tail is the tail of pendingWhy after F1 of lsn-main's verdict on 11809675 (the lever of this platform's Secret
// of adminSecretRef, then the give-back on the decision of the owner of that Keycloak), in place of the tail of 11809675.

// Reviewer B of lsn-security, round 32 (55ee97a5..11809675, Q2: the code, branches and lengths). Fake data only (example.org,
// TEST-NET, httptest on 127.0.0.1, fake-* names).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// revb32Tail is what pendingWhy appends on an external Keycloak.
const revb32Tail = "; if another platform of this Keycloak, of any cluster, may still log in with that lsn-operator, or you cannot " +
	"tell, keep it, " + externalAdminLever

// revb32Asks are the words of an ask for an admin, a restore, a fix or a delete, case folded.
var revb32Asks = []string{"restore", "give an admin", "give the admin", "give the operator", "fix it", "fix or delete",
	"delete the secret", "delete it", "if not:", "before you", "from stdin", "is needed", "read identity.md", "disable it",
	"write it", "never write"}

type revb32Answer struct {
	status   int
	body     string
	location string
}

// revb32ExternalStepPass runs reconcileExternalKeycloak on an external Keycloak whose Secret carries the mark of this target: the
// own client works (fake), a tagged lsn-operator of v0.5 is there, and the admin of adminSecretRef logs in through the real client of
// internal/keycloak to adminURL (the Secret is not there when adminData is nil). It returns IdentityReady and whether lsn-operator
// is still there.
func revb32ExternalStepPass(t *testing.T, url string, adminData map[string][]byte, adminURL string) (*metav1.Condition, bool) {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns := "fake-dev", "lasuite-fake-dev"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: url,
		RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
	target := externalTarget(keycloak.Config{URL: identity.AdminEndpoint(sp)}, "fake-admin-ref")
	own := identity.OperatorClientID(name)
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
		Annotations: map[string]string{annotationBootstrapped: target.marker, annotationLegacyPending: target.marker}},
		Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}}}
	if adminData != nil {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "fake-admin-ref"}, Data: adminData})
	}
	ctx := context.Background()
	f := keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: name}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if ap, ok := cr.(keycloak.AdminPassword); ok {
			return keycloak.New(keycloak.Config{URL: adminURL, Timeout: 5 * time.Second}, ap)
		}
		return f, nil
	}
	if _, err := r.reconcileExternalKeycloak(ctx, sp); err != nil {
		t.Fatal(err)
	}
	return meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady),
		f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil
}

// TestRevB32PendingWhyOnEveryAnswerOfTheAdminLogin (Q2, M2 a): on an external Keycloak with the mark of this target, every reason
// that targetAdmin gives in the step's branch, from the real answers of a token endpoint, ends with pendingWhy's tail once, and
// what comes before it asks for no admin, no restore, no fix and no delete. Each IdentityReady is logged as written.
func TestRevB32PendingWhyOnEveryAnswerOfTheAdminLogin(t *testing.T) {
	user := map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}
	noUser := map[string][]byte{"password": []byte("fake")}
	ig := func(d string) string { return `{"error":"invalid_grant","error_description":"` + d + `"}` }
	code := func(c string) string { return `{"error":"` + c + `","error_description":"fake"}` }
	for name, c := range map[string]struct {
		admin  map[string][]byte
		answer *revb32Answer
		mode   string // "", "closed", "tls"
	}{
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
	} {
		t.Run(name, func(t *testing.T) {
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
			adminURL := srv.URL
			if c.mode == "closed" {
				srv.Close()
			} else {
				defer srv.Close()
			}
			cond, there := revb32ExternalStepPass(t, "https://kc.example.org", c.admin, adminURL)
			if cond == nil {
				t.Fatal("no IdentityReady")
			}
			t.Logf("IdentityReady %s %s (%d bytes): %s", cond.Status, cond.Reason, len(cond.Message), cond.Message)
			if !there {
				t.Errorf("lsn-operator was deleted with no working admin")
			}
			const head = "the client lsn-operator of the operator v0.5 is not deleted yet, so the operator keeps the admins of the master realm that it holds: "
			i := strings.Index(cond.Message, head)
			if i < 0 {
				t.Fatalf("setup: not the step's branch: %q", cond.Message)
			}
			body := cond.Message[i+len(head):]
			if !strings.HasSuffix(body, revb32Tail) || strings.Count(cond.Message, revb32Tail) != 1 {
				t.Errorf("pendingWhy's tail is not the end, once: %q", body)
			}
			stmt := strings.ToLower(strings.TrimSuffix(body, revb32Tail))
			for _, ask := range revb32Asks {
				if strings.Contains(stmt, ask) {
					t.Errorf("an ask is left before the tail (%q): %q", ask, stmt)
				}
			}
		})
	}
}

// TestRevB32PendingWhyCutsAtTheFirstStop (Q2): pendingWhy on reasons built by hand: the cut is at the first ": "+revocationStop, the
// trim only at the end; a Keycloak that the operator runs keeps the reason. The outputs are logged.
func TestRevB32PendingWhyCutsAtTheFirstStop(t *testing.T) {
	ext := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	mt := managedTarget(&lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-dev"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-fake-dev"}}, kc)
	hint := ext.hint()
	for name, c := range map[string]struct{ why, want string }{
		"refused":           {"the admin of the Secret fake-admin-ref is refused by Keycloak: " + hint, "the admin of the Secret fake-admin-ref is refused by Keycloak"},
		"twice":             {"a: " + revocationStop + "b: " + revocationStop + "c", "a"},
		"an earlier ': '":   {"cannot log in with the admin of the Secret x: log in to the master realm: Keycloak answered 500: " + hint, "cannot log in with the admin of the Secret x: log in to the master realm: Keycloak answered 500"},
		"the wait":          {"waiting for the admin of the external Keycloak (Secret fake-admin-ref): an admin of the master realm is needed", "waiting for the admin of the external Keycloak (Secret fake-admin-ref)"},
		"the need, not end": {"x: an admin of the master realm is needed; restore it", "x: an admin of the master realm is needed; restore it"},
		"no stop":           {"cannot log in with the admin of the Secret x: Keycloak did not answer (the operator log has the error)", "cannot log in with the admin of the Secret x: Keycloak did not answer (the operator log has the error)"},
	} {
		got := pendingWhy(ext, c.why)
		t.Logf("%s: %q", name, got)
		if got != c.want+revb32Tail {
			t.Errorf("%s: pendingWhy = %q, want %q + tail", name, got, c.want)
		}
	}
	if got := pendingWhy(mt, "x: "+revocationStop+"y"); got != "x: "+revocationStop+"y" {
		t.Errorf("managed: pendingWhy changed the reason: %q", got)
	}
}

// TestRevB32TheFirstRefusedPassInEveryMarkState (Q2, M4, round-31 B-F2 cases): the first refused pass, on both targets, with the
// admin Secrets refused or not there, and with no mark, the mark of this target or a foreign one: the doubt of a revocation is at its
// head and comes before every ask; on an external Keycloak with this target's mark, the stop of the clause of the mark comes before
// the ask of the reason, joined by "; otherwise, ". The margin of the end of that stop in the copy of a Suite is logged at the longest
// names (platform 253, namespace 63, adminSecretRef 3800).
func TestRevB32TheFirstRefusedPassInEveryMarkState(t *testing.T) {
	for _, external := range []bool{false, true} {
		// Adapted (F4 of lsn-main's verdict on 11809675): the keep of a refused pass is refusedRevocationStop of its target.
		rs := refusedRevocationStop(bootstrapTarget{givenSecret: "x"})
		if external {
			rs = refusedRevocationStop(bootstrapTarget{})
		}
		head := "is refused as gone or disabled, or half made: if you did not delete or disable it, ask who did; " + rs
		for _, admins := range []string{"refused", "none"} {
			for _, mark := range []string{"", "own", "foreign"} {
				for _, longest := range []bool{false, true} {
					w := revB31World{external: external, adminRef: "fake-admin-ref", mark: mark, bootstrapped: true, clientErr: invalidClient()}
					if admins == "refused" {
						w.initial, w.given, w.initialErr, w.givenErr = true, true, wrongPassword(), wrongPassword()
					}
					name, ns := "dev", "lasuite-dev"
					if longest {
						name, ns, w.adminRef = dnsName253(), strings.Repeat("n", 63), strings.Repeat("s", 3800)
					}
					at := fmt.Sprintf("external %v, admins %s, mark %q, longest %v", external, admins, mark, longest)
					why, _ := revB31Pass(t, name, ns, w)
					why = capCondition(why) // as setIdentity writes it
					low := revb27Fold(why)
					if !strings.Contains(why, head) || strings.Index(why, head) > 300 {
						t.Errorf("%s: the doubt of a revocation is not at the head: %q", at, why)
						continue
					}
					stop := strings.Index(low, strings.ToLower(rs)) + len(rs)
					for _, ask := range []string{"restore", "give an admin", "give the admin", "fix it", "delete the secret", "before you",
						"is needed", "from stdin"} {
						if i := strings.Index(low, ask); i >= 0 && i < stop {
							t.Errorf("%s: %q before the doubt of a revocation: %q", at, ask, why)
						}
					}
					if external && mark == "own" {
						j := strings.Index(why, legacyDeleteOnceStop+"; otherwise, ")
						if j < 0 {
							t.Errorf("%s: the stop of the mark is not joined by otherwise: %q", at, why)
							continue
						}
						before := revb27Fold(why[stop:j])
						for _, ask := range []string{"restore the admin of the master realm", "give an admin", "is needed", "fix it"} {
							if strings.Contains(before, ask) {
								t.Errorf("%s: %q before the stop of the mark: %q", at, ask, why)
							}
						}
						end := j + len(legacyDeleteOnceStop)
						t.Logf("%s: the stop of the mark ends at %d; in the copy of a Suite %d, margin %d (len %d)", at, end,
							end+tag44SuitePrefix, maxConditionMessage-end-tag44SuitePrefix, len(why))
					}
					if strings.HasSuffix(why, "…") {
						t.Logf("%s: the platform condition is cut at %d", at, len(why))
					}
				}
			}
		}
	}
}

// TestRevB32TheUntaggedGateOnBothTargets (Q2, M5): bootstrap's text of an untagged client of the same name has the gate of step d
// before its remove on a Keycloak that the operator runs, and nothing of it on an external one, through bootstrapWith.
func TestRevB32TheUntaggedGateOnBothTargets(t *testing.T) {
	ctx := context.Background()
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	// Adapted (B1 of lsn-main's verdict on 11809675): the gate ends like stepDGate, right before "remove it"; external keeps
	// "otherwise remove it" byte for byte.
	// Adapted (B-2 of lsn-main's round-32 verdict): the managed gate opens with the person clause.
	gate := "if no person or other platform may use it: on a Keycloak that the operator runs, while another platform may log in with " +
		"a tagged lsn-operator here, or you cannot tell: keep it and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, step d); otherwise, after " +
		"the strip of step d, "
	for name, tg := range map[string]bootstrapTarget{"managed": managedTarget(sp, kc),
		"external": externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")} {
		f := keycloak.NewFake()
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		r := &SuitePlatformReconciler{NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }}
		why, _, err := r.bootstrapWith(ctx, sp, tg, f, &keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake"}, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %s", name, why)
		want := "keep it and tell its owner (the platform waits); otherwise remove it"
		if name == "managed" {
			want = "keep it and tell its owner (the platform waits); " + gate + "remove it"
		}
		if !strings.Contains(why, want) || strings.Count(why, "step d") != strings.Count(want, "step d") {
			t.Errorf("%s: not the text of its target: %q", name, why)
		}
		if c := f.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); c == nil || c.Managed() {
			t.Errorf("%s: the untagged client was changed", name)
		}
	}
}

// revb32OldCap is capCondition of 55ee97a5, before the merge.
func revb32OldCap(m string) string {
	if len(m) <= maxConditionMessage {
		return m
	}
	cut := maxConditionMessage - len("…")
	for cut > 0 && (m[cut]&0xC0) == 0x80 {
		cut--
	}
	return m[:cut] + "…"
}

// TestRevB32CapBytesEdges (Q2, the NIT merge): capCondition = the former cut on every length around the bound, with runes of 1 to 4
// bytes across it; capBytes keeps n bytes whole and cuts n+1 to at most n, on a rune boundary.
func TestRevB32CapBytesEdges(t *testing.T) {
	checked := 0
	for _, r := range []string{"a", "é", "€", "𝔸"} {
		for total := maxConditionMessage - 8; total <= maxConditionMessage+8; total++ {
			for pre := 0; pre < 4; pre++ {
				m := strings.Repeat("x", pre) + strings.Repeat(r, (total-pre)/len(r))
				checked++
				if got, want := capCondition(m), revb32OldCap(m); got != want {
					t.Fatalf("capCondition differs from the former cut at %d bytes (%q): %d vs %d", len(m), r, len(got), len(want))
				}
				if got := capCondition(m); len(got) > maxConditionMessage || strings.ContainsRune(got, '�') {
					t.Fatalf("capCondition at %d bytes (%q): %d bytes or a broken rune", len(m), r, len(got))
				}
			}
		}
	}
	t.Logf("capCondition = the former cut on %d strings around the bound", checked)
	for _, n := range []int{512, maxConditionMessage} {
		exact := strings.Repeat("a", n)
		if capBytes(exact, n) != exact {
			t.Errorf("capBytes cuts a string of exactly %d bytes", n)
		}
		over := strings.Repeat("a", n+1)
		if got := capBytes(over, n); len(got) > n || !strings.HasSuffix(got, "…") {
			t.Errorf("capBytes of %d bytes at %d: %d bytes", n+1, n, len(got))
		}
		multi := strings.Repeat("a", n-2) + "𝔸"
		if got := capBytes(multi, n); len(got) > n || !strings.HasSuffix(got, "…") || strings.ContainsRune(got, '�') ||
			!strings.HasPrefix(got, strings.Repeat("a", n-3)) {
			t.Errorf("capBytes across a 4-byte rune at %d: %q", n, got[max(0, len(got)-8):])
		}
	}
}

// TestRevB32TheRolesWhyCut (Q2, S1): rolesWhy's bound at the longest names, as the step writes it on an external Keycloak: what the
// 512 bytes keep of the error chain of a failed copy of the roles, and whether the status of Keycloak's answer survives.
func TestRevB32TheRolesWhyCut(t *testing.T) {
	ctx := context.Background()
	own := identity.OperatorClientID(dnsName253())
	realmClient := capText(strings.Repeat("x", 300) + "-realm")
	for name, err := range map[string]error{
		"copy, a 500 of the longest op":      fmt.Errorf("give %s the roles of lsn-operator: %w", own, fmt.Errorf("find the client %s of the role mappings: %w", realmClient, revb29Long())),
		"copy, a short 403":                  fmt.Errorf("give %s the roles of lsn-operator: %w", own, &keycloak.Error{Op: "read the role mappings", Status: http.StatusForbidden, Message: "fake"}),
		"find lsn-operator, unconfirmed 404": fmt.Errorf("find the client lsn-operator of the operator v0.5: %w", &keycloak.Error{Op: "find client lsn-operator in realm master", Status: http.StatusNotFound, Message: "no such client", Unconfirmed: true}),
	} {
		w := rolesWhy(ctx, own, err)
		t.Logf("%s: %d bytes; kept the status: %v; the end: %q", name, len(w), strings.Contains(w, "Keycloak answered"), w[max(0, len(w)-160):])
	}
}

// TestRevB32TheLongestExternalNoteAtAMultiByteURL (Q2, S1): the failure note of the step on an external Keycloak (a copy of the roles
// that gets a 500 with the longest text), as reconcileExternalKeycloak writes it, at a URL of 2048 characters of 4 bytes each: the
// note ends whole, with its margin logged.
func TestRevB32TheLongestExternalNoteAtAMultiByteURL(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns := dnsName253(), strings.Repeat("n", 63)
	for uname, url := range map[string]string{
		"ascii 2048":         "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/")),
		"4-byte runes, 2048": "https://kc.example.org/" + strings.Repeat("𝔸", 2048-len("https://kc.example.org/")),
		"4-byte host":        "https://" + strings.Repeat("𝔸", 2040),
	} {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
			Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
		sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: url,
			RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
		target := externalTarget(keycloak.Config{URL: identity.AdminEndpoint(sp)}, "fake-admin-ref")
		own := identity.OperatorClientID(name)
		objs := []client.Object{sp,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
				Annotations: map[string]string{annotationBootstrapped: target.marker, annotationLegacyPending: target.marker}},
				Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "fake-admin-ref"},
				Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}},
		}
		ctx := context.Background()
		f := keycloak.NewFake()
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake",
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: name}}); err != nil {
			t.Fatal(err)
		}
		legacyID, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
		if err != nil {
			t.Fatal(err)
		}
		sa, err := f.ServiceAccountUserID(ctx, keycloak.MasterRealm, legacyID)
		if err != nil {
			t.Fatal(err)
		}
		realmClient := strings.Repeat("x", 300) + "-realm"
		if err := f.AddClientRoles(ctx, keycloak.MasterRealm, sa, realmClient, "manage-realm"); err != nil {
			t.Fatal(err)
		}
		r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return revb27Admin{Admin: f, findErr: revb29Long(), findOnly: realmClient}, nil
		}
		if _, err := r.reconcileExternalKeycloak(ctx, sp); err != nil {
			t.Fatal(err)
		}
		c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		if c == nil || !strings.Contains(c.Message, "the roles of lsn-operator: find the client ") {
			t.Fatalf("%s: setup: %+v", uname, c)
		}
		t.Logf("%s: URL %d bytes; IdentityReady %d bytes, margin %d; whole URL in it: %v", uname, len(url), len(c.Message),
			maxConditionMessage-len(c.Message), strings.Contains(c.Message, url))
		if !strings.HasSuffix(c.Message, externalNextPass) || len(c.Message) > maxConditionMessage-tag30Margin {
			t.Errorf("%s: the note is cut or under the margin: %d bytes", uname, len(c.Message))
		}
	}
}

// TestRevB32ATerminatingNamespaceOfAnotherPlatformEndsThePass (Q2, the dropped exception of externalNextPass relies on P1): the
// namespace of another platform, labelled for it and being deleted. ensureNamespace answers NamespaceTerminating before the label
// check, with refused false, so on 11809675 the pass reads the adminSecretRef of that namespace and calls Keycloak with it. P1b
// territory: this spec says whether externalNextPass's comment ("No other platform can name that Secret") holds with 078cc5ea alone.
func TestRevB32ATerminatingNamespaceOfAnotherPlatformEndsThePass(t *testing.T) {
	const taken = "lasuite-fake-taken"
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-taker", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: taken}}
	sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: "https://kc.example.org",
		RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
	now := metav1.NewTime(time.Now())
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: taken, DeletionTimestamp: &now, Finalizers: []string{"fake.example.org/keep"},
		Labels: map[string]string{lasuitev1alpha1.LabelPlatform: "fake-owner"}}}
	admin := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: taken, Name: "fake-admin-ref"},
		Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}
	read := []string{}
	funcs := interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
		if key.Namespace == taken {
			read = append(read, key.Name)
		}
		return c.Get(ctx, key, obj, opts...)
	}}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns, admin).
		WithStatusSubresource(&lasuitev1alpha1.SuitePlatform{}).WithInterceptorFuncs(funcs).Build()
	r := &SuitePlatformReconciler{Client: cl, APIReader: cl, Scheme: scheme, Detector: platform.Static(lasuitev1alpha1.PlatformKubernetes),
		Providers: allProviders}
	called := 0
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		called++
		return keycloak.NewFake(), nil
	}
	if _, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKey{Name: sp.Name}}); err != nil {
		t.Logf("pass error: %v", err)
	}
	t.Logf("read in the taken namespace: %v; Keycloak clients made: %d", read, called)
	if len(read) > 0 || called > 0 {
		t.Errorf("a platform of a terminating namespace of another platform read %v there and made %d Keycloak clients", read, called)
	}
}

// TestRevB32AfterTheNoAnswerTextTheStepRunsWithNoOneActing (Q2, M2 a on the branches where the admin is still there): an external
// Keycloak with the mark of this target; at the first pass the login of the admin of adminSecretRef gets no answer, and IdentityReady
// says pendingWhy's "give it back only once the owner decides ...; keep it out, tell the owners and stop there". A reader who stops
// there changes nothing; at the next pass the same admin logs in, and the step runs on lsn-operator. The spec asks that such a note
// either names the lever (delete this platform's Secret first, as externalNextPass does) or that no step follows with no one acting.
func TestRevB32AfterTheNoAnswerTextTheStepRunsWithNoOneActing(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns := "fake-dev", "lasuite-fake-dev"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: "https://kc.example.org",
		RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "fake-admin-ref"}}
	target := externalTarget(keycloak.Config{URL: identity.AdminEndpoint(sp)}, "fake-admin-ref")
	own := identity.OperatorClientID(name)
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name),
		Annotations: map[string]string{annotationBootstrapped: target.marker, annotationLegacyPending: target.marker}},
		Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "fake-admin-ref"},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}}
	ctx := context.Background()
	f := keycloak.NewFake()
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake",
		ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: name}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(f, identity.LegacyOperatorClientID, "fake-other-cluster-realm") // create-realm and the roles of a realm of another cluster
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()
	answers := false
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if ap, ok := cr.(keycloak.AdminPassword); ok && !answers {
			return keycloak.New(keycloak.Config{URL: closedURL, Timeout: 5 * time.Second}, ap)
		}
		return f, nil
	}
	if _, err := r.reconcileExternalKeycloak(ctx, sp); err != nil {
		t.Fatal(err)
	}
	first := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if first == nil || !strings.Contains(first.Message, revb32Tail) ||
		f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatalf("setup: not the step's branch with no answer: %+v", first)
	}
	t.Logf("first pass, IdentityReady: %s", first.Message)
	lever := strings.Contains(first.Message, "delete this platform's Secret")
	answers = true // nobody acted: Keycloak answers again
	if _, err := r.reconcileExternalKeycloak(ctx, sp); err != nil {
		t.Fatal(err)
	}
	ran := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	second := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	t.Logf("second pass: the step ran (lsn-operator deleted): %v; IdentityReady: %s", ran, second.Message)
	if ran && !lever {
		t.Errorf("the note of the first pass named no lever (\"keep it out ... stop there\" while the admin is in), and the next pass " +
			"ran the step on lsn-operator with the same admin, with no one acting")
	}
}
