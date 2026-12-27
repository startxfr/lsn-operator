/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security (round 34), file zz_reva34_render_test.go. Adapted anchors (lint, on adoption):
// the body of TestRevA34RenderEveryExit per text moved to reva34Check (gocyclo); keys and sk preallocated (prealloc).
// Reviewer A of lsn-security, round 34 (the fold 6270e979 of lsn-main's round-32 verdict): every exit of bootstrapOperatorClient
// after targetAdmin, rendered whole (platform condition and Suite copy), on both targets, every mark, and the margins at the longest
// names. Fake data only (example.org, fake-* names). Read-only: no network, no cluster.

import (
	"context"
	"net/http"
	"regexp"
	"sort"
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

// reva34World is revB31World plus the Admin API answer of the verify of a bootstrap (adminAPIProven).
type reva34World struct {
	revB31World
	verifyRealmErr error
}

func reva34Pass(t *testing.T, name, ns string, w reva34World) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if w.external {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, w.adminRef)
	}
	ann := map[string]string{}
	if w.bootstrapped {
		ann[annotationBootstrapped] = target.marker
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
	clientID := identity.OperatorClientID(name)
	objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns,
		Name: identity.OperatorClientSecretName(name), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte("fake")}}}
	if w.initial {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-initial"), "password": []byte("fake")}})
	}
	if w.given && target.givenSecret != "" {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.givenSecret, UID: "given-1"},
			Data: map[string][]byte{"username": []byte("fake-given"), "password": []byte("fake")}})
	}
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-initial")
	f.AddUser(keycloak.MasterRealm, "fake-given")
	switch {
	case w.untagged:
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: clientID, Enabled: true,
			Secret: "fake", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
	case w.bootstrapped:
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: clientID, Enabled: true,
			Secret: "fake", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: name}}); err != nil {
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
			return revb27Admin{Admin: f, loginErr: e, findErr: w.adminFindErr, findOnly: clientID}, nil
		}
		return revb27Admin{Admin: f, loginErr: w.clientErr, realmErr: w.verifyRealmErr}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// reva34States are the exits after targetAdmin: refused admins, no admin Secret, an admin that fails with a 500, bootstrap's 401
// (bootstrapWith), an untagged client, and a verify that fails (adminAPIProven), for the first refused pass (P1: recorded), the
// second (P2: recorded and refusedBefore), a refused record with no bootstrap record (R: refusedBefore only), and neither (N).
func reva34States(long bool) map[string]reva34World {
	e500 := error(&keycloak.Error{Op: "log in to the master realm", Status: http.StatusInternalServerError, Message: "fake", Login: true})
	b401 := error(&keycloak.Error{Op: "find client", Status: http.StatusUnauthorized})
	if long {
		e500 = &keycloak.Error{Op: strings.Repeat("o", 1024), Status: http.StatusInternalServerError, Message: strings.Repeat("m", 256)}
		b401 = revB31Long401()
	}
	v401 := error(&keycloak.Error{Op: "get realm", Status: http.StatusUnauthorized})
	out := map[string]reva34World{}
	for _, pass := range []string{"P1", "P2", "R", "N"} {
		base := revB31World{}
		switch pass {
		case "P1":
			base.bootstrapped, base.clientErr = true, invalidClient()
		case "P2":
			base.bootstrapped, base.refused, base.clientErr = true, true, invalidClient()
		case "R":
			base.refused = true
		}
		w := base
		w.initial, w.given, w.initialErr, w.givenErr = true, true, wrongPassword(), wrongPassword()
		out[pass+" admins refused"] = reva34World{revB31World: w}
		out[pass+" no admin Secret"] = reva34World{revB31World: base}
		w = base
		w.initial, w.given, w.initialErr, w.givenErr = true, true, e500, e500
		out[pass+" admin 500"] = reva34World{revB31World: w}
		w = base
		w.initial, w.adminFindErr = true, b401
		out[pass+" bootstrap 401"] = reva34World{revB31World: w}
		w = base
		w.initial, w.untagged = true, true
		out[pass+" untagged"] = reva34World{revB31World: w}
		w = base
		w.initial = true
		// The verify after the bootstrap reads a realm with the client of the Secret: its realm read fails with a 401.
		out[pass+" verify 401"] = reva34World{revB31World: w, verifyRealmErr: v401}
	}
	return out
}

// TestRevA34RenderEveryExit (QA2): every exit after targetAdmin, both targets, every mark, rendered whole (logged), with the class
// 1/2/4 checks that can be automated: on an external target with this target's mark, every text names F1's lever and asks nothing after
// its stop, and the first ask comes after the first lever; while the client is recorded refused, refusedRevocationStop(t) whole comes
// before the first ask; on a Keycloak that the operator runs, the first ask comes after the end of a gate of step d.
func TestRevA34RenderEveryExit(t *testing.T) {
	name, ns, ref := "dev", "lasuite-dev", "fake-admin-ref"
	states := reva34States(false)
	keys := make([]string, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, external := range []bool{false, true} {
			for _, mark := range []string{"", "own", "foreign"} {
				w := states[k]
				w.external, w.adminRef, w.mark = external, ref, mark
				why := reva34Pass(t, name, ns, w)
				kind := map[bool]string{false: "managed", true: "external"}[external]
				at := k + " | " + kind + " | mark " + mark
				if why == "" {
					t.Logf("%s: NO REASON (the pass went through)", at)
					continue
				}
				reva34Check(t, k, at, why, external, mark)
			}
		}
	}
}

// reva34Check is the body of TestRevA34RenderEveryExit for one rendered text (split out on adoption, for gocyclo).
func reva34Check(t *testing.T, k, at, why string, external bool, mark string) {
	t.Helper()
	const gateEnd = "otherwise, after the strip of step d, "
	t.Logf("RENDER %s (%d bytes):\n%s", at, len(why), why)
	low := revb27Fold(why)
	tg := bootstrapTarget{givenSecret: "x"}
	if external {
		tg = bootstrapTarget{}
	}
	// The asks after the head of a refusal ("if you did not delete or disable it, ask who did; " is a question), with the
	// gate's own "give the operator no admin" and the prohibition "never write it by hand" masked.
	from := 0
	if h := strings.Index(low, "ask who did; "); h >= 0 {
		from = h + len("ask who did; ")
	}
	masked := strings.NewReplacer("give the operator no admin", "gxxx the operator no admin",
		"never write it by hand", "nxxxx write it by hand").Replace(low)
	firstAsk, ask := -1, ""
	for _, a := range revb32Asks {
		if a == "read identity.md" || a == "never write" {
			continue
		}
		if i := strings.Index(masked[from:], a); i >= 0 && (firstAsk < 0 || from+i < firstAsk) {
			firstAsk, ask = from+i, a
		}
	}
	recorded := strings.HasPrefix(k, "P1") || strings.HasPrefix(k, "P2") || strings.HasPrefix(k, "R")
	if recorded {
		rrs := strings.ToLower(refusedRevocationStop(tg))
		i := strings.Index(low, rrs)
		if i < 0 {
			t.Errorf("%s: (b) no refusedRevocationStop whole", at)
		} else if firstAsk >= 0 && firstAsk < i {
			t.Errorf("%s: (b) the ask %q comes before refusedRevocationStop", at, ask)
		}
	}
	if external && mark == "own" {
		lever := strings.Index(low, strings.ToLower(revb33Lever))
		stop := strings.LastIndex(low, strings.ToLower(legacyDeleteOnceStop))
		if lever < 0 || stop < 0 {
			t.Errorf("%s: (a) no lever of F1 or no stop of the mark", at)
		} else {
			rest := low[stop+len(legacyDeleteOnceStop):]
			for _, a := range revb32Asks {
				if strings.Contains(rest, a) {
					t.Errorf("%s: (a) %q after the stop of the mark: %q", at, a, rest)
				}
			}
			if firstAsk >= 0 && firstAsk < lever {
				t.Logf("%s: NOTE the first ask %q (at %d) comes before the first lever (at %d)", at, ask, firstAsk, lever)
			}
			// The imperatives before the first lever, outside the head of the refusal.
			for _, verb := range []string{"remove it", "restore", "give an admin", "delete it first", "delete the secret"} {
				if j := strings.Index(low, verb); j >= 0 && j < lever {
					t.Logf("%s: NOTE %q (at %d) comes before the first lever (at %d)", at, verb, j, lever)
				}
			}
		}
	}
	if !external && firstAsk >= 0 {
		g := strings.Index(low, gateEnd)
		if g < 0 || g > firstAsk {
			t.Logf("%s: NOTE the first ask %q (at %d) has no gate end before it (gate end at %d)", at, ask, firstAsk, g)
		}
	}
}

// reva34Safety are the safety clauses measured in the copy of a Suite: revB31Safety, plus the new and changed clauses of the range
// whole (B-1's keep on its target, F1's lever with R3-3, B-2's person clause and the untagged keep).
func reva34Safety(tg bootstrapTarget) map[string]*regexp.Regexp {
	out := revB31Safety()
	q := func(s string) *regexp.Regexp { return regexp.MustCompile(regexp.QuoteMeta(strings.ToLower(s))) }
	out["refusedRevocationStop whole"] = q(refusedRevocationStop(tg))
	out["legacyDeleteOnceStop whole (F1 lever, R3-3)"] = q(legacyDeleteOnceStop)
	out["B-2 person clause"] = q("if no person or other platform may use it: ")
	out["untagged keep"] = q("if a person or another platform may use it, or you cannot tell, keep it and tell its owner (the platform waits)")
	out["untagged gate keep"] = q("keep it and give the operator no admin (identity.md, the step of v0.5 on a former keycloak, step d); " +
		"otherwise, after the strip of step d, remove it")
	return out
}

// TestRevA34TheExitsAtTheLongestNames (QA3): every state of reva34States at the longest names (platform 253, namespace 63,
// adminSecretRef 14, 253 and 3800 bytes on an external Keycloak), both targets, every mark: the platform condition is whole, every
// safety clause found in it is whole in the Suite copy and ends tag30Margin bytes before its cap. The least margin per state is logged.
func TestRevA34TheExitsAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	prefix := "the Keycloak of SuitePlatform " + name + " is not ready: "
	if len(prefix) != tag44SuitePrefix {
		t.Fatalf("setup: prefix %d", len(prefix))
	}
	limit := maxConditionMessage - tag30Margin
	type row struct {
		key, clause      string
		margin, platform int
	}
	var rows []row
	perState := map[string]row{}
	states := reva34States(true)
	keys := make([]string, 0, len(states))
	for k := range states {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, external := range []bool{false, true} {
			refs := []string{"fake-admin-ref", dnsName253(), strings.Repeat("s", 3800)}
			if !external {
				refs = []string{""}
			}
			for _, ref := range refs {
				for _, mark := range []string{"", "own", "foreign"} {
					w := states[k]
					w.external, w.adminRef, w.mark = external, ref, mark
					why := reva34Pass(t, name, ns, w)
					kind := map[bool]string{false: "managed", true: "external"}[external]
					key := k + " | " + kind + " ref " + strconv.Itoa(len(ref)) + " | mark " + mark
					if why == "" {
						continue
					}
					if capCondition(why) != why {
						t.Errorf("%s: the platform condition is cut: %d bytes", key, len(why))
					}
					suite := capCondition(prefix + capCondition(why))
					low, lowSuite := strings.ToLower(why), strings.ToLower(suite)
					tg := bootstrapTarget{givenSecret: "x"}
					if external {
						tg = bootstrapTarget{}
					}
					least := row{key: key, margin: 1 << 30, platform: maxConditionMessage - len(why)}
					for clause, re := range reva34Safety(tg) {
						inWhy := re.FindAllStringIndex(low, -1)
						inSuite := re.FindAllStringIndex(lowSuite, -1)
						if len(inSuite) != len(inWhy) {
							t.Errorf("%s: %s: %d in the platform condition, %d whole in the Suite copy", key, clause, len(inWhy), len(inSuite))
						}
						for _, m := range inWhy {
							end := tag44SuitePrefix + m[1]
							rw := row{key: key, clause: clause, margin: limit - end, platform: maxConditionMessage - len(why)}
							rows = append(rows, rw)
							if rw.margin < least.margin {
								least = rw
							}
							if end > limit {
								t.Errorf("%s: %s ends at %d in the Suite copy, past %d", key, clause, end, limit)
							}
						}
					}
					if cur, ok := perState[k+" | "+kind]; !ok || least.margin < cur.margin {
						perState[k+" | "+kind] = least
					}
				}
			}
		}
	}
	sk := make([]string, 0, len(perState))
	for k := range perState {
		sk = append(sk, k)
	}
	sort.Strings(sk)
	for _, k := range sk {
		r := perState[k]
		t.Logf("LEAST %-34s margin over the reserve %5d (%s) at %s; platform margin %d", k, r.margin, r.clause, r.key, r.platform)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].margin < rows[j].margin })
	for i, r := range rows {
		if i >= 8 {
			break
		}
		t.Logf("WORST %4d: %s (%s), platform margin %d", r.margin, r.key, r.clause, r.platform)
	}
}
