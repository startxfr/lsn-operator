/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security (round 34), file zz_revb34_flow_test.go. Adapted anchors (lint, on adoption): revb34Run.pass
// returns no note (unparam), and its callers here and in client_stop_r34_b_history_test.go take two values.
// Reviewer B of lsn-security, round 33 (the fold of lsn-main's round-32 verdict): the control flow of refusedPassWhy and of the exits of
// bootstrapOperatorClient after targetAdmin. Fake data only (example.org hosts, fake-* names and values).

import (
	"context"
	"fmt"
	"net/http"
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

// revb34World is one state of a pass in which the admin of the target works.
type revb34World struct {
	external     bool
	mark         string // "", "own", "foreign"
	bootstrapped bool   // the client is recorded on this target
	refused      bool   // client-refused names this target
	clientErr    error  // the login of the own client (nil: it logs in)
	untagged     bool   // the own client id is in master with no tag
	realmExists  bool   // the realm of the check exists: adminAPIProven proves nothing
	verifyErr    error  // the read of the realm of the check by the own client
	adminFindErr error  // the lookup of the own client id by the admin (bootstrap)
	foreignTag   bool   // the own client id is in master, tagged by another owner
}

type revb34Run struct {
	r      *SuitePlatformReconciler
	f      *keycloak.Fake
	sp     *lasuitev1alpha1.SuitePlatform
	target bootstrapTarget
	w      *revb34World
}

func revb34New(t *testing.T, w *revb34World) *revb34Run {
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
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if w.external {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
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
	own := identity.OperatorClientID(name)
	objs := []client.Object{sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name), Annotations: ann},
			Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: target.adminSecret},
			Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}}
	ctx := context.Background()
	f := keycloak.NewFake()
	f.AddUser(keycloak.MasterRealm, "fake-admin")
	if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
		Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(f, identity.LegacyOperatorClientID, "fake-other-cluster-realm") // a realm of another cluster's platform
	switch {
	case w.foreignTag:
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake-other",
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "fake-other-owner"}}); err != nil {
			t.Fatal(err)
		}
	case w.untagged:
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake-other",
			ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
	case w.bootstrapped || w.refused:
		if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true, Secret: "fake",
			ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: name}}); err != nil {
			t.Fatal(err)
		}
	}
	if w.realmExists {
		f.AddRealm(checkRealm, nil, nil)
	}
	x := &revb34Run{f: f, sp: sp, target: target, w: w}
	x.r = &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build(), Scheme: scheme}
	x.r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if _, ok := cr.(keycloak.AdminPassword); ok {
			if x.w.adminFindErr != nil {
				return revb27Admin{Admin: f, findErr: x.w.adminFindErr, findOnly: own}, nil
			}
			return f, nil
		}
		return revb27Admin{Admin: f, loginErr: x.w.clientErr, realmErr: x.w.verifyErr}, nil
	}
	return x
}

// pass runs bootstrapOperatorClient once; ran says that the tagged lsn-operator of v0.5 is gone from master.
func (x *revb34Run) pass(t *testing.T) (why string, ran bool) {
	t.Helper()
	why, _, err := x.r.bootstrapOperatorClient(context.Background(), x.sp, x.target)
	if err != nil {
		t.Fatal(err)
	}
	return why, x.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
}

// TestRevB34CaseIIIActsBeforeTheLever (QB1, case (iii) of refusedPassWhy): an external Keycloak with the mark of this target, a client
// neither recorded nor refused (a person removed client-refused, which identity.md calls safe), and the admin of adminSecretRef
// WORKS. bootstrap's why is no statement here: it tells to remove the untagged client (or the realm of the check). Case (iii) puts that
// action BEFORE the clause of the mark, outside the "otherwise" branch of its lever; once it is done, the next pass (30 s) makes the
// client with that admin and runs the step on lsn-operator, before the lever that the text gives next. The two refused cases put it
// after "; otherwise, ", in the branch where no other platform may log in with lsn-operator.
func TestRevB34CaseIIIActsBeforeTheLever(t *testing.T) {
	for _, c := range []struct {
		name   string
		w      revb34World
		action string
		undo   func(x *revb34Run) error
	}{
		{"untagged client", revb34World{external: true, mark: "own", untagged: true}, "otherwise remove it",
			func(x *revb34Run) error {
				u := x.f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID(x.sp.Name))
				return x.f.DeleteClient(context.Background(), keycloak.MasterRealm, u.ID)
			}},
		{"realm of the check", revb34World{external: true, mark: "own", realmExists: true}, "then deletes it",
			func(x *revb34Run) error { return x.f.DeleteRealm(context.Background(), checkRealm) }},
		{"realms over the bounds", revb34World{external: true, mark: "own", verifyErr: &keycloak.Error{Op: "read realm",
			Status: http.StatusNotFound, AdminNotFound: true, ProbeOverBounds: true, Unconfirmed: true}}, "or removes realms",
			func(x *revb34Run) error { x.w.verifyErr = nil; return nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := c.w
			x := revb34New(t, &w)
			why, ran := x.pass(t)
			if ran || why == "" {
				t.Fatalf("setup: ran %v, why %q", ran, why)
			}
			act := strings.Index(why, c.action)
			if act < 0 {
				t.Fatalf("setup: no %q in %q", c.action, why)
			}
			lever := strings.Index(why, externalAdminLever)
			branch := strings.Index(why, legacyDeleteOnceStop+"; otherwise, ")
			if err := c.undo(x); err != nil { // the reader does what the text says first
				t.Fatal(err)
			}
			why2, ran2 := x.pass(t)
			t.Logf("pass 1: %q", why)
			t.Logf("pass 2 after %q: the step ran (lsn-operator deleted): %v; why %q", c.action, ran2, why2)
			if lever < 0 || branch < 0 || act < branch {
				t.Errorf("%q comes at %d, before the lever of F1 (at %d) and outside the otherwise branch of the mark (at %d); after it, "+
					"the next pass ran the step on lsn-operator: %v", c.action, act, lever, branch, ran2)
			}
		})
	}
}

// revb35Client is the state of the own client in the fake, as a string (R1 F3 of lsn-main's round 34, a NIT: the refused states
// assert no write, not only their text).
func revb35Client(x *revb34Run) string {
	c := x.f.ClientByClientID(keycloak.MasterRealm, identity.OperatorClientID(x.sp.Name))
	if c == nil {
		return "none"
	}
	return fmt.Sprintf("%s %v %v %v %v %s %v", c.ID, c.Enabled, c.ServiceAccountsEnabled, c.Public, c.BearerOnly, c.Secret, c.Attributes)
}

// TestRevB34TheVerifyExitIsWrapped (QB1/QB3): both refused passes, both targets, every mark, the admin works and bootstrap() writes
// the client, then adminAPIProven fails (bootstrapWith's second why): the text carries refusedRevocationStop whole (class b), and on an
// external Keycloak with the mark of this target the lever of F1 with no ask after the stop of the mark (class a).
func TestRevB34TheVerifyExitIsWrapped(t *testing.T) {
	verifies := map[string]revb34World{
		"401":          {verifyErr: &keycloak.Error{Op: "read realm", Status: http.StatusUnauthorized}},
		"no answer":    {verifyErr: keycloak.TransportError("read realm", context.DeadlineExceeded)},
		"500":          {verifyErr: &keycloak.Error{Op: "read realm", Status: http.StatusInternalServerError}},
		"realm exists": {realmExists: true},
	}
	states := map[string]revb34World{
		"first refused pass":           {bootstrapped: true},
		"second refused pass":          {bootstrapped: true, refused: true},
		"refused, record dropped":      {refused: true},
		"neither recorded nor refused": {},
	}
	n := 0
	for sname, st := range states {
		for vname, v := range verifies {
			for _, external := range []bool{false, true} {
				for _, mark := range []string{"", "own", "foreign"} {
					w := revb34World{external: external, mark: mark, bootstrapped: st.bootstrapped, refused: st.refused,
						clientErr: invalidClient(), verifyErr: v.verifyErr, realmExists: v.realmExists}
					x := revb34New(t, &w)
					before := revb35Client(x)
					why, _ := x.pass(t)
					if sname != "neither recorded nor refused" && revb35Client(x) != before {
						t.Errorf("%s, verify %s, external %v, mark %q: a refused pass wrote the client", sname, vname, external, mark)
					}
					at := fmt.Sprintf("%s, verify %s, external %v, mark %q", sname, vname, external, mark)
					// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): a refused pass writes nothing, so its text is
					// the gate's; the verify exit is reached when the client is neither recorded nor refused.
					if sname != "neither recorded nor refused" && !strings.Contains(why, refusedGateWhy) ||
						sname == "neither recorded nor refused" && !strings.Contains(why, " client was bootstrapped but ") {
						t.Fatalf("setup %s: not the verify exit (or the gate, refused): %q", at, why)
					}
					n++
					if c := strings.Count(why, "of the operator v0.5 is still to do"); c > 1 {
						t.Errorf("%s: the clause of the mark %d times: %q", at, c, why)
					}
					if sname != "neither recorded nor refused" && !strings.Contains(why, refusedRevocationStop(x.target)) {
						t.Errorf("(b) %s: the client is recorded as refused and the text has no refusedRevocationStop: %q", at, why)
					}
					if external && mark == "own" {
						r33CheckA(t, at, why)
					}
				}
			}
		}
	}
	t.Logf("verify exits checked: %d", n)
}

// TestRevB34EveryBootstrapExitIsWrapped (QB1/QB3): the exits of bootstrap() other than its 401 and the untagged client (a lookup that
// fails with a 500 or no answer, a client of the same id that another owner tagged), in both refused passes, both targets, every mark:
// refusedRevocationStop whole while the client is recorded as refused, and on an external Keycloak with the mark of this target the
// lever of F1 with no ask after the stop of the mark.
func TestRevB34EveryBootstrapExitIsWrapped(t *testing.T) {
	exits := map[string]revb34World{
		"lookup 500":       {adminFindErr: &keycloak.Error{Op: "find client", Status: http.StatusInternalServerError}},
		"lookup no answer": {adminFindErr: keycloak.TransportError("find client", context.DeadlineExceeded)},
		"another owner":    {foreignTag: true},
	}
	// Adapted (the record gate, M3 of lsn-main's verdict on 6270e979): the refused states give the gate's text; the exits of bootstrap()
	// are reached in the added state where the client is neither recorded nor refused.
	states := map[string]revb34World{
		"first refused pass":           {bootstrapped: true},
		"second refused pass":          {bootstrapped: true, refused: true},
		"refused, record dropped":      {refused: true},
		"neither recorded nor refused": {},
	}
	n := 0
	for sname, st := range states {
		for ename, e := range exits {
			for _, external := range []bool{false, true} {
				for _, mark := range []string{"", "own", "foreign"} {
					w := revb34World{external: external, mark: mark, bootstrapped: st.bootstrapped, refused: st.refused,
						clientErr: invalidClient(), adminFindErr: e.adminFindErr, foreignTag: e.foreignTag}
					x := revb34New(t, &w)
					before := revb35Client(x)
					why, _ := x.pass(t)
					if sname != "neither recorded nor refused" && revb35Client(x) != before {
						t.Errorf("%s, %s, external %v, mark %q: a refused pass wrote the client", sname, ename, external, mark)
					}
					at := fmt.Sprintf("%s, %s, external %v, mark %q", sname, ename, external, mark)
					neither := sname == "neither recorded nor refused"
					if !neither && !strings.Contains(why, refusedGateWhy) || neither &&
						!strings.Contains(why, "cannot read the lsn-operator client") && !strings.Contains(why, "which the operator leaves alone") {
						t.Fatalf("setup %s: not the exit of bootstrap() (or the gate, refused): %q", at, why)
					}
					n++
					if !neither && !strings.Contains(why, refusedRevocationStop(x.target)) {
						t.Errorf("(b) %s: the client is recorded as refused and the text has no refusedRevocationStop: %q", at, why)
					}
					if external && mark == "own" {
						r33CheckA(t, at, why)
					}
				}
			}
		}
	}
	t.Logf("bootstrap exits checked: %d", n)
}

// TestRevB34ClientAnsweredOverEveryAnswer (QB2, ruling 3 on bootstrapOperatorClient#6): the checked reason of class (c) run over every
// answer of the own client that the tag30 matrix knows (the login and the Admin API), not only the three of
// TestR33EveryWayOutOfARefusedOrMarkedPass: each text that offers a way out carries the doubt of a revocation before it, none asks
// before the gate of step d on a Keycloak that the operator runs, and on an external Keycloak with the mark of this target an ask
// carries the lever of F1. It logs how many distinct texts each matrix reaches.
func TestRevB34ClientAnsweredOverEveryAnswer(t *testing.T) {
	logins := map[string]error{
		"unauthorized_client":   unauthorizedClient(),
		"invalid_request":       &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "invalid_request"},
		"a 400 invalid_client":  &keycloak.Error{Op: "log in", Status: 400, Login: true, LoginError: "invalid_client"},
		"a 400 invalid_request": &keycloak.Error{Op: "log in", Status: 400, Login: true, LoginError: "invalid_request"},
		"no answer":             keycloak.TransportError("log in", context.DeadlineExceeded),
		"a 401 page":            &keycloak.Error{Op: "log in", Status: 401, Login: true},
		"a 503 server_error":    &keycloak.Error{Op: "log in", Status: 503, Login: true, LoginError: "server_error"},
		"a 401 access_denied":   &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "access_denied"},
		"a 500 login":           &keycloak.Error{Op: "log in", Status: 500, Login: true},
		"a 400 page":            &keycloak.Error{Op: "log in", Status: 400, Login: true},
	}
	apis := map[string]error{
		"the Admin API, a 401 page":   &keycloak.Error{Op: "read realm", Status: 401},
		"the Admin API, no answer":    keycloak.TransportError("read realm", context.DeadlineExceeded),
		"the Admin API, a 500":        &keycloak.Error{Op: "read realm", Status: 500},
		"the Admin API, a 502":        &keycloak.Error{Op: "read realm", Status: 502},
		"a login inside the call":     &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "invalid_grant"},
		"a 400 login inside the call": &keycloak.Error{Op: "log in", Status: 400, Login: true},
	}
	type answer struct {
		login, api error
	}
	answers := map[string]answer{}
	for k, e := range logins {
		answers[k] = answer{login: e}
	}
	for k, e := range apis {
		answers[k] = answer{api: e}
	}
	distinct := map[string]bool{}
	for aname, a := range answers {
		for _, refused := range []bool{false, true} {
			for _, external := range []bool{false, true} {
				for _, mark := range []string{"", "own", "foreign"} {
					w := revb34World{external: external, mark: mark, bootstrapped: true, refused: refused, clientErr: a.login,
						verifyErr: a.api}
					x := revb34New(t, &w)
					why, _ := x.pass(t)
					at := fmt.Sprintf("%s, refused before %v, external %v, mark %q", aname, refused, external, mark)
					if why == "" {
						t.Fatalf("setup %s: no why", at)
					}
					if strings.Contains(why, " client was bootstrapped but ") || strings.Contains(why, "stays refused") ||
						strings.Contains(why, "is refused as gone") {
						continue // a refusal, which goes through refusedPassWhy (classes a and b)
					}
					distinct[why] = true
					err := a.login
					if err == nil {
						err = a.api
					}
					r33CheckClientAnswered(t, at, why, external, keycloak.NoAnswer(err))
					if external && mark == "own" {
						low := revb27Fold(why)
						for _, ask := range revb32Asks {
							if strings.Contains(low, ask) {
								r33CheckA(t, at, why)
								break
							}
						}
					}
				}
			}
		}
	}
	t.Logf("distinct texts of bootstrapOperatorClient#6 checked here: %d", len(distinct))
}
