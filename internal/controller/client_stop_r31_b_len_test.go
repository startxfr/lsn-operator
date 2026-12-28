/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 55ee97a5 (zz_revb31_len_test.go), as given unless said below.
// Changed: gofmt only (alignment of a map literal).

// Reviewer B, round 31 (55ee97a5, Q2): the new texts at the longest names, as setIdentity and the Suite copy write them.
// Fake data only (example.org, fake-* names). Read-only: no network, no cluster.

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revB31World is one pass of bootstrapOperatorClient, managed or external, at any names.
type revB31World struct {
	external             bool
	adminRef             string // adminSecretRef of an external Keycloak
	mark                 string // "", "own", "foreign"
	bootstrapped         bool
	refused              bool
	initial, given       bool // the Secrets of the initial admin (adminSecretRef on external) and of the given admin
	initialErr, givenErr error
	clientErr            error
	adminFindErr         error // FindClient of the own client id by an admin (bootstrap)
	untagged             bool  // the own client id is in master with no tag (bootstrap's untagged text)
}

func revB31Pass(t *testing.T, name, ns string, w revB31World) (string, string) {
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
	// Adapted (S-5 of lsn-main's verdict on 55de9219): a recorder through the net, so that an event of the pass is scanned too.
	r := &SuitePlatformReconciler{Client: r33Wrap(fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()), Scheme: scheme,
		Recorder: r33Rec(events.NewFakeRecorder(64))}
	r.NewKeycloakAdmin = func(_ keycloak.Config, cr keycloak.Credentials) (keycloak.Admin, error) {
		if a, ok := cr.(keycloak.AdminPassword); ok {
			e := w.givenErr
			if a.Username == "fake-initial" {
				e = w.initialErr
			}
			return revb27Admin{Admin: r33Learn(f, ns, identity.OperatorClientSecretName(name)), loginErr: e, findErr: w.adminFindErr,
				findOnly: clientID}, nil
		}
		return revb27Admin{Admin: f, loginErr: w.clientErr}, nil
	}
	why, note, err := r.bootstrapOperatorClient(r33Ctx(context.Background()), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why, note
}

// revB31Long401 is a 401 of the Admin API at the bounds of its text (an op and a message as Error and capMessage cut them).
func revB31Long401() error {
	return &keycloak.Error{Op: strings.Repeat("o", 1024), Status: http.StatusUnauthorized, Message: strings.Repeat("m", 256)}
}

// revB31Safety are the safety clauses measured in the copy of a Suite: tag44Safety, plus the stdin clause of an external Keycloak
// (S1 names "the password clauses"), the head of the gate and the keep of the mark.
func revB31Safety() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{
		"its password from stdin": regexp.MustCompile(`its password from stdin`),
		"keep the mark":           regexp.MustCompile(`keep the mark, do not delete the secret [^ ]+ and give the operator no admin`),
	}
	for k, v := range tag44Safety {
		out[k] = v
	}
	return out
}

// TestRevB31TheNewReasonsAtTheLongestNames (Q2, lengths): each reason that this commit changes, at the longest names (platform 253,
// namespace 63, adminSecretRef as long as capText writes it, every mark, the longest Keycloak answers), as setIdentity writes it and as
// a Suite copies it (prefix "the Keycloak of SuitePlatform <name> is not ready: ", then capCondition): the platform condition is whole,
// every safety clause ends inside the Suite copy, and on a Keycloak that the operator runs every ask comes after a gate end. The margins
// are logged: the platform's (4096 - len), the Suite copy's overflow, and each safety clause's end in the copy.
func TestRevB31TheNewReasonsAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	adminRef := strings.Repeat("r", 300) // capText writes 253 bytes and "…"
	prefix := "the Keycloak of SuitePlatform " + name + " is not ready: "
	if len(prefix) != tag44SuitePrefix {
		t.Fatalf("setup: the prefix of a Suite is %d bytes, the commit says %d", len(prefix), tag44SuitePrefix)
	}
	worlds := map[string]revB31World{
		"unauthorized_client":                            {bootstrapped: true, clientErr: unauthorizedClient(), initial: true, given: true},
		"first refused pass, no admin Secret":            {bootstrapped: true, clientErr: invalidClient()},
		"first refused pass, admins refused":             {bootstrapped: true, clientErr: invalidClient(), initial: true, given: true, initialErr: wrongPassword(), givenErr: wrongPassword()},
		"second refused pass, no admin Secret":           {bootstrapped: true, refused: true, clientErr: invalidClient()},
		"second refused pass, admins refused":            {bootstrapped: true, refused: true, clientErr: invalidClient(), initial: true, given: true, initialErr: wrongPassword(), givenErr: wrongPassword()},
		"second refused pass, given refused, no initial": {bootstrapped: true, refused: true, clientErr: invalidClient(), given: true, givenErr: wrongPassword()},
		"a 401 invalid_request":                          {bootstrapped: true, clientErr: revb26Login(http.StatusUnauthorized, "invalid_request"), initial: true, given: true},
		"a 400 invalid_client":                           {bootstrapped: true, clientErr: revb26Login(http.StatusBadRequest, "invalid_client"), initial: true, given: true},
		"a 400 invalid_request":                          {bootstrapped: true, clientErr: revb26Login(http.StatusBadRequest, "invalid_request"), initial: true, given: true},
		"the 401 of bootstrap(), refused":                {bootstrapped: true, refused: true, clientErr: invalidClient(), initial: true, adminFindErr: revB31Long401()},
		"the 401 of bootstrap(), fresh":                  {initial: true, adminFindErr: revB31Long401()},
		"an untagged client":                             {initial: true, untagged: true},
		"an untagged client, refused":                    {bootstrapped: true, refused: true, clientErr: invalidClient(), initial: true, untagged: true},
	}
	safety := revB31Safety()
	type row struct {
		key                 string
		platform, overflow  int
		lastClause          string
		lastEnd, lastMargin int
	}
	var rows []row
	leastClause, leastAt := maxConditionMessage, ""
	leastPlatform, leastPlatformAt := maxConditionMessage, ""
	for wname, w := range worlds {
		for _, external := range []bool{false, true} {
			for _, mark := range []string{"", "own", "foreign"} {
				w.external, w.adminRef, w.mark = external, adminRef, mark
				why, _ := revB31Pass(t, name, ns, w)
				kind := "managed"
				if external {
					kind = "external"
				}
				key := wname + ", " + kind + ", mark " + mark
				if why == "" {
					t.Errorf("%s: setup: no reason", key)
					continue
				}
				written := capCondition(why) // setIdentity
				if written != why {
					t.Errorf("%s: the platform condition is cut: %d bytes", key, len(why))
				}
				suite := capCondition(prefix + written) // the Suite copy
				low, lowSuite := strings.ToLower(why), strings.ToLower(suite)
				r := row{key: key, platform: maxConditionMessage - len(why), overflow: len(prefix) + len(why) - maxConditionMessage}
				contentEnd := len(suite)
				if suite != prefix+written {
					contentEnd -= len("…")
				}
				_ = lowSuite
				for clause, re := range safety {
					for _, m := range re.FindAllStringIndex(low, -1) {
						end := len(prefix) + m[1]
						if end > contentEnd {
							t.Errorf("%s: %q is cut in the copy of a Suite (it ends at %d, the copy at %d)", key, clause, end, contentEnd)
						}
						if end > r.lastEnd {
							r.lastEnd, r.lastClause = end, clause
						}
					}
				}
				r.lastMargin = maxConditionMessage - r.lastEnd
				if r.lastEnd > 0 && r.lastMargin < leastClause {
					leastClause, leastAt = r.lastMargin, key+" ("+r.lastClause+")"
				}
				if r.platform < leastPlatform {
					leastPlatform, leastPlatformAt = r.platform, key
				}
				rows = append(rows, r)
				// On a Keycloak that the operator runs, every ask comes after the end of a gate, with no clause boundary between.
				if !external {
					asks := []string{"give an admin", "restore the admin", "disable the initial admin",
						"delete the secret " + strings.ToLower(ns+"/"+identity.OperatorClientSecretName(name)), "a bootstrap-admin secret",
						"follow identity.md, a refused client", "delete it first", "follow the way out", "an admin that you made"}
					folded := revb27Fold(why)
					for _, ask := range asks {
						for i := 0; ; {
							k := strings.Index(folded[i:], ask)
							if k < 0 {
								break
							}
							at := i + k
							i = at + len(ask)
							head := folded[:at]
							g := strings.LastIndex(head, tag30GateEnd)
							gateHead := strings.LastIndex(head, tag30Gate)
							if g < 0 || gateHead > g {
								// Inside a gate (its own "do not delete the Secret ... and give the operator no admin") is the gate.
								if gateHead >= 0 && gateHead > g {
									continue
								}
								t.Errorf("%s: %q with no gate before it: ...%q", key, ask, folded[max(0, at-200):min(len(folded), at+80)])
								continue
							}
							between := strings.Replace(folded[g+len(tag30GateEnd):at], "follow the way out. the way out: ", "", 1)
							if strings.Contains(between, ". ") || strings.Contains(between, "; ") {
								t.Errorf("%s: %q after a clause boundary past its gate: ...%q", key, ask, folded[max(0, at-200):min(len(folded), at+80)])
							}
						}
					}
				}
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].lastMargin < rows[j].lastMargin })
	for _, r := range rows {
		t.Logf("%s: platform margin %d; Suite copy overflow %d; last safety clause %q ends at %d (margin %d)", r.key, r.platform,
			r.overflow, r.lastClause, r.lastEnd, r.lastMargin)
	}
	t.Logf("the least platform margin: %d (%s)", leastPlatform, leastPlatformAt)
	t.Logf("the least margin of a safety clause in the Suite copy: %d (%s)", leastClause, leastAt)
}

// TestRevB31TheNewNotesAtTheLongestNames (Q2, lengths): the notes that this commit changes (initialSecretGone, the disable of the
// initial admin at the check, the failure notes with externalNextPass, the newcomer notes, rolesWhy), at the longest names, as the
// reconciler writes them in IdentityReady (True: a Suite does not copy it): whole, and their margins.
func TestRevB31TheNewNotesAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	ready := "Keycloak " + identity.KeycloakName(name) + " is ready; the lsn-operator client works"
	notes := map[string]string{}
	// initialSecretGone, from the check of D3 (targetAdmin without the given admin) and from the retire.
	_, notes["the Secret of the initial admin is gone"] = revB31Pass(t, name, ns, revB31World{bootstrapped: true, given: true})
	// The disable of the initial admin offered at the check (targetAdmin's text), every mark.
	for _, mark := range []string{"", "own", "foreign"} {
		_, notes["the initial admin refused at the check, mark "+mark] = revB31Pass(t, name, ns, revB31World{bootstrapped: true,
			mark: mark, initial: true, given: true, initialErr: wrongPassword()})
	}
	own := identity.OperatorClientID(name)
	ctx := context.Background()
	long := revb29Long()
	for ename, e := range map[string]struct {
		ran bool
		err error
	}{
		"a 404 then a failed check": {false, &legacyGoneUnchecked{err: long}},
		"a failed check":            {true, fmt.Errorf("the client lsn-operator of the operator v0.5 cannot be listed after its delete: %w", long)},
		"the same id":               {false, &legacyStillListed{}},
		"no verdict":                {false, &legacyNoVerdict{err: fmt.Errorf("delete the client lsn-operator of the operator v0.5: %w", long)}},
		"too many roles of its own": {false, &ownTooManyRoles{own: own, count: 1 << 30}},
		"too many roles to copy":    {false, fmt.Errorf("give %s the roles of lsn-operator: %w", own, keycloak.ErrTooManyRoles)},
		"an answer":                 {false, fmt.Errorf("give %s the roles of lsn-operator: %w", own, long)},
		"a newcomer, this pass":     {true, &legacyNewcomer{outside: 1 << 30}},
		"a newcomer, another":       {false, &legacyNewcomer{outside: 1 << 30}},
	} {
		notes[ename] = legacyStepErrNote(ctx, own, e.ran, e.err)
		if strings.Count(notes[ename], externalNextPass) != 1 {
			t.Errorf("%s: externalNextPass %d times: %q", ename, strings.Count(notes[ename], externalNextPass), notes[ename])
		}
	}
	urlASCII := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	least, at := maxConditionMessage, ""
	keys := make([]string, 0, len(notes))
	for k := range notes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		note := notes[k]
		if note == "" {
			t.Errorf("%s: setup: no note", k)
			continue
		}
		msgs := map[string]string{"managed": ready + withNote(note)}
		if strings.Contains(note, externalNextPass) {
			msgs["external, a URL of 2048 bytes"] = "external Keycloak " + urlASCII + ": the lsn-operator client works" + withNote(note)
		}
		for where, msg := range msgs {
			written := capCondition(msg)
			end := strings.Index(written, note)
			if end < 0 {
				t.Errorf("%s, %s: the note is cut (%d bytes)", k, where, len(msg))
				continue
			}
			end += len(note)
			t.Logf("%s, %s: the note ends at %d of %d (margin %d)", k, where, end, maxConditionMessage, maxConditionMessage-end)
			if m := maxConditionMessage - end; m < least {
				least, at = m, k+", "+where
			}
		}
	}
	t.Logf("the least margin of a note: %d (%s)", least, at)
	if strings.Contains(notes["the Secret of the initial admin is gone"], "disable") &&
		!strings.Contains(notes["the Secret of the initial admin is gone"], "is disabled") {
		t.Errorf("the note of a gone Secret of the initial admin offers a disable: %q", notes["the Secret of the initial admin is gone"])
	}
}
