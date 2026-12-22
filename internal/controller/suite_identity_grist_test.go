/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestTheClientsThatTheOperatorWantsForGrist (L6, review of lsn-security): the client of Grist is wanted only while the flag is on and the Suite enables Grist, at its hostname (the default one, or
// the one that the Suite sets); the clients of the other apps do not depend on it; and an entry of extraClients that has the ID of a client of the operator is ignored and named, never a second
// definition of the same client.
func TestTheClientsThatTheOperatorWantsForGrist(t *testing.T) {
	suite := func(edit func(*lasuitev1alpha1.Suite)) *lasuitev1alpha1.Suite {
		s := newSuite("acme")
		s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
		s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
		if edit != nil {
			edit(s)
		}
		return s
	}
	ids := func(l []desiredClient) []string {
		out := make([]string, 0, len(l))
		for _, d := range l {
			out = append(out, d.client.ClientID)
		}
		return out
	}
	extra := lasuitev1alpha1.ExtraClient{ClientID: "grist", RootURL: "https://team.example.com", RedirectURIs: []string{"https://team.example.com/callback"}}
	other := lasuitev1alpha1.ExtraClient{ClientID: "wiki", RootURL: "https://wiki.example.com", RedirectURIs: []string{"https://wiki.example.com/callback"}}
	for name, tc := range map[string]struct {
		s       *lasuitev1alpha1.Suite
		grist   bool
		clients []string
		ignored []string
		host    string
	}{
		"flag on":                    {suite(nil), true, []string{"grist"}, nil, "grist.acme.example.com"},
		"flag off":                   {suite(nil), false, nil, nil, ""},
		"a hostname of its own":      {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Grist.Hostname = "tables.example.org" }), true, []string{"grist"}, nil, "tables.example.org"},
		"Grist disabled":             {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Grist.Enabled = false }), true, nil, nil, ""},
		"the other apps do not move": {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Apps.Docs = &lasuitev1alpha1.SuiteApp{Enabled: true} }), true, []string{"docs", "grist"}, nil, "grist.acme.example.com"},
		"an extra client of that ID": {suite(func(s *lasuitev1alpha1.Suite) {
			s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra, other}
		}), true, []string{"grist", "wiki"}, []string{"grist"}, "grist.acme.example.com"},
		"an extra client of that ID, off": {suite(func(s *lasuitev1alpha1.Suite) { s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{extra} }), false, []string{"grist"}, nil, ""},
	} {
		got, ignored := desiredClients(tc.s, tc.grist)
		if !slices.Equal(ids(got), tc.clients) || !slices.Equal(ignored, tc.ignored) {
			t.Errorf("%s: clients %v, ignored %v; want %v and %v", name, ids(got), ignored, tc.clients, tc.ignored)
		}
		if tc.host != "" {
			for _, d := range got {
				if d.client.ClientID == "grist" && !slices.Equal(d.client.RedirectURIs, []string{"https://" + tc.host + "/oauth2/callback"}) {
					t.Errorf("%s: redirect URIs %v, want the callback of %s", name, d.client.RedirectURIs, tc.host)
				}
			}
		}
	}
}

// TestAnExtraClientNamedGristDoesNotMakeTwoDefinitionsOfTheClient: a Suite that was stored before 'grist' was kept (the API server checks a stored object only when it changes) and that has such an
// entry reconciles to ONE client with the definition of the operator, on every pass, and says that the entry is ignored.
func TestAnExtraClientNamedGristDoesNotMakeTwoDefinitionsOfTheClient(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	s := newSuite("acme")
	s.Spec.Apps.Docs, s.Spec.Apps.Drive, s.Spec.Apps.Messages = nil, nil, nil
	s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
	s.Spec.Identity.ExtraClients = []lasuitev1alpha1.ExtraClient{{ClientID: "grist", RootURL: "https://team.example.com", RedirectURIs: []string{"https://team.example.com/callback"}}}
	s.Namespace, s.UID = "ns", "u"
	sp := newSuitePlatform("prod")
	kc := keycloak.NewFake()
	kc.AddRealm("r", nil, nil)
	rec := &fakeRecorder{}
	r := &SuiteReconciler{EnableGrist: true, Client: fake.NewClientBuilder().WithScheme(scheme).Build(), Scheme: scheme, Recorder: rec}
	for pass := 1; pass <= 3; pass++ {
		if reason, msg, err := r.syncClients(context.Background(), kc, s, sp, "r", true, nil, false); err != nil || reason != "" {
			t.Fatalf("pass %d: reason %q, message %q, error %v", pass, reason, msg, err)
		}
		c := kc.ClientByClientID("r", "grist")
		if c == nil || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "https://grist.acme.example.com/oauth2/callback" {
			t.Fatalf("pass %d: the client of Grist is %+v: it must be the one of the operator", pass, c)
		}
	}
	n := 0
	for _, e := range rec.events {
		if strings.HasPrefix(e, "ExtraClientIgnored: ") && strings.Contains(e, "grist") {
			n++
		}
	}
	if n != 3 {
		t.Errorf("events %v: the entry is named once a pass", rec.events)
	}
}

// TestAConnectionOnlySuiteNeedsTheOIDCSecretOfGrist (L6, S1 of lsn-security): a Suite that gives its own clients, or its own provider, has no client for Grist in spec.identity.clients: the Secret
// <suite>-grist-oidc, with clientId, clientSecret and issuer, is the team's, and IdentityReady says that it is needed instead of saying ConnectionOnly with no Secret. Only while the flag is on.
func TestAConnectionOnlySuiteNeedsTheOIDCSecretOfGrist(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	grist := func() *lasuitev1alpha1.Suite {
		s := newSuite("acme")
		s.Namespace = "ns"
		s.Spec.Apps = lasuitev1alpha1.SuiteApps{Grist: &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}}
		s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{}
		return s
	}
	secret := func(data map[string][]byte) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "acme-grist-oidc", Namespace: "ns"}, Data: data}
	}
	for name, tc := range map[string]struct {
		flag    bool
		secret  *corev1.Secret
		want    metav1.ConditionStatus
		message string
	}{
		"flag on, no Secret":               {true, nil, metav1.ConditionFalse, "Secret acme-grist-oidc"},
		"flag on, a Secret with no secret": {true, secret(map[string][]byte{"clientId": []byte("grist")}), metav1.ConditionFalse, "clientId and clientSecret in Secret acme-grist-oidc"},
		"flag on, a Secret with no issuer": {true, secret(map[string][]byte{"clientId": []byte("grist"), "clientSecret": []byte("x")}), metav1.ConditionFalse, "issuer in Secret acme-grist-oidc"},
		"flag on, the Secret": {true, secret(map[string][]byte{"clientId": []byte("grist"), "clientSecret": []byte("x"),
			"issuer": []byte("https://sso.example.com/realms/acme")}), metav1.ConditionTrue, ""},
		"flag off, no Secret": {false, nil, metav1.ConditionTrue, ""},
	} {
		b := fake.NewClientBuilder().WithScheme(scheme)
		if tc.secret != nil {
			b = b.WithObjects(tc.secret)
		}
		r := &SuiteReconciler{EnableGrist: tc.flag, Client: b.Build(), Scheme: scheme}
		s := grist()
		if _, err := r.connectionOnly(context.Background(), s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		c := apimeta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
		if c == nil || c.Status != tc.want || !strings.Contains(c.Message, tc.message) {
			t.Errorf("%s: IdentityReady = %v, want %s with %q", name, c, tc.want, tc.message)
		}
	}
}
