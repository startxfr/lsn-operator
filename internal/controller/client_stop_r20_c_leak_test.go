/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R11 on 3fbec79a (revc_tag20_leak_test.go), lint only; then revc20Check got the checks of revc21Check
// (T7 of lsn-main's addendum 1 on 4c1b6cdb): conditions added, none removed.

// Reviewer C (secrets and supply chain) on 3fbec79a. Every new text of the delta that reaches a
// condition (why, note: IdentityReady, which every Suite of the platform copies), an Event or a log line, fed with fake secrets:
// the clientSecret of the Secret, the admin password, a mark that is a URL with user information and a query token, a client id
// with control bytes and a secret-looking tail, the random secret that the move sets in Keycloak, a hostile body of a login, and a
// bearer echoed by something in front of the Admin API. Fake data only (example.org, "fake" placeholders); bodies far under 2 MiB.

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

const (
	revc20LegacySecret = "fake-legacy-secret-REVC20-9f1a"
	revc20AdminPW      = "fake-admin-pw-REVC20-77b2"
	revc20MarkPW       = "fake-mark-pw-REVC20"
	revc20MarkTok      = "fake-mark-tok-REVC20"
	revc20CidTail      = "fake-cid-tail-REVC20"
	revc20OwnSecret    = "fake-own-secret-REVC20-31c4"
)

var (
	revc20ForeignMark = "url:https://fake-user:" + revc20MarkPW + "@old.example.org/fake?token=" + revc20MarkTok
	revc20HostileID   = identity.LegacyOperatorClientID + "\n\x1b]52;c;ZmFrZS1jbGlw\x07" + revc20CidTail
	revc20MarkParts   = []string{revc20MarkPW, revc20MarkTok, "fake-user", "old.example.org"}
)

type revc20Capture struct {
	mu   sync.Mutex
	logs bytes.Buffer
	rec  *events.FakeRecorder
	ctx  context.Context
}

func revc20New(t *testing.T, d *d3) *revc20Capture {
	t.Helper()
	c := &revc20Capture{rec: events.NewFakeRecorder(100)}
	c.ctx = logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &c.mu, w: &c.logs}), zap.UseDevMode(true)))
	d.r.Recorder = c.rec
	s := mustInitialAdmin(t, d)
	s.Data["password"] = []byte(revc20AdminPW)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return c
}

// revc20B64 is every base64 form (std and raw URL) in which a secret shows inside a larger encoded blob, at each of the 3 alignments
// (revc21B64 of reviewer C of lsn-security's R12 on 4c1b6cdb).
func revc20B64(secrets ...string) []string {
	var out []string
	for _, s := range secrets {
		for k := 0; k < 3 && k < len(s); k++ {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
				e := enc.EncodeToString([]byte(s[k:]))
				if len(e) > 8 {
					out = append(out, e[:len(e)-4])
				}
			}
		}
	}
	return out
}

// revc20Check fails on any fake secret (whole or in a 64-byte window), any part of the mark value, and any raw control byte of the
// client id, in the texts of the pass (why, note, error), the log, or an Event.
func revc20Check(t *testing.T, name string, c *revc20Capture, texts []string, secrets ...string) {
	t.Helper()
	c.mu.Lock()
	logged := c.logs.String()
	c.mu.Unlock()
	var evs []string
	for len(c.rec.Events) > 0 {
		evs = append(evs, <-c.rec.Events)
	}
	joined := strings.Join(texts, "\n")
	// The base64 and decimal-byte forms of each secret, and a whole Secret object (zap prints a *corev1.Secret through its String():
	// Data as decimal bytes): folded from revc21Check of reviewer C of lsn-security's R12 on 4c1b6cdb (T7 of lsn-main's addendum 1).
	all := append([]string{revc20LegacySecret, revc20AdminPW, revc20MarkPW, revc20MarkTok}, secrets...)
	seen := joined + "\n" + logged + "\n" + strings.Join(evs, "\n")
	for _, enc := range revc20B64(all...) {
		if strings.Contains(seen, enc) {
			t.Errorf("%s: a base64 form of a secret (%.8s…)", name, enc)
		}
	}
	for _, sec := range all {
		if sec == "" {
			continue
		}
		if dec := strings.Trim(fmt.Sprintf("%d", []byte(sec[:min(len(sec), 12)])), "[]"); strings.Contains(seen, dec) {
			t.Errorf("%s: the decimal bytes of a secret (%.8s…)", name, dec)
		}
	}
	for _, marker := range []string{"&Secret{", "Data:map["} {
		if strings.Contains(seen, marker) {
			t.Errorf("%s: a whole Secret object (%s)", name, marker)
		}
	}
	for where, s := range map[string]string{"a condition text": joined, "the log": logged, "an event": strings.Join(evs, "\n")} {
		list := append([]string{revc20LegacySecret, revc20AdminPW}, secrets...)
		if where != "the log" {
			// The operator log names the client id of the Secret, made safe (giveLegacyRoles, since before 6d5953e3): a client id is
			// no secret; the condition texts and the events of the delta never name it (SHOULD of lsn-main's precisions on 6d5953e3).
			list = append(list, revc20CidTail)
		}
		for _, sec := range r18Windows(list...) {
			if strings.Contains(s, sec) {
				t.Errorf("%s: %s holds a secret (%.10s…)", name, where, sec)
			}
		}
		for _, part := range revc20MarkParts {
			if strings.Contains(s, part) {
				t.Errorf("%s: %s holds a part of the mark (%q)", name, where, part)
			}
		}
		if strings.ContainsAny(s, "\x1b\x07") {
			t.Errorf("%s: %s holds a raw control byte of the client id", name, where)
		}
	}
	for _, s := range texts {
		if keycloak.SafeText(s) != s {
			t.Errorf("%s: a condition text is not safe text: %q", name, s)
		}
	}
	t.Logf("%s: %d events, %d log bytes; texts: %.300q", name, len(evs), len(logged), joined)
	t.Logf("%s: log: %q", name, logged)
}

func revc20Passes(t *testing.T, d *d3, c *revc20Capture, tg bootstrapTarget, n int) []string {
	t.Helper()
	var texts []string
	for range n {
		why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, tg)
		texts = append(texts, why, note)
		if err != nil {
			texts = append(texts, err.Error())
		}
	}
	return texts
}

func revc20OwnInKeycloak(d *d3) string {
	if cl := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev"); cl != nil {
		return cl.Secret
	}
	return ""
}

// The move paths of the delta on the fake Keycloak (keycloak26 answers): MUST 10b (otherLegacyNote), a kept foreign mark
// (keptForeignNote, foreignLegacyNote, external and managed), a gone lsn-operator (goneLegacyNote).
func TestRevC20NoSecretInTheNewMoveTexts(t *testing.T) {
	t.Run("MUST 10b: a hostile client id that logs in, mark of this target", func(t *testing.T) {
		d := newD3(t)
		withKeycloak26(d)
		c := revc20New(t, d)
		legacyClientOfV05(t, d)
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: revc20HostileID,
			Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		tg := testTarget()
		markedOperatorSecret(t, d, revc20HostileID, revc20LegacySecret, tg.marker)
		texts := revc20Passes(t, d, c, tg, 3)
		if !strings.Contains(strings.Join(texts, " "), otherLegacyNote) {
			t.Errorf("no otherLegacyNote: %q", texts)
		}
		revc20Check(t, "MUST 10b", c, texts, revc20OwnInKeycloak(d))
	})
	for _, managed := range []bool{false, true} {
		t.Run(map[bool]string{false: "kept foreign mark, external", true: "kept foreign mark, managed"}[managed], func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			c := revc20New(t, d)
			if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
				ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
				t.Fatal(err)
			}
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			markedOperatorSecret(t, d, identity.LegacyOperatorClientID, revc20LegacySecret, revc20ForeignMark)
			tg := testTarget()
			if managed {
				tg = managedTarget(d.sp, d.kc)
			}
			texts := revc20Passes(t, d, c, tg, 3)
			if !strings.Contains(strings.Join(texts, " "), "the move keeps the mark of another Keycloak") {
				t.Errorf("no keptForeignNote: %q", texts)
			}
			if got := d.annotations()[annotationLegacyPending]; got != revc20ForeignMark {
				t.Errorf("the foreign mark changed")
			}
			revc20Check(t, "kept foreign", c, texts, revc20OwnInKeycloak(d))
		})
	}
	t.Run("gone lsn-operator", func(t *testing.T) {
		d := newD3(t)
		withKeycloak26(d)
		c := revc20New(t, d)
		v05Secret(t, d, revc20LegacySecret)
		texts := revc20Passes(t, d, c, testTarget(), 2)
		if !strings.Contains(strings.Join(texts, " "), "is not on this Keycloak") {
			t.Errorf("no goneLegacyNote: %q", texts)
		}
		revc20Check(t, "gone", c, texts, revc20OwnInKeycloak(d))
	})
}

// clientWorks: an answer of the Admin API that is not a refusal now carries legacyClause; with a foreign mark that is a URL with user
// information, on the fake (no answer) and on the real client against httptest (a 500 whose body echoes the bearer of the own
// client, as a proxy in front may do).
func TestRevC20TheAdminAPIClauseCarriesNoSecret(t *testing.T) {
	t.Run("fake: no answer", func(t *testing.T) {
		d := newD3(t)
		c := revc20New(t, d)
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
			Enabled: true, Secret: revc20OwnSecret, ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			cc, _ := creds.(keycloak.ClientCredentials)
			return noAnswerRealm{keycloak26{Admin: d.fake, f: d.fake, creds: cc}}, nil
		}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationLegacyPending: revc20ForeignMark}}}
		why, err := d.r.clientWorks(c.ctx, d.sp, testTarget(), creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
			Secret: revc20OwnSecret})
		if err != nil || !strings.Contains(why, "was recorded for another Keycloak (an external one)") {
			t.Fatalf("why %q err %v", why, err)
		}
		revc20Check(t, "no answer", c, []string{why}, revc20OwnSecret)
	})
	t.Run("real client: a 500 that echoes the bearer", func(t *testing.T) {
		bearer := "fake-own-bearer-REVC20-" + strings.Repeat("c", 600)
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token"):
				_, _ = w.Write([]byte(`{"access_token":"` + bearer + `","expires_in":300,"token_type":"Bearer"}`))
			default:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"echo ` + r.Header.Get("Authorization") + `"}`))
			}
		}))
		defer srv.Close()
		d := newD3(t)
		c := revc20New(t, d)
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			return keycloak.New(keycloak.Config{URL: srv.URL}, creds)
		}
		creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
			Annotations: map[string]string{annotationLegacyPending: revc20ForeignMark}}}
		why, err := d.r.clientWorks(c.ctx, d.sp, testTarget(), creds, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
			Secret: revc20OwnSecret})
		if err != nil || !strings.Contains(why, "was recorded for another Keycloak") {
			t.Fatalf("why %q err %v", why, err)
		}
		if strings.Contains(why, srv.Listener.Addr().String()) {
			t.Errorf("the reason names the address")
		}
		// Observation only: the head of a body of the Admin API is bounded (256 bytes) but kept; a proxy that echoes the
		// Authorization header puts the head of the bearer in the reason (pre-existing default branch, not this delta).
		t.Logf("bearer head in the reason: %v", strings.Contains(why, bearer[:40]))
		revc20Check(t, "500 echo", c, []string{strings.ReplaceAll(why, bearer[:200], "<bearer-head>")}, revc20OwnSecret)
	})
}

// invalid_request of lsn-operator through the real client, with a hostile description: the stop text of the delta names no secret
// and no answer text.
func TestRevC20TheInvalidRequestStopCarriesNoAnswerText(t *testing.T) {
	echo := "HOSTILE-" + revc20LegacySecret + "-" + revc20AdminPW
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"` + echo + `"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	d := newD3(t)
	c := revc20New(t, d)
	v05Secret(t, d, revc20LegacySecret)
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		return keycloak.New(keycloak.Config{URL: srv.URL}, creds)
	}
	texts := revc20Passes(t, d, c, testTarget(), 1)
	if !strings.Contains(texts[0], "a stop, most likely") || strings.Contains(strings.Join(texts, " "), "HOSTILE") {
		t.Errorf("the stop text: %q", texts)
	}
	revc20Check(t, "invalid_request", c, texts)
}

// Q4: a conflict of the record of the move (optimistic lock) after bootstrapWith set a random secret in Keycloak: that secret, never
// stored, reaches no text, log or event, and the next pass replaces it.
func TestRevC20AConflictOfTheMoveLeavesNoTraceOfItsSecret(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	c := revc20New(t, d)
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
		ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, revc20LegacySecret)
	raced := false
	d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
		s, ok := obj.(*corev1.Secret)
		if !ok || raced || string(s.Data[keyClientID]) != "lsn-operator-dev" {
			return
		}
		raced = true
		r19SetLegacyMark(t, d, "") // any write of the Secret since the read of the pass
		cur := mustCreds(t, d)
		cur.Labels["fake-touch"] = "1"
		if err := d.c.Update(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	}}
	why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, testTarget())
	if !apierrors.IsConflict(err) || !raced {
		t.Fatalf("want a conflict: %v (raced %v)", err, raced)
	}
	first := revc20OwnInKeycloak(d)
	if first == "" || string(mustCreds(t, d).Data[keyClientSecret]) != revc20LegacySecret {
		t.Fatalf("setup: secret in Keycloak %v, Secret changed %v", first != "",
			string(mustCreds(t, d).Data[keyClientSecret]) != revc20LegacySecret)
	}
	passTexts := revc20Passes(t, d, c, testTarget(), 1)
	texts := make([]string, 0, 3+len(passTexts)) // lint: prealloc
	texts = append(append(texts, why, note, err.Error()), passTexts...)
	second := revc20OwnInKeycloak(d)
	if second == first || string(mustCreds(t, d).Data[keyClientSecret]) != second {
		t.Errorf("the next pass did not replace the unstored secret, or the Secret does not hold the new one")
	}
	revc20Check(t, "conflict", c, texts, first, second)
}
