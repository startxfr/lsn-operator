/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer C (secrets) on e7df48ba, with the zap logger of the operator's tests in place of funcr: the new reasons of the move from v0.5 (legacyRefusedWhy, legacyGone) carry no secret and no
// answer text of a login, and a bounded text of a lookup, whatever Keycloak or a proxy in front of it answers. The real client
// (keycloak.New) against an httptest server on localhost; fake data only; every body is far under 2 MiB.

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestR18NoAnswerTextNorSecretReachesTheV05Reasons(t *testing.T) {
	const legacySecret, adminPassword = "fake-legacy-secret-0d1e", "fake-admin-pw-7c2a"
	bearer := "fake-bearer-" + strings.Repeat("b", 600)
	echo := "HOSTILE-" + legacySecret + "-" + adminPassword + "-" + bearer // a proxy that echoes the request
	type answer struct {
		status      int
		ctype, body string
		location    string
	}
	login := map[string]answer{
		"unauthorized_client, hostile description": {401, "application/json", `{"error":"unauthorized_client","error_description":"` + echo + `"}`, ""},
		"a 401 with a hostile code":                {401, "application/json", `{"error":"` + echo + `"}`, ""},
		"a 400 invalid_request, hostile":           {400, "application/json", `{"error":"invalid_request","error_description":"` + echo + `"}`, ""},
		"a 500 page":                               {500, "text/html", "<html>" + echo + "</html>", ""},
		"a 502":                                    {502, "text/plain", echo, ""},
		"a redirect":                               {302, "text/plain", echo, "http://example.org/HOSTILE"},
		"a 200 that is no token":                   {200, "application/json", `{"access_token":{"x":"` + echo + `"}}`, ""},
	}
	lookupEcho := "HOSTILE-Bearer " + bearer // only the Authorization header goes with a lookup
	lookup := map[string]answer{
		"lookup: a 500 with a hostile JSON error": {500, "application/json", `{"error":"` + lookupEcho + `"}`, ""},
		"lookup: a 403 page":                      {403, "text/html", lookupEcho, ""},
		"lookup: a 200 that is no list":           {200, "application/json", `{"error":"` + lookupEcho + `"}`, ""},
	}
	run := func(name string, legacyLogin, list answer, isLookup bool) {
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			write := func(a answer) {
				if a.location != "" {
					w.Header().Set("Location", a.location)
				}
				w.Header().Set("Content-Type", a.ctype)
				w.WriteHeader(a.status)
				_, _ = w.Write([]byte(a.body))
			}
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token"):
				_ = r.ParseForm()
				if r.PostForm.Get("grant_type") == "password" {
					write(answer{200, "application/json", `{"access_token":"` + bearer + `","expires_in":300,"token_type":"Bearer"}`, ""})
					return
				}
				write(legacyLogin)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/admin/realms/master/clients"):
				write(list)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		d := newD3(t)
		s := mustInitialAdmin(t, d)
		s.Data["password"] = []byte(adminPassword)
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		v05Secret(t, d, legacySecret)
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			return keycloak.New(keycloak.Config{URL: srv.URL}, creds)
		}
		// The logger of the operator's own tests (zap in development mode, down to V(1)): funcr would make go-logr a direct
		// requirement of go.mod, which this commit keeps byte-identical.
		var logs bytes.Buffer
		ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs}), zap.UseDevMode(true)))
		why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
		text := why + "\n" + note
		if err != nil {
			text += "\n" + err.Error()
		}
		if why == "" || string(mustCreds(t, d).Data[keyClientID]) != identity.LegacyOperatorClientID {
			t.Errorf("%s: the platform moved or runs: why %q note %q", name, why, note)
		}
		mu.Lock()
		logged := logs.String()
		mu.Unlock()
		for where, s := range map[string]string{"the reason": text, "the log": logged} {
			for _, secret := range r18Windows(legacySecret, adminPassword, bearer) {
				if strings.Contains(s, secret) {
					t.Errorf("%s: %s holds a secret (%.12s…): %q", name, where, secret, s)
				}
			}
		}
		if strings.Contains(text, srv.Listener.Addr().String()) || strings.Contains(text, "example.org/HOSTILE") {
			t.Errorf("%s: the reason names an address: %q", name, text)
		}
		if !isLookup && strings.Contains(text, "HOSTILE") {
			t.Errorf("%s: an answer text of a login reaches the reason: %q", name, text)
		}
		if i := strings.Index(text, "HOSTILE"); i >= 0 && len(text) > i+300 && !strings.Contains(text[i:i+300], "…") {
			t.Errorf("%s: an unbounded answer text: %q", name, text)
		}
		t.Logf("%s: %q", name, why)
	}
	for name, a := range login {
		run(name, a, answer{404, "application/json", `{"error":"unused"}`, ""}, false)
	}
	for name, a := range lookup {
		run(name, answer{401, "application/json", `{"error":"invalid_client"}`, ""}, a, true)
	}
}

// mustInitialAdmin is the Secret of the initial admin of the d3 harness.
func mustInitialAdmin(t *testing.T, d *d3) *corev1.Secret {
	t.Helper()
	s := &corev1.Secret{}
	if err := d.c.Get(context.Background(), client.ObjectKey{Namespace: "lasuite-dev", Name: identity.InitialAdminSecretName("dev")}, s); err != nil {
		t.Fatal(err)
	}
	return s
}

// lockedWriter writes to w under mu: the server of the spec and the logger share the buffer.
type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// r18Windows is every window of 32 bytes of the secrets, at every offset (the whole secret when shorter): a cap of the text may keep
// only a part of an echo, and any echo of 32 bytes or more holds one window (lsn-main's nits on 6d5953e3 and 3fbec79a: 64-byte windows
// every 32 bytes only caught an echo of 95 bytes).
func r18Windows(secrets ...string) []string {
	const window = 32
	var out []string
	for _, v := range secrets {
		if len(v) <= window {
			out = append(out, v)
			continue
		}
		for off := 0; off+window <= len(v); off++ {
			out = append(out, v[off:off+window])
		}
	}
	return out
}
