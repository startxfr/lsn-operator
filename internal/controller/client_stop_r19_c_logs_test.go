/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's R11 on 6d5953e3 (revc_tag19_logs_test.go), renamed and adapted where said.

// Reviewer C of the gate on 6d5953e3 (scratch spec, not for the commit): does the zap logger of TestR18NoAnswerTextNorSecretReachesTheV05Reasons
// capture what the operator logs on the move from v0.5, V(1) included, and does any scenario log at all? Same harness as the R18
// hostile spec (the real keycloak.New against an httptest server on localhost), plus answers that make the operator log: a lookup
// or a login whose connection drops (no answer: keycloakText logs the error). Fake data only; every body is far under 2 MiB.

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

func TestR19CTheHostileSpecLoggerCapturesTheOperatorLog(t *testing.T) {
	const legacySecret, adminPassword = "fake-legacy-secret-0d1e", "fake-admin-pw-7c2a"
	bearer := "fake-bearer-" + strings.Repeat("b", 600)
	type answer struct {
		status int
		body   string
		drop   bool
	}
	cases := map[string]struct{ login, list answer }{
		// The scenarios of the R18 spec, one of each kind.
		"unauthorized_client":        {login: answer{status: 401, body: `{"error":"unauthorized_client","error_description":"HOSTILE-` + legacySecret + `"}`}},
		"a 502 of the login":         {login: answer{status: 502, body: "HOSTILE-" + legacySecret}},
		"invalid_client, lookup 500": {login: answer{status: 401, body: `{"error":"invalid_client"}`}, list: answer{status: 500, body: `{"error":"HOSTILE"}`}},
		// Answers that make the operator log.
		"the login connection drops":  {login: answer{drop: true}},
		"invalid_client, lookup drop": {login: answer{status: 401, body: `{"error":"invalid_client"}`}, list: answer{drop: true}},
	}
	for name, c := range cases {
		var mu sync.Mutex
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			write := func(a answer) {
				if a.drop {
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, err := hj.Hijack(); err == nil {
							_ = conn.Close()
							return
						}
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(a.status)
				_, _ = w.Write([]byte(a.body))
			}
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/protocol/openid-connect/token"):
				_ = r.ParseForm()
				if r.PostForm.Get("grant_type") == "password" {
					write(answer{status: 200, body: `{"access_token":"` + bearer + `","expires_in":300,"token_type":"Bearer"}`})
					return
				}
				write(c.login)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/admin/realms/master/clients"):
				write(c.list)
			default:
				http.NotFound(w, r)
			}
		}))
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
		var logs bytes.Buffer
		ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs}), zap.UseDevMode(true)))
		logf.FromContext(ctx).V(1).Info("revc-probe-v1")
		logf.FromContext(ctx).V(2).Info("revc-probe-v2")
		why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, managedTarget(d.sp, d.kc))
		srv.Close()
		mu.Lock()
		logged := logs.String()
		mu.Unlock()
		operatorLines := 0
		for _, l := range strings.Split(strings.TrimSpace(logged), "\n") {
			if l != "" && !strings.Contains(l, "revc-probe") {
				operatorLines++
			}
		}
		t.Logf("%-28s operator log lines %d, V(1) probe %v, V(2) probe %v; why %.140q; err %v", name, operatorLines,
			strings.Contains(logged, "revc-probe-v1"), strings.Contains(logged, "revc-probe-v2"), why, err)
		for _, secret := range []string{legacySecret, adminPassword, bearer[:300], "Bearer "} {
			if strings.Contains(logged, secret) || strings.Contains(why+note, secret) {
				t.Errorf("%s: the log or the reason holds %.14q…", name, secret)
			}
		}
		if strings.Contains(why, srv.Listener.Addr().String()) {
			t.Errorf("%s: the reason names the address: %q", name, why)
		}
		if strings.Contains(name, "drop") && operatorLines == 0 {
			t.Errorf("%s: nothing logged for a dropped connection", name)
		}
		if operatorLines > 0 {
			t.Logf("  log (address masked): %.600q", strings.ReplaceAll(logged, srv.Listener.Addr().String(), "<addr>"))
		}
	}
}
