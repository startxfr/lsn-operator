package keycloak

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// rawAnswer is a whole HTTP answer, status line included.
func rawAnswer(statusLine, ct, body string) string {
	return fmt.Sprintf("%s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", statusLine, ct, len(body), body)
}

// tokenAnswers is a real client whose login gets raw, and whose Admin API calls get adminRaw (after a good login when raw is "").
func tokenAnswers(t *testing.T, raw, adminRaw string, creds Credentials) *client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := adminRaw
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			if raw == "" {
				writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
				return
			}
			answer = raw
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString(answer)
		_ = rw.Flush()
	}))
	t.Cleanup(srv.Close)
	a, err := New(Config{URL: srv.URL, Timeout: 5 * time.Second}, creds)
	if err != nil {
		t.Fatal(err)
	}
	return a.(*client)
}

// TestTheRefusalOfALoginIsReadFromKeycloaksBody holds A1 and F4' of lsn-main's rulings on f8cb1241, with the real client (after the
// shapes of lsn-security's reviewer A): a client is gone only on Keycloak's own invalid_client, its credentials are refused on that or
// on unauthorized_client, and no other shape is a refusal.
func TestTheRefusalOfALoginIsReadFromKeycloaksBody(t *testing.T) {
	const st = "HTTP/1.1 401 Unauthorized"
	js := "application/json"
	for name, c := range map[string]struct {
		raw           string
		gone, refused bool
	}{
		"Keycloak's invalid_client":                   {rawAnswer(st, js, `{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}`), true, true},
		"Keycloak's unauthorized_client":              {rawAnswer(st, js, `{"error":"unauthorized_client","error_description":"Invalid client or Invalid client credentials"}`), false, true},
		"a 401 page":                                  {rawAnswer(st, "text/html", "<html><body>401</body></html>"), false, false},
		"a page, a reason phrase that names it":       {rawAnswer("HTTP/1.1 401 : invalid_client", "text/html", "<html></html>"), false, false},
		"a page, Unauthorized: invalid_client":        {rawAnswer("HTTP/1.1 401 Unauthorized: invalid_client", "text/html", "<html></html>"), false, false},
		"a key Error":                                 {rawAnswer(st, js, `{"Error":"invalid_client"}`), false, false},
		"errorMessage":                                {rawAnswer(st, js, `{"errorMessage":"invalid_client"}`), false, false},
		"a null error":                                {rawAnswer(st, js, `{"error":null,"error_description":"invalid_client"}`), false, false},
		"a description ending in it":                  {rawAnswer(st, js, `{"error":"unauthorized","error_description":"denied: invalid_client"}`), false, false},
		"access_denied":                               {rawAnswer(st, js, `{"error":"access_denied","error_description":"invalid_client"}`), false, false},
		"invalid_client_metadata":                     {rawAnswer(st, js, `{"error":"invalid_client_metadata"}`), false, false},
		"invalid_client_credentials in a description": {rawAnswer(st, js, `{"error":"unauthorized","error_description":"invalid_client_credentials"}`), false, false},
		"a number last":                               {rawAnswer(st, js, `{"error":"invalid_client","error":5}`), false, false},
		"over 4 KiB":                                  {rawAnswer(st, js, `{"error":"invalid_client","error_description":"`+strings.Repeat("x", 8<<10)+`"}`), false, false},
		"Spring":                                      {rawAnswer(st, js, `{"timestamp":"t","status":401,"error":"invalid_client","path":"/realms/master/protocol/openid-connect/token"}`), false, false},
	} {
		err := tokenAnswers(t, c.raw, "", ClientCredentials{ClientID: "lsn-operator", Secret: "s"}).Login(context.Background())
		if ClientGone(err) != c.gone || CredentialsRefused(err) != c.refused {
			t.Errorf("%s: gone %v, refused %v; want %v, %v (%v)", name, ClientGone(err), CredentialsRefused(err), c.gone, c.refused, err)
		}
	}
}

// TestADisabledAccountIsReadFromKeycloaksBody holds A2 of lsn-main's rulings on f8cb1241: a disabled account only on Keycloak's own 400
// {"error":"invalid_grant","error_description":"Account disabled"}; a page whose reason phrase says it, or another body, is not one,
// and a 401 invalid_grant is a refusal of the credentials, not a disabled account.
func TestADisabledAccountIsReadFromKeycloaksBody(t *testing.T) {
	js := "application/json"
	admin := AdminPassword{Username: "temp-admin", Password: "fake"}
	for name, c := range map[string]struct {
		raw               string
		disabled, refused bool
	}{
		"Keycloak's disabled account": {rawAnswer("HTTP/1.1 400 Bad Request", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), true, true},
		"a page, its reason phrase":   {rawAnswer("HTTP/1.1 400 invalid_grant account disabled", "text/html", "<html></html>"), false, false},
		"ERROR and errorMessage": {rawAnswer("HTTP/1.1 400 Bad Request", js,
			`{"timestamp":"t","status":400,"ERROR":"invalid_grant","errorMessage":"Account disabled","path":"/x"}`), false, false},
		"another description": {rawAnswer("HTTP/1.1 400 Bad Request", js, `{"error":"invalid_grant","error_description":"account disabled"}`), false, true},
		"a wrong user (401)":  {rawAnswer("HTTP/1.1 401 Unauthorized", js, `{"error":"invalid_grant","error_description":"Invalid user credentials"}`), false, true},
		// Only the 400 says it: Keycloak 26 never answers a disabled account with a 401, so that text on a 401 is someone else's.
		"its text on a 401": {rawAnswer("HTTP/1.1 401 Unauthorized", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), false, true},
	} {
		err := tokenAnswers(t, c.raw, "", admin).Login(context.Background())
		if errors.Is(err, ErrAccountDisabled) != c.disabled || errors.Is(err, ErrUnauthorized) != c.refused {
			t.Errorf("%s: disabled %v, refused %v; want %v, %v (%v)", name, errors.Is(err, ErrAccountDisabled),
				errors.Is(err, ErrUnauthorized), c.disabled, c.refused, err)
		}
	}
}

// TestTheAdminAPIRefusesOnlyWithKeycloaksText holds A3 of lsn-main's rulings on f8cb1241: a 401 of the Admin API is Keycloak's refusal
// only with its own error, "HTTP 401 Unauthorized"; an RFC 6750 invalid_token, a page or no body is not.
func TestTheAdminAPIRefusesOnlyWithKeycloaksText(t *testing.T) {
	const st = "HTTP/1.1 401 Unauthorized"
	for name, c := range map[string]struct {
		raw     string
		refused bool
	}{
		"Keycloak's 401":   {rawAnswer(st, "application/json", `{"error":"HTTP 401 Unauthorized"}`), true},
		"an invalid_token": {rawAnswer(st, "application/json", `{"error":"invalid_token","error_description":"expired"}`), false},
		"a page":           {rawAnswer(st, "text/html", "<html>401</html>"), false},
		"no body":          {rawAnswer(st, "application/json", ""), false},
	} {
		_, err := tokenAnswers(t, "", c.raw, ClientCredentials{ClientID: "lsn-operator", Secret: "s"}).GetRealm(context.Background(), "x")
		if AdminAPIRefused(err) != c.refused {
			t.Errorf("%s: refused %v, want %v (%v)", name, AdminAPIRefused(err), c.refused, err)
		}
	}
}
