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
		status        int // of the *Error, 401 when 0: no row passes on a transport failure (lsn-main's nit on fd09754d)
	}{
		"Keycloak's invalid_client":                   {rawAnswer(st, js, `{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}`), true, true, 0},
		"Keycloak's unauthorized_client":              {rawAnswer(st, js, `{"error":"unauthorized_client","error_description":"Invalid client or Invalid client credentials"}`), false, true, 0},
		"a 401 page":                                  {rawAnswer(st, "text/html", "<html><body>401</body></html>"), false, false, 0},
		"a page, a reason phrase that names it":       {rawAnswer("HTTP/1.1 401 : invalid_client", "text/html", "<html></html>"), false, false, 0},
		"a page, Unauthorized: invalid_client":        {rawAnswer("HTTP/1.1 401 Unauthorized: invalid_client", "text/html", "<html></html>"), false, false, 0},
		"a key Error":                                 {rawAnswer(st, js, `{"Error":"invalid_client"}`), false, false, 0},
		"errorMessage":                                {rawAnswer(st, js, `{"errorMessage":"invalid_client"}`), false, false, 0},
		"a null error":                                {rawAnswer(st, js, `{"error":null,"error_description":"invalid_client"}`), false, false, 0},
		"a description ending in it":                  {rawAnswer(st, js, `{"error":"unauthorized","error_description":"denied: invalid_client"}`), false, false, 0},
		"access_denied":                               {rawAnswer(st, js, `{"error":"access_denied","error_description":"invalid_client"}`), false, false, 0},
		"invalid_client_metadata":                     {rawAnswer(st, js, `{"error":"invalid_client_metadata"}`), false, false, 0},
		"invalid_client_credentials in a description": {rawAnswer(st, js, `{"error":"unauthorized","error_description":"invalid_client_credentials"}`), false, false, 0},
		"a number last":                               {rawAnswer(st, js, `{"error":"invalid_client","error":5}`), false, false, 0},
		"over 4 KiB":                                  {rawAnswer(st, js, `{"error":"invalid_client","error_description":"`+strings.Repeat("x", 8<<10)+`"}`), false, false, 0},
		"Spring":                                      {rawAnswer(st, js, `{"timestamp":"t","status":401,"error":"invalid_client","path":"/realms/master/protocol/openid-connect/token"}`), false, false, 0},
		// C5 of lsn-main's verdict on fd09754d: Keycloak's codes count only on a 401.
		"a 400 invalid_client":      {rawAnswer("HTTP/1.1 400 Bad Request", js, `{"error":"invalid_client","error_description":"Missing client_id parameter"}`), false, false, 400},
		"a 400 unauthorized_client": {rawAnswer("HTTP/1.1 400 Bad Request", js, `{"error":"unauthorized_client"}`), false, false, 400},
		"a 403 invalid_client":      {rawAnswer("HTTP/1.1 403 Forbidden", js, `{"error":"invalid_client"}`), false, false, 403},
	} {
		err := tokenAnswers(t, c.raw, "", ClientCredentials{ClientID: "lsn-operator", Secret: "s"}).Login(context.Background())
		want := c.status
		if want == 0 {
			want = http.StatusUnauthorized
		}
		var e *Error
		if ClientGone(err) != c.gone || CredentialsRefused(err) != c.refused || !errors.As(err, &e) || !e.Login || e.Status != want {
			t.Errorf("%s: gone %v, refused %v; want %v, %v, a login error %d (%v)", name, ClientGone(err), CredentialsRefused(err), c.gone,
				c.refused, want, err)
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
		status            int // of the login *Error (an invalid_grant reads as a 401)
	}{
		"Keycloak's disabled account": {rawAnswer("HTTP/1.1 400 Bad Request", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), true, true, 401},
		"a page, its reason phrase":   {rawAnswer("HTTP/1.1 400 invalid_grant account disabled", "text/html", "<html></html>"), false, false, 400},
		"ERROR and errorMessage": {rawAnswer("HTTP/1.1 400 Bad Request", js,
			`{"timestamp":"t","status":400,"ERROR":"invalid_grant","errorMessage":"Account disabled","path":"/x"}`), false, false, 400},
		"another description": {rawAnswer("HTTP/1.1 400 Bad Request", js, `{"error":"invalid_grant","error_description":"account disabled"}`), false, true, 401},
		"a wrong user (401)":  {rawAnswer("HTTP/1.1 401 Unauthorized", js, `{"error":"invalid_grant","error_description":"Invalid user credentials"}`), false, true, 401},
		// Only the 400 says it: Keycloak 26 never answers a disabled account with a 401, so that text on a 401 is someone else's.
		"its text on a 401": {rawAnswer("HTTP/1.1 401 Unauthorized", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), false, true, 401},
		// C5 of lsn-main's verdict on fd09754d: another status proves nothing.
		"its body on a 502": {rawAnswer("HTTP/1.1 502 Bad Gateway", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), false, false, 502},
		"its body on a 403": {rawAnswer("HTTP/1.1 403 Forbidden", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), false, false, 403},
	} {
		err := tokenAnswers(t, c.raw, "", admin).Login(context.Background())
		var e *Error
		if !errors.As(err, &e) || !e.Login || e.Status != c.status {
			t.Errorf("%s: %v, want a login error %d", name, err, c.status)
		}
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
		answerError(t, name, c.raw, err, false, 0)
	}
}

// TestALoginCodeIsOfTheClosedList holds lsn-main's verdict on 9b97d782: LoginCode gives a code that a condition may carry only from
// the closed list of RFC 6749; any other text that a token endpoint writes in its "error" gives "".
func TestALoginCodeIsOfTheClosedList(t *testing.T) {
	login := func(code string) error {
		return &Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, LoginError: code}
	}
	for _, code := range []string{"eyJfake.x", "invalid_client\r\nX-Injected: 1", "invalid_client ", strings.Repeat("Z", 4000), ""} {
		if got := LoginCode(login(code)); got != "" {
			t.Errorf("%.40q: %q", code, got)
		}
	}
	if got := LoginCode(login("invalid_request")); got != "invalid_request" {
		t.Errorf("invalid_request: %q", got)
	}
	if got := LoginCode(&Error{Op: "read", Status: http.StatusUnauthorized, LoginError: "invalid_request"}); got != "" {
		t.Errorf("not a login: %q", got)
	}
}

// TestTheOAuthErrorCodesAreExactlyTheNine holds T4 of lsn-main's list on 94727a8b (after lsn-security's reviewer C): the closed list
// is the nine codes of RFC 6749 that it accepts (RFC 6749 has ten: unsupported_response_type is not accepted), no more.
func TestTheOAuthErrorCodesAreExactlyTheNine(t *testing.T) {
	nine := []string{"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type",
		"invalid_scope", "access_denied", "temporarily_unavailable", "server_error"}
	for _, code := range nine {
		if !oauthErrorCode(code) {
			t.Errorf("%s is not in the list", code)
		}
	}
	for _, code := range []string{"", "invalid_token", "insufficient_scope", "unsupported_response_type", "interaction_required",
		"login_required", "invalid_client ", "INVALID_CLIENT", "invalid_client_metadata", "slow_down", "expired_token"} {
		if oauthErrorCode(code) {
			t.Errorf("%q is in the list", code)
		}
	}
}
