package keycloak

// The shapes of the answers of the token endpoint and of the Admin API, the texts of their errors, and the slots of the large answers
// (C5+ of lsn-main's addendum on fd09754d, adapted from the specs of lsn-security's reviewers A and C).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rawWith is a whole HTTP answer with free header lines.
func rawWith(statusLine string, headers []string, body string) string {
	return statusLine + "\r\n" + strings.Join(headers, "\r\n") + "\r\nConnection: close\r\n\r\n" + body
}

func contentLength(body string) string { return fmt.Sprintf("Content-Length: %d", len(body)) }

// TestAHostileLoginTextStaysOutOfTheError: whatever a token endpoint (or a gateway in front) writes in its "error", its
// error_description or its reason phrase, the error text of the login carries only the fixed op, the status and a code of the
// closed list (or a fixed text), and stays short. LoginError holds the raw code, which Error() never prints.
func TestAHostileLoginTextStaysOutOfTheError(t *testing.T) {
	markers := []string{"eyJfake", "192.0.2.7", "idp.example.org", "X-Injected", "fake-secret", strings.Repeat("Z", 64)}
	js := "Content-Type: application/json"
	bodies := map[string]string{
		"jwt-like error":      `{"error":"eyJfake.eyJfake.sig","error_description":"fake-secret"}`,
		"url error":           `{"error":"http://192.0.2.7:8080/internal","error_description":"see https://idp.example.org/x"}`,
		"crlf in error":       `{"error":"invalid_client\r\nX-Injected: 1"}`,
		"long error":          `{"error":"` + strings.Repeat("Z", 4000) + `"}`,
		"trailing space":      `{"error":"invalid_client ","error_description":"fake-secret"}`,
		"code + desc leak":    `{"error":"invalid_client","error_description":"fake-secret at 192.0.2.7"}`,
		"invalid_grant + url": `{"error":"invalid_grant","error_description":"http://192.0.2.7 fake-secret"}`,
	}
	// An independent literal list (T5 of lsn-main's list on 94727a8b): the nine codes of RFC 6749 accepted and the fixed texts.
	allowed := []string{"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type",
		"invalid_scope", "access_denied", "temporarily_unavailable", "server_error", "", "the credentials are refused (invalid_grant)",
		"the account is disabled (invalid_grant)"}
	for _, status := range []string{"HTTP/1.1 401 Unauthorized", "HTTP/1.1 400 Bad Request", "HTTP/1.1 401 see https://idp.example.org/fake-secret",
		"HTTP/1.1 503 eyJfake 192.0.2.7"} {
		for name, body := range bodies {
			for _, creds := range []Credentials{ClientCredentials{ClientID: "lsn-operator", Secret: "fake"},
				AdminPassword{Username: "temp-admin", Password: "fake"}} {
				err := tokenAnswers(t, rawWith(status, []string{js, contentLength(body)}, body), "", creds).Login(context.Background())
				var e *Error
				if !errors.As(err, &e) {
					t.Errorf("%s / %s: not an *Error: %v", status, name, err)
					continue
				}
				for _, text := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%s", err)} {
					for _, m := range markers {
						if strings.Contains(text, m) {
							t.Errorf("%s / %s: marker %q in %q", status, name, m, text)
						}
					}
					if len(text) > 200 {
						t.Errorf("%s / %s: %d bytes", status, name, len(text))
					}
				}
				if !slices.Contains(allowed, e.Message) {
					t.Errorf("%s / %s: Message %q is not of the closed list", status, name, e.Message)
				}
			}
		}
	}
}

// TestTheShapesOfA401OfTheTokenEndpoint: Content-Type, Content-Encoding, BOM, whitespace, escapes, empty JSON and cut bodies, through the
// production transport. "gone" is what the operator decides; every shape that is not Keycloak's plain JSON object must be false,
// except the ones marked as JSON-equivalent (charset, +json, case of the media type, white space, \u escapes, chunked).
func TestTheShapesOfA401OfTheTokenEndpoint(t *testing.T) {
	const st = "HTTP/1.1 401 Unauthorized"
	kc := `{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}`
	cases := map[string]struct {
		raw  string
		gone bool
	}{
		"plain":                 {rawWith(st, []string{"Content-Type: application/json", contentLength(kc)}, kc), true},
		"charset utf-8":         {rawWith(st, []string{"Content-Type: application/json; charset=utf-8", contentLength(kc)}, kc), true},
		"problem+json":          {rawWith(st, []string{"Content-Type: application/problem+json", contentLength(kc)}, kc), true},
		"APPLICATION/JSON":      {rawWith(st, []string{"Content-Type: APPLICATION/JSON", contentLength(kc)}, kc), true},
		"text/plain":            {rawWith(st, []string{"Content-Type: text/plain", contentLength(kc)}, kc), false},
		"no Content-Type":       {rawWith(st, []string{contentLength(kc)}, kc), false},
		"gzip label, plain":     {rawWith(st, []string{"Content-Type: application/json", "Content-Encoding: gzip", contentLength(kc)}, kc), false},
		"identity encoding":     {rawWith(st, []string{"Content-Type: application/json", "Content-Encoding: identity", contentLength(kc)}, kc), true},
		"BOM":                   {rawWith(st, []string{"Content-Type: application/json", contentLength("\uFEFF" + kc)}, "\uFEFF"+kc), false},
		"white space":           {rawWith(st, []string{"Content-Type: application/json", contentLength(" \n" + kc + "\n ")}, " \n"+kc+"\n "), true},
		"unicode escape":        {rawWith(st, []string{"Content-Type: application/json", contentLength(`{"error":"invalid\u005fclient"}`)}, `{"error":"invalid\u005fclient"}`), true},
		"empty object":          {rawWith(st, []string{"Content-Type: application/json", contentLength(`{}`)}, `{}`), false},
		"empty body":            {rawWith(st, []string{"Content-Type: application/json", contentLength("")}, ""), false},
		"null":                  {rawWith(st, []string{"Content-Type: application/json", contentLength("null")}, "null"), false},
		"a string":              {rawWith(st, []string{"Content-Type: application/json", contentLength(`"invalid_client"`)}, `"invalid_client"`), false},
		"an array":              {rawWith(st, []string{"Content-Type: application/json", contentLength(`[{"error":"invalid_client"}]`)}, `[{"error":"invalid_client"}]`), false},
		"trailing garbage":      {rawWith(st, []string{"Content-Type: application/json", contentLength(kc + "x")}, kc+"x"), false},
		"two objects":           {rawWith(st, []string{"Content-Type: application/json", contentLength(kc + kc)}, kc+kc), false},
		"cut short (CL > body)": {rawWith(st, []string{"Content-Type: application/json", fmt.Sprintf("Content-Length: %d", len(kc)+50)}, kc), false},
		"huge CL, small body":   {rawWith(st, []string{"Content-Type: application/json", "Content-Length: 10737418240"}, kc), false},
		"chunked":               {rawWith(st, []string{"Content-Type: application/json", "Transfer-Encoding: chunked"}, fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(kc), kc)), true},
		"400 invalid_client":    {rawWith("HTTP/1.1 400 Bad Request", []string{"Content-Type: application/json", contentLength(kc)}, kc), false},
		"403 invalid_client":    {rawWith("HTTP/1.1 403 Forbidden", []string{"Content-Type: application/json", contentLength(kc)}, kc), false},
		"error then ERROR":      {rawWith(st, []string{"Content-Type: application/json", contentLength(`{"error":"invalid_client","ERROR":"x"}`)}, `{"error":"invalid_client","ERROR":"x"}`), false},
		"desc array":            {rawWith(st, []string{"Content-Type: application/json", contentLength(`{"error":"invalid_client","error_description":[]}`)}, `{"error":"invalid_client","error_description":[]}`), false},
		"invalid UTF-8 in desc": {rawWith(st, []string{"Content-Type: application/json", contentLength("{\"error\":\"invalid_client\",\"error_description\":\"\xff\"}")}, "{\"error\":\"invalid_client\",\"error_description\":\"\xff\"}"), false},
		"two Content-Types":     {rawWith(st, []string{"Content-Type: text/html", "Content-Type: application/json", contentLength(kc)}, kc), false},
	}
	for name, c := range cases {
		err := tokenAnswers(t, c.raw, "", ClientCredentials{ClientID: "lsn-operator", Secret: "fake"}).Login(context.Background())
		if ClientGone(err) != c.gone {
			t.Errorf("%s: gone %v, want %v (%v)", name, ClientGone(err), c.gone, err)
		}
		if strings.HasPrefix(name, "cut short") || strings.HasPrefix(name, "huge CL") {
			if err == nil { // a body cut short is a failure of the transport, never an answer
				t.Errorf("%s: no error", name)
			}
			continue
		}
		answerError(t, name, c.raw, err, true, 0)
	}
}

// TestATokenAnswerIsNeverReadAsAnError: a 2xx of the token endpoint that gocloak cannot decode never sets LoginError, never
// matches a refusal, and its text never carries the token that it holds.
func TestATokenAnswerIsNeverReadAsAnError(t *testing.T) {
	js := "Content-Type: application/json"
	for name, body := range map[string]string{
		"expires_in a text":   `{"access_token":"fake-secret-token","expires_in":"soon"}`,
		"expires_in overflow": `{"access_token":"fake-secret-token","expires_in":1e400}`,
		"token an array":      `{"access_token":["fake-secret-token"],"expires_in":300}`,
		"error object 200":    `{"error":"invalid_client"}`,
		"error + bad token":   `{"error":"invalid_client","access_token":5}`,
	} {
		err := tokenAnswers(t, rawWith("HTTP/1.1 200 OK", []string{js, contentLength(body)}, body), "",
			ClientCredentials{ClientID: "c", Secret: "fake"}).Login(context.Background())
		var e *Error
		if err == nil || strings.Contains(err.Error(), "fake-secret-token") || CredentialsRefused(err) || ClientGone(err) ||
			errors.As(err, &e) && e.LoginError != "" {
			t.Errorf("%s: %v", name, err)
		}
		t.Logf("%s: %v", name, err)
	}
}

// TestTheLoginTakesNoSlot: the login runs under withLargeRead(defaultBounds): with both slots of largeAnswers held elsewhere, a
// login with a token answer just under the bound still completes, and takes no slot; a token answer over it is refused, with no
// slot; the slot count is back to where it was after each.
func TestTheLoginTakesNoSlot(t *testing.T) {
	if len(largeAnswers) != 0 {
		t.Fatalf("slots held before the spec: %d", len(largeAnswers))
	}
	largeAnswers <- struct{}{}
	largeAnswers <- struct{}{}
	defer func() { <-largeAnswers; <-largeAnswers }()
	pad := func(n int) string {
		return `{"access_token":"t","expires_in":300,"token_type":"Bearer","pad":"` + strings.Repeat("a", n) + `"}`
	}
	under := pad(defaultBounds.body - 200)
	over := pad(defaultBounds.body + 16)
	for name, c := range map[string]struct {
		body string
		ok   bool
	}{"just under the bound": {under, true}, "over the bound": {over, false}} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		a := tokenAnswers(t, rawWith("HTTP/1.1 200 OK", []string{"Content-Type: application/json", contentLength(c.body)}, c.body), "",
			ClientCredentials{ClientID: "c", Secret: "fake"})
		var err error
		alloc := allocOf(func() { err = a.Login(ctx) })
		cancel()
		t.Logf("%s: %d bytes of body, %d bytes allocated", name, len(c.body), alloc)
		if alloc > 16*uint64(len(c.body)) { // a coarse bound, for the 2 MiB rule of the shared host
			t.Errorf("%s: %d bytes allocated for %d bytes of body", name, alloc, len(c.body))
		}
		if (err == nil) != c.ok || len(largeAnswers) != 2 || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: err %v, slots %d", name, err, len(largeAnswers))
		}
		if !c.ok && !errors.Is(err, ErrUnusable) {
			t.Errorf("%s: want an unusable answer, got %v", name, err)
		}
	}
}

// TestALoginAgainInsideALargeReadKeepsTheSlots: a list of the realms answered 401 first (the token revoked), then the re-login,
// then a list over defaultBounds (which takes a slot): the slot comes back, the login body is not the list's, and nothing leaks.
func TestALoginAgainInsideALargeReadKeepsTheSlots(t *testing.T) {
	if len(largeAnswers) != 0 {
		t.Fatalf("slots held before the spec: %d", len(largeAnswers))
	}
	var lists, logins atomic.Int32
	var b strings.Builder
	b.WriteString("[")
	for i := 0; b.Len() < defaultBounds.body+64<<10; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"realm":"r%06d","displayName":"%s"}`, i, strings.Repeat("d", 200))
	}
	b.WriteString("]")
	list := b.String()
	if len(list) > 2<<20 {
		t.Fatalf("list %d bytes over 2 MiB", len(list))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/master/protocol/openid-connect/token":
			n := logins.Add(1)
			writeJSON(w, map[string]any{"access_token": fmt.Sprintf("t%d", n), "expires_in": 300, "token_type": "Bearer"})
		case "/admin/realms":
			if lists.Add(1) == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"HTTP 401 Unauthorized"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(list))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a, err := New(Config{URL: srv.URL, Timeout: 5 * time.Second}, ClientCredentials{ClientID: "c", Secret: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	c := a.(*client)
	var peak int
	decodeHook = func() { peak = max(peak, len(largeAnswers)) }
	defer func() { decodeHook = nil }()
	var names []string
	alloc := allocOf(func() { names, err = c.realmNames(context.Background()) })
	t.Logf("a list of %d bytes, read after a login again: %d bytes allocated", len(list), alloc)
	if alloc > 16*uint64(len(list)) { // a coarse bound, for the 2 MiB rule of the shared host
		t.Errorf("%d bytes allocated for a list of %d bytes", alloc, len(list))
	}
	if err != nil || len(names) == 0 || logins.Load() != 2 || lists.Load() != 2 || len(largeAnswers) != 0 || peak != 1 {
		t.Errorf("names %d, err %v, logins %d, lists %d, slots after %d, peak %d", len(names), err, logins.Load(), lists.Load(),
			len(largeAnswers), peak)
	}
}

// TestTheCostOfAnErrorBody: errorFields refuses a body over 4 KiB before any decode (no allocation), and the login with a 401 JSON
// body of about 1.4 MiB (kept by the transport) stays within a bound of allocation; the new handover adds no copy.
func TestTheCostOfAnErrorBody(t *testing.T) {
	big := []byte(`{"error":"invalid_client","error_description":"` + strings.Repeat("x", 1400<<10) + `"}`)
	// The named results escape (json.Unmarshal(&msg)), so two 16-byte strings headers are allocated at entry, before the cap: no
	// decode, no copy of the body.
	if n := testing.AllocsPerRun(20, func() { _, _ = errorFields(big) }); n > 2 {
		t.Errorf("errorFields over the cap allocates %v times", n)
	}
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for range 1000 {
		_, _ = errorFields(big)
	}
	runtime.ReadMemStats(&m1)
	t.Logf("errorFields over the cap: %d bytes per call", (m1.TotalAlloc-m0.TotalAlloc)/1000)
	if (m1.TotalAlloc-m0.TotalAlloc)/1000 > 64 {
		t.Errorf("errorFields over the cap: %d bytes per call", (m1.TotalAlloc-m0.TotalAlloc)/1000)
	}
	small := []byte(`{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}`)
	if n := testing.AllocsPerRun(20, func() { _, _ = errorFields(small) }); n > 40 {
		t.Errorf("errorFields of Keycloak's object allocates %v times", n)
	}
	raw := rawWith("HTTP/1.1 401 Unauthorized", []string{"Content-Type: application/json", contentLength(string(big))}, string(big))
	c := tokenAnswers(t, raw, "", ClientCredentials{ClientID: "c", Secret: "fake"})
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := c.Login(context.Background())
	runtime.ReadMemStats(&after)
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("login with a %d-byte 401 JSON body: %d bytes allocated, gone %v", len(big), alloc, ClientGone(err))
	// About 1.5 times what it took on 9caaabfb: 16820888 bytes for this body, 11.7 bytes per byte (the transport's buffer, gocloak's
	// copy, the decode; lsn-main's nit on 9caaabfb).
	if ClientGone(err) || alloc > 16820888*3/2 {
		t.Errorf("gone %v, %d bytes allocated", ClientGone(err), alloc)
	}
}

// TestTheVerdictOfALoginAgainInsideACall: the login again inside a call (after the Admin API's own 401) reads its code from its own
// kept body too: Keycloak's invalid_client there is ClientGone with Login set, never AdminAPIRefused; a gateway page there is
// neither.
func TestTheVerdictOfALoginAgainInsideACall(t *testing.T) {
	for name, c := range map[string]struct {
		loginStatus int
		loginType   string
		loginBody   string
		gone        bool
	}{
		"Keycloak's invalid_client": {401, "application/json", `{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}`, true},
		"a gateway page":            {401, "text/html", `<html>invalid_client</html>`, false},
		"a hostile code":            {401, "application/json", `{"error":"eyJfake-192.0.2.7"}`, false},
	} {
		var logins atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
				if logins.Add(1) == 1 {
					writeJSON(w, map[string]any{"access_token": "t1", "expires_in": 300, "token_type": "Bearer"})
					return
				}
				w.Header().Set("Content-Type", c.loginType)
				w.WriteHeader(c.loginStatus)
				_, _ = w.Write([]byte(c.loginBody))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"HTTP 401 Unauthorized"}`))
		}))
		a, err := New(Config{URL: srv.URL, Timeout: 5 * time.Second}, ClientCredentials{ClientID: "c", Secret: "fake"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.GetRealm(context.Background(), "x")
		srv.Close()
		var e *Error
		if !errors.As(err, &e) || !e.Login || ClientGone(err) != c.gone || AdminAPIRefused(err) || logins.Load() != 2 ||
			strings.Contains(err.Error(), "eyJfake") || strings.Contains(err.Error(), "192.0.2.7") {
			t.Errorf("%s: %v (gone %v, refused %v, logins %d)", name, err, ClientGone(err), AdminAPIRefused(err), logins.Load())
		}
		t.Logf("%s: %v", name, err)
	}
}

// rawHeaderLines is a whole HTTP answer with extra header lines, each ending in CRLF.
func rawHeaderLines(statusLine, headers, body string) string {
	return statusLine + "\r\n" + headers + "Connection: close\r\n\r\n" + body
}

// TestMoreShapesOfARefusedLogin probes ClientGone / CredentialsRefused with more shapes of a 401 of the token endpoint.
func TestMoreShapesOfARefusedLogin(t *testing.T) {
	const st = "HTTP/1.1 401 Unauthorized"
	js := "application/json"
	kc := `{"error":"invalid_client","error_description":"Invalid client or Invalid client credentials"}`
	for name, c := range map[string]struct {
		raw           string
		gone, refused bool
	}{
		// Fail closed: the body is dropped by the transport.
		"text/plain with Keycloak's body": {rawAnswer(st, "text/plain", kc), false, false},
		"no content type":                 {rawHeaderLines(st, fmt.Sprintf("Content-Length: %d\r\n", len(kc)), kc), false, false},
		"gzip header on a plain body": {rawHeaderLines(st, fmt.Sprintf("Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n", len(kc)),
			kc), false, false},
		"trailing garbage":            {rawAnswer(st, js, `{"error":"invalid_client"}x`), false, false},
		"two objects":                 {rawAnswer(st, js, `{"error":"invalid_client"}{"error":"invalid_client"}`), false, false},
		"description is an object":    {rawAnswer(st, js, `{"error":"invalid_client","error_description":{"a":1}}`), false, false},
		"description last a number":   {rawAnswer(st, js, `{"error":"invalid_client","error_description":"x","error_description":5}`), false, false},
		"trailing space in the code":  {rawAnswer(st, js, `{"error":"invalid_client "}`), false, false},
		"upper case code":             {rawAnswer(st, js, `{"error":"INVALID_CLIENT"}`), false, false},
		"a 400 invalid_client":        {rawAnswer("HTTP/1.1 400 Bad Request", js, kc), false, false},
		"a 403 invalid_client":        {rawAnswer("HTTP/1.1 403 Forbidden", js, kc), false, false},
		"a 302 with the body":         {rawAnswer("HTTP/1.1 302 Found", js, kc), false, false},
		"an array":                    {rawAnswer(st, js, `[{"error":"invalid_client"}]`), false, false},
		"the code in a nested object": {rawAnswer(st, js, `{"error":{"error":"invalid_client"}}`), false, false},
		"a null description":          {rawAnswer(st, js, `{"error":"invalid_client","error_description":null}`), true, true},
		// JSON-equivalent spellings: the same object for encoding/json.
		"an escaped key":        {rawAnswer(st, js, `{"\u0065rror":"invalid_client"}`), true, true},
		"an escaped value":      {rawAnswer(st, js, `{"error":"invalid\u005fclient"}`), true, true},
		"last duplicate counts": {rawAnswer(st, js, `{"error":"unauthorized_client","error":"invalid_client"}`), true, true},
		"problem+json":          {rawAnswer(st, "application/problem+json", kc), true, true},
		"chunked":               {"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1a\r\n{\"error\":\"invalid_client\"}\r\n0\r\n\r\n", true, true},
		"reason phrase says unauthorized_client, body invalid_client": {rawAnswer("HTTP/1.1 401 unauthorized_client", js, kc), true, true},
		// Residual, by design: a party in front of Keycloak that answers Keycloak's exact body cannot be told apart.
		"a forged exact body": {rawAnswer(st, js, `{"error":"invalid_client"}`), true, true},
	} {
		err := tokenAnswers(t, c.raw, "", ClientCredentials{ClientID: "lsn-operator", Secret: "fake"}).Login(context.Background())
		if ClientGone(err) != c.gone || CredentialsRefused(err) != c.refused {
			t.Errorf("%s: gone %v, refused %v; want %v, %v (%v)", name, ClientGone(err), CredentialsRefused(err), c.gone, c.refused, err)
		}
		answerError(t, name, c.raw, err, true, 0)
	}
}

// TestTheTextOfARefusedLoginKeepsTheAnswerOut checks that neither the reason phrase nor the description of a refused login reaches the
// text of the error (which reaches conditions).
func TestTheTextOfARefusedLoginKeepsTheAnswerOut(t *testing.T) {
	js := "application/json"
	for name, raw := range map[string]string{
		"reason phrase, invalid_client": rawAnswer("HTTP/1.1 401 PWNED-REASON", js, `{"error":"invalid_client","error_description":"PWNED-DESC"}`),
		"reason phrase, page":           rawAnswer("HTTP/1.1 401 PWNED-REASON", "text/html", "<html>PWNED-BODY</html>"),
		"reason phrase, 400 grant":      rawAnswer("HTTP/1.1 400 PWNED-REASON", js, `{"error":"invalid_grant","error_description":"PWNED-DESC"}`),
		"reason phrase, 503":            rawAnswer("HTTP/1.1 503 PWNED-REASON", js, `{"error":"PWNED-CODE"}`),
		"an unknown code":               rawAnswer("HTTP/1.1 401 Unauthorized", js, `{"error":"PWNED-CODE"}`),
		"a code with a line break":      rawAnswer("HTTP/1.1 401 Unauthorized", js, `{"error":"invalid_client\nPWNED"}`),
	} {
		for _, creds := range []Credentials{ClientCredentials{ClientID: "lsn-operator", Secret: "fake"},
			AdminPassword{Username: "temp-admin", Password: "fake"}} {
			err := tokenAnswers(t, raw, "", creds).Login(context.Background())
			if err == nil || strings.Contains(err.Error(), "PWNED") {
				t.Errorf("%s (%T): %v", name, creds, err)
			}
		}
	}
}

// TestMoreShapesOfADisabledAccount probes ErrAccountDisabled with more shapes.
func TestMoreShapesOfADisabledAccount(t *testing.T) {
	js := "application/json"
	bad := "HTTP/1.1 400 Bad Request"
	admin := AdminPassword{Username: "temp-admin", Password: "fake"}
	for name, c := range map[string]struct {
		raw               string
		disabled, refused bool
	}{
		"a null description last":   {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"Account disabled","error_description":null}`), false, true},
		"a description last":        {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"x","error_description":"Account disabled"}`), true, true},
		"an escaped description":    {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"Account\u0020disabled"}`), true, true},
		"a trailing space":          {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"Account disabled "}`), false, true},
		"text/html":                 {rawAnswer(bad, "text/html", `{"error":"invalid_grant","error_description":"Account disabled"}`), false, false},
		"another code":              {rawAnswer(bad, js, `{"error":"invalid_request","error_description":"Account disabled"}`), false, false},
		"a 403":                     {rawAnswer("HTTP/1.1 403 Forbidden", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), false, false},
		"a 200 with the body":       {rawAnswer("HTTP/1.1 200 OK", js, `{"error":"invalid_grant","error_description":"Account disabled"}`), false, false},
		"an extra key":              {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"Account disabled","x":1}`), false, false},
		"temporarily disabled text": {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"Account temporarily disabled"}`), false, true},
		// Residual, by design (A2): a party in front that answers Keycloak's exact body is a disabled account.
		"a forged exact body": {rawAnswer(bad, js, `{"error":"invalid_grant","error_description":"Account disabled"}`), true, true},
	} {
		err := tokenAnswers(t, c.raw, "", admin).Login(context.Background())
		if errors.Is(err, ErrAccountDisabled) != c.disabled || errors.Is(err, ErrUnauthorized) != c.refused {
			t.Errorf("%s: disabled %v, refused %v; want %v, %v (%v)", name, errors.Is(err, ErrAccountDisabled),
				errors.Is(err, ErrUnauthorized), c.disabled, c.refused, err)
		}
		status := 0
		if c.refused {
			status = http.StatusUnauthorized // an invalid_grant reads as a 401
		}
		if name == "a 200 with the body" {
			if err == nil { // a 200 with no token is no login, and no answer of a refusal
				t.Errorf("%s: no error", name)
			}
			continue
		}
		answerError(t, name, c.raw, err, true, status)
	}
}

// TestMoreShapesOfTheAdminAPIRefusal probes AdminAPIRefused with more shapes.
func TestMoreShapesOfTheAdminAPIRefusal(t *testing.T) {
	st := "HTTP/1.1 401 Unauthorized"
	for name, c := range map[string]struct {
		raw     string
		refused bool
	}{
		"with a description":     {rawAnswer(st, "application/json", `{"error":"HTTP 401 Unauthorized","error_description":"x"}`), true},
		"text/html":              {rawAnswer(st, "text/html", `{"error":"HTTP 401 Unauthorized"}`), false},
		"a 403 with the text":    {rawAnswer("HTTP/1.1 403 Forbidden", "application/json", `{"error":"HTTP 401 Unauthorized"}`), false},
		"lower case":             {rawAnswer(st, "application/json", `{"error":"http 401 unauthorized"}`), false},
		"an extra key":           {rawAnswer(st, "application/json", `{"error":"HTTP 401 Unauthorized","path":"/x"}`), false},
		"the text in the reason": {rawAnswer("HTTP/1.1 401 HTTP 401 Unauthorized", "text/html", "<html></html>"), false},
	} {
		_, err := tokenAnswers(t, "", c.raw, ClientCredentials{ClientID: "lsn-operator", Secret: "fake"}).GetRealm(context.Background(), "x")
		if AdminAPIRefused(err) != c.refused {
			t.Errorf("%s: refused %v, want %v (%v)", name, AdminAPIRefused(err), c.refused, err)
		}
		answerError(t, name, c.raw, err, false, 0)
	}
}

// TestNoBodyGoesFromOneAnswerToAnother checks that the code of a refused login comes from the answer of that login only: the Admin
// API answers 401 with a JSON body that names invalid_client, and the login again inside the call gets a 401 page.
func TestNoBodyGoesFromOneAnswerToAnother(t *testing.T) {
	var tokens atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := rawAnswer("HTTP/1.1 401 Unauthorized", "application/json", `{"error":"invalid_client"}`)
		if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
			if tokens.Add(1) == 1 {
				writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
				return
			}
			answer = rawAnswer("HTTP/1.1 401 Unauthorized", "text/html", "<html>401</html>")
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
	a, err := New(Config{URL: srv.URL, Timeout: 5 * time.Second}, ClientCredentials{ClientID: "lsn-operator", Secret: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.GetRealm(context.Background(), "x")
	var e *Error
	if !errors.As(err, &e) || !e.Login || e.LoginError != "" || ClientGone(err) || CredentialsRefused(err) || tokens.Load() != 2 {
		t.Errorf("%d logins, %+v (%v)", tokens.Load(), e, err)
	}
}

// answerError checks that err is the *Error of the answer raw, with the status of its status line, a login or not: no row passes on a
// transport failure (lsn-main's nit on fb0caa75).
func answerError(t *testing.T, name, raw string, err error, login bool, status int) {
	t.Helper()
	if status == 0 {
		status, _ = strconv.Atoi(strings.Fields(raw)[1])
	}
	var e *Error
	if !errors.As(err, &e) || e.Login != login || e.Status != status {
		t.Errorf("%s: %v, want the error of the answer (login %v, status %d)", name, err, login, status)
	}
}
