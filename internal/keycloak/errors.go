/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Nerzal/gocloak/v15"
)

// The errors that the reconcilers tell apart, matched with errors.Is.
var (
	// ErrUnauthorized: Keycloak refused the credentials, or the token lacks the
	// kc-admin-api scope (401).
	ErrUnauthorized = errors.New("unauthorized")
	// ErrForbidden: the operator's client may not act on the object (403), such as a
	// realm that it did not create.
	ErrForbidden = errors.New("forbidden")
	// ErrNotFound: the object does not exist (404).
	ErrNotFound = errors.New("not found")
	// ErrConflict: the object exists already (409).
	ErrConflict = errors.New("conflict")
	// ErrAccountDisabled: Keycloak refused a password grant because the account is disabled ("Account disabled"). It is also
	// ErrUnauthorized. Other refusals are not this one: a wrong password, a brute-force lockout, "Account is not fully set up".
	ErrAccountDisabled = errors.New("account disabled")
	// ErrScopeNotFound: the client scope does not exist in the realm. Keycloak 26 of Red
	// Hat has kc-admin-api in master, the community Keycloak 26.6 has not; where it is
	// absent the Admin API does not ask for it.
	ErrScopeNotFound = errors.New("client scope not found")
)

// Error is an answer of Keycloak with an HTTP error status. It never holds a token or a
// secret.
type Error struct {
	// Op is what the operator was doing, such as "create client docs in realm acme".
	Op      string
	Status  int
	Message string
	// Disabled is set on the refusal of a disabled account.
	Disabled bool
	// Login is set on an answer of the token endpoint: a 403 or a 404 there says nothing of the object that the call was for (a
	// proxy, a wrong URL), so it never matches ErrForbidden, ErrNotFound or ErrConflict (lsn-main's review of 11fc4df1).
	Login bool
	// Unconfirmed is set on a 404 that the Admin API did not confirm (confirmNotFound): a proxy or a WAF in front of Keycloak may
	// answer 404 for a path that Keycloak never saw. It never matches ErrNotFound.
	Unconfirmed bool
	// ProbeForbidden is set, with Unconfirmed, when Keycloak refused the list of the realms that confirms a 404 (403): it does so
	// when the client may see no realm at all, as after the last realm that the operator made is gone. The 404 then matches
	// ErrForbidden, a refusal that the reconcilers show and record, rather than a hold that never ends (lsn-security on 11fc4df1).
	ProbeForbidden bool
	// ProbeUnanswered is set, with Unconfirmed, when the list of the realms got no answer (a transport error, a timeout, a 502 to
	// 504): the 404 then counts as no answer either, and the pass stops as for a Keycloak that does not answer.
	ProbeUnanswered bool
	// ProbeListed is set, with Unconfirmed, when the list of the realms names the realm that answered 404: it is there, and
	// something in front of Keycloak answered (lsn-main's review of f684f820, S1).
	ProbeListed bool
	// ProbeStatus is the status of a list of the realms that answered and did not confirm the 404 otherwise (a 401, a 404, a 500,
	// a refused login of the probe, a 2xx that is not a list).
	ProbeStatus int
	// ProbeUnusable is set, with Unconfirmed, when the list of the realms was an answer that the operator cannot use (over its
	// bounds, compressed, not a list): answered, so the token is good (S1 of the reviews of 2cfb85af).
	ProbeUnusable bool
	// ProbeLogin is set, with Unconfirmed, when the login of the probe was refused: the list said nothing.
	ProbeLogin bool
	// Oversized is set by GetRealm only, on the realm that it asked, over the bounds of the operator (RealmOversized).
	Oversized bool
	// ProbeForbiddenJSON is set, with ProbeForbidden, when the list of the realms was refused by a 403 with a JSON body: Keycloak's
	// own refusal of a client that may see no realm. An empty list, or a 403 page, sets ProbeForbidden alone.
	ProbeForbiddenJSON bool
	// ProbeOverBounds is set, with ProbeUnusable, when the list of the realms was a JSON list over its bounds: Keycloak's answer,
	// too long to read. A page, an object or a body that is not JSON is ProbeUnusable alone.
	ProbeOverBounds bool
	// OverBounds is set, with Unusable, on a JSON list over the bounds of its request.
	OverBounds bool
	// LoginError is the "error" of Keycloak's own error body of a refused login (errorMessage of the body that the transport kept),
	// or "": read from the body alone. A code of the answer, for predicates only: never put in a text.
	LoginError string
	// KeycloakError is the "error" of Keycloak's own error body of a status that is not a success, or "". Set by GetRealm, with
	// JSONBody. Text of the answer, for predicates only: never put in a text.
	KeycloakError string
	// JSONBody is set on a status that is not a success when its body is Keycloak's own error, a JSON object with a string "error"
	// member (the transport drops any body that is not JSON): not a page in front of it, an empty body, an array or another object.
	// Set by GetRealm and by the list of the realms.
	JSONBody bool
	// Unusable is set on an answer that the operator refuses to read (ErrUnusable): an answer, never "no answer".
	Unusable bool
	// NoView is set on a list of all the clients of a realm that is empty: Keycloak leaves out what the caller may not view, and a
	// realm always has clients, so the operator may not view them. It matches ErrForbidden, a refusal (lsn-main's review of
	// f684f820, n1).
	NoView bool
	// AdminNotFound is set on a 404 of a realm whose body is Keycloak's own JSON answer, {"error":"Realm not found."}: its Admin
	// API took the token (RealmNotFoundAnswer).
	AdminNotFound bool
}

func (e *Error) Error() string {
	note := ""
	switch {
	case e.ProbeForbidden:
		note = " (not confirmed: Keycloak refused the list of the realms, or gave none)"
	case e.ProbeUnanswered:
		note = " (not confirmed: the list of the realms got no answer)"
	case e.ProbeListed:
		note = " (not confirmed: Keycloak lists the realm, so something in front of it answered)"
	case e.ProbeUnusable:
		note = " (not confirmed: the list of the realms is not one that the operator can use: over its bounds, or not a list)"
	case e.ProbeLogin:
		note = " (not confirmed: the login of the probe was refused)"
	case e.Unconfirmed && e.ProbeStatus != 0:
		note = fmt.Sprintf(" (not confirmed: the list of the realms answered %d)", e.ProbeStatus)
	case e.Unconfirmed:
		note = " (not confirmed by the Admin API: a proxy may have answered)"
	}
	op := capMessage(e.Op) // an op names ids that come from answers (S7 of lsn-security's review of 2cfb85af)
	switch {
	case e.Unusable:
		return fmt.Sprintf("%s: %s", op, e.Message)
	case e.Message == "":
		return fmt.Sprintf("%s: Keycloak answered %d%s", op, e.Status, note)
	}
	return fmt.Sprintf("%s: Keycloak answered %d: %s%s", op, e.Status, e.Message, note)
}

// Is matches the sentinel errors by status. A failed login and an unconfirmed 404 match none of ErrForbidden, ErrNotFound and
// ErrConflict: what they say is not about the object of the call.
func (e *Error) Is(target error) bool {
	if target == ErrForbidden && (e.ProbeForbidden || e.NoView) {
		return true
	}
	if target == ErrUnusable {
		return e.Unusable
	}
	if (e.Login || e.Unconfirmed) && (target == ErrForbidden || target == ErrNotFound || target == ErrConflict) {
		return false
	}
	switch target {
	case ErrUnauthorized:
		return e.Status == http.StatusUnauthorized
	case ErrAccountDisabled:
		return e.Disabled
	case ErrForbidden:
		return e.Status == http.StatusForbidden
	case ErrNotFound:
		return e.Status == http.StatusNotFound
	case ErrConflict:
		return e.Status == http.StatusConflict
	}
	return false
}

// RealmListRefused tells a 404 whose probe Keycloak refused, or answered with no realm (ProbeForbidden): the client of the operator
// sees no realm, so the 404 is probably right, and cannot be confirmed.
func RealmListRefused(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.ProbeForbidden
}

// ListedNotFound tells a 404 of a realm that the list of the realms shows (ProbeListed): something in front of Keycloak answered,
// and the realm is there. Nothing may be made, recorded or ended on it (F2 of lsn-security's review of d8d13f21). Any other
// unconfirmed 404 is not one (S1 of lsn-main's review of f684f820).
func ListedNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound && e.Unconfirmed && e.ProbeListed && !e.Login
}

// RealmNotFoundAnswer tells the 404 that Keycloak itself gives for a realm that is not there: its Admin API checks the token
// first (401 when it is not good), then answers {"error":"Realm not found."} in JSON. No page of a proxy looks like that, so it
// proves that the Admin API took the token. The gates before a step that cannot be undone take it, or a confirmed 404, and nothing
// else (lsn-main's decision on the review of a979a23f). A Keycloak that changes that text keeps the gates closed, and so does a list
// of the realms that names the realm of that 404 (S6 of lsn-main's review of 374d9fdb).
func RealmNotFoundAnswer(err error) bool {
	var e *Error
	// An allow-list of what the list of the realms may have answered (F-A of lsn-main's verdict on ef05e0d1): it confirmed the 404,
	// or Keycloak refused it with its own JSON 403. A list that got 401, a refused login, a 404, a 5xx or no answer, that names the
	// realm, that is empty, a page, a 403 page, or over its bounds proves nothing: no gate reads ProbeOverBounds.
	return errors.As(err, &e) && e.AdminNotFound && e.Status == http.StatusNotFound && !e.Login &&
		(!e.Unconfirmed || e.ProbeForbiddenJSON)
}

// maxErrorBody bounds the error body that errorFields decodes: Keycloak's error object is under 1 KiB, and
// a larger body is decoded by no one, outside the slot of the large answers (C2 of lsn-main's verdict on 2fbec518).
const maxErrorBody = 4 << 10

// errorMessage is the "error" member of a body that is Keycloak's own error, or "". Keycloak's error is a JSON object whose keys are
// "error", a non-empty JSON string (its error handler always writes one), and, maybe, "error_description", a string or null. A body
// over maxErrorBody, {}, {"message":...}, {"Error":...} (a map, so the case of a key counts), the body of Spring, {"error":5},
// {"error":null} or {"error":""} is not one; of members written twice, the last counts, as encoding/json reads them (F1 and F2 of
// lsn-main's list on 2fbec518).
func errorMessage(body []byte) string {
	msg, _ := errorFields(body)
	return msg
}

// errorFields are the "error" and the "error_description" of Keycloak's own error (errorMessage), or "", "".
func errorFields(body []byte) (msg, description string) {
	if len(body) > maxErrorBody {
		return "", ""
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return "", ""
	}
	for key, raw := range obj {
		switch key {
		case "error":
		case "error_description":
			if i := skipSpace(raw, 0); i >= len(raw) || raw[i] != '"' && raw[i] != 'n' {
				return "", "" // a string, or null
			}
		default:
			return "", ""
		}
	}
	raw := obj["error"]
	// Defence only: the decode into a string below already refuses a number or an object, and null leaves msg empty.
	if i := skipSpace(raw, 0); i >= len(raw) || raw[i] != '"' {
		return "", ""
	}
	if json.Unmarshal(raw, &msg) != nil || msg == "" {
		return "", ""
	}
	_ = json.Unmarshal(obj["error_description"], &description) // a string, or null: ""
	return msg, description
}

// ClientGone tells a login that Keycloak refused as it refuses a client that is gone or disabled: a 401 of the token endpoint whose
// body is Keycloak's own error, invalid_client (F4' and A1 of lsn-main's rulings on f8cb1241). The code is read from the body
// (errorMessage), never from a reason phrase or another shape.
func ClientGone(err error) bool { return loginRefusedWith(err, "invalid_client") }

// CredentialsRefused tells a login whose credentials Keycloak refuses: a client that is gone (invalid_client), or one that is there
// with another secret (unauthorized_client, Keycloak 26 for a wrong or expired secret).
func CredentialsRefused(err error) bool {
	return loginRefusedWith(err, "invalid_client") || loginRefusedWith(err, "unauthorized_client")
}

func loginRefusedWith(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Login && e.Status == http.StatusUnauthorized && e.LoginError == code
}

// LoginCode is the OAuth 2.0 code of the body of a refused login when it is one of the closed list of RFC 6749 (oauthErrorCode), or
// "": a text that a condition may carry, unlike LoginError itself.
func LoginCode(err error) string {
	var e *Error
	if errors.As(err, &e) && e.Login && oauthErrorCode(e.LoginError) {
		return e.LoginError
	}
	return ""
}

// AdminAPIRefused tells a 401 of the Admin API that is Keycloak's own: its error object says "HTTP 401 Unauthorized", as the 404 of a
// realm says "Realm not found." (A3 of lsn-main's rulings on f8cb1241). An RFC 6750 invalid_token of something in front is not.
func AdminAPIRefused(err error) bool {
	var e *Error
	return errors.As(err, &e) && !e.Login && e.Status == http.StatusUnauthorized && e.KeycloakError == "HTTP 401 Unauthorized"
}

// realmNotFoundText is the "error" of Keycloak's own JSON 404 of a realm that is not there.
const realmNotFoundText = "Realm not found."

// keycloakRealmNotFound tells Keycloak's own error whose "error" is "Realm not found." exactly.
func keycloakRealmNotFound(body []byte) bool { return errorMessage(body) == realmNotFoundText }

// NoAnswer tells an error where Keycloak gave no answer: a transport error, the end of the request, a gateway status, or a 404 whose
// probe got no answer. An answer that the operator refuses (over its bounds, a redirect) is not one (S6 of lsn-main's review).
func NoAnswer(err error) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.ProbeUnanswered || !e.Unusable && e.Status >= http.StatusBadGateway && e.Status <= http.StatusGatewayTimeout
	}
	// Only an error of a request to Keycloak, as the client wraps it: an error of the Kubernetes API is no word about Keycloak (S3
	// of lsn-main's review of 374d9fdb).
	var capped *cappedError
	if !errors.As(err, &capped) {
		return false
	}
	var ue *url.Error
	return errors.As(capped.err, &ue) || errors.Is(capped.err, context.DeadlineExceeded) || errors.Is(capped.err, context.Canceled)
}

// TransportError is the error that the client gives for a request of op that Keycloak did not answer (err, an error of the HTTP
// client or of the context): what a fake of Keycloak returns for one.
func TransportError(op string, err error) error {
	return &cappedError{op: op, err: err}
}

// ProbeAnswered tells a 404 whose list of the realms answered as Keycloak does: it names the realm, or it is a JSON list over its
// bounds (a page, an object or a body that is not JSON is not): the token of the operator is good, so the Admin API works, for the
// readiness only (lsn-main's review of 2cfb85af, S1; lsn-security's R11 on ef05e0d1). No gate reads it.
func ProbeAnswered(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound && e.Unconfirmed && !e.Login && (e.ProbeListed || e.ProbeOverBounds)
}

// maxMessage bounds the text that an answer of Keycloak, or of something in front of it, puts into an Error: it reaches the
// conditions (32768 bytes at most, or the status write fails) and the logs (F7 of lsn-security's review of d8d13f21).
const maxMessage = 256

// capMessage cuts a text that comes from an answer to maxMessage bytes, on a rune boundary.
func capMessage(m string) string {
	if len(m) > 4*maxMessage {
		m = m[:4*maxMessage] // the cut below keeps a rune whole; what is past it is never read
	}
	m = SafeText(m)
	if len(m) <= maxMessage {
		return m
	}
	cut := maxMessage - len("…") // the ellipsis is within the bound
	for cut > 0 && !utf8.RuneStart(m[cut]) {
		cut--
	}
	return m[:cut] + "…"
}

// SafeText is v as valid UTF-8, without control and format characters: no line break, no bidirectional override and no zero
// width character of an answer, or of a value that a team wrote, reaches a condition or a log line as it is (S7 of lsn-main's
// review of 374d9fdb).
func SafeText(v string) string {
	v = strings.ToValidUTF8(v, "\uFFFD")
	if !strings.ContainsFunc(v, unsafeRune) {
		return v
	}
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return -1
		}
		return r
	}, v)
}

// unsafeRune is a control or format character, or a line or paragraph separator (U+2028, U+2029: S10 of lsn-security's R11 on
// ef05e0d1), which would start a line of its own in a condition.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
}

// wrap turns an error of gocloak into an *Error for an HTTP status, and adds op to any other error, its text cut by capMessage: a
// decode error of a 2xx keeps the whole literal of a number that overflows (S3 of lsn-main's review of f684f820).
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	var mine *Error
	if errors.As(err, &mine) {
		return err
	}
	var refused *refusedStatus
	if errors.As(err, &refused) {
		// The error of the HTTP client names the URL of the request, which a condition that teams read must not (S1 of lsn-main's
		// review of 374d9fdb): the status says enough.
		return &Error{Op: op, Status: refused.status, Message: "an answer that the operator does not take (a redirect is not followed)"}
	}
	if errors.Is(err, ErrUnusable) {
		var ue *unusableError
		over := errors.As(err, &ue) && ue.overBounds
		return &Error{Op: op, Unusable: true, OverBounds: over, Message: "keycloak gave an answer that the operator does not read " +
			"(over its bounds, compressed, or not JSON)"}
	}
	var api *gocloak.APIError
	if errors.As(err, &api) && api.Code != 0 {
		return &Error{Op: op, Status: api.Code, Message: capMessage(api.Message)}
	}
	return &cappedError{op: op, err: err}
}

// cappedError is an error that is not a status of Keycloak, with its text cut by capMessage; errors.Is and errors.As still reach
// the error under it.
type cappedError struct {
	op  string
	err error
}

func (e *cappedError) Error() string { return capMessage(e.op) + ": " + capMessage(e.err.Error()) }

func (e *cappedError) Unwrap() error { return e.err }
