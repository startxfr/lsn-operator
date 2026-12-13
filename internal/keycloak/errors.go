/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"errors"
	"fmt"
	"net/http"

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
}

func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("%s: Keycloak answered %d", e.Op, e.Status)
	}
	return fmt.Sprintf("%s: Keycloak answered %d: %s", e.Op, e.Status, e.Message)
}

// Is matches the sentinel errors by status.
func (e *Error) Is(target error) bool {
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

// wrap turns an error of gocloak into an *Error for an HTTP status, and adds op to a
// transport error.
func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	var mine *Error
	if errors.As(err, &mine) {
		return err
	}
	var api *gocloak.APIError
	if errors.As(err, &api) && api.Code != 0 {
		return &Error{Op: op, Status: api.Code, Message: api.Message}
	}
	return fmt.Errorf("%s: %w", op, err)
}
