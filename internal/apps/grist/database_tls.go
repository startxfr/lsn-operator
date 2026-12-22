/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"errors"
	"fmt"
)

// The two TLS modes of the connection to PostgreSQL that Grist accepts. The pg driver maps the other libpq modes in its own way and takes an unknown one for cleartext, so the set is closed.
const (
	SSLVerifyFull = "verify-full"
	SSLDisable    = "disable"

	// DatabaseCADir is where the CA of the database is mounted in every Grist pod, read-only, and PGSSLROOTCERT names its file (the fork gives that CA to the connection to PostgreSQL only).
	DatabaseCADir = "/etc/lsn/db-ca"
	// EnvSSLMode and EnvSSLRootCert are read by pg, not by Grist: PGSSLMODE by pg itself, PGSSLROOTCERT by the fork (app/server/lib/dbSsl.ts).
	EnvSSLMode     = "PGSSLMODE"
	EnvSSLRootCert = "PGSSLROOTCERT"
)

// ErrDatabaseCAPending says that the CA of the PostgreSQL of the Suite is not there yet: the app waits, it is not refused.
var ErrDatabaseCAPending = errors.New("the CA of the PostgreSQL of the Suite is not there yet (CloudNativePG has not made it): Grist waits for it, and never connects without checking the certificate")

// ErrDatabaseSecretNotTheSuites says that this Grist is the Suite's, and that the database Secret that it names is not the one that the Suite wrote for it (it is not controlled by that Suite, or has
// another name): the app waits for the Suite to write it again, and never falls back to the rules of an external database, which would honour an sslmode of that Secret.
var ErrDatabaseSecretNotTheSuites = errors.New("the database Secret is not the one that the Suite wrote for this Grist (it is not controlled by the Suite, or it is not under the name that the Suite records): " +
	"Grist waits for the Suite to write it again, and does not take its sslmode as a choice")

// DatabaseOrigin says whose database this is, from the owner of the Grist and the controller of the Secret, never from a label or from the Secret's content.
type DatabaseOrigin int

const (
	// DatabaseExternal is the database of a Grist that no Suite made: the Secret is the customer's and its sslmode is read (only two values are accepted).
	DatabaseExternal DatabaseOrigin = iota
	// DatabaseOfTheSuite is the database that the Suite of this Grist wrote the Secret for: always verify-full.
	DatabaseOfTheSuite
	// DatabaseSecretNotTheSuites is a Grist of a Suite whose database Secret is not the Suite's: nothing is decided, the app waits.
	DatabaseSecretNotTheSuites
	// DatabaseOfTheSuiteExternal is the Secret of the Suite when its effective PostgreSQL component (the Suite's own, else the SuitePlatform's) is an external server: the mode is the one that component
	// sets (given as the sslmode argument of DatabaseTLS), never the one in the Secret; the CA is the ca.crt that the Suite copied from caSecretRef.
	DatabaseOfTheSuiteExternal
)

// ErrExternalCAPending says that the external PostgreSQL of the effective component asks for verify-full and the connection Secret holds no CA yet: the app waits. No word of CloudNativePG: nothing of it is involved.
var ErrExternalCAPending = errors.New("the PostgreSQL of the Suite is an external server that is checked with verify-full, and the connection Secret has no ca.crt yet (the CA Secret of the PostgreSQL component, caSecretRef): " +
	"Grist waits for it, and never connects without checking the certificate")

// DatabaseTLS decides the TLS of the connection to PostgreSQL (ADR-0031, WP-0014 T13). The operator decides, the Secret does not choose:
//   - the PostgreSQL of the Suite (the Secret is the one that the Suite wrote): always verify-full against the CA of that Secret. An edit of the sslmode of the Secret, to disable or anything else,
//     does not downgrade the connection; with no CA yet the app waits (ErrDatabaseCAPending);
//   - a Grist of a Suite whose database Secret is not the Suite's: the app waits (ErrDatabaseSecretNotTheSuites), the external rules are never applied to it;
//   - an external database: the sslmode of the Secret, and only verify-full with a CA, or an explicit disable with no CA (the connection is then in cleartext, which the status says). Every
//     other value is refused: no prefer, require, verify-ca, allow or no-verify, and a missing sslmode is not disable.
//
// The CA is the ca.crt of the connection Secret, mounted from that Secret and given to the connection to PostgreSQL only; it is never merged with the CA of the identity provider. The refusal names
// the class of the sslmode, never its value: a value of the Secret must not reach a status that people without access to the Secret can read.
func DatabaseTLS(sslmode string, hasCA bool, origin DatabaseOrigin) (string, error) {
	switch origin {
	case DatabaseSecretNotTheSuites:
		return "", ErrDatabaseSecretNotTheSuites
	case DatabaseOfTheSuite:
		if !hasCA {
			return "", ErrDatabaseCAPending
		}
		return SSLVerifyFull, nil
	case DatabaseOfTheSuiteExternal:
		return externalPlatformTLS(sslmode, hasCA)
	case DatabaseExternal:
	default:
		return "", fmt.Errorf("unknown origin of the database: %d", origin)
	}
	switch {
	case sslmode == SSLVerifyFull && hasCA:
		return SSLVerifyFull, nil
	case sslmode == SSLDisable && !hasCA:
		return SSLDisable, nil
	}
	what := "no sslmode"
	switch {
	case sslmode != "" && hasCA:
		what = "an sslmode that does not go with a ca.crt (only verify-full does)"
	case sslmode != "":
		what = "an sslmode that does not go without a ca.crt (verify-full needs one, and only disable goes without)"
	case hasCA:
		what = "a ca.crt and no sslmode"
	}
	return "", fmt.Errorf("the database Secret holds %s: Grist accepts only sslmode verify-full with a ca.crt, or an explicit sslmode disable with no ca.crt "+
		"(a connection in cleartext); the other libpq modes mean something else for its driver, and a missing sslmode is not disable", what)
}

// externalPlatformTLS maps the sslMode that the effective PostgreSQL component of an external server sets (the choice of the administrator who wrote it: the Suite's own component, else the SuitePlatform's;
// never the Secret's) to what Grist does. The mapping is closed and nothing is changed in silence: verify-full with a CA is verify-full; disable is disable (an explicit choice, the condition says that it is
// cleartext); require is refused, because the driver of Grist reads it as a full check and the component did not ask for one; verify-ca is refused with "set verify-full"; any other value is refused.
func externalPlatformTLS(platformMode string, hasCA bool) (string, error) {
	switch platformMode {
	case SSLVerifyFull:
		if !hasCA {
			return "", ErrExternalCAPending
		}
		return SSLVerifyFull, nil
	case SSLDisable:
		return SSLDisable, nil
	case "require":
		return "", fmt.Errorf("the effective PostgreSQL component (of the Suite, or else of the platform) sets sslMode require: Grist refuses it (the driver of Grist would read it as a full check of the certificate, which the component did not ask for); " +
			"set verify-full with the CA of the server, or disable if the server is meant to be in cleartext")
	case "verify-ca":
		return "", fmt.Errorf("the effective PostgreSQL component sets sslMode verify-ca: Grist refuses it, because it would check more than the component asked for (the host name): set verify-full")
	}
	return "", fmt.Errorf("the effective PostgreSQL component sets an sslMode that Grist does not accept: Grist accepts only verify-full with the CA of the server, or disable; set one of them")
}
