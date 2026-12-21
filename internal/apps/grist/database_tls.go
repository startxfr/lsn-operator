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

// DatabaseTLS decides the TLS of the connection to PostgreSQL (ADR-0031, WP-0014 T13). The operator decides, the Secret does not choose:
//   - the PostgreSQL of the Suite (the Secret is the one that the Suite wrote): always verify-full against the CA of that Secret. An edit of the sslmode of the Secret, to disable or anything else,
//     does not downgrade the connection; with no CA yet the app waits (ErrDatabaseCAPending);
//   - an external database: the sslmode of the Secret, and only verify-full with a CA, or an explicit disable with no CA (the connection is then in cleartext, which the status says). Every
//     other value is refused: no prefer, require, verify-ca, allow or no-verify, and a missing sslmode is not disable.
//
// The CA is the ca.crt of the connection Secret, mounted from that Secret and given to the connection to PostgreSQL only; it is never merged with the CA of the identity provider.
func DatabaseTLS(sslmode string, hasCA, ofTheSuite bool) (string, error) {
	if ofTheSuite {
		if !hasCA {
			return "", ErrDatabaseCAPending
		}
		return SSLVerifyFull, nil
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
		what = fmt.Sprintf("sslmode %q and a ca.crt", sslmode)
	case sslmode != "":
		what = fmt.Sprintf("sslmode %q and no ca.crt", sslmode)
	case hasCA:
		what = "a ca.crt and no sslmode"
	}
	return "", fmt.Errorf("the database Secret holds %s: Grist accepts only sslmode verify-full with a ca.crt, or an explicit sslmode disable with no ca.crt "+
		"(a connection in cleartext); the other libpq modes mean something else for its driver, and a missing sslmode is not disable", what)
}
