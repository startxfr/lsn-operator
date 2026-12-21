/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import "fmt"

// CheckDatabaseTLS refuses a database Secret whose TLS Grist cannot use (ADR-0031). Grist reaches PostgreSQL through TypeORM, which passes no ssl
// option, so the pg driver reads only PGSSLMODE from the environment: it ignores the CA (PGSSLROOTCERT is not read), it checks the certificate against the
// trust store of Node, and a sslmode that it does not know (allow, a typo) silently means cleartext. The pods set no PGSSLMODE today, so a Secret that asks for
// TLS would be ignored and the connection would stay in cleartext. Never a silent fallback: only an explicit sslmode=disable with no CA passes, and a missing
// sslmode does not mean disable (the Suite writes verify-full unless its author says otherwise). Everything else makes the app wait, with a condition, until the
// support exists (WP-0014, task T13).
func CheckDatabaseTLS(sslmode string, hasCA bool) error {
	if sslmode == "disable" && !hasCA {
		return nil
	}
	what := "no sslmode"
	switch {
	case sslmode != "" && hasCA:
		what = fmt.Sprintf("sslmode %q and a ca.crt", sslmode)
	case sslmode != "":
		what = fmt.Sprintf("sslmode %q", sslmode)
	case hasCA:
		what = "a ca.crt and no sslmode"
	}
	return fmt.Errorf("the database Secret holds %s, and Grist cannot use TLS yet: its driver ignores the CA and reads only PGSSLMODE, so the connection would be in cleartext; "+
		"only an explicit sslmode of disable (no CA) is accepted until the support of database TLS in Grist exists", what)
}
