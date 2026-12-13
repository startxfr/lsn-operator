/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package trustedroot holds the trusted root of the public-good Sigstore instance that the operator
// verifies the signatures of suite releases against (ADR-0027). It is embedded, so that the operator needs
// no access to the TUF repository: a disconnected cluster verifies too. `make refresh-trusted-root`
// rewrites it at each release, and a test fails when it is older than six months.
package trustedroot

import (
	_ "embed" // the root and its date
	"fmt"
	"strings"
	"time"
)

//go:embed trusted_root.json
var root []byte

//go:embed DATE
var date string

// MaxAge is the age after which the embedded root must be refreshed.
const MaxAge = 6 * 30 * 24 * time.Hour

// JSON is the trusted_root.json of the Sigstore instance.
func JSON() []byte { return root }

// Date is the day the embedded root was downloaded.
func Date() (time.Time, error) {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(date))
	if err != nil {
		return time.Time{}, fmt.Errorf("the date of the embedded trusted root: %w", err)
	}
	return t, nil
}
