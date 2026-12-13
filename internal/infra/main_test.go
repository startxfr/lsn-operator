/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"os"
	"testing"
)

// The checks of the tests dial servers on the loopback; the tests of the guard turn it back on.
func TestMain(m *testing.M) {
	allowLocalDial, allowPlainOpenSearch = true, true
	os.Exit(m.Run())
}
