/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package filescanner

import (
	"encoding/json"
	"testing"

	"github.com/startxfr/lsn-operator/internal/valuepolicy"
)

// TestTheValuesOfTheOperatorAreOutsideTheClosedPaths checks that nothing the operator writes into the values of the chart lies under a
// path that valuepolicy closes to the users (clamav.conf, backend.cronjobs, malwareDetection.fileScanner.parameters): closing a path
// cannot break what the operator renders.
func TestTheValuesOfTheOperatorAreOutsideTheClosedPaths(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		values, err := Values(testParams(openshift))
		if err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]map[string]any{"Values": values, "Defaults(true)": Defaults(true), "Defaults(false)": Defaults(false)} {
			data, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			var plain map[string]any
			if err := json.Unmarshal(data, &plain); err != nil {
				t.Fatal(err)
			}
			if got := valuepolicy.UnderClosedPaths(plain); len(got) != 0 {
				t.Errorf("openshift=%t: %s of the operator write %v, which a user may not set", openshift, name, got)
			}
		}
	}
}
