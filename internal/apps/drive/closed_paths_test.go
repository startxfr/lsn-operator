/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package drive

import (
	"encoding/json"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/startxfr/lsn-operator/internal/valuepolicy"
)

// TestTheValuesOfTheOperatorAreOutsideTheClosedPaths checks that nothing the operator writes into the values of the chart, the
// defaults and the values of a render with the file scanner on, lies under a path that valuepolicy closes to the users
// (backend.cronjobs, malwareDetection.fileScanner.parameters, clamav.conf): closing a path cannot break what the operator renders.
func TestTheValuesOfTheOperatorAreOutsideTheClosedPaths(t *testing.T) {
	for _, openshift := range []bool{false, true} {
		p := testParams(openshift)
		p.Namespace, p.FileScanner = "acme", true
		p.Connections.Apps = &corev1.LocalObjectReference{Name: "acme-drive-apps"}
		values, err := Values(p)
		if err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]map[string]any{"Values": values, "Defaults": Defaults()} {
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
