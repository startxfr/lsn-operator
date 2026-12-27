/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security (round 34), file zz_revc34_m8_test.go. Adapted anchors: TestRevC34M8ShapesOfAText
// (N1) and TestRevC34TheNameExemptionIsOneCommand (N3) are left out, with their helpers revc34M8Base and revc34Tag21 and the import
// regexp: lsn-main puts the NITs of lsn-security on its v0.12 list.
// Reviewer C of lsn-security, round on 6270e979 (QC2): shapes of a text that the rule of m8Declarations must see, on in-memory
// sources: C33-F4 (the integers of a text) and the elements of the rule. Fake data only.

import (
	"strings"
	"testing"
)

// TestRevC34NoReachPackageEmbedsAFile: TestNoM8PackageEmbedsAFile reads the M8 packages only; the texts of internal/platform and
// internal/infra are digested too (C33-F1), so a text read from an embedded file there would change with no digest change.
// Today neither embeds a file: this passes, and pins it.
func TestRevC34NoReachPackageEmbedsAFile(t *testing.T) {
	for _, dir := range revc33ReachDirs {
		for p, f := range m8Parse(t, dir) {
			for _, g := range f.Comments {
				for _, c := range g.List {
					if strings.HasPrefix(c.Text, "//go:embed") {
						t.Errorf("%s: %s: an embedded file is outside the digest of %s", p, c.Text, dir)
					}
				}
			}
		}
	}
}
