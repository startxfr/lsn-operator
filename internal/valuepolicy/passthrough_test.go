/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package valuepolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// intentionallyOpen are the tails of the pass-through paths that a release may allow: the chart copies the map to a manifest as it
// is, and what a user can put there is a size or a rollout strategy, not something that runs, a host, a Secret or a place. Each one
// was read in the charts that copy it. A path of the lists that is neither forbidden nor ends with one of these fails the test: a new
// door is a decision, taken by naming it here with its reason.
var intentionallyOpen = map[string]string{
	"resources":          "the requests and limits of a container: quantities, which the API server checks",
	"resources.limits":   "quantities",
	"resources.requests": "quantities",
	"strategy":           "the rollout strategy of a Deployment (maxSurge, maxUnavailable)",
}

// openGaps are the pass-through paths that a release can allow today and should not: a user who sets them runs a command of their
// own (the cron jobs), sets the options of the scanner of a Suite (the JSON of the file scanner), or turns the scanning of clamd down
// (the whole clamav.conf, of which only clamav.extraConf.AlertEncrypted* is meant to be a team's). No release allows them yet. The
// test records them so that a new door cannot join them unnoticed, and fails when one is closed: remove it here then. Closing them is
// a decision of the policy (a part of forbiddenParts or a rule of CheckAllowed), not of this test.
var openGaps = map[string]string{
	"cronjobs":               "the cron jobs: a name, a schedule and the command to run",
	"fileScanner.parameters": "the parameters of the malware detection, merged into the JSON that the backend reads",
	"clamav.conf":            "the options of clamd, which the chart maps to CLAMD_CONF_<option>",
}

// TestPassThroughPathsOfTheChartsAreClosed checks the maps and lists that the charts of the forks (Docs, Drive, the file scanner) copy
// to a manifest as they are, against what a suite release may allow (ADR-0029). The lists in testdata come from
// hack/chart-scalars-fuzz.py --passthrough-out, run on each chart with every feature on: the paths where a key put in a map, or an
// item put in a list, reached a manifest. CheckAllowed is what Parse applies to every path of allowedValues, so a path that it refuses
// cannot be allowed by a release; the renderer refuses the same leaves when a user sets them.
func TestPassThroughPathsOfTheChartsAreClosed(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "passthrough-*.txt"))
	if err != nil || len(files) != 3 {
		t.Fatalf("want the lists of three charts in testdata, got %v (%v)", files, err)
	}
	used, usedGaps := map[string]bool{}, map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		paths := strings.Fields(string(data))
		if len(paths) < 30 {
			t.Errorf("%s lists %d paths: a list that short was not made by the script", file, len(paths))
		}
		for _, p := range paths {
			if CheckAllowed(p) != nil {
				continue
			}
			if tail := gapTail(p); tail != "" {
				usedGaps[tail] = true
				continue
			}
			tail := openTail(p)
			if tail == "" {
				t.Errorf("%s: a release may allow %q, which the chart copies to a manifest as it is: forbid its key, or name it in intentionallyOpen with its reason", file, p)
				continue
			}
			used[tail] = true
		}
	}
	for tail := range openGaps {
		if !usedGaps[tail] {
			t.Errorf("openGaps names %q, which no open pass-through path ends with any more: it is closed, remove it", tail)
		}
	}
	for tail := range intentionallyOpen {
		if !used[tail] {
			t.Errorf("intentionallyOpen names %q, which no open pass-through path ends with: remove it", tail)
		}
		if Forbidden(strings.Split("x."+tail, ".")) != "" {
			t.Errorf("intentionallyOpen names %q, which is forbidden: remove it", tail)
		}
	}
}

// openTail is the entry of intentionallyOpen that a path ends with (the longest), or "".
func openTail(p string) string {
	keys := strings.Split(p, ".")
	for n := min(2, len(keys)); n >= 1; n-- {
		if _, ok := intentionallyOpen[strings.Join(keys[len(keys)-n:], ".")]; ok {
			return strings.Join(keys[len(keys)-n:], ".")
		}
	}
	return ""
}

// gapTail is the entry of openGaps that a path ends with, or "".
func gapTail(p string) string {
	for tail := range openGaps {
		if p == tail || strings.HasSuffix(p, "."+tail) {
			return tail
		}
	}
	return ""
}
