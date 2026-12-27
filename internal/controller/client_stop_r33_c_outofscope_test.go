/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer C of its round on 46671af9 (Q2, M8 out of scope), read-only tree
// of reviewer C, file zz_revc33_outofscope_test.go: C33-F1 and C33-F3 of its addendum to
// lsn-main's round-32 verdict. Fake data only. Adapted anchor: the digests of revc33ReachDigests are taken again on this fold.

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// revc33ReachDirs are the out-of-scope packages whose texts reach IdentityReady of the platform (and so the copy of a Suite):
// internal/platform through KeycloakMissing (suiteplatform_controller.go, ProviderMissing) and databaseProviderMissing
// (suiteplatform_identity.go, ProviderMissing); internal/infra through ClusterReady (suiteplatform_identity.go, DatabaseUnavailable).
var revc33ReachDirs = []string{filepath.Join("..", "platform"), filepath.Join("..", "infra"), filepath.Join("..", "access")}

// revc33ReachDigests: one digest per package, of every M8 digest of its non-test files (sorted keys), taken on 46671af9. Each entry
// is {digest, package}, the digest first as in the M8 table: a package name such as "access" before a digest reads as a key to
// gitleaks.
var revc33ReachDigests = func() map[string]string {
	out := map[string]string{}
	for _, e := range [][2]string{
		{"458d9c36641e48c1073a95aa7bf4287cabd4360ab8eb1a1a44f7aab56f019f13", "platform"},
		{"e963df2630aeeaa1646f758d5885f28ab27a88d9c19796a6c7c77609c0793bc6", "infra"},
		// Added (C34-7 of lsn-security's R11 on 6270e979), taken on the M3 fold once its refusals were read whole.
		{"3d25618e71d6f78578ed5bc5486acbf0e6bc70f2f20b7f1695a3c4dfae119761", "access"},
	} {
		out[e[1]] = e[0]
	}
	return out
}()

// revc33PackageDigest is one digest of every M8 digest of the non-test files of dir.
func revc33PackageDigest(t *testing.T, dir string) (string, int) {
	t.Helper()
	got := m8Declarations(t, dir, m8Parse(t, dir))
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k + "\x00" + got[k] + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil)), len(keys)
}

// TestRevC33TheOutOfScopeTextsThatReachIdentityReadyAreDigested (the closing rule proposed for Q2g/Q2h2, as a sketch): the texts of
// internal/platform and internal/infra reach IdentityReady, so a change of any of their literals or names fails here until it is read.
// PASSES on 46671af9; FAILS with Q2g (an ask in the KeycloakMissing text) and Q2h2 (a new package imported by internal/platform).
func TestRevC33TheOutOfScopeTextsThatReachIdentityReadyAreDigested(t *testing.T) {
	for _, dir := range revc33ReachDirs {
		got, n := revc33PackageDigest(t, dir)
		name := filepath.Base(dir)
		t.Logf("%s: %d keys, digest %s", name, n, got)
		if want := revc33ReachDigests[name]; got != want {
			t.Errorf("%s: the texts changed, read them whole, then update the digest: %q", name, got)
		}
	}
}

// TestRevC33EveryModulePackageThatTheM8PackagesReachIsNamed (Q2h2): the import rule of the shipped spec reads the imports of the M8
// packages only; a package of the module imported by an out-of-scope package is not named anywhere. This walks every import of the
// module reachable from the M8 packages and asks each to be in m8Packages or m8OutOfScope.
func TestRevC33EveryModulePackageThatTheM8PackagesReachIsNamed(t *testing.T) {
	const module = "github.com/startxfr/lsn-operator/"
	in := map[string]bool{"internal/controller": true}
	for _, dir := range m8Packages[1:] {
		in["internal/"+filepath.Base(dir)] = true
	}
	seen := map[string]bool{}
	queue := []string{"internal/controller", "internal/identity", "internal/keycloak"}
	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		if seen[rel] {
			continue
		}
		seen[rel] = true
		dir := filepath.Join("..", "..", filepath.FromSlash(rel))
		for p, f := range m8Parse(t, dir) {
			for _, imp := range f.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.HasPrefix(path, module) {
					continue
				}
				next := strings.TrimPrefix(path, module)
				if _, named := m8OutOfScope[next]; !in[next] && !named {
					t.Errorf("%s (reached from the M8 packages through %s) imports %s, named nowhere", p, rel, next)
				}
				queue = append(queue, next)
			}
		}
	}
	t.Logf("%d packages of the module reached", len(seen))
}
