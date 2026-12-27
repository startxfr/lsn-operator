/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 11809675 (zz_revc32_m8_test.go): its helpers and
// TestRevC32TheSourceDigestSeesATextComposedWithNoNewLiteral, as given. Left out: revc32Declarations (the sketch of the rule, now in
// m8Declarations) and the specs on it. Its expected FAIL on 11809675 is the PASS here: the rule is in.
// Reviewer C of lsn-security's round on 11809675 (Q3, M8). Fake data only.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// revc32Digests parses one in-memory file of package controller and returns its M8 digests, as the shipped spec computes them.
func revc32Digests(t *testing.T, src string, of func(*testing.T, string, map[string]*ast.File) map[string]string) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "m8.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return of(t, ".", map[string]*ast.File{"m8.go": f})
}

// revc32Base: a gate, an ask, and a reason that composes them with one literal of its own.
const revc32Base = "package controller\n\n" +
	"const gate = \"if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: \"\n\n" +
	"const ask = \"give an admin in the Secret \"\n\n" +
	"func secretOf(n string) string { return n }\n\n" +
	"func why(n string) string { return gate + ask + secretOf(n) + \" (identity.md)\" }\n"

// revc32Cases are texts that reach a reason with no new string literal: each must change the digests.
var revc32Cases = []struct{ name, src string }{
	{"a new helper with no literal puts the ask without its gate",
		revc32Base + "\nfunc ungated(n string) string { return ask + secretOf(n) }\n"},
	{"the gate dropped from the composition of an existing reason",
		strings.Replace(revc32Base, "return gate + ask + secretOf(n)", "return ask + secretOf(n)", 1)},
	{"a text of rune literals",
		revc32Base + "\nfunc spelled() string { return string([]rune{'a', 'd', 'm', 'i', 'n'}) }\n"},
	{"a text of byte values",
		revc32Base + "\nfunc bytesOf() string { return string([]byte{97, 100, 109, 105, 110}) }\n"},
}

// revc32Same tells two digest maps apart.
func revc32Same(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestRevC32TheSourceDigestSeesATextComposedWithNoNewLiteral (Q3, M8): m8Declarations keys only a declaration that holds a string
// literal, and digests only its string literals. A text composed of existing consts and helpers, a gate dropped from a
// composition, or a text of rune or byte values, changes no digest. Expected: FAILS on 11809675 (4 of 4).
func TestRevC32TheSourceDigestSeesATextComposedWithNoNewLiteral(t *testing.T) {
	before := revc32Digests(t, revc32Base, m8Declarations)
	for _, c := range revc32Cases {
		if revc32Same(before, revc32Digests(t, c.src, m8Declarations)) {
			t.Errorf("M8: %s: no digest changes", c.name)
		}
	}
}
