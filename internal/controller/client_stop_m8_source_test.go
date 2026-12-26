/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// M8 of lsn-main's verdict on 55ee97a5, in the fail-closed scope of lsn-security that lsn-main adopted: the digest condition of the
// user's rule holds for every operator text, not only for the states of the matrix. Every string literal (the value of every const
// included) of the non-test Go files of internal/controller and internal/identity (the ready text of identity.KeycloakReady among
// them; the transport notes, tls.Note and the notes of suiteplatform_identity.go, are in internal/controller) is digested, one digest
// per declaration, in source order. Nothing decides what "reaches" a condition, a note or an event: a new literal is in by default.
// The only way out is m8Excluded, a list of exact literals, each with its reason; a new entry is a visible diff for review.

import (
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// m8Packages are the directories whose non-test Go files are digested, relative to this package.
var m8Packages = []string{".", filepath.Join("..", "identity")}

// m8Excluded are the exact literals (their value, unquoted) that the digest skips, each with its reason. It is empty: every literal
// is in, annotation and label names, keys, field paths and log keys included.
var m8Excluded = map[string]string{}

// m8Declarations returns, for each top-level declaration of the non-test Go files of dir that holds a string literal, its key
// ("<package dir>/<file>: <name>") and the digest of its literals, in source order.
func m8Declarations(t *testing.T, dir string, files map[string]*ast.File) map[string]string {
	t.Helper()
	out := map[string]string{}
	pkg := filepath.Base(dir)
	if dir == "." {
		pkg = "controller"
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		f := files[name]
		seen := map[string]int{}
		for _, decl := range f.Decls {
			for _, unit := range m8Units(decl) {
				var vals []string
				ast.Inspect(unit.node, func(n ast.Node) bool {
					lit, ok := n.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						return true
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatalf("%s: %s: cannot unquote %s: %v", name, unit.name, lit.Value, err)
					}
					if _, skip := m8Excluded[v]; !skip {
						vals = append(vals, v)
					}
					return true
				})
				if len(vals) == 0 {
					continue
				}
				key := pkg + "/" + filepath.Base(name) + ": " + unit.name
				seen[key]++
				if seen[key] > 1 {
					key += " #" + strconv.Itoa(seen[key])
				}
				sum := sha256.Sum256([]byte(strings.Join(vals, "\x00")))
				out[key] = hex.EncodeToString(sum[:])
			}
		}
	}
	return out
}

type m8Unit struct {
	name string
	node ast.Node
}

// m8Units splits a declaration into the units that get a digest: a function or a method, each spec of a group of imports, consts,
// vars or types.
func m8Units(decl ast.Decl) []m8Unit {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		name := d.Name.Name
		if d.Recv != nil && len(d.Recv.List) == 1 {
			typ := d.Recv.List[0].Type
			if s, ok := typ.(*ast.StarExpr); ok {
				typ = s.X
			}
			if id, ok := typ.(*ast.Ident); ok {
				name = id.Name + "." + name
			}
		}
		return []m8Unit{{"func " + name, d}}
	case *ast.GenDecl:
		var units []m8Unit
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.ImportSpec:
				units = append(units, m8Unit{"import", s})
			case *ast.TypeSpec:
				units = append(units, m8Unit{"type " + s.Name.Name, s})
			case *ast.ValueSpec:
				var ids []string
				for _, id := range s.Names {
					ids = append(ids, id.Name)
				}
				units = append(units, m8Unit{d.Tok.String() + " " + strings.Join(ids, ","), s})
			}
		}
		return units
	}
	return []m8Unit{{"decl", decl}}
}

// m8Source parses the non-test Go files of every directory of m8Packages and returns the digests of their declarations.
func m8Source(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range m8Packages {
		fset := token.NewFileSet()
		paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]*ast.File{}
		for _, p := range paths {
			if strings.HasSuffix(p, "_test.go") {
				continue
			}
			src, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			f, err := parser.ParseFile(fset, p, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			files[p] = f
		}
		if len(files) == 0 {
			t.Fatalf("setup: no Go file in %s", dir)
		}
		for k, v := range m8Declarations(t, dir, files) {
			out[k] = v
		}
	}
	return out
}

// TestEveryLiteralOfTheOperatorSourceIsInADigest (M8): every declaration of the non-test sources that holds a string literal has its
// digest in m8SourceDigests, and every entry of m8SourceDigests names a declaration that is there. A text that changes, a new helper
// with a new text, a removed one: each fails here until the declaration is read whole and its digest is taken again.
func TestEveryLiteralOfTheOperatorSourceIsInADigest(t *testing.T) {
	got := m8Source(t)
	if len(got) < 200 {
		t.Fatalf("setup: only %d declarations with a literal", len(got))
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		want, ok := m8SourceDigests[k]
		switch {
		case !ok:
			t.Errorf("new declaration with a literal, read it whole, then add its digest: {%q, %q},", got[k], k)
		case want != got[k]:
			t.Errorf("the literals of a declaration changed, read it whole, then update its digest: {%q, %q},", got[k], k)
		}
	}
	for k := range m8SourceDigests {
		if _, ok := got[k]; !ok {
			t.Errorf("a digest names no declaration of the source (removed or renamed): %q", k)
		}
	}
	t.Logf("%d declarations with a literal, %d literals excluded by m8Excluded", len(got), len(m8Excluded))
}

// TestTheSourceDigestSeesANewHelperThatNoStateReaches (M8, its mutant): a source with a new helper whose fmt.Sprintf text no state
// reaches gets a new key, and a changed literal a new digest.
func TestTheSourceDigestSeesANewHelperThatNoStateReaches(t *testing.T) {
	const base = "package controller\n\nimport \"fmt\"\n\nconst gate = \"keep it, tell the owner and stop there\"\n\n" +
		"func why(n string) string { return fmt.Sprintf(\"the client %s: \", n) + gate }\n"
	digests := func(src string) map[string]string {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "m8.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		return m8Declarations(t, ".", map[string]*ast.File{"m8.go": f})
	}
	before := digests(base)
	helper := digests(base + "\nfunc unreached(n string) string { return fmt.Sprintf(\"give an admin in %s\", n) }\n")
	if _, ok := helper["controller/m8.go: func unreached"]; !ok || len(helper) != len(before)+1 {
		t.Errorf("a new helper with a text is not a new key: %v", helper)
	}
	changed := digests(strings.Replace(base, "stop there", "stop there; then give an admin", 1))
	if changed["controller/m8.go: const gate"] == before["controller/m8.go: const gate"] {
		t.Errorf("a changed const keeps its digest")
	}
	split := digests(strings.Replace(base, "\"the client %s: \"", "\"the client \" + \"%s: \"", 1))
	if split["controller/m8.go: func why"] == before["controller/m8.go: func why"] {
		t.Errorf("a literal split in two keeps its digest")
	}
}
