/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

// gristFlag names the flag that enables Grist, as the shipped files would spell it.
const gristFlag = "enable-grist"

// TestGristIsOffInEveryShippedManifest (lsn-operator WP-0014, "Ships off"; reviews D-2 and C-F2 of
// lsn-security): the Grist kind is in the API and in the controller behind --enable-grist, off by default.
// main.go declares the flag with the default false and never sets the variable otherwise (read with go/ast:
// one literal, no flag.Set, no write to os.Args, no flag built from two strings, the reconcilers take the variable),
// and no file of the release path turns it on: the manifests, samples and catalog, the workflows, the suite
// releases, hack/ (the release scripts), the Dockerfile and the Makefile, and bundle/ when make bundle ran.
// A YAML file is also decoded, so that an escaped spelling is read as the string it is.
func TestGristIsOffInEveryShippedManifest(t *testing.T) {
	checkMainDeclaresGristOff(t)
	read := 0
	check := func(path string) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		read++
		if bytes.Contains(b, []byte(gristFlag)) {
			t.Errorf("%s names --%s: Grist ships off", path, gristFlag)
		}
		if ext := filepath.Ext(path); ext == ".yaml" || ext == ".yml" {
			for _, s := range yamlStrings(t, path, b) {
				if strings.Contains(s, gristFlag) {
					t.Errorf("%s holds a string that names --%s: Grist ships off", path, gristFlag)
				}
			}
		}
	}
	for _, file := range []string{"Dockerfile", "Makefile"} {
		check(filepath.Join("..", file))
	}
	for _, dir := range []string{"config", "catalog", "bundle", ".github", "releases", "hack"} {
		before := read
		err := filepath.WalkDir(filepath.Join("..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				check(path)
			}
			return nil
		})
		switch {
		case dir == "bundle" && errors.Is(err, fs.ErrNotExist): // bundle/ exists only once make bundle ran
		case err != nil:
			t.Fatal(err)
		case read == before:
			t.Errorf("%s/ holds no file: the shipped files were not found", dir)
		}
	}
}

// yamlStrings decodes every document of a YAML file and gives every string in it, keys included.
func yamlStrings(t *testing.T, path string, b []byte) []string {
	t.Helper()
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case map[string]any:
			for k, e := range x {
				out = append(out, k)
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return out
			}
			t.Errorf("%s is not YAML that this test can read: %v", path, err)
			return out
		}
		walk(doc)
	}
}

// checkMainDeclaresGristOff: main.go declares --enable-grist once, with flag.BoolVar(&enableGrist, "enable-grist",
// false, ...), and assigns enableGrist nowhere else.
func checkMainDeclaresGristOff(t *testing.T) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := &mainCheck{t: t, file: file, wired: map[string]bool{}}
	ast.Inspect(file, c.visit)
	if c.declared != 1 || c.literals != 1 {
		t.Errorf("main.go declares --enable-grist %d times and spells it %d times, want once each", c.declared, c.literals)
	}
	if !c.wired["Enabled"] || !c.wired["EnableGrist"] {
		t.Errorf("the Grist and Suite reconcilers do not both take enableGrist: %v", c.wired)
	}
	if c.variables != 1 {
		t.Errorf("main.go declares enableGrist %d times, want once (a second one would shadow the flag)", c.variables)
	}
}

// mainCheck reads main.go node by node for checkMainDeclaresGristOff.
type mainCheck struct {
	t                  *testing.T
	file               *ast.File
	declared, literals int
	variables          int
	wired              map[string]bool
}

func (c *mainCheck) visit(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.BasicLit:
		c.literal(x)
	case *ast.BinaryExpr:
		c.concatenation(x)
	case *ast.KeyValueExpr:
		c.field(x)
	case *ast.CallExpr:
		c.call(x)
	case *ast.AssignStmt:
		c.assignment(x)
	case *ast.ValueSpec:
		for _, n := range x.Names {
			if n.Name == "enableGrist" {
				c.variables++
			}
		}
	case *ast.UnaryExpr:
		if id, ok := x.X.(*ast.Ident); ok && x.Op == token.AND && id.Name == "enableGrist" && !declaredBy(c.file, x) {
			c.t.Error("main.go takes the address of enableGrist outside its flag")
		}
	}
	return true
}

// literal: the flag is spelled once, as itself.
func (c *mainCheck) literal(x *ast.BasicLit) {
	if x.Kind != token.STRING || !strings.Contains(x.Value, gristFlag) {
		return
	}
	c.literals++
	if x.Value != `"`+gristFlag+`"` {
		c.t.Errorf("main.go spells the flag in another string: %s", x.Value)
	}
}

// concatenation: "--enable-" + "grist", two string literals that make the flag together.
func (c *mainCheck) concatenation(x *ast.BinaryExpr) {
	l, okL := x.X.(*ast.BasicLit)
	r, okR := x.Y.(*ast.BasicLit)
	if !okL || !okR || x.Op != token.ADD {
		return
	}
	if strings.Contains(strings.Trim(l.Value, `"`)+strings.Trim(r.Value, `"`), gristFlag) {
		c.t.Errorf("main.go builds the flag from two strings: %s + %s", l.Value, r.Value)
	}
}

// field: the reconcilers take the flag variable, never a constant.
func (c *mainCheck) field(x *ast.KeyValueExpr) {
	key, ok := x.Key.(*ast.Ident)
	if !ok || (key.Name != "Enabled" && key.Name != "EnableGrist") {
		return
	}
	if v, ok := x.Value.(*ast.Ident); !ok || v.Name != "enableGrist" {
		c.t.Errorf("main.go sets %s to something else than enableGrist", key.Name)
		return
	}
	c.wired[key.Name] = true
}

// call: no flag.Set, flag.CommandLine.Set or flag.VisitAll (review C-L2), and the declaration of the flag
// with the default false.
func (c *mainCheck) call(x *ast.CallExpr) {
	sel, ok := x.Fun.(*ast.SelectorExpr)
	if ok && (sel.Sel.Name == "Set" || sel.Sel.Name == "VisitAll") && fromFlag(sel.X) {
		c.t.Errorf("main.go calls %s on the flags: a flag could be set after the command line", sel.Sel.Name)
	}
	if !isGristFlag(x) {
		return
	}
	c.declared++
	if off, ok := x.Args[2].(*ast.Ident); !ok || off.Name != "false" {
		c.t.Error("--enable-grist is not declared with the default false")
	}
}

// assignment: neither enableGrist nor os.Args is written.
func (c *mainCheck) assignment(x *ast.AssignStmt) {
	for _, lhs := range x.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name == "enableGrist" {
			c.t.Error("main.go assigns enableGrist: only the flag may set it")
		}
		if idx, ok := lhs.(*ast.IndexExpr); ok {
			lhs = idx.X // os.Args[1] = ... (review C-L2)
		}
		if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Args" {
			c.t.Error("main.go writes os.Args: the command line could be given a flag")
		}
		if id, ok := lhs.(*ast.Ident); ok && id.Name == "enableGrist" && x.Tok == token.DEFINE {
			c.variables++
		}
	}
}

// fromFlag: the package flag, or flag.CommandLine.
func fromFlag(e ast.Expr) bool {
	if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel.Name == "CommandLine" {
		e = sel.X
	}
	pkg, ok := e.(*ast.Ident)
	return ok && pkg.Name == "flag"
}

// isGristFlag: the call flag.BoolVar(&enableGrist, "enable-grist", ...).
func isGristFlag(c *ast.CallExpr) bool {
	sel, ok := c.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "BoolVar" || len(c.Args) < 3 {
		return false
	}
	if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "flag" {
		return false
	}
	name, ok := c.Args[1].(*ast.BasicLit)
	return ok && name.Value == `"`+gristFlag+`"`
}

// declaredBy: the address of enableGrist is the first argument of its flag.
func declaredBy(file *ast.File, addr *ast.UnaryExpr) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isGristFlag(c) && c.Args[0] == addr {
			found = true
		}
		return !found
	})
	return found
}
