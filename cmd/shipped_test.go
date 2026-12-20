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
// main.go declares the flag with the default false and never sets the variable otherwise (read with go/ast),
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
		err := filepath.WalkDir(filepath.Join("..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				check(path)
			}
			return nil
		})
		// bundle/ exists only once make bundle ran.
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if read < 30 {
		t.Fatalf("only %d files read: the shipped files were not found", read)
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
	declared := 0
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING && strings.Contains(x.Value, gristFlag) && x.Value != `"`+gristFlag+`"` {
				t.Errorf("main.go spells the flag in another string: %s", x.Value)
			}
		case *ast.CallExpr:
			if !isGristFlag(x) {
				return true
			}
			declared++
			if off, ok := x.Args[2].(*ast.Ident); !ok || off.Name != "false" {
				t.Error("--enable-grist is not declared with the default false")
			}
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == "enableGrist" {
					t.Error("main.go assigns enableGrist: only the flag may set it")
				}
			}
		case *ast.UnaryExpr:
			if id, ok := x.X.(*ast.Ident); ok && x.Op == token.AND && id.Name == "enableGrist" && !declaredBy(file, x) {
				t.Error("main.go takes the address of enableGrist outside its flag")
			}
		}
		return true
	})
	if declared != 1 {
		t.Errorf("main.go declares --enable-grist %d times, want once", declared)
	}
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
