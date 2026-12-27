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

// m8Packages are the directories whose non-test Go files are digested, relative to this package: internal/keycloak too, whose texts
// reach the reasons through keycloakText (C-F2 of lsn-main's verdict on 11809675, mutant K1).
var m8Packages = []string{".", filepath.Join("..", "identity"), filepath.Join("..", "keycloak")}

// m8OutOfScope are the packages of the module that the M8 packages import and whose texts the digest does not cover, each with why.
// A new import of the module that is neither in m8Packages nor here fails TestEveryImportOfTheM8PackagesIsDigestedOrNamed.
var m8OutOfScope = map[string]string{
	"api/v1alpha1": "the API types: condition types, reasons, label and annotation names and field docs; no message text, the " +
		"controllers write every message",
	"internal/access": "the enrolment checks: its refusal messages reach the Degraded condition of a Suite or a platform (namespace, " +
		"domain, host) and IdentityReady of a platform (the namespace of a CloudNativePG cluster that it references, " +
		"suiteplatform_cnpgref.go); no Keycloak, admin, client or Secret procedure; its texts are digested by revc33ReachDigests " +
		"(C34-7 of lsn-security's R11 on 6270e979)",
	"internal/apply":            "server-side apply of rendered objects: errors only, wrapped by the controllers",
	"internal/apps/connection":  "the connection Secrets of the apps: keys and data, no message",
	"internal/apps/docs":        "the values of the Docs chart: no message",
	"internal/apps/drive":       "the values of the Drive chart: no message",
	"internal/apps/filescanner": "the values of the file scanner chart: no message",
	"internal/apps/grist":       "the values and settings of Grist: its refusals reach the conditions of a Grist, not the identity",
	"internal/apps/messages":    "the values of the Messages chart: no message",
	"internal/apps/rescan":      "the rescan Job of the file scanner: no message",
	"internal/chart":            "the chart loader: errors only",
	"internal/infra": "the objects of the infrastructure (CNPG, Valkey, OpenSearch, S3) and their checks: its texts reach " +
		"InfrastructureReady of a Suite, and IdentityReady of a platform through ClusterReady and DatabaseReady (the Keycloak database, " +
		"cnpgref), so every Suite copies them; no Keycloak, admin or client procedure; its texts are digested as a whole by " +
		"TestRevC33TheOutOfScopeTextsThatReachIdentityReadyAreDigested (C33-F1)",
	"internal/platform": "the detection of the platform and of its providers: its texts reach ProviderAvailable, and IdentityReady of " +
		"a platform through KeycloakMissing and the missing providers of its database (ProviderMissing), so every Suite copies them; " +
		"no admin, client or Secret procedure; its texts are digested as a whole by " +
		"TestRevC33TheOutOfScopeTextsThatReachIdentityReadyAreDigested (C33-F1)",
	"internal/release": "the Suite releases (fetch, verify, policy): its texts reach ReleaseResolved; no identity procedure",
	"internal/render":  "the rendering of the charts: errors only",
	"internal/valuepolicy": "the value paths of a chart that a user may never set (ADR-0029): its refusals reach ReleaseResolved " +
		"(through internal/release) and the conditions of an app (through internal/render); no identity procedure (C33-F3)",
	"internal/version": "the version of the operator binary, which the upgrade gate reads: its errors reach ReleaseResolved through " +
		"internal/release; no identity procedure (C33-F3)",
}

// m8TextNames, when set by m8Source, are the names of the texts of every M8 package (consts and vars with a string value, funcs with a
// string result): a reference to one counts in the digest of the declaration that holds it, across packages too.
var m8TextNames map[string]bool

// m8Texts are the names of the texts of files: a const or var whose value holds a string literal or whose type is string, a func
// with a string result (C's rule, C-F1 of lsn-main's verdict on 11809675).
func m8Texts(files map[string]*ast.File) map[string]bool {
	texts := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Type.Results == nil {
					continue
				}
				for _, r := range d.Type.Results.List {
					if id, ok := r.Type.(*ast.Ident); ok && id.Name == "string" {
						texts[d.Name.Name] = true
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					v, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					hasText := false
					ast.Inspect(v, func(n ast.Node) bool {
						if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
							hasText = true
						}
						return true
					})
					if id, ok := v.Type.(*ast.Ident); ok && id.Name == "string" {
						hasText = true
					}
					for _, id := range v.Names {
						texts[id.Name] = texts[id.Name] || hasText
					}
				}
			}
		}
	}
	return texts
}

// m8Excluded are the exact literals (their value, unquoted) that the digest skips, each with its reason. It is empty: every literal
// is in, annotation and label names, keys, field paths and log keys included.
var m8Excluded = map[string]string{}

// m8Declarations returns, for each top-level declaration of the non-test Go files of dir that holds a string or rune literal, a
// string(...) conversion or the name of a text (m8Texts, or m8TextNames when set), its key ("<package dir>/<file>: <name>") and the
// digest of those literals and names, in source order (C's rule): a text composed of existing names, a gate dropped from a
// composition, or a text of runes or bytes, changes a digest; a change of logic alone does not.
func m8Declarations(t *testing.T, dir string, files map[string]*ast.File) map[string]string {
	t.Helper()
	out := map[string]string{}
	pkg := filepath.Base(dir)
	if dir == "." {
		pkg = "controller"
	}
	texts := m8TextNames
	if texts == nil {
		texts = m8Texts(files)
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
					switch x := n.(type) {
					case *ast.BasicLit:
						if x.Kind != token.STRING && x.Kind != token.CHAR {
							return true
						}
						v, err := strconv.Unquote(x.Value)
						if err != nil {
							t.Fatalf("%s: %s: cannot unquote %s: %v", name, unit.name, x.Value, err)
						}
						if _, skip := m8Excluded[v]; !skip {
							vals = append(vals, "l:"+v)
						}
					case *ast.CallExpr:
						if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" {
							vals = append(vals, "c:string") // a conversion to a string: its text may be of runes or bytes
							// The integers that it converts are its text too (C33-F4 of lsn-security's round on 46671af9).
							for _, arg := range x.Args {
								ast.Inspect(arg, func(a ast.Node) bool {
									if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.INT {
										vals = append(vals, "n:"+lit.Value)
									}
									return true
								})
							}
						}
					case *ast.Ident:
						if texts[x.Name] {
							vals = append(vals, "i:"+x.Name)
						}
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
	parsed := map[string]map[string]*ast.File{}
	all := map[string]*ast.File{}
	for _, dir := range m8Packages {
		parsed[dir] = m8Parse(t, dir)
		for p, f := range parsed[dir] {
			all[p] = f
		}
	}
	// The names of the texts of every M8 package, so that identity.X or keycloak.X counts where it is used.
	m8TextNames = m8Texts(all)
	defer func() { m8TextNames = nil }()
	out := map[string]string{}
	for _, dir := range m8Packages {
		for k, v := range m8Declarations(t, dir, parsed[dir]) {
			out[k] = v
		}
	}
	return out
}

// m8Parse parses the non-test Go files of dir; none, or a parse error, fails the spec.
func m8Parse(t *testing.T, dir string) map[string]*ast.File {
	t.Helper()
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
		f, err := parser.ParseFile(fset, p, src, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		files[p] = f
	}
	if len(files) == 0 {
		t.Fatalf("setup: no Go file in %s", dir)
	}
	return files
}

// TestNoM8PackageEmbedsAFile (C-F3 of lsn-main's verdict on 11809675): a text read from an embedded file has no literal in the
// source, so no digest would see it change: a //go:embed in an M8 package fails here.
func TestNoM8PackageEmbedsAFile(t *testing.T) {
	for _, dir := range m8Packages {
		for p, f := range m8Parse(t, dir) {
			for _, g := range f.Comments {
				for _, c := range g.List {
					if strings.HasPrefix(c.Text, "//go:embed") {
						t.Errorf("%s: %s: an embedded file is outside the source digest", p, c.Text)
					}
				}
			}
		}
	}
}

// TestEveryImportOfTheM8PackagesIsDigestedOrNamed (C-F2): every package of this module that a non-test file of an M8 package
// imports is itself in m8Packages, or named in m8OutOfScope with its reason; an entry of m8OutOfScope that nothing reaches fails too.
func TestEveryImportOfTheM8PackagesIsDigestedOrNamed(t *testing.T) {
	const module = "github.com/startxfr/lsn-operator/"
	in := map[string]bool{"internal/controller": true}
	for _, dir := range m8Packages[1:] {
		in["internal/"+filepath.Base(dir)] = true
	}
	seen := map[string]bool{}
	for _, dir := range m8Packages {
		for p, f := range m8Parse(t, dir) {
			for _, imp := range f.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.HasPrefix(path, module) {
					continue
				}
				rel := strings.TrimPrefix(path, module)
				seen[rel] = true
				if _, named := m8OutOfScope[rel]; !in[rel] && !named {
					t.Errorf("%s imports %s, which is neither digested (m8Packages) nor named in m8OutOfScope with its reason", p, rel)
				}
			}
		}
	}
	// An entry reached only through another package of the module is named too (C33-F3 of lsn-security's round on 46671af9,
	// TestRevC33EveryModulePackageThatTheM8PackagesReachIsNamed walks those imports).
	queue := make([]string, 0, len(seen))
	for rel := range seen {
		queue = append(queue, rel)
	}
	for len(queue) > 0 {
		rel := queue[0]
		queue = queue[1:]
		for _, f := range m8Parse(t, filepath.Join("..", "..", filepath.FromSlash(rel))) {
			for _, imp := range f.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if next := strings.TrimPrefix(path, module); strings.HasPrefix(path, module) && !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
	}
	for rel := range m8OutOfScope {
		if !seen[rel] {
			t.Errorf("m8OutOfScope names %s, which no M8 package reaches", rel)
		}
	}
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
