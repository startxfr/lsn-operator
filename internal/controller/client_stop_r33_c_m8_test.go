/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from lsn-security's reviewer C of its round on 46671af9 (Q3, M8 after 514aebfa), read-only tree
// of reviewer C, file zz_revc33_m8_test.go: C33-F2 and C33-F4 of its addendum to lsn-main's
// round-32 verdict. Fake data only. Adapted anchor: res is preallocated in TestRevC33LogCarriers (prealloc).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// revc33Digests parses in-memory files of package controller and returns their M8 digests, as the shipped spec computes them.
func revc33Digests(t *testing.T, srcs map[string]string) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		files[name] = f
	}
	return m8Declarations(t, ".", files)
}

// revc33Base: a gate, an ask, a reason that composes them, an error helper with a text, and a func variable that holds a reason.
const revc33Base = "package controller\n\nimport (\n\t\"errors\"\n\t\"fmt\"\n)\n\n" +
	"const gate = \"if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: \"\n\n" +
	"const ask = \"give an admin in the Secret \"\n\n" +
	"func secretOf(n string) string { return n }\n\n" +
	"func why(n string) string { return gate + ask + secretOf(n) + \" (identity.md)\" }\n\n" +
	"func errAsk(n string) error { return errors.New(\"give an admin in the Secret \" + n) }\n\n" +
	"var reasons = map[int]func(string) string{0: why}\n\n" +
	"type holder struct{ s string }\n\n" +
	"func note(err error) string { return \"not disabled yet: \" + fmt.Sprint(err) }\n"

// revc33Case is a change of revc33Base; die tells whether the shipped rule must change a digest.
type revc33Case struct {
	name string
	old  string // replaced once in revc33Base; empty: extra is appended
	new  string
	file string // an extra file, in a file of its own when set
	tail string // appended to revc33Base when set
}

var revc33Cases = []revc33Case{
	// New declarations: a new key each.
	{name: "Q2a a func variable of a text func, then called", file: "package controller\n\nvar f = ask2\n\nfunc ask2(n string) string { return n }\n" +
		"\nfunc zz(n string) error { return errorsNew(f(n)) }\n\nfunc errorsNew(s string) error { return nil }\n"},
	{name: "Q2a a method value", file: "package controller\n\ntype tgt struct{ n string }\n\nfunc (t tgt) clause() string { return why(t.n) }\n" +
		"\nfunc zzm(t tgt) error { g := t.clause; return errAskOf(g()) }\n\nfunc errAskOf(s string) error { return nil }\n"},
	{name: "Q2b a map literal of text funcs", file: "package controller\n\nvar zzMap = map[int]func(string) string{0: why}\n"},
	{name: "Q2c fmt.Sprint of a const of another file", file: "package controller\n\nimport \"fmt\"\n\nfunc zzs() error { return fmt.Errorf(fmt.Sprint(ask)) }\n"},
	{name: "Q2d an interface method", file: "package controller\n\ntype asker interface{ Ask(string) string }\n\ntype impl struct{}\n\n" +
		"func (impl) Ask(n string) string { return why(n) }\n\nfunc zzi(a asker) error { return errorsNew2(a.Ask(\"x\")) }\n\nfunc errorsNew2(s string) error { return nil }\n"},
	{name: "Q2e strings.Builder WriteString of a const", file: "package controller\n\nimport (\n\t\"errors\"\n\t\"strings\"\n)\n\n" +
		"func zzb() error { var b strings.Builder; b.WriteString(ask); return errors.New(b.String()) }\n"},
	{name: "Q2f a struct field that holds a const", file: "package controller\n\nvar zzh = holder{s: ask}\n"},
	// Re-routing of an existing value with no text name, appended to the same file (no new import), with no literal.
	{name: "R1 an existing error helper routed into a reason (errAsk in note's argument)",
		old: "func note(err error) string { return \"not disabled yet: \" + fmt.Sprint(err) }",
		new: "func note(err error) string { return \"not disabled yet: \" + fmt.Sprint(errors.Join(err, errAsk(fmt.Sprint(err)))) }"},
	{name: "R2 an existing func variable called in a new error helper with no literal",
		tail: "\nfunc zzr(n string) error { return errors.New(reasons[0](n)) }\n"},
	{name: "R3 a new error helper that reads a field of an existing struct value",
		tail: "\nfunc zzf(h holder) error { return errors.New(h.s) }\n"},
	{name: "R4 a local of an existing reason appended to it again",
		old: "func note(err error) string { return \"not disabled yet: \" + fmt.Sprint(err) }",
		new: "func note(err error) string { return \"not disabled yet: \" + fmt.Sprint(err) + fmt.Sprint(err) }"},
}

func revc33Apply(c revc33Case) map[string]string {
	srcs := map[string]string{"m8.go": revc33Base}
	if c.old != "" {
		srcs["m8.go"] = strings.Replace(revc33Base, c.old, c.new, 1)
	}
	if c.file != "" {
		srcs["zz.go"] = c.file
	}
	if c.tail != "" {
		srcs["m8.go"] += c.tail
	}
	return srcs
}

// TestRevC33NewRuleOnInMemoryMutants logs, for each Q2 case, whether the shipped rule (m8Declarations) changes a digest. Log only:
// the verdicts are read from the log.
func TestRevC33NewRuleOnInMemoryMutants(t *testing.T) {
	before := revc33Digests(t, map[string]string{"m8.go": revc33Base})
	for _, c := range revc33Cases {
		srcs := revc33Apply(c)
		if c.old != "" && srcs["m8.go"] == revc33Base {
			t.Fatalf("%s: setup: old text not found", c.name)
		}
		after := revc33Digests(t, srcs)
		var changed []string
		for k, v := range after {
			if before[k] != v {
				changed = append(changed, "new-or-changed "+k)
			}
		}
		for k := range before {
			if _, ok := after[k]; !ok {
				changed = append(changed, "gone "+k)
			}
		}
		sort.Strings(changed)
		verdict := "KILLED"
		if len(changed) == 0 {
			verdict = "SURVIVES"
		}
		t.Logf("%-8s %s %v", verdict, c.name, changed)
	}
}

// TestRevC33LogCarriers logs the declarations of the M8 packages that carry a text while their name does not count where it is
// used: funcs with a literal or a name of a text and no string result, and package vars whose value holds a name of a text but no
// literal (func values, maps of funcs). Log only; REVC33_LOG=1.
func TestRevC33LogCarriers(t *testing.T) {
	if os.Getenv("REVC33_LOG") == "" {
		t.Skip("REVC33_LOG is not set")
	}
	all := map[string]*ast.File{}
	for _, dir := range m8Packages {
		for p, f := range m8Parse(t, dir) {
			all[p] = f
		}
	}
	texts := m8Texts(all)
	var out []string
	for p, f := range all {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if texts[d.Name.Name] || d.Body == nil {
					continue
				}
				lit, names := 0, 0
				ast.Inspect(d.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.BasicLit:
						if x.Kind == token.STRING {
							lit++
						}
					case *ast.Ident:
						if texts[x.Name] {
							names++
						}
					}
					return true
				})
				if lit+names > 0 && d.Type.Results != nil {
					res := make([]string, 0, len(d.Type.Results.List))
					for _, r := range d.Type.Results.List {
						res = append(res, revc33Type(r.Type))
					}
					out = append(out, "func-carrier "+p+": "+d.Name.Name+" -> ("+strings.Join(res, ",")+")")
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					v, ok := s.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for _, id := range v.Names {
						if texts[id.Name] {
							continue
						}
						holds := false
						ast.Inspect(v, func(n ast.Node) bool {
							if x, ok := n.(*ast.Ident); ok && texts[x.Name] && x != id {
								holds = true
							}
							return true
						})
						if holds {
							out = append(out, "var-carrier "+p+": "+id.Name)
						}
					}
				}
			}
		}
	}
	sort.Strings(out)
	for _, l := range out {
		t.Log(l)
	}
	t.Logf("%d carriers", len(out))
}

func revc33Type(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.StarExpr:
		return "*" + revc33Type(x.X)
	case *ast.SelectorExpr:
		return revc33Type(x.X) + "." + x.Sel.Name
	case *ast.ArrayType:
		return "[]" + revc33Type(x.Elt)
	case *ast.MapType:
		return "map[" + revc33Type(x.Key) + "]" + revc33Type(x.Value)
	case *ast.FuncType:
		return "func"
	}
	return "?"
}

// revc33PinBase: the shape of the source that each element of the rule of m8Declarations must see.
const revc33PinBase = "package controller\n\nimport \"strconv\"\n\n" +
	"const gate = \"keep it, tell the owner and stop there; if not: \"\n\n" +
	"const ask = \"give an admin\"\n\n" +
	"type tagged struct {\n\tA string `json:\"a\"`\n}\n\n" +
	"func why() string { return gate + ask + strconv.QuoteRune('b') }\n"

// revc33Pins are the elements of C's rule (C-F1 of lsn-main's verdict on 11809675), one change each, which must change a digest.
var revc33Pins = []struct{ name, old, new string }{
	{"names: the gate dropped from a composition", "return gate + ask +", "return ask +"},
	{"source order: two names swapped", "return gate + ask +", "return ask + gate +"},
	{"rune literals: one rune changed", "strconv.QuoteRune('b')", "strconv.QuoteRune('c')"},
	{"conversions: a string(...) of bytes added", "strconv.QuoteRune('b') }", "strconv.QuoteRune('b') + string([]byte{97}) }"},
	{"struct tags: a tag changed", "`json:\"a\"`", "`json:\"give an admin\"`"},
	{"imports: an import added", "import \"strconv\"\n", "import (\n\t\"strconv\"\n\t_ \"embed\"\n)\n"},
}

// TestRevC33TheRuleOfTheDigestIsPinned (Q1 of this round, NCF1): the table of m8SourceDigests kills a weaker rule only until the
// table is taken again, which a fold of the rule does for every key (1710 in 514aebfa). Each element of the rule is pinned here on
// an in-memory source. PASSES on 46671af9.
func TestRevC33TheRuleOfTheDigestIsPinned(t *testing.T) {
	before := revc33Digests(t, map[string]string{"m8.go": revc33PinBase})
	for _, p := range revc33Pins {
		src := strings.Replace(revc33PinBase, p.old, p.new, 1)
		if src == revc33PinBase {
			t.Fatalf("%s: setup: %q not found", p.name, p.old)
		}
		if revc32Same(before, revc33Digests(t, map[string]string{"m8.go": src})) {
			t.Errorf("M8 rule: %s: no digest changes", p.name)
		}
	}
}

// TestRevC33TheIntegersOfAConversionAreInTheDigest (NIT): string(...) is keyed as "c:string" only; the integers that it converts are
// not digested, so a text of byte or rune values that is already there can change with no digest change. No such conversion is in
// the source of 46671af9 (a new one is seen, as "c:string"). FAILS on 46671af9.
func TestRevC33TheIntegersOfAConversionAreInTheDigest(t *testing.T) {
	base := revc33PinBase + "\nfunc spelled() string { return string([]byte{103, 105, 118, 101}) }\n"
	before := revc33Digests(t, map[string]string{"m8.go": base})
	after := revc33Digests(t, map[string]string{"m8.go": strings.Replace(base, "{103, 105, 118, 101}", "{97, 115, 107, 115}", 1)})
	if revc32Same(before, after) {
		t.Errorf("M8 rule: the bytes of a string([]byte{...}) changed (give -> asks), no digest changes")
	}
}
