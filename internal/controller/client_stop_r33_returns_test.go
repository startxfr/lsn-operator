/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// RA33-1 and B33-a of lsn-security's addendum to lsn-main's round-32 verdict: the structural spec with its go/ast tripwire. Every
// return of bootstrapOperatorClient, and of the functions whose string result becomes its why, is pinned (function, ordinal, digest
// of the returned expressions) and classified:
//   (a) on an external target where legacyPendingHere holds, a text that asks for the admin or its restore carries F1's lever, with
//       no act or ask before the first lever (M1 of lsn-main's verdict on 6270e979);
//   (b) a return while the client is recorded as refused carries refusedRevocationStop(t);
//   (c) otherwise: not reached under (a) or (b), with its reason.
// A new or changed return, or a new function of the package that a why calls, fails until it is classified here. The behaviour of
// the classes is checked by TestR33EveryWayOutOfARefusedOrMarkedPass over a matrix of targets, marks, records and answers.
// Fake data only (example.org, fake-* names).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r33WhySources are the functions whose string result becomes the why of bootstrapOperatorClient, directly or through another of
// them.
var r33WhySources = map[string]bool{
	"bootstrapOperatorClient": true, "refusedPassWhy": true, "targetAdmin": true, "bootstrapWith": true, "bootstrap": true,
	"clientWorks": true, "moveOperatorClient": true, "logsInCode": true, "adminAPIReady": true, "adminAPIProven": true,
	"initialSecretGone": true, "hint": true, "loginCodeWhy": true, "rereadWhy": true,
}

// r33TextHelpers are the functions of the package that a why calls and that only build a text from their arguments and the target,
// with no branch on a record or an answer that matters to (a) or (b); their texts are digested by M8. A function of the package
// that returns a string and is neither here nor in r33WhySources fails TestR33EveryReturnOfTheWhyIsClassified.
var r33TextHelpers = map[string]bool{
	"capText": true, "capCondition": true, "keycloakText": true, "adminAsk": true, "adminAskFirst": true, "adminClause": true,
	"adminFix": true, "legacyClause": true, "legacyClauseOf": true, "legacyJoin": true, "afterMark": true, "pendingStatement": true,
	"refusedRevocationStop": true, "refusedClientOrder": true, "untaggedGate": true, "ownerText": true, "stepDGate": true,
	"markKind": true, "joinNotes": true, "moveNotes": true, "legacyRefusedWhy": true, "stoppedGate": true,
}

// r33Return is one classified return: key is function#ordinal (in source order, function literals excluded).
type r33Return struct {
	key, digest, class, reason string
}

// r33Returns is the table. Classes: "none" (no why: an error, or ""), "a+b" (the way out goes through refusedPassWhy, or is one of
// its branches), "src" (a why that reaches bootstrapOperatorClient only through refusedPassWhy), "c" (not reached under (a) or (b),
// the reason says why), "a" (a why that bypasses refusedPassWhy and is reached on an external target with this target's mark: it
// carries its own order, checked by r33CheckA; the reason says where).
// The reasons of class c.
const (
	r33Move              = "the move path: the Secret names the client of v0.5, so client-refused (written only on the path of the own client, and removed by markBootstrapped) and the mark of this target (set by the move itself, at its end) are not there unless a person wrote them; its texts are pinned by the move notes matrix"
	r33ClientAnswered    = "the own client answered this pass with no refusal of a gone or disabled client (no answer, unauthorized_client, invalid_request, a 401 page): bootstrapOperatorClient returns the text of clientWorks as it is (#6), F4 does not apply (invalid_request is not undone by a realign, and no answer changes nothing: lsn-main's ruling 3 on round 32); checked by TestR33EveryWayOutOfARefusedOrMarkedPass: a way out carries the doubt of a revocation before it, no ask before the gate of step d, and on an external target with this target's mark the lever of F1"
	r33NeitherNorOwnMark = "neither recorded nor refused, and not an external target with this target's mark: (a) and (b) do not hold, the reason goes as it is"
	r33Stopped           = "E and E' of lsn-main's ruling M3 on 6270e979: a client that a person stopped gets no write and its whole text (stoppedText), which bypasses refusedPassWhy; (b) never holds here, since the record gate returns before any bootstrap. Reached under (a) on an external target with this target's mark (S35-1 of lsn-main's verdict on 55de9219): there it is in the form of case (iii), the clause of the mark first, which ends on the lever of F1, then the set-back after its otherwise; on a Keycloak that the operator runs the gate of step d comes before the set-back (S35-2). Checked by r33CheckA in TestR34EveryPathOfAStoppedClient and TestR35TheStoppedTextPutsTheLeverAndTheGateFirst"
	r33Reread            = "the why of the second read of the client (rereadWhy, S-1 of lsn-main's verdict on 55de9219): its stopped text is the one of bootstrap#7 (class a, r33Stopped), its other texts (a read that fails, a client that changed) reach bootstrapOperatorClient only through refusedPassWhy (src)"
)

var r33Returns = []r33Return{
	{"bootstrapOperatorClient#1", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"bootstrapOperatorClient#2", "1baea0693b2ae0fe229ddf45bb38f938dc35101cf894122da9996e76f9f59d00", "c", r33Move},
	{"bootstrapOperatorClient#3", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"bootstrapOperatorClient#4", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"bootstrapOperatorClient#5", "825eb3d6e1609968d2d8da3885f05898639f8ba95c52a8d5000061d09ddbe62b", "none", ""},
	{"bootstrapOperatorClient#6", "0070bef932d005f18671efc1790f253375647672c99d2968826d37c1635ea6d8", "c", r33ClientAnswered},
	{"bootstrapOperatorClient#7", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"bootstrapOperatorClient#8", "9d462af50ba87bb9c483358bab62c77aeceeffafe682e5aafee1f2eabd99ec70", "a+b", ""},
	{"bootstrapOperatorClient#9", "7ba8608ed546d7660c051462af78565e7bf7ed86960f5178a151edbf0ce47328", "a+b", ""},
	{"bootstrapOperatorClient#10", "9d462af50ba87bb9c483358bab62c77aeceeffafe682e5aafee1f2eabd99ec70", "a+b", ""},
	{"bootstrapOperatorClient#11", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"bootstrapOperatorClient#12", "825eb3d6e1609968d2d8da3885f05898639f8ba95c52a8d5000061d09ddbe62b", "none", ""},
	{"refusedPassWhy#1", "b7b0bc6d39a16fe1903428d6846a2004d239e813ce07ca8c520f5d48a536b97b", "a+b", ""},
	{"refusedPassWhy#2", "6b9ea72a0db4ba4889a23a12c54ec9961a434ad4f81a91ff5128fb7da474d3f9", "a+b", ""},
	{"refusedPassWhy#3", "40bc01e9e778a8ea651f2baae425e4766fdfc07f9d37a12ce2bbd0a8c0cf55f2", "a+b", ""},
	{"refusedPassWhy#4", "2be23c585f15e5fd3279d0663036dd9f6e634f4225ef326fc83fb874dbb81a0f", "c", r33NeitherNorOwnMark},
	{"clientWorks#1", "d0c577d62df426341e2d5acf1a05df6d6ae8fae80e667be05fb849e215be91ec", "c", r33ClientAnswered},
	{"clientWorks#2", "fa90ae0c2141ea32cf80f5b77c9c277577b9c450e6f586504668a25d02b22686", "none", ""},
	{"clientWorks#3", "05df787dd978df9e7466dcec3cb86157d8bd66e22d0d261e698de5c90e61b5b1", "c", r33ClientAnswered},
	{"clientWorks#4", "e18a389f401133bdc54b2800a683ec83efbfefff422715b0ba2a6a83cf5988ed", "c", r33ClientAnswered},
	{"clientWorks#5", "8714f90be6433daac0f4bad54f8aacd0a4e7bb8b73686280301c0b9029bfb41d", "none", ""},
	{"clientWorks#6", "e6689518235a96137cde0ca7580053872bcba45be1acf90fee2d531de122f95d", "none", ""},
	{"clientWorks#7", "e18a389f401133bdc54b2800a683ec83efbfefff422715b0ba2a6a83cf5988ed", "c", r33ClientAnswered},
	{"clientWorks#8", "b1901eb7ddabdbce09cea39fb28b7e41692348909443b39313a8098399c7817a", "none", ""},
	{"logsInCode#1", "0b02af71283f64c874d7cedff18a24b5739b8ae72abe4b7335b4d95d21b52d17", "none", ""},
	{"logsInCode#2", "97603c4f33b332da0092be883d6d6230810d06d900a21634012b581d53fa2eae", "none", ""},
	{"logsInCode#3", "2973159022324c407b684c6fb26ba2eaa3f70ffccfe998e4c1794cd917989429", "none", ""},
	{"logsInCode#4", "a67e556d38c50c8f8e93b27d3619e1babe59fa99ca64befdd512c2ee61502a2e", "none", ""},
	{"logsInCode#5", "1f51e10d48cb782eeda98898f1895da248dfd8e08ab5d3028ff8c9ef5cc9b14a", "c", r33ClientAnswered},
	{"logsInCode#6", "08ff1c78dcbe0a3f6bd6336b2098b4886cfd8f1ed2176e6ed598361552f8de42", "c", r33ClientAnswered},
	{"logsInCode#7", "cc4c87da2fccacc3898239679943801aedfeb6ee7792f356e23b86ce82fa66a8", "c", r33ClientAnswered},
	{"loginCodeWhy#1", "c09edbeab4003abc2b9a57d98873f55de5e2b6e29cedc50701dcaa46a98e2b31", "c", r33ClientAnswered},
	{"adminAPIReady#1", "7936a40ae42cce1f71c8648d4ca6d79c69928171b2444521f92ce6a43ef80e67", "none", ""},
	{"adminAPIReady#2", "90e5fe2d38c7410b0c31163d89c44d7e6ce61afda0cdbf93bcfae21f11b7627f", "c", r33ClientAnswered},
	{"adminAPIReady#3", "845a38208fab27015c32e55ef1d00f9732c64ba1233e7e0c68978231c520b612", "c", r33ClientAnswered},
	{"adminAPIReady#4", "446cc4c7a42c04413fecb33e9c23f02c898c1e818fc8a07625abdf84e96f82fe", "c", r33ClientAnswered},
	{"adminAPIReady#5", "4eb44dc2ff2c32496a53d3d64ccd4506e93512338ae6709b54a714672b5b76bb", "c", r33ClientAnswered},
	{"adminAPIReady#6", "845a38208fab27015c32e55ef1d00f9732c64ba1233e7e0c68978231c520b612", "c", r33ClientAnswered},
	{"adminAPIReady#7", "7936a40ae42cce1f71c8648d4ca6d79c69928171b2444521f92ce6a43ef80e67", "none", ""},
	{"adminAPIReady#8", "379c918db82891071efc91b7fd903098a13538c236bd701778f8be63ada342d0", "c", r33ClientAnswered},
	{"targetAdmin#1", "03de64277f2decf9488247a6381fe999be69f254dbcd826a1ea056097bb1aa1f", "src", ""},
	{"targetAdmin#2", "21554b0e4235842af1154bb8641a8bce378d3948b691af9af2c62d7e5ee75d49", "src", ""},
	{"targetAdmin#3", "a651de6ef2d3bf5dc4b9e4c8f5509b2d7cbd2e7496c51c22646c08e76889b242", "none", ""},
	{"targetAdmin#4", "a651de6ef2d3bf5dc4b9e4c8f5509b2d7cbd2e7496c51c22646c08e76889b242", "none", ""},
	{"targetAdmin#5", "8b016591400283c1413b6e3ceb8c24d106f52159910a47027b8b2dfce4a225b8", "none", ""},
	{"targetAdmin#6", "28d25aa0c77e17b183bd85a6ffdfb1bf11789ada0632d04fbe98915c331e8112", "src", ""},
	{"targetAdmin#7", "fff1da81bba04f5eb0e6eedd516892e55cf8630fbe482568b8aa79a016c39bf4", "src", ""},
	{"targetAdmin#8", "26c91183f26ece67f07cf9b01178c4692be8082e325830a8692688d02536223f", "src", ""},
	{"targetAdmin#9", "0b921e5ff70121cbe8c2356c16498939baec15853ca9e13aafaa747e999f6ab8", "src", ""},
	{"targetAdmin#10", "a39856200f13b855f6db0b9d6ba386abea980dc9bd8d9fc4b05fc2d1709a0021", "src", ""},
	{"hint#1", "37b1da3357a4907ed96347b9dcac9c95984629eb75b272e87d7f4b29397e6810", "src", ""},
	{"initialSecretGone#1", "bb654f3bc6776f2ec96e4e31bf0c32cc6f47400bd992740deecc691381f42b9e", "src", ""},
	{"bootstrapWith#1", "d3d9022ac972570ac198a83e75b8583c1079732e5dbeca1145566baf95856bf3", "src", ""},
	{"bootstrapWith#2", "0b02af71283f64c874d7cedff18a24b5739b8ae72abe4b7335b4d95d21b52d17", "none", ""},
	{"bootstrapWith#3", "45baef0901ef7149041f8d4e06039ebe72a70e126f6adca5975e8558682e2f17", "src", ""},
	{"bootstrapWith#4", "97603c4f33b332da0092be883d6d6230810d06d900a21634012b581d53fa2eae", "none", ""},
	{"bootstrap#1", "0b02af71283f64c874d7cedff18a24b5739b8ae72abe4b7335b4d95d21b52d17", "none", ""},
	{"bootstrap#2", "62563593397d39024bb2b02f89d8788c94751f33f7015ed4b2205d39039f7987", "src", ""},
	{"bootstrap#3", "59e7fefef0bf113ea34816c303f8656945f04093ec2dc46ed89db97d26e8dc87", "src", ""},
	{"bootstrap#4", "9e607b29482e2732fbaeab9fb2ddde06de03509d8c0418eb9bd00bcdd0d2313c", "src", ""},
	{"bootstrap#5", "fdb272e323afa09e102037db0e10c5480210df0e1b4810ddbc4bf9605b942e86", "src", ""},
	{"bootstrap#6", "6c4e491730c030d5afa86ddac344b06f3ebf2f820abce2472c0a4e572d573640", "src", ""},
	{"bootstrap#7", "e5fc58509dd5e1895a9b02d0db4217ef79419e7c8b8487e89a2c9802c7b04eeb", "a", r33Stopped},
	{"bootstrap#8", "0b02af71283f64c874d7cedff18a24b5739b8ae72abe4b7335b4d95d21b52d17", "none", ""},
	{"bootstrap#9", "0788bbc86e7a5b43a4e3ff1affcf70ea6f4bc8bc184e3ebdd8f7098ec9a4f4dd", "a", r33Reread},
	{"bootstrap#10", "3cceb4ad6382872f62b4d96550b4ae9aed8e13547e543741a9d3d332366f0e2e", "src", ""},
	{"bootstrap#11", "ad725d247659cb323472f5793c6bf152b2586ceba33e0bb3fb70bc834a89ca89", "src", ""},
	{"bootstrap#12", "9dd3503ca69d00cf0f1d9a5ef834af5677839017d704332fca50365d9a124c82", "src", ""},
	{"bootstrap#13", "e6f7caa63a6fb80dae3c24da7e8fff2ac9d983798e1c7b8cabce273448835597", "src", ""},
	{"bootstrap#14", "97603c4f33b332da0092be883d6d6230810d06d900a21634012b581d53fa2eae", "none", ""},
	{"rereadWhy#1", "45962cd9b053f4d90f1b93090c702af1de11974d4ce1c362ac90124cc58e45be", "src", ""},
	{"rereadWhy#2", "45826c44e9c180afd41d24438f4b9a6e1906215499003d32ce003e0bcae4bd4a", "src", ""},
	{"rereadWhy#3", "45962cd9b053f4d90f1b93090c702af1de11974d4ce1c362ac90124cc58e45be", "src", ""},
	{"rereadWhy#4", "61339dac4173a4863f11ad5d7f0b9651aab929eade93f9d0f72cf8b6f1ca22d9", "a", r33Stopped},
	{"rereadWhy#5", "7936a40ae42cce1f71c8648d4ca6d79c69928171b2444521f92ce6a43ef80e67", "none", ""},
	{"adminAPIProven#1", "12ae32cb1ec02d01eda3581b127c1fee3b0dc53572ed6baf239721a03d82e126", "none", ""},
	{"adminAPIProven#2", "9f4b5c87c69a8c2f5a014b7f18e3fb0556252b13ad08f42fb349b70a67a14792", "src", ""},
	{"adminAPIProven#3", "943df9a2a6c4b03e85a44e08aeaa2842a44526b717852b228b69adfd2e8b307f", "src", ""},
	{"adminAPIProven#4", "0050e8c3bf4f2b1d1c3aa144e4a577cb84dc3d8531ae104224e05423144da8f3", "src", ""},
	{"adminAPIProven#5", "62363a787bf6f334462e71f972a96bda2395d3f7b853dfc43aa359ff1a512161", "src", ""},
	{"adminAPIProven#6", "943df9a2a6c4b03e85a44e08aeaa2842a44526b717852b228b69adfd2e8b307f", "src", ""},
	{"adminAPIProven#7", "226325a39cd5064591f4f6168cc7060b7f73e4ca2af888940e4428383aab71e7", "src", ""},
	{"adminAPIProven#8", "6f0822aadf1fab653f1ced82643f5a312e7bb482ef83d93f0123c82fc398e942", "src", ""},
	{"moveOperatorClient#1", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"moveOperatorClient#2", "1661f07148940f273a3481baf873003691d3a866418f8d53c983379f1bd9d1ae", "c", r33Move},
	{"moveOperatorClient#3", "1e79b367556cdf8a41646a993dc0ed7095e39622ef37b3264cd51838e9b82e37", "c", r33Move},
	{"moveOperatorClient#4", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"moveOperatorClient#5", "e7606b11316821e9348dd973ccf20638c7c56c65f290d718c4b6896ea14d7704", "c", r33Move},
	{"moveOperatorClient#6", "4d2cf1793aa4438ec8ff8440468efa6d03d7aae29fb3299e54529c6031069d92", "none", ""},
	{"moveOperatorClient#7", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"moveOperatorClient#8", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"moveOperatorClient#9", "e8502a6ded23b2d4b2d48d8c9b815f0dd9d4c5f016d81d1528c5dd564ef645a5", "c", r33Move},
	{"moveOperatorClient#10", "c465575649fc166800dabd8109408c3bb7e65adb61a274793677859ee4454943", "none", ""},
	{"moveOperatorClient#11", "7a733a306d8d976167e7108342103bfbb8bac995bf0c0d611fc86054251d40bc", "none", ""},
	{"moveOperatorClient#12", "2cc4718b3751ee9741240b6646a192490487b03659038967a354d37da895b4e5", "none", ""},
}

// r33Collect parses the files of the package that are not tests and returns, for each function of r33WhySources, its returns in source
// order with the digest of their printed results, plus the names of the functions of the package that return a string.
func r33Collect(t *testing.T) (returns map[string]string, calls map[string][]string, stringFuncs map[string]bool, lines map[string]int) {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	returns, calls, stringFuncs, lines = map[string]string{}, map[string][]string{}, map[string]bool{}, map[string]int{}
	var decls []*ast.FuncDecl
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fd.Type.Results != nil {
				for _, r := range fd.Type.Results.List {
					if id, ok := r.Type.(*ast.Ident); ok && id.Name == "string" {
						stringFuncs[fd.Name.Name] = true
					}
				}
			}
			if r33WhySources[fd.Name.Name] {
				decls = append(decls, fd)
			}
		}
	}
	for _, fd := range decls {
		n := 0
		ast.Inspect(fd.Body, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.FuncLit:
				return false
			case *ast.ReturnStmt:
				n++
				var b strings.Builder
				for i, e := range x.Results {
					if i > 0 {
						b.WriteString(", ")
					}
					if err := printer.Fprint(&b, fset, e); err != nil {
						t.Fatal(err)
					}
				}
				sum := sha256.Sum256([]byte(b.String()))
				key := fmt.Sprintf("%s#%d", fd.Name.Name, n)
				returns[key] = hex.EncodeToString(sum[:])
				lines[key] = fset.Position(x.Pos()).Line
				ast.Inspect(x, func(c ast.Node) bool {
					call, ok := c.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch fn := call.Fun.(type) {
					case *ast.Ident:
						calls[key] = append(calls[key], fn.Name)
					case *ast.SelectorExpr:
						if id, ok := fn.X.(*ast.Ident); ok && (id.Name == "r" || id.Name == "t") {
							calls[key] = append(calls[key], fn.Sel.Name)
						}
					}
					return true
				})
			}
			return true
		})
	}
	return returns, calls, stringFuncs, lines
}

// TestR33EveryReturnOfTheWhyIsClassified is the tripwire: the table names every return of the why sources with its digest and class,
// and every function of the package that a returned why calls is a why source or a text helper.
func TestR33EveryReturnOfTheWhyIsClassified(t *testing.T) {
	returns, calls, stringFuncs, lines := r33Collect(t)
	table := map[string]r33Return{}
	for _, r := range r33Returns {
		if _, dup := table[r.key]; dup {
			t.Errorf("%s is twice in r33Returns", r.key)
		}
		switch r.class {
		case "none", "a+b", "src":
		case "a", "c":
			if len(r.reason) < 20 {
				t.Errorf("%s: class %s needs its reason", r.key, r.class)
			}
		default:
			t.Errorf("%s: unknown class %q", r.key, r.class)
		}
		table[r.key] = r
	}
	keys := make([]string, 0, len(returns))
	for k := range returns {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r, ok := table[k]
		switch {
		case !ok:
			t.Errorf("a new return (line %d), read it, then classify it: {%q, %q, \"?\", \"\"},", lines[k], k, returns[k])
		case r.digest != returns[k]:
			t.Errorf("a changed return (line %d), read it, then classify it again: {%q, %q, %q, %q},", lines[k], k, returns[k], r.class, r.reason)
		}
		for _, c := range calls[k] {
			if stringFuncs[c] && !r33WhySources[c] && !r33TextHelpers[c] {
				t.Errorf("%s calls %s, a function of the package that returns a string: a why source or a text helper?", k, c)
			}
		}
	}
	for k := range table {
		if _, ok := returns[k]; !ok {
			t.Errorf("r33Returns names %s, which is no return of the source any more", k)
		}
	}
}

// r33Admins are the answers of the admins in the matrix.
var r33Admins = map[string]func(w *revB31World){
	"refused": func(w *revB31World) {
		w.initial, w.given, w.initialErr, w.givenErr = true, true, wrongPassword(), wrongPassword()
	},
	"none": func(w *revB31World) {},
	"500": func(w *revB31World) {
		e := &keycloak.Error{Op: "log in", Status: http.StatusInternalServerError}
		w.initial, w.given, w.initialErr, w.givenErr = true, true, e, e
	},
	"bootstrap 401": func(w *revB31World) { w.initial, w.given, w.adminFindErr = true, true, revB31Long401() },
	"untagged":      func(w *revB31World) { w.initial, w.given, w.untagged = true, true, true },
}

// TestR33EveryWayOutOfARefusedOrMarkedPass (the behaviour of classes (a) and (b)): both targets, no mark, this target's mark and a
// foreign one; a client that works, one recorded and refused (first pass), one that stays refused (second pass, with and without the
// record), and one that is neither recorded nor refused whose login is refused; each answer of r33Admins. On an external target with
// this target's mark, a text that asks for the admin or its restore carries F1's lever and the decision of the owner of that
// Keycloak; a text of a pass where the client is recorded as refused carries refusedRevocationStop whole.
func TestR33EveryWayOutOfARefusedOrMarkedPass(t *testing.T) {
	type state struct {
		bootstrapped, refused, refusedNow bool
		answer                            error // the answer of the own client when it is not invalid_client
	}
	states := map[string]state{
		"first refused pass":               {bootstrapped: true, refusedNow: true},
		"second refused pass":              {bootstrapped: true, refused: true, refusedNow: true},
		"refused, record dropped":          {refused: true, refusedNow: true},
		"neither recorded nor refused":     {refusedNow: true},
		"a fresh platform, client unknown": {},
		"unauthorized_client":              {bootstrapped: true, answer: unauthorizedClient()},
		"invalid_request":                  {bootstrapped: true, answer: &keycloak.Error{Op: "log in", Status: 401, Login: true, LoginError: "invalid_request"}},
		"no answer":                        {bootstrapped: true, answer: keycloak.TransportError("log in", context.DeadlineExceeded)},
		"recorded refused, then no answer": {bootstrapped: true, refused: true, answer: keycloak.TransportError("log in", context.DeadlineExceeded)},
	}
	reached := map[string]int{}
	for sname, st := range states {
		for _, external := range []bool{false, true} {
			for _, mark := range []string{"", "own", "foreign"} {
				for aname, admins := range r33Admins {
					w := revB31World{external: external, adminRef: "fake-admin-ref", mark: mark, bootstrapped: st.bootstrapped,
						refused: st.refused}
					if st.refusedNow {
						w.clientErr = invalidClient()
					}
					if st.answer != nil {
						w.clientErr = st.answer
					}
					admins(&w)
					why, _ := revB31Pass(t, "dev", "lasuite-dev", w)
					if why == "" {
						continue
					}
					at := fmt.Sprintf("%s, external %v, mark %q, admins %s", sname, external, mark, aname)
					low := revb27Fold(why)
					asks := false
					for _, ask := range revb32Asks {
						asks = asks || strings.Contains(low, ask)
					}
					tg := bootstrapTarget{givenSecret: "x"}
					if external {
						tg = bootstrapTarget{}
					}
					if external && mark == "own" && asks {
						reached["a"]++
						r33CheckA(t, at, why)
					}
					switch {
					case st.answer != nil:
						// bootstrapOperatorClient#6, class c (r33ClientAnswered, lsn-main's ruling 3 on round 32).
						reached["c, client answered"]++
						r33CheckClientAnswered(t, at, why, external, errors.Is(st.answer, context.DeadlineExceeded))
					case st.refused || st.bootstrapped && st.refusedNow:
						reached["b"]++
						if !strings.Contains(why, refusedRevocationStop(tg)) {
							t.Errorf("(b) %s: the client is recorded as refused and the text has no refusedRevocationStop: %q", at, why)
						}
					}
				}
			}
		}
	}
	if reached["a"] < 10 || reached["b"] < 40 {
		t.Errorf("the matrix reaches too few texts: %v", reached)
	}
	t.Logf("texts checked per class: %v", reached)
}

// r33ActsBeforeTheLever are the acts and asks that no text on an external target with this target's mark may hold before its first
// lever (M1 of lsn-main's verdict on 6270e979: the class widened to "no act or ask before the first lever"), case folded, as whole
// words: "its owner renames or removes theirs" (the act of another owner) and "that deletes its Keycloak" (under a "never") are no
// act of the reader. The delete of the Secret of the client, which may come before the lever, drops the mark, so no step follows it.
// Adapted (S35-1 of lsn-main's verdict on 55de9219): the set-back and the enable of a stopped client are acts too ("only its owner
// does", "the operator never enables it" state the acts of others).
var r33ActsBeforeTheLever = regexp.MustCompile(`\b(remove|deletes it|removes realms|restore|give an admin|sets it back|set it back|` +
	`enable it|enable the client)\b`)

// r33RecordedHead is the head of the text of the first refused pass (refusedPassWhy, recorded): the client is recorded as refused.
const r33RecordedHead = " is refused as gone or disabled, or half made: if you did not delete or disable it, ask who did; "

// r33CheckA is class (a): an ask on an external target with this target's mark carries F1's lever and the decision of the owner of
// that Keycloak, no act or ask comes before F1's lever (by position), and no ask follows the stop of the mark. Adapted (S35-1 of
// lsn-main's verdict on 55de9219): the lever is externalAdminLever itself, never F4's take-out, which holds the same words inside the
// branch "if it was deleted"; after the stop of the mark, lsn-main's "(to keep it out, disable it instead)" of stoppedNever, in the
// otherwise branch of a stopped client, is no ask that the stop forbids. A text of a client recorded as refused (r33RecordedHead) keeps
// the first lever, F4's take-out: the record gate writes nothing to the client until the delete of its Secret, which drops the mark, so
// no step follows an act there (a reading sent to lsn-main with the fold of its verdict on 55de9219).
func r33CheckA(t *testing.T, at, why string) {
	t.Helper()
	lever := strings.Index(why, externalAdminLever)
	if lever < 0 || !strings.Contains(why, "only once the owner of that Keycloak decides") {
		t.Errorf("(a) %s: an ask with no lever of F1: %q", at, why)
	}
	if strings.Contains(why, r33RecordedHead) {
		lever = strings.Index(why, "delete this platform's Secret <adminSecretRef>")
	}
	if lever >= 0 {
		if act := r33ActsBeforeTheLever.FindString(revb27Fold(why[:lever])); act != "" {
			t.Errorf("(a) %s: %q before the first lever: %q", at, act, why)
		}
	}
	if i := strings.LastIndex(why, legacyDeleteOnceStop); i >= 0 {
		rest := strings.ReplaceAll(revb27Fold(why[i+len(legacyDeleteOnceStop):]), revb27Fold("(to keep it out, disable it instead)"), "")
		for _, ask := range revb32Asks {
			if strings.Contains(rest, ask) {
				t.Errorf("(a) %s: %q after the stop of the mark: %q", at, ask, rest)
			}
		}
	}
}

// r33CheckClientAnswered is the checked reason of class (c) for bootstrapOperatorClient#6: no answer offers no way out (on a Keycloak
// that the operator runs it gives no admin while something else answers); any other answer that offers a way out carries the doubt
// of a revocation (S6) before its first ask, and on a Keycloak that the operator runs no ask comes before the gate of step d.
func r33CheckClientAnswered(t *testing.T, at, why string, external, noAnswer bool) {
	t.Helper()
	low := revb27Fold(why)
	if noAnswer {
		if !external && !strings.Contains(low, revb27Fold(gateThenNoAnswer)) {
			t.Errorf("(c) %s: no answer, and not the text that gives no admin: %q", at, why)
		}
		return
	}
	first := -1
	for _, ask := range tag30Asks {
		for i := 0; ; {
			k := strings.Index(low[i:], ask)
			if k < 0 {
				break
			}
			pos := i + k
			i = pos + len(ask)
			if strings.HasSuffix(low[:pos], "do not ") { // the gate itself ("do not delete the Secret ...") is no ask
				continue
			}
			if first < 0 || pos < first {
				first = pos
			}
			break
		}
	}
	if first < 0 {
		return
	}
	if doubt := strings.Index(low, revb27Fold(revocationStop)); doubt < 0 || doubt > first {
		t.Errorf("(c) %s: a way out with no doubt of a revocation before it: %q", at, why)
	}
	if !external {
		if bad := tag30Ungated(low); len(bad) > 0 {
			t.Errorf("(c) %s: asks before the gate of step d %q: %q", at, bad, why)
		}
	}
}
