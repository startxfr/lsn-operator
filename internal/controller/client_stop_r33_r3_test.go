/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Round 32 of lsn-main's verdicts, the texts: B-1, B-2, MB9, C1 and the pin of the managed second refused pass. The first three tests
// are adopted from lsn-main's reviewer R3 of round 32 (read-only copy, scratchpad f20-r32-notes/r3-specs/tree-zz_r3r32_test.go), with
// these adapted anchors: the joint is B-1's "; if it is neither a revocation nor a stop: " in place of "; if not: ", the replay of a
// reader who follows "if not" after the take-out becomes the check of the joint (a reader who took the admin out made a stop), and the
// clause before the "otherwise" of the untagged text on a Keycloak that the operator runs is B-2's person clause. Fake data only.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// r33Joint is the joint of refusedRevocationStop since B-1 of lsn-main's round-32 verdict.
const r33Joint = "; if it is neither a revocation nor a stop: "

// TestR3R32IfNotAfterTheTakeOut (B-1): the keep of F4 ends with B-1's joint, which names both antecedents, and says "if not" nowhere.
func TestR3R32IfNotAfterTheTakeOut(t *testing.T) {
	for _, tg := range []bootstrapTarget{{}, {givenSecret: "dev-keycloak-bootstrap-admin"}} {
		s := refusedRevocationStop(tg)
		if !strings.HasSuffix(s, r33Joint) || strings.Contains(s, "if not") {
			t.Errorf("managed %v: %q", tg.givenSecret != "", s)
		}
	}
}

// TestR3R32ExternalSecondRefusedPassRevivesThroughIfNot (B-1): on an external Keycloak with no mark, a disabled client and an admin
// login with no answer, the second refused pass puts B-1's joint right after the take-out of F4, before the order to delete the Secret
// of the client.
func TestR3R32ExternalSecondRefusedPassRevivesThroughIfNot(t *testing.T) {
	w := revB31World{external: true, adminRef: "fake-admin-ref", bootstrapped: true, refused: true, initial: true,
		clientErr:  &keycloak.Error{Op: "log in", Status: http.StatusUnauthorized, Login: true, LoginError: "invalid_client"},
		initialErr: keycloak.TransportError("log in", context.DeadlineExceeded)}
	second, _ := revB31Pass(t, "dev", "lasuite-dev", w)
	// Adapted (M3 of lsn-main's verdict on 6270e979): the order of an external Keycloak says that the delete does not enable a disabled
	// client.
	take := "who decides (a new password for that user stops it)" + r33Joint + "delete the Secret lasuite-dev/" +
		identity.OperatorClientSecretName("dev") + " first, for a new random secret (that does not enable a disabled client: only its " +
		"owner does, in Keycloak), with the admin of the Secret fake-admin-ref working"
	if !strings.Contains(second, take) || strings.Contains(second, "stops it); if not: ") {
		t.Errorf("the second refused pass does not join the take-out to the order with B-1's joint: %q", second)
	}
}

// TestR3R32UntaggedOtherwiseAfterTheGate (B-2): the clause right before the first "otherwise" of the untagged text is the use of that
// client: "keep it and tell its owner" on an external Keycloak, and B-2's "if no person or other platform may use it: " on a Keycloak
// that the operator runs, so that "otherwise" negates the gate inside the branch where no person or other platform uses it.
func TestR3R32UntaggedOtherwiseAfterTheGate(t *testing.T) {
	for _, external := range []bool{true, false} {
		f := keycloak.NewFake()
		if _, err := f.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
			Enabled: true, Secret: "fake-person", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		tg := bootstrapTarget{}
		if !external {
			tg.givenSecret = "dev-keycloak-bootstrap-admin"
		}
		why, _, _ := bootstrap(context.Background(), f, &keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake"},
			"dev", tg.hint(), untaggedGate(tg), "", nil)
		i := strings.Index(why, "otherwise")
		j := strings.LastIndex(why[:i], "; ")
		k := strings.LastIndex(why[:j], "; ")
		prev := why[k+2 : j]
		ok := strings.Contains(prev, "keep it and tell its owner")
		if !external {
			ok = strings.HasPrefix(prev, "if no person or other platform may use it: on a Keycloak that the operator runs")
		}
		if !ok {
			t.Errorf("external %v: \"otherwise\" follows another clause than the use of the untagged client: %q", external, prev)
		}
	}
}

// TestR33RefusedRevocationStopByItsLiteralText (MB9 of lsn-security's B): refusedRevocationStop pinned by its text, not by a call of the
// helper, on both targets. Re-pinned (M3 of lsn-main's verdict on 6270e979): its full sentence of E on an external Keycloak, with F4's
// take-out and "makes it again"; its short form on a Keycloak that the operator runs (its ruling on the margins).
func TestR33RefusedRevocationStopByItsLiteralText(t *testing.T) {
	keep := "if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there"
	want := map[bool]string{
		false: keep + "; the operator never enables a disabled client (identity.md, A refused client); if it is neither a revocation " +
			"nor a stop: ",
		true: keep + "; if it was disabled, the operator never enables it: only its owner does, in Keycloak; if it was deleted, an " +
			"admin that the operator holds makes it again, with a new secret, when Keycloak answers (to keep it out, disable it " +
			"instead): take it out first (delete this platform's Secret <adminSecretRef>, dry run first; if anything makes that Secret " +
			"again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it " +
			"stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound); if it " +
			"cannot be taken out (an initial admin that you may not disable, step d), the next answered pass makes it again with that " +
			"admin: tell the owner of the revocation and that user's owner, who decides (a new password for that user stops it); if it " +
			"is neither a revocation nor a stop: ",
	}
	for external, w := range want {
		tg := bootstrapTarget{givenSecret: "x"}
		if external {
			tg = bootstrapTarget{}
		}
		if got := refusedRevocationStop(tg); got != w {
			t.Errorf("external %v:\n got %q\nwant %q", external, got, w)
		}
	}
}

// TestR33TheUntaggedGateKeepsTheMarkWhenThereIsOne (C1 of lsn-main's R2 on round 32): the rendered untagged text on a Keycloak that the
// operator runs says "keep the mark, " in its gate exactly when the Secret of the client carries a mark, whatever its value.
func TestR33TheUntaggedGateKeepsTheMarkWhenThereIsOne(t *testing.T) {
	for _, mark := range []string{"", "own", "foreign"} {
		w := revB31World{mark: mark, initial: true, untagged: true}
		why, _ := revB31Pass(t, "dev", "lasuite-dev", w)
		has := strings.Contains(why, "or you cannot tell: keep the mark, keep it and give the operator no admin (identity.md, The step "+
			"of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, remove it")
		if has != (mark != "") {
			t.Errorf("mark %q: keep the mark %v in %q", mark, has, why)
		}
	}
}

// TestR33TheManagedSecondRefusedPassIsWhole (lsn-main's ruling (b') on B-1): the second refused pass on a Keycloak that the operator runs,
// a foreign mark, both admins refused, pinned whole by its digest: the order names no section any more, and the joint of B-1 is there.
// Re-pinned, and the first refused pass pinned too (lsn-main's ruling on the margins of M3, round 33: the managed refused passes whole).
func TestR33TheManagedSecondRefusedPassIsWhole(t *testing.T) {
	for refused, want := range map[bool]string{
		false: "f5f1392cb14f49336b0be5cf6f854da3e9b22759012a81e8f93d7256de612856",
		true:  "448d881489d759686a92ac51e3dbe6efc0540abd6477f6f84696eef41d98ac9c",
	} {
		w := revB31World{mark: "foreign", bootstrapped: true, refused: refused, clientErr: invalidClient(), initial: true, given: true,
			initialErr: wrongPassword(), givenErr: wrongPassword()}
		why, _ := revB31Pass(t, "dev", "lasuite-dev", w)
		sum := sha256.Sum256([]byte(why))
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("the managed refused pass (refused before %v) changed (digest %s): read it whole, then update the digest: %q", refused,
				got, why)
		}
		if refused && (strings.Contains(why, "never in --from-literal) (identity.md, A new bootstrap)") || !strings.Contains(why, r33Joint)) {
			t.Errorf("the order still names its section, or the joint of B-1 is missing: %q", why)
		}
	}
}
