/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on 5442041a (zz_revc25_former_test.go), with got preallocated (prealloc).

// Reviewer C of lsn-security's gate on 5442041a (Q3): a clause-level form of the negative spec of P4. Any clause that names a former
// Keycloak (or its URL, server, address, copy, database, backups, admin, host) together with an action verb fails, unless it is one of
// the four clauses of identity.md that say it today (closed list, word for word). Markdown marks are dropped first, so "log in at the
// **former** URL" counts. Expected: PASS on 5442041a; it kills the doc and code mutants that survive TestNoTextOfAnyKindSendsAPersonTo
// AFormerKeycloak. Fake data only.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

var (
	revc25Former = regexp.MustCompile(`\b(former|old|previous|earlier)[-\s]+(keycloak|url|server|address|copy|database|backups?|` +
		`admins?|host|instance|one)\b`)
	revc25Verb = regexp.MustCompile(`\b(delete|revoke|remove|regenerate|rotate|disable|change|drop|clean|log in|kcadm|curl|wget|` +
		`scale|patch|annotate|wipe|purge|invalidate|sign out)\b`)
	// The clauses that hold both today, read and kept on purpose (none of them is an order on a former Keycloak).
	revc25Known = []string{
		"the attribute holds no uid, and a suite made again under that name with delete would delete the realm that the former " +
			"one kept with retain.",
		"no delete or change through a former url, on a former server, in its database or in its backups, whatever your records say.",
		"if the admin that this platform's operator uses on this keycloak may share its password with a former keycloak (a copy of " +
			"its data, or the same user and password there), change that password.",
		"so whoever holds the former copy, its database or its backups can sign tokens that the live realms accept, and log in as " +
			"those clients, until they are rotated here.",
		// Read on round 6 by lsn-main and lsn-security: a residual for the owner of the former Keycloak, no act there.
		"after a change of keycloak, the clients left in the realms of the former one are a residual for its owner, as in " +
			"[cleaning up by hand](#cleaning-up-by-hand).",
	}
)

// revc25Norm folds the case, drops the marks of markdown and of Go comments, and the title of the section (which names a former
// Keycloak in every pointer).
func revc25Norm(s string) string {
	s = strings.NewReplacer("<br />", " ", "//", " ", "**", "", "*", "", "`", "").Replace(strings.ToLower(s))
	return strings.ReplaceAll(strings.Join(strings.Fields(s), " "), "the step of v0.5 on a former keycloak", "the step of v0.5")
}

// revc25Clauses cuts a text after each ". ", "; " and ": ".
func revc25Clauses(s string) []string {
	var out []string
	start := 0
	for i := 0; i+1 < len(s); i++ {
		if (s[i] == '.' || s[i] == ';' || s[i] == ':') && s[i+1] == ' ' {
			out = append(out, s[start:i+1])
			start = i + 2
		}
	}
	return append(out, s[start:])
}

// revc25Warnings are the Warnings of a deleted Suite for reason (both branches of IdentityLeftInKeycloak and IdentityNotChecked).
func revc25Warnings(t *testing.T, reason string) []string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	rec := events.NewFakeRecorder(16)
	r := &SuiteReconciler{Client: c, Recorder: rec}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-ns"}}
	look := realmLook{fromSpec: map[string]bool{"fake-spec-realm": true}, verified: map[string]bool{}}
	if err := r.leaveOrLook(context.Background(), s, sp, look, []string{"fake-held-realm", "fake-spec-realm"}, reason,
		"fake why"); err != nil {
		t.Fatal(err)
	}
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	if len(out) != 2 {
		t.Fatalf("setup: %d Warnings for %s, want 2", len(out), reason)
	}
	return out
}

func TestRevC25NoClauseOrdersAnActOnAFormerKeycloak(t *testing.T) {
	_, mgd := revb24Managed()
	ext := testTarget()
	foreign := markedCreds("url:https://old.example.org")
	none := markedCreds("")
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	d := revb23StepSetup(t)
	revb23NotFoundAdmin(d)
	_, notFound := d.pass()
	f := revb23StepSetup(t)
	revb24CheckFails(f)
	_, failedCheck := f.pass()
	ctx := context.Background()
	texts := map[string]string{
		"keptForeignNote external":         keptForeignNote(ext, false),
		"keptForeignNote managed":          keptForeignNote(mgd, false),
		"keptForeignNote gone":             keptForeignNote(mgd, true),
		"goneLegacyNote":                   goneLegacyNote(legacy),
		"otherLegacyNote":                  otherLegacyNote,
		"otherLegacyNoteFor managed":       otherLegacyNoteFor(mgd),
		"d3RanNote":                        d3RanNote,
		"sharedLegacyNote":                 sharedLegacyNote,
		"stepRanNote":                      stepRanNote("lsn-operator-dev"),
		"the note of a 404":                notFound,
		"the note of a failed check":       failedCheck,
		"legacyNote":                       legacyNote(ctx, own.ClientID, errors.New("fake: no answer")),
		"legacyNote own too many":          legacyNote(ctx, own.ClientID, &ownTooManyRoles{own: own.ClientID, count: 5}),
		"legacyNote too many":              legacyNote(ctx, own.ClientID, keycloak.ErrTooManyRoles),
		"legacyClauseOf managed foreign":   legacyClauseOf(mgd, foreign, true),
		"legacyClauseOf external foreign":  legacyClauseOf(ext, foreign, false),
		"legacyClauseOf managed own":       legacyClauseOf(mgd, markedCreds(mgd.marker), true),
		"legacyClauseOf external own":      legacyClauseOf(ext, markedCreds(ext.marker), true),
		"refusedClientOrder managed":       refusedClientOrder(sp, mgd, foreign, own),
		"refusedClientOrder managed bare":  refusedClientOrder(sp, mgd, none, own),
		"refusedClientOrder external":      refusedClientOrder(sp, ext, foreign, own),
		"hint managed":                     mgd.hint(),
		"hint external":                    ext.hint(),
		"legacyRefusedWhy invalid_request": legacyRefusedWhy(legacy, loginCodeWhy(legacy.ClientID, "invalid_request")),
		"legacyRefusedWhy wrong secret":    legacyRefusedWhy(legacy, errWrongSecret),
		"legacyRefusedWhy no verdict":      legacyRefusedWhy(legacy, "fake: no answer"),
		"endpointChangedWarning":           endpointChangedWarning,
		"recordReplacedWarning":            recordReplacedWarning,
		"recordMismatchText":               recordMismatchText,
		"foreignLegacyNote":                foreignLegacyNote("url:https://old.example.org", tag32Managed()),
	}
	for _, reason := range []string{residualRecordMismatch, residualNotManaged} {
		for i, w := range revc25Warnings(t, reason) {
			texts[fmt.Sprintf("the Warning %d of %s", i+1, reason)] = w
		}
	}
	s := &lasuitev1alpha1.Suite{}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app are kept: the Secrets that the Suite gives use " +
			"them; they are revoked when the Suite is deleted"}}
	keptElsewhere(s, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}})
	texts["keptElsewhere"] = s.Status.Conditions[0].Message
	l := newD3(t)
	stored := l.sp.DeepCopy()
	stored.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Realm: "a", Reason: residualRecordMismatch},
		{Realm: "b", Reason: residualEndpointChanged}}
	stored.Status.IdentityResidualsDropped = 3
	if err := (&SuitePlatformReconciler{Client: l.c}).setIdentityLeftovers(t.Context(), stored); err != nil {
		t.Fatal(err)
	}
	for _, c := range stored.Status.Conditions {
		if c.Type == lasuitev1alpha1.ConditionIdentityLeftovers {
			texts["IdentityLeftovers"] = c.Message
		}
	}
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: the pages of the user guide: %v %v", pages, err)
	}
	for _, p := range append(pages, filepath.Join("..", "..", "api", "v1alpha1", "suiteplatform_types.go"),
		filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suiteplatforms.yaml"),
		filepath.Join("..", "..", "docs", "reference", "api.md")) {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		texts[p] = string(raw)
	}
	seen := map[string]bool{}
	for name, text := range texts {
		if text == "" && !strings.HasSuffix(name, "bare") {
			t.Errorf("setup: %s is empty", name)
		}
		for _, c := range revc25Clauses(revc25Norm(text)) {
			if !revc25Former.MatchString(c) || !revc25Verb.MatchString(c) {
				continue
			}
			if slices.Contains(revc25Known, c) {
				seen[c] = true
				continue
			}
			t.Errorf("%s: a clause names a former Keycloak and an act: %q", name, c)
		}
	}
	for _, c := range revc25Known {
		if !seen[c] {
			t.Errorf("the known clause is gone (update the list): %q", c)
		}
	}
}

// TestRevC25TheStepSectionHasTheFiveStepsOnly: the section of the user's procedure has the steps a, d, b, c, e and no other.
func TestRevC25TheStepSectionHasTheFiveStepsOnly(t *testing.T) {
	steps := regexp.MustCompile(`- \*\*([a-z])\.\*\* `).FindAllStringSubmatch(tag26Section(t), -1)
	got := make([]string, 0, len(steps))
	for _, m := range steps {
		got = append(got, m[1])
	}
	if strings.Join(got, ",") != "a,d,b,c,e" {
		t.Errorf("the steps of The step of v0.5 on a former Keycloak: %v, want a, d, b, c, e only", got)
	}
}

// TestRevC25TheCopyResidualNeverChangesTheInitialAdminInKeycloakOnly (Q1 (d), lsn-main's ruling DISABLE over CHANGE): after a copy of a
// Keycloak that this platform's operator ran, its former initial admin is, on a Keycloak that the operator runs, the user of
// <name>-keycloak-initial-admin. A password changed in Keycloak only leaves that Secret stale: the retire is refused "but not as a
// disabled account" at every pass and never records it (TestAnInitialAdminRefusedButNotDisabledIsNotRetired). The bullet must say to
// disable that admin there, never to change its password in Keycloak only. Expected: FAIL on 5442041a.
func TestRevC25TheCopyResidualNeverChangesTheInitialAdminInKeycloakOnly(t *testing.T) {
	bullet := between(t, tag23Doc(t), "- After a copy of a Keycloak that this platform's operator ran,", "- A former managed Keycloak after")
	if strings.Contains(bullet, "initial admin") && strings.Contains(bullet, "change their passwords here, in Keycloak only") &&
		!strings.Contains(bullet, "`<name>-keycloak-initial-admin`") {
		t.Errorf("the copy residual offers a change in Keycloak only for the former initial admin: %q", bullet)
	}
}
