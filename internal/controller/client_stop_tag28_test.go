/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Specs of lsn-security's addendum 1 on 7fb78708 (MUST 1 precisions, SH1-SH4, N1-N6). Fake data only (example.org, fake-* names).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// formerKeycloakBanned are the phrases that would send a person to act on a former Keycloak, or that the decision of 2026-12-26
// removed (P4 of lsn-main's verdict on 7fb78708, SH3 of lsn-security's addendum 1): matched with the case folded.
var formerKeycloakBanned = []string{"under the guard", "at the address that your records give for it", "clean the former one up",
	"delete it there", "test key", "the former one of a copy", "delete its database", "delete them, or keep them offline",
	"regenerate the secrets of the other confidential clients", "the other first steps of **a copy**",
	"former address", "log in at the former", "<former-url>", "at the address of your records", "clean that",
	"remove the clients of this suite", "to revoke by hand", "check before acting", "shown not to reach",
	"not to share its database", "remove that mark", "remove the mark", "remove the annotation"}

// tag28RecordMismatchWarnings are the two Warnings of a deleted Suite whose record names another Keycloak.
func tag28RecordMismatchWarnings(t *testing.T) []string {
	t.Helper()
	return tag28WarningsAt(t, "dev", []string{"fake-held-realm"}, []string{"fake-spec-realm"})
}

// tag28WarningsAt are those two Warnings for a platform, the realms that the record holds, and the realms that only the spec names.
func tag28WarningsAt(t *testing.T, platform string, held, spec []string) []string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: platform, UID: "u"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp).WithStatusSubresource(sp).Build()
	rec := events.NewFakeRecorder(16)
	r := &SuiteReconciler{Client: c, Recorder: rec}
	s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-ns"}}
	look := realmLook{fromSpec: map[string]bool{}, verified: map[string]bool{}}
	for _, n := range spec {
		look.fromSpec[n] = true
	}
	if err := r.leaveOrLook(context.Background(), s, sp, look, append(slices.Clone(held), spec...),
		residualRecordMismatch, "they were recorded on another Keycloak than the one of the platform now"); err != nil {
		t.Fatal(err)
	}
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	if len(out) != 2 {
		t.Fatalf("setup: %d Warnings, want 2", len(out))
	}
	return out
}

// TestNoTextOfAnyKindSendsAPersonToAFormerKeycloak (SH3): the banned phrases, case folded, over every text that a person reads about a
// former Keycloak: the notes, clauses, orders and hints of the operator, the two Warnings of a record of another Keycloak, the API
// documentation of the residuals, and every page of the user guide ("under the guard" of upgrading.md is the guard of the egress
// checks, another subject).
func TestNoTextOfAnyKindSendsAPersonToAFormerKeycloak(t *testing.T) {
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
	if !strings.Contains(notFound, "another writer deleted that client first") {
		t.Fatalf("setup: no note of a 404: %q", notFound)
	}
	texts := map[string]string{
		"keptForeignNote external":         keptForeignNote(ext, false),
		"keptForeignNote managed":          keptForeignNote(mgd, false),
		"keptForeignNote gone":             keptForeignNote(mgd, true),
		"goneLegacyNote":                   goneLegacyNote(legacy),
		"otherLegacyNote":                  otherLegacyNote,
		"otherLegacyNoteFor managed":       otherLegacyNoteFor(mgd),
		"otherLegacyNoteFor external":      otherLegacyNoteFor(ext),
		"d3RanNote":                        d3RanNote,
		"sharedLegacyNote":                 sharedLegacyNote,
		"stepRanNote":                      stepRanNote("lsn-operator-dev"),
		"the note of a 404":                notFound,
		"legacyNote":                       legacyNote(context.Background(), own.ClientID, errors.New("fake: no answer")),
		"legacyClauseOf managed foreign":   legacyClauseOf(mgd, foreign, true),
		"legacyClauseOf external foreign":  legacyClauseOf(ext, foreign, false),
		"legacyClauseOf managed own":       legacyClauseOf(mgd, markedCreds(mgd.marker), true),
		"legacyClauseOf external own":      legacyClauseOf(ext, markedCreds(ext.marker), true),
		"legacyClauseOf no mark":           legacyClauseOf(mgd, none, true),
		"refusedClientOrder managed":       refusedClientOrder(sp, mgd, foreign, own),
		"refusedClientOrder managed bare":  refusedClientOrder(sp, mgd, none, own),
		"refusedClientOrder external":      refusedClientOrder(sp, ext, foreign, own),
		"refusedClientOrder external bare": refusedClientOrder(sp, ext, none, own),
		"hint managed":                     mgd.hint(),
		"hint external":                    ext.hint(),
		"legacyRefusedWhy invalid_request": legacyRefusedWhy(legacy, loginCodeWhy(legacy.ClientID, "invalid_request")),
		"endpointChangedWarning":           endpointChangedWarning,
		"recordReplacedWarning":            recordReplacedWarning,
		"recordMismatchText":               recordMismatchText,
		"goneLegacyClauses":                goneLegacyClauses,
		"foreignLegacyNote":                foreignLegacyNote("url:https://old.example.org"),
	}
	for i, w := range tag28RecordMismatchWarnings(t) {
		texts["the Warning "+string(rune('1'+i))] = w
	}
	for _, f := range []string{
		filepath.Join("..", "..", "api", "v1alpha1", "suiteplatform_types.go"),
		filepath.Join("..", "..", "config", "crd", "bases", "lasuite.startx.fr_suiteplatforms.yaml"),
		filepath.Join("..", "..", "docs", "reference", "api.md"),
	} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		texts[f] = string(raw)
	}
	pages, err := filepath.Glob(filepath.Join("..", "..", "docs", "user-guide", "*.md"))
	if err != nil || len(pages) < 5 {
		t.Fatalf("setup: the pages of the user guide: %v %v", pages, err)
	}
	for _, f := range pages {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		texts[f] = string(raw)
	}
	for name, text := range texts {
		if text == "" && !strings.Contains(name, "no mark") && !strings.HasSuffix(name, "bare") {
			t.Errorf("setup: %s is empty", name)
		}
		folded := strings.ToLower(strings.Join(strings.Fields(strings.NewReplacer("//", " ", "<br />", " ").Replace(text)), " "))
		// Another subject: the Database object of CloudNativePG (identity.md), the labels of a namespace (deploying-apps.md).
		folded = strings.NewReplacer("then delete its database object", "", "to take over a namespace that the operator "+
			"labelled, remove the annotation", "").Replace(folded)
		for _, b := range formerKeycloakBanned {
			if b == "under the guard" && filepath.Base(name) == "upgrading.md" {
				continue
			}
			if strings.Contains(folded, b) {
				t.Errorf("%s holds %q", name, b)
			}
		}
	}
}

// TestTheWarningsOfARecordOfAnotherKeycloakAreFixed (SH2): the two Warnings, word for word.
func TestTheWarningsOfARecordOfAnotherKeycloakAreFixed(t *testing.T) {
	got := strings.Join(tag28RecordMismatchWarnings(t), "\n")
	for _, want := range []string{
		"Warning IdentityNotChecked the operator could not look at the realms fake-spec-realm that only the spec of this Suite names " +
			"(they were recorded on another Keycloak than the one of the platform now): their clients there are a residual for the " +
			"owner of that Keycloak, nothing through a former URL (identity.md, Cleaning up by hand)",
		"Warning IdentityLeftInKeycloak the operator does not clean up all the clients of this Suite in the realms fake-held-realm " +
			"(they were recorded on another Keycloak than the one of the platform now): their clients there are a residual for the " +
			"owner of that Keycloak, nothing through a former URL (identity.md, Cleaning up by hand); they are recorded in " +
			"status.identityResiduals of SuitePlatform dev",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
}

// TestTheKeptElsewhereAndLeftoversTextsAreWhole (SH3, the survivors M10 and M11): keptElsewhere and IdentityLeftovers, whole.
func TestTheKeptElsewhereAndLeftoversTextsAreWhole(t *testing.T) {
	s := &lasuitev1alpha1.Suite{}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app are kept: the Secrets that the Suite gives use " +
			"them; they are revoked when the Suite is deleted"}}
	keptElsewhere(s, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}})
	if got, want := s.Status.Conditions[0].Message, "the clients fake-app are kept: the Secrets that the Suite gives use them; "+
		"they are on a Keycloak that SuitePlatform dev no longer names: the operator no longer checks them, and when the Suite is "+
		"deleted they are an entry RecordMismatch of the platform, a residual for the owner of that Keycloak, nothing through a "+
		"former URL; on the Keycloak that it names now, step c when steps d and c allow (identity.md, Cleaning up by hand, and The "+
		"step of v0.5 on a former Keycloak)"; got != want {
		t.Errorf("keptElsewhere:\n got %q\nwant %q", got, want)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	sp.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Realm: "a", Reason: residualRecordMismatch},
		{Realm: "b", Reason: residualEndpointChanged}}
	if got, want := identityLeftoversText(t, sp), "deleted Suites left clients in Keycloak: 1 entries in "+
		"status.identityResiduals; on the Keycloak that the platform names now, revoke them by hand, then remove them; an entry "+
		"RecordMismatch is a residual for the owner of that other Keycloak, nothing through a former URL: remove it once its "+
		"residual is noted for the owner of that other Keycloak; on this Keycloak, step c when steps d and c allow (identity.md, "+
		"Cleaning up by hand, and The step of v0.5 on a former Keycloak); 1 entries EndpointChanged: a live Suite on a changed URL "+
		"of the Keycloak; its clients on the former Keycloak are a residual for its owner, nothing through a former URL; remove "+
		"each entry once it is noted (identity.md)"; got != want {
		t.Errorf("IdentityLeftovers:\n got %q\nwant %q", got, want)
	}
}

// TestTheTag28DocSentences (MUST 1 precisions, SH1, N2-N4 of lsn-security's addendum 1 on 7fb78708): word for word.
func TestTheTag28DocSentences(t *testing.T) {
	text := tag23Doc(t)
	const gate = "give the operator no admin (no bootstrap-admin Secret, and the initial admin of " +
		"`<name>-keycloak-initial-admin` disabled: step d of **The step of `v0.5` on a former Keycloak**)"
	for _, want := range []string{
		// d: the initial admin runs the check alone, and what giving no admin means.
		"with no delete of the Secret too, and with the initial admin alone when it logs in, with no admin given.",
		"Giving the operator no admin means: no Secret `<name>-keycloak-bootstrap-admin` in the namespace of the platform (delete " +
			"one that is there, dry run first), and the initial admin of `<name>-keycloak-initial-admin` disabled there with an " +
			"admin that you made (**The console**; the operator later records it as retired); under this doubt, do not restore the " +
			"initial admin in its Secret and give no bootstrap-admin Secret, whatever `IdentityReady` asks; if you cannot make " +
			"sure, do not switch the platform to that Keycloak.",
		// b: the managed part, and the login check.
		"then check a login with it (`kcadm.sh config credentials --server <url> --realm master --user <user> --config <path>`, " +
			"which prompts: the rules of **A refused client**).",
		"On a Keycloak that the operator runs: give the operator no admin as in d (no bootstrap-admin Secret, and the initial admin " +
			"of `<name>-keycloak-initial-admin` disabled), and change any other admin of this platform there in Keycloak only; give " +
			"it an admin only at c, an admin that you made, in a bootstrap-admin Secret made in the same step as the delete of c " +
			"(**A new bootstrap**), and only if d allows c.",
		// The other places of the gate.
		"log in with that `lsn-operator`: no bootstrap-admin Secret, and the initial admin of `<name>-keycloak-initial-admin` " +
			"disabled, since the check also runs with the initial admin alone).",
		"or you cannot tell, " + gate + " and do not delete the Secret `<name>-keycloak-operator-client` (its step c); keep the " +
			"mark, and tell the owners.",
		"or you cannot tell, " + gate + " and do not do its step c; keep the mark, and tell the owners.",
		// c: the read of the client id.
		"read the client id that it names first, with the jsonpath read of `.data.clientId` and `cat -vet` of **To stop the " +
			"operator**, never with `-o yaml`, which prints its secret).",
		// SH1: the clients of a Suite in the realms of this platform.
		"For each client of a Suite whose Secret (`<suite>-<app>-oidc`, `<suite>-messages-identity-sync`) has this Suite as its " +
			"controller (read it as in **Cleaning up by hand**, step 2), and that no team reuses (for a kept client, tell the " +
			"team): Regenerate its secret, then `KUBERC=off command kubectl -n <namespace> delete secret <name> --dry-run=server " +
			"-o name`, then the same without `--dry-run=server` (the operator keeps an existing Secret, and writes a new one once " +
			"it is gone). A Secret with another controller belongs to someone else: keep it. A client that another Suite uses: " +
			"tell its owner, never regenerate or delete it yourself;",
		// N2, N4: the event.
		"also when a later write of that pass fails, and in the message of `IdentityReady`, except in the pass of a plain move " +
			"from `lsn-operator` (its Secret named it), whose message has no note of it: only the event says it.",
		"`KUBERC=off command kubectl get events -n default --field-selector " +
			"reason=LegacyClientStepRan,involvedObject.kind=SuitePlatform`.",
		// N6: the Secrets of the namespace serve the live Keycloak.
		"nothing in Keycloak; and never the Secrets of the namespace below, which serve the live Keycloak:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	if n := strings.Count(text, "the initial admin of `<name>-keycloak-initial-admin` disabled"); n != 5 {
		t.Errorf("the gate names the initial admin %d times, want 5 (d, b, Shared Keycloaks, A new bootstrap, the switch)", n)
	}
	if strings.Contains(text, "get events -A") {
		t.Error("the event of the step is still read in every namespace")
	}
}

// TestTheNotesOfTheStepAfterADeleteAreFixed (N1, N5): the note of a delete whose check failed, and the count of a 404, word for word.
func TestTheNotesOfTheStepAfterADeleteAreFixed(t *testing.T) {
	d := revb23StepSetup(t)
	revb24CheckFails(d)
	_, note := d.pass()
	if want := "the delete of the client lsn-operator of the operator v0.5 answered, but the check after it did not confirm it: " +
		"the mark stays, so the operator keeps the admins of the master realm that it holds, and the next pass looks again"; !strings.Contains(note, want) {
		t.Errorf("no %q in %q", want, note)
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	_, mgd := revb24Managed()
	got := refusedClientOrder(sp, mgd, markedCreds(""), keycloak.ClientCredentials{ClientID: "lsn-operator-dev"})
	if !strings.Contains(got, "step d); otherwise, delete the Secret lasuite-dev/dev-keycloak-operator-client first,") ||
		strings.Contains(got, "otherwise, then") {
		t.Errorf("the order after the gate: %q", got)
	}
	if got := refusedClientOrder(sp, testTarget(), markedCreds(""), keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}); !strings.Contains(got, "ask who did; then delete the Secret lasuite-dev/dev-keycloak-operator-client first,") {
		t.Errorf("the order of an external Keycloak: %q", got)
	}
}

// TestTheWarningsOfARecordOfAnotherKeycloakFitWhole (SH2: under the cap): at the longest names (realms of 255 bytes, as many as
// cappedNames shows and more, a platform of 253 bytes), both Warnings keep their residual words whole within the cap of an event note.
func TestTheWarningsOfARecordOfAnotherKeycloakFitWhole(t *testing.T) {
	held, spec := make([]string, 0, 12), make([]string, 0, 12)
	for i := range 12 { // more than cappedNames shows, fewer than the 32 entries that a platform keeps
		held = append(held, fmt.Sprintf("h%02d", i)+strings.Repeat("r", 252))
		spec = append(spec, fmt.Sprintf("s%02d", i)+strings.Repeat("r", 252))
	}
	for _, w := range tag28WarningsAt(t, strings.Repeat("p", 253), held, spec) {
		t.Logf("%d bytes of %d", len(w), eventNoteMax)
		if !strings.Contains(w, residualElsewhere) {
			t.Errorf("the Warning is cut before its residual: %.200q ... %q", w, w[max(0, len(w)-160):])
		}
	}
}

// tag28DeleteIgnored answers the delete of lsn-operator with a 2xx and deletes nothing: the client is still listed after its delete.
type tag28DeleteIgnored struct {
	keycloak.Admin
	f *keycloak.Fake
}

func (a tag28DeleteIgnored) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		return nil
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestAClientStillListedAfterItsDeleteIsNotDeleted (the survivor C70-still-listed): a delete that answers 2xx while lsn-operator stays
// listed is no delete of this pass: no event LegacyClientStepRan, the note says "not deleted yet", never that the delete answered, and
// the mark and the initial admin stay.
func TestAClientStillListedAfterItsDeleteIsNotDeleted(t *testing.T) {
	d := revb23StepSetup(t)
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return tag28DeleteIgnored{Admin: a, f: d.fake}, nil
		}
		return a, err
	}
	rec := events.NewFakeRecorder(16)
	d.r.Recorder = rec
	tg := managedTarget(d.sp, d.kc)
	_, note := d.pass()
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatal("setup: lsn-operator is gone")
	}
	exact, other := revb24Drain(rec)
	if exact+other != 0 {
		t.Errorf("events LegacyClientStepRan for a client still listed: %d/%d", exact, other)
	}
	if !strings.Contains(note, "of the operator v0.5 is not deleted yet") || strings.Contains(note, "answered, but the check") {
		t.Errorf("the note of a client still listed after its delete: %q", note)
	}
	if a := d.annotations(); a[annotationLegacyPending] != tg.marker || a[annotationAdminRetired] != "" {
		t.Errorf("not fail closed: mark %q, retired %q", a[annotationLegacyPending], a[annotationAdminRetired])
	}
}
