/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

import (
	"fmt"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of the user's decision of 2026-12-26 on lsn-main's verdict on 85ea908a: "The step of v0.5 on a former Keycloak" is a short
// procedure on the Keycloak that the platform names now, and what a former Keycloak holds is a residual for its owner. Fake data only.

// tag26Section is the section of the step of v0.5 on a former Keycloak, blanks folded, up to the next paragraph of the guide.
func tag26Section(t *testing.T) string {
	t.Helper()
	return between(t, tag23Doc(t), "**The step of `v0.5` on a former Keycloak**.", "An initial admin that Keycloak refuses")
}

// TestTheStepOfV05OnAFormerKeycloakIsTheSimpleProcedure: the binding sentences, word for word, in the order a, b, d, c, e.
func TestTheStepOfV05OnAFormerKeycloakIsTheSimpleProcedure(t *testing.T) {
	sec := tag26Section(t)
	ordered := []string{
		"never take the former URL from the annotation or from a note of the operator.",
		"The operator acts only on the Keycloak that the platform names now. It never deletes or changes anything on a former " +
			"Keycloak, and this guide gives no step that does: no delete or change through a former address, on a former server, in " +
			"its database or in its backups, whatever your records say. What a former Keycloak held stays there, as the residuals " +
			"below, until its owner deals with it.",
		"Then, on the Keycloak that the platform names now, at its own URL, with an admin of that Keycloak, in this order:",
		"- **a.** Note the mark: the names only, as in **A refused client**; a reminder, never an address.",
		"- **b.** If the admin that this platform's operator uses on this Keycloak may share its password with a former Keycloak (a " +
			"copy of its data, or the same user and password there), change that password: first put the new one in the Secret that " +
			"holds it (`adminSecretRef`, or on a Keycloak that the operator runs the bootstrap-admin Secret; the stdin forms of **A " +
			"refused client** and **A new bootstrap**), then in Keycloak, then check a login with it. Never change an admin that " +
			"another platform or person uses: tell its owner.",
		"- **d.** On a Keycloak that the operator runs, before c. The pass that follows runs the check of the client of `v0.5`: a " +
			"tagged `lsn-operator` on this Keycloak has every `<realm>-realm` role that it holds copied to `lsn-operator-<platform>`, " +
			"then is deleted, and the operator sees only the platforms of this cluster that name the same Admin URL. If a platform " +
			"other than this one may log in with that `lsn-operator` (of any cluster, through any address), or you cannot tell, do " +
			"not do c: keep the mark (the operator then keeps its admins), tell the owners, and keep this as a residual. Otherwise " +
			"check it by hand first (**The client of `v0.5` by hand**).",
		"On a Keycloak that the operator runs, after a copy or when you cannot rule one out: while a platform other than this one " +
			"may log in with a tagged `lsn-operator` there, or you cannot tell, give the operator no admin (**A new bootstrap**) and " +
			"do not do c; keep the mark, and tell the owners.",
		"While d keeps the mark, these stay, as residuals for their owner: `lsn-operator-<platform>` of this Keycloak may hold the " +
			"secret that the former Keycloak also holds (the Secret survived the switch), until c; and the operator retires no admin " +
			"while the mark is there.",
		"- **c.** Give `lsn-operator-<platform>` a new secret: delete the Secret `<name>-keycloak-operator-client` with an admin " +
			"that works (**A new bootstrap**), dry run first. That delete drops the mark. Never delete it while it names " +
			"`lsn-operator` (a platform still on `v0.5`: its move would never happen).",
		"`KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-operator-client --dry-run=server -o name`, then " +
			"the same without `--dry-run=server`.",
		"- **e.** Then the client `lsn-operator` of `v0.5` on this Keycloak: **The client of `v0.5` by hand**.",
		"The residuals of a former Keycloak. Nothing in this guide removes them; their owner does, once that owner shows the server " +
			"is not the live one:",
		"- On the former Keycloak: `lsn-operator-<platform>` and `lsn-operator`, with their secrets. The former secret of " +
			"`lsn-operator-<platform>` stops working on this Keycloak once c is done.",
		"- The former admin, whose password is in old backups of the `adminSecretRef` Secret.",
		"- After a copy of the data: the admins of the master realm with their password hashes, the private keys of every realm, " +
			"the sessions, and the confidential clients of master and of the realms of the Suites; so whoever holds the former copy, " +
			"its database or its backups can sign tokens that the live realms accept, and log in as those clients, until they are " +
			"rotated here. On this Keycloak only, for the master realm and the realms of this platform only:",
		"- in master: add active `rsa-generated`, `rsa-enc-generated`, `hmac-generated` and `aes-generated` keys, then delete the " +
			"copied providers, and sign out its sessions. This signs every admin out, and every operator of this Keycloak logs in " +
			"again (a pass may see one 401). Change only this platform's own admin (b) and give a new secret only to this platform's " +
			"own client (c), never to the admin or the client of another platform: tell their owners;",
		"- in the realms of this platform: add the same active keys, then delete the copied providers. This signs every user of " +
			"that realm out. For each client of a Suite: Regenerate its secret in Keycloak, then delete `<suite>-<app>-oidc` so that " +
			"the app rolls (the operator keeps an existing one), or delete the client;",
		"- for every other admin, client or realm, tell its owner.",
		"- A former managed Keycloak after a switch to an external one: the Keycloak resource, its Route or Ingress and its database " +
			"keep running, owned by this SuitePlatform: they are deleted with it. If another platform or another Keycloak instance " +
			"may use them (through any address, or on that database), never delete this SuitePlatform until their owners have moved; " +
			"this guide gives no other step for them.",
		"`KUBERC=off command kubectl get events -A --field-selector reason=LegacyClientStepRan`.",
	}
	at := -1
	for _, s := range ordered {
		i := strings.Index(sec, s)
		if i < 0 {
			t.Errorf("no %q in the section", s)
			continue
		}
		if i < at {
			t.Errorf("out of order: %q", s)
		}
		at = i
	}
	// The order of the steps: a, b, d, c, e.
	pos := map[string]int{}
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		pos[k] = strings.Index(sec, "- **"+k+".** ")
	}
	if pos["a"] < 0 || pos["a"] > pos["b"] || pos["b"] > pos["d"] || pos["d"] > pos["c"] || pos["c"] > pos["e"] {
		t.Errorf("the steps are not in the order a, b, d, c, e: %v", pos)
	}
}

// TestTheGateOfD3IsSaidWhereAnAdminIsGiven (P1 of lsn-security on the user's decision): the gate of d is in A new bootstrap and in the
// switch paragraph too, since the check of D3 runs at the first pass where an admin works.
func TestTheGateOfD3IsSaidWhereAnAdminIsGiven(t *testing.T) {
	text := tag23Doc(t)
	gate := "after a copy or when you cannot rule one out: while a platform other than this one may log in with a tagged " +
		"`lsn-operator` there, or you cannot tell, give the operator no admin (**A new bootstrap**) and do not do c (step c of " +
		"**The step of `v0.5` on a former Keycloak**); keep the mark, and tell the owners."
	for name, s := range map[string]string{
		"A new bootstrap": between(t, text, "- **A new bootstrap.**", "Never with the password in `--from-literal`"),
		"the switch":      between(t, text, "At a switch of Keycloak", "nothing through a former URL."),
	} {
		if !strings.Contains(s, gate) {
			t.Errorf("%s: no gate of D3: %.300q", name, s)
		}
	}
}

// TestNoTextTellsAPersonToActOnAFormerKeycloak (P4): identity.md and every code text that points there hold none of the phrases of the
// removed procedure, and identity.md says that the guide has no such step.
func TestNoTextTellsAPersonToActOnAFormerKeycloak(t *testing.T) {
	banned := []string{"under the guard", "at the address that your records give for it", "clean the former one up", "delete it there",
		"test key", "the former one of a copy", "Delete its database", "delete them, or keep them offline",
		"regenerate the secrets of the other confidential clients", "the other first steps of **A copy**"}
	s := &lasuitev1alpha1.Suite{}
	s.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app are kept: the Secrets that the Suite gives use " +
			"them; they are revoked when the Suite is deleted"}}
	keptElsewhere(s, &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}})
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	sp.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Realm: "a", Reason: residualRecordMismatch},
		{Realm: "b", Reason: residualEndpointChanged}}
	texts := map[string]string{
		"identity.md":            identityDoc(t),
		"endpointChangedWarning": endpointChangedWarning,
		"recordReplacedWarning":  recordReplacedWarning,
		"recordMismatchText":     recordMismatchText,
		"foreignLegacyNote":      foreignLegacyNote("url:https://old.example.org"),
		"legacyClauseOf":         legacyClauseOf(testTarget(), markedCreds("url:https://old.example.org"), true),
		"goneLegacyClauses":      goneLegacyClauses,
		"keptElsewhere":          s.Status.Conditions[0].Message,
		"IdentityLeftovers":      identityLeftoversText(t, sp),
	}
	for name, text := range texts {
		folded := strings.Join(strings.Fields(text), " ")
		for _, b := range banned {
			if strings.Contains(folded, b) {
				t.Errorf("%s holds %q", name, b)
			}
		}
	}
	if !strings.Contains(tag23Doc(t), "It never deletes or changes anything on a former Keycloak, and this guide gives no step "+
		"that does") {
		t.Error("identity.md does not say that it gives no step on a former Keycloak")
	}
	for name, text := range texts {
		if name != "identity.md" && name != "goneLegacyClauses" && !strings.Contains(text, "nothing through a former URL") {
			t.Errorf("%s does not say nothing through a former URL: %q", name, text)
		}
	}
}

// identityLeftoversText is the message of IdentityLeftovers of a platform with the residuals given.
func identityLeftoversText(t *testing.T, sp *lasuitev1alpha1.SuitePlatform) string {
	t.Helper()
	d := newD3(t)
	stored := d.sp.DeepCopy()
	stored.Status.IdentityResiduals = sp.Status.IdentityResiduals
	if err := (&SuitePlatformReconciler{Client: d.c}).setIdentityLeftovers(t.Context(), stored); err != nil {
		t.Fatal(err)
	}
	for _, c := range stored.Status.Conditions {
		if c.Type == lasuitev1alpha1.ConditionIdentityLeftovers {
			return c.Message
		}
	}
	t.Fatal("no IdentityLeftovers")
	return ""
}

// TestTheOperatorTextsOfAFormerKeycloakAreFixed (4 of the outline, T5): literal pins of the code texts that point to the residuals.
func TestTheOperatorTextsOfAFormerKeycloakAreFixed(t *testing.T) {
	for name, c := range map[string]struct{ got, want string }{
		"endpointChangedWarning": {endpointChangedWarning, "realm %s, SuitePlatform %s: the Keycloak URL or key differs from the " +
			"Suite record. The clients of this Suite in this realm of the former Keycloak are a residual for its owner: nothing " +
			"through a former URL. On this Keycloak, give lsn-operator-<platform> a new secret when step c of identity.md, The step " +
			"of v0.5 on a former Keycloak, applies; then drop EndpointChanged in status.identityResiduals"},
		"recordMismatchText": {recordMismatchText, "the realms %s were recorded on another Keycloak than the one of SuitePlatform " +
			"%s now: the operator touches none of them; their clients there are a residual for the owner of that Keycloak, nothing " +
			"through a former URL (identity.md, Cleaning up by hand)"},
		"foreignLegacyNote": {foreignLegacyNote("kc-uid"), "the step of the client lsn-operator of the operator v0.5 was recorded " +
			"for another Keycloak (a managed one), or for this one under another URL or Keycloak resource; the operator does not act " +
			"on it here, and retires no admin until the mark goes; whoever may write the Secret may write that mark: never take the " +
			"former Keycloak from it. What a former Keycloak holds is a residual for its owner: nothing through a former URL. On " +
			"this Keycloak (identity.md, The step of v0.5 on a former Keycloak): note the mark; give lsn-operator-<platform> a new " +
			"secret by the delete of the Secret of the client of the operator, which drops the mark, never while it names " +
			"lsn-operator; on a Keycloak that the operator runs, first rule out another platform that may log in with a tagged " +
			"lsn-operator here, or give the operator no admin and keep the mark; then the client lsn-operator of v0.5 here " +
			"(identity.md, The client of v0.5 by hand)"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q", name, c.got)
		}
	}
	// The order of the foreign note: the residual, step c, the exception of v0.5, step d, step e.
	n := foreignLegacyNote("kc-uid")
	idx := []int{strings.Index(n, "a residual for its owner"), strings.Index(n, "a new secret"), strings.Index(n, "never while it names"),
		strings.Index(n, "first rule out another platform"), strings.Index(n, "then the client lsn-operator of v0.5 here")}
	for k := 1; k < len(idx); k++ {
		if idx[k-1] < 0 || idx[k] < idx[k-1] {
			t.Errorf("the foreign note is out of order: %v", idx)
		}
	}
}

// TestTheRecordMismatchTextFitsItsCap (T5): the RecordMismatch condition at the longest names fits the cap of a condition message.
func TestTheRecordMismatchTextFitsItsCap(t *testing.T) {
	names := make([]string, 0, 999)
	for i := range 999 {
		names = append(names, fmt.Sprintf("%03d", i)+strings.Repeat("r", 252))
	}
	if n := len(fmt.Sprintf(recordMismatchText, cappedNames(names), strings.Repeat("p", 253))); n > maxConditionMessage {
		t.Errorf("the RecordMismatch text with the longest names is %d bytes, over %d", n, maxConditionMessage)
	}
}

// TestNoEventForAStepThatDeletedNothing (lsn-main's NIT on 85ea908a): a shared step, and a 404 at the delete, with a recorder set:
// no event LegacyClientStepRan; the 404 says the copy in the note.
func TestNoEventForAStepThatDeletedNothing(t *testing.T) {
	d := revb23StepSetup(t)
	revb23NotFoundAdmin(d)
	rec := events.NewFakeRecorder(16)
	d.r.Recorder = rec
	why, note := d.pass()
	if why != "" || !strings.Contains(note, "another writer deleted that client first") {
		t.Fatalf("setup: why %q note %.300q", why, note)
	}
	for len(rec.Events) > 0 {
		if e := <-rec.Events; strings.Contains(e, "LegacyClientStepRan") {
			t.Errorf("an event for a step that deleted nothing (404): %q", e)
		}
	}
	// A shared step: another platform of the cluster on this Keycloak.
	d2 := revb23StepSetup(t)
	s := mustCreds(t, d2)
	s.Annotations[annotationLegacyPending] = managedTarget(d2.sp, d2.kc).marker
	if err := d2.c.Update(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	other := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "other", UID: "o"}}
	other.Spec.Namespace = "lasuite-other"
	other.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: identity.AdminEndpoint(d2.sp),
		RealmManagement: lasuitev1alpha1.RealmManagementManaged}
	if err := d2.c.Create(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	rec2 := events.NewFakeRecorder(16)
	d2.r.Recorder = rec2
	if why, note := d2.pass(); why != "" || !strings.Contains(note, sharedLegacyNote) {
		t.Fatalf("setup: no shared step: %q %q", why, note)
	}
	for len(rec2.Events) > 0 {
		if e := <-rec2.Events; strings.Contains(e, "LegacyClientStepRan") {
			t.Errorf("an event for a shared step: %q", e)
		}
	}
	if d2.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Error("a shared step deleted lsn-operator")
	}
}

// TestTheMarkGoesOnlyThroughStepC (lsn-main's points 4 and 5 on 4f12eee1): no sentence asks to remove the mark without its way (step
// c), a mark that is not this platform's goes the same way under d, and the switch sends to c as soon as d allows, with the residual
// until then.
func TestTheMarkGoesOnlyThroughStepC(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"until the mark goes (step c below drops it), the operator retires no admin",
		"A mark that is not this platform's (a Secret restored or copied from another platform, or written by someone who may " +
			"write the Secret) goes the same way, under d.",
		"its step c deletes the Secret `<name>-keycloak-operator-client` as soon as step d allows, for a new random secret",
		"Until then, `lsn-operator-<platform>` of the new Keycloak keeps the secret that the former Keycloak also holds: the " +
			"residual of step d.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"remove the annotation", "until you remove the mark", "at once"} {
		if strings.Contains(between(t, text, "**The step of `v0.5` on a former Keycloak**.", "An initial admin that Keycloak refuses"), bad) ||
			strings.Contains(between(t, text, "At a switch of Keycloak", "nothing through a former URL."), bad) {
			t.Errorf("the section or the switch says %q", bad)
		}
	}
}

// TestThePointersToTheResidualsAreFixed (the survivors C60-leftovers, C60-leftovers-ec and D60-ep): the condition IdentityLeftovers of
// a platform with a RecordMismatch entry and an EndpointChanged entry, and EndpointChanged in identity.md, word for word.
func TestThePointersToTheResidualsAreFixed(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
	sp.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Realm: "a", Reason: residualRecordMismatch},
		{Realm: "b", Reason: residualEndpointChanged}}
	msg := identityLeftoversText(t, sp)
	for _, want := range []string{
		"deleted Suites left clients in Keycloak: 1 entries in status.identityResiduals; on the Keycloak that the platform names " +
			"now, revoke them by hand, then remove them; an entry RecordMismatch is a residual for the owner of that other Keycloak, " +
			"nothing through a former URL (identity.md, Cleaning up by hand)",
		"1 entries EndpointChanged: a live Suite on a changed URL of the Keycloak; its clients on the former Keycloak are a residual " +
			"for its owner, nothing through a former URL; remove each entry once it is noted (identity.md)",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("no %q in IdentityLeftovers: %q", want, msg)
		}
	}
	if want := "The clients of this Suite in that realm of the former Keycloak are a residual for its owner, as in **The step of " +
		"`v0.5` on a former Keycloak**: nothing through a former URL. On the Keycloak that the platform names now, give " +
		"`lsn-operator-<platform>` a new secret when step c of that section applies. Remove the entry once the residual is noted."; !strings.Contains(tag23Doc(t), want) {
		t.Errorf("no %q", want)
	}
}
