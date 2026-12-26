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

// TestTheStepOfV05OnAFormerKeycloakIsTheSimpleProcedure: the binding sentences, word for word, in the order a, d, b, c, e.
func TestTheStepOfV05OnAFormerKeycloakIsTheSimpleProcedure(t *testing.T) {
	sec := tag26Section(t)
	ordered := []string{
		"never take the former URL from the annotation or from a note of the operator.",
		"The operator acts only on the Keycloak that the platform names now. It never deletes or changes anything on a " +
			"former Keycloak, and this guide gives no step that does: no delete or change through a former URL, on a former " +
			"server, in its database or in its backups, whatever your records say. What a former Keycloak held stays there, as " +
			"the residuals below, until its owner deals with it.",
		"Then, on the Keycloak that the platform names now, at its own URL, with an admin of that Keycloak, in " +
			"this order:",
		"- **a.** Note the mark: the names only, as in **A refused client**; a reminder, never an address.",
		"- **d.** On a Keycloak that the operator runs, before b and c. The pass that follows runs the check of the client " +
			"of `v0.5`: a tagged `lsn-operator` on this Keycloak has every `<realm>-realm` role that it holds copied to " +
			"`lsn-operator-<platform>`, then is deleted, and the operator sees only the platforms of this cluster that name the " +
			"same Admin URL. If a platform other than this one may log in with that `lsn-operator` (of any cluster, through any " +
			"address), or you cannot tell, do not do c: keep the mark (if any; the operator then retires no admin by itself), " +
			"give the operator no admin (below), tell the owners, and keep this as a residual; stop here: no b on a Secret, no " +
			"c and no e until those owners have moved or you can tell. Otherwise, before any admin works for the operator: " +
			"remove from that `lsn-operator` the `<realm>-realm` roles of the realms that the records of this platform's Suites " +
			"do not name, checked by their tag as in step 2 of **A refused client** (no other platform logs in with it): the " +
			"step of the operator then copies only those of this platform. The check runs at the first pass where an admin " +
			"works and is about to go, with no delete of the Secret too, and with the initial admin alone when it logs in, with " +
			"no admin given. A copy or a restore brings back the admins of its source as they were there, an initial admin " +
			"enabled with the password of `<name>-keycloak-initial-admin` included, and the operator may use it at its first " +
			"pass, before you can disable it: under the doubt of d, never point the platform, its URL or its Keycloak resource " +
			"at such a copy or restore; keep it where it is, tell the owners and stop there. On a Keycloak that the operator " +
			"runs: while a platform other than this one, of any cluster and through any address (its Route or Ingress, a " +
			"gateway in front of them, or a copy of its data), may log in with a tagged `lsn-operator` there, or you cannot " +
			"tell, give the operator no admin (**A new bootstrap**) and do not do c; keep the mark, and tell the owners. Giving " +
			"the operator no admin means: no Secret `<name>-keycloak-bootstrap-admin` in the namespace of the platform (delete " +
			"one that is there: `KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-bootstrap-admin " +
			"--dry-run=server -o name`, then the same without `--dry-run=server`), and the initial admin of " +
			"`<name>-keycloak-initial-admin` disabled there with an admin of your own on this Keycloak, through the console of " +
			"an admin that works (**The console**). For that initial admin, read only its user name: `KUBERC=off command " +
			"kubectl -n <namespace> get secret <name>-keycloak-initial-admin --allow-missing-template-keys=true -o " +
			"jsonpath='{.data.username}' | base64 -d | cat -vet; echo` (never `-o yaml` or `-o json`), and find that user in " +
			"the master realm. If that user carries the attribute `is_temporary_admin` (console, master, Users, the user, " +
			"Attributes) and its user name is `temp-admin`, compared without case (the name that the Keycloak operator gives " +
			"the initial admin; lsn-operator sets no bootstrapAdmin), it is the operator's temporary admin (ADR-0025 D3): " +
			"disable it in any case, and tell whoever may use it. If not, or you cannot tell (no attribute shown, another name, " +
			"an initial admin made before Keycloak 26): never disable that user; while its credentials log in, the operator " +
			"uses them at its next pass and runs the step, and no step here prevents it: tell that user's owner now, who " +
			"decides (a new password for that user stops it), and the owners of d; keep the mark and stop there (a residual, " +
			"named for that owner). On a Keycloak that the operator runs, if no admin works, keep the mark, give no admin, tell " +
			"the owners and stop. Do not switch a platform to that Keycloak. Stopping every node stops Keycloak for every " +
			"platform that uses it: get their owners' word first; on a Keycloak that the operator runs, the operator keeps at " +
			"least 1 instance, so this guide has no supported step to stop every node there: that route is a residual for " +
			"v0.12. Where a pod of the Keycloak image runs `bootstrap-admin`, the password of the database comes from its " +
			"Secret through `secretKeyRef`, never on a command line. The operator later records the disabled initial admin as " +
			"retired; under this doubt, give no bootstrap-admin Secret (and never write the Secret " +
			"`<name>-keycloak-initial-admin`), whatever `IdentityReady` asks; if you cannot make sure, do not switch the " +
			"platform to that Keycloak. With no records, look in the console of this Keycloak (master realm, Clients): no " +
			"client `lsn-operator` there, and d has nothing to decide; one there, and you cannot tell who logs in with it: keep " +
			"the mark (if any) and give the operator no admin. While d keeps the mark, these stay, as residuals for their " +
			"owner: `lsn-operator-<platform>` of this Keycloak may hold the secret that the former Keycloak also holds (the " +
			"Secret survived the switch), until c; and the operator retires no admin until step c deletes the Secret of the " +
			"client.",
		"- **b.** If the admin that this platform's operator uses on this Keycloak may share its password with a former " +
			"Keycloak (a copy of its data, or the same user and password there), change that password. On an external Keycloak: " +
			"first put the new one in its `adminSecretRef` Secret (the stdin form of **A refused client**), then in Keycloak, " +
			"then check a login with it (`kcadm.sh config credentials --server <url> --realm master --user <user> --config " +
			"<path>`, which prompts: the rules of **A refused client**). On a Keycloak that the operator runs: give the " +
			"operator no admin as in d (no bootstrap-admin Secret, and the initial admin of `<name>-keycloak-initial-admin` " +
			"disabled), and change any other admin of this platform there in Keycloak only; give it an admin only at c, an " +
			"admin that you made, in a bootstrap-admin Secret made in the same step as the delete of c (**A new bootstrap**), " +
			"and only if d allows c. While d keeps the mark, every pass tries the admins that the operator knows and is " +
			"refused, which counts against the brute-force detection of Keycloak (below). Never change an admin that another " +
			"platform or a person uses or may use, or when you cannot tell: tell its owner.",
		"- **c.** Give `lsn-operator-<platform>` a new secret: delete the Secret `<name>-keycloak-operator-client` with an " +
			"admin that works (**A new bootstrap**), dry run first. That delete drops the mark. Never delete it while it names " +
			"`lsn-operator` (a platform still on `v0.5`: its move would never happen; read the client id that it names first, " +
			"with the jsonpath read of `.data.clientId` and `cat -vet` of **To stop the operator**, never with `-o yaml`, which " +
			"prints its secret). A mark that is not this platform's (a Secret restored or copied from another platform, or " +
			"written by someone who may write the Secret) goes the same way, under d. `KUBERC=off command kubectl -n " +
			"<namespace> delete secret <name>-keycloak-operator-client --dry-run=server -o name`, then the same without " +
			"`--dry-run=server`.",
		"`KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-operator-client " +
			"--dry-run=server -o name`, then the same without `--dry-run=server`.",
		"- **e.** Only once c is done, never while d keeps the mark: on a Keycloak that the operator runs, its check runs " +
			"the step of the client of `v0.5` at the pass where an admin is about to go (the event `LegacyClientStepRan` says " +
			"it; it does not come while another platform of this cluster names the same Admin URL, since the check then asks " +
			"nothing: check by hand then, **The client of `v0.5` by hand**); on an external Keycloak, **The client of `v0.5` by " +
			"hand**, from its role grant on (c was its new bootstrap).",
		"The residuals of a former Keycloak. Nothing in this guide removes them; their owner does, once that " +
			"owner shows the server is not the live one:",
		"- On the former Keycloak: `lsn-operator-<platform>` and `lsn-operator`, with their secrets. The former " +
			"secret of `lsn-operator-<platform>` stops working on this Keycloak once c is done.",
		"- The former admin, whose password is in old backups of the `adminSecretRef` Secret.",
		"- After a copy of the data: the admins of the master realm with their password hashes, the private keys " +
			"of every realm, the sessions, and the confidential clients of master and of the realms of the Suites " +
			"(the realms recorded for the former Keycloak are on this one too); so whoever holds the former copy, its " +
			"database or its backups can sign tokens that the live realms accept, and log in as those clients, until " +
			"they are rotated here. Offer this to its owner: on this Keycloak only, for the master realm and the " +
			"realms of this platform only:",
		"- in master: on a Keycloak that other platforms also use or may use, or when you cannot tell, tell their owners " +
			"and wait for their word before you rotate master; on an external Keycloak, master is its owner's: offer this to " +
			"that owner, who decides. Add active `rsa-generated`, `rsa-enc-generated`, `hmac-generated` and `aes-generated` " +
			"keys, then delete the copied providers, and sign out its sessions. This signs every admin out, every operator of " +
			"this Keycloak logs in again (a pass may see one 401), the other clients of master log in again, and the offline " +
			"tokens of master stop working. Change only this platform's own admin (b) and give a new secret only to this " +
			"platform's own client (c), never to the admin or the client of another platform: tell their owners;",
		"- in the realms that the records of this platform's Suites name, checked by their tag as in step 2 of **A refused " +
			"client**: tell the team, then add the same active keys, then delete the copied providers. This signs every user of " +
			"that realm out, and its offline tokens stop working. For each client of a Suite whose Secret " +
			"(`<suite>-<app>-oidc`, `<suite>-messages-identity-sync`) has this Suite as its controller (the uid of the Suite: " +
			"`KUBERC=off command kubectl -n <namespace> get suites.lasuite.startx.fr <suite> -o jsonpath='{.metadata.uid}'`; " +
			"the controller of the Secret: read it as in **Cleaning up by hand**, step 2, and again right before each delete), " +
			"and that no team reuses (the condition `IdentityLeftover` `ClientsKept` of the Suite names the clients that a team " +
			"reuses; if you cannot tell, keep it, and tell the team): Regenerate its secret, then `KUBERC=off command kubectl " +
			"-n <namespace> delete secret <name> --dry-run=server -o name`, then the same without `--dry-run=server` (the " +
			"operator keeps an existing Secret, and writes a new one once it is gone). A Secret with another controller, or " +
			"with none (a team's own `<suite>-grist-oidc`, for instance), is not the Suite's: keep it. A client that another " +
			"Suite uses: tell its owner, never regenerate or delete it yourself;",
		"- for every other admin, client or realm, tell its owner.",
		"- After a copy of a Keycloak that this platform's operator ran, its former initial admin and the admins that your " +
			"team gave it are admins of this Keycloak too: disable its former initial admin here (on a Keycloak that the " +
			"operator runs, the user of `<name>-keycloak-initial-admin`; never a password changed in Keycloak only), unless " +
			"another platform or a person uses it, or you cannot tell: tell its owner (on an external Keycloak, offer it to its " +
			"owner); change or disable the admins that your team gave it, unless another platform or a person uses them, or you " +
			"cannot tell: tell its owner.",
		"- A former managed Keycloak after a switch to an external one: the Keycloak resource, its Route or Ingress and its " +
			"database keep running, owned by this SuitePlatform: they are deleted with it. If another platform or another " +
			"Keycloak instance may use them (through any address, or on that database), never delete this SuitePlatform until " +
			"their owners have moved; this guide gives no other step for them. If the external URL that this platform names now " +
			"may reach that Keycloak (its Route or Ingress, a second Route, or a proxy, a WAF or a gateway in front of them), " +
			"or you cannot tell, it is the live Keycloak of this platform, not a residual: never delete this SuitePlatform " +
			"while that may be so, for it or for any other reason (a re-creation included): that deletes the realms that " +
			"`Retain` kept, and their users; this guide gives no step that detaches that Keycloak from it. Its initial admin, " +
			"which the mark kept enabled, and a used bootstrap-admin Secret stay in the namespace with their passwords, and the " +
			"operator no longer retires or deletes them: a residual for the owner of that Keycloak; when the external URL may " +
			"reach it, they are admins of the live Keycloak: disable them, at the URL that this platform names now only, unless " +
			"another platform or a person uses them, or you cannot tell: tell its owner.",
		"`KUBERC=off command kubectl get events -n default --field-selector " +
			"reason=LegacyClientStepRan,involvedObject.kind=SuitePlatform`.",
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
	// The order of the steps: a, d, b, c, e (MUST 1 of lsn-main's verdict on 7fb78708: b gives no admin before d is decided).
	pos := map[string]int{}
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		pos[k] = strings.Index(sec, "- **"+k+".** ")
	}
	if pos["a"] < 0 || pos["a"] > pos["d"] || pos["d"] > pos["b"] || pos["b"] > pos["c"] || pos["c"] > pos["e"] {
		t.Errorf("the steps are not in the order a, d, b, c, e: %v", pos)
	}
}

// TestTheGateOfD3IsSaidWhereAnAdminIsGiven (P1 of lsn-security on the user's decision): the gate of d is in A new bootstrap and in the
// switch paragraph too, since the check of D3 runs at the first pass where an admin works.
func TestTheGateOfD3IsSaidWhereAnAdminIsGiven(t *testing.T) {
	text := tag23Doc(t)
	gate := "On a Keycloak that the operator runs: while a platform other than this one, of any cluster and through any address " +
		"(its Route or Ingress, a gateway in front of them, or a copy of its data), may log in with a tagged `lsn-operator` there, " +
		"or you cannot tell, give the operator no admin"
	for name, s := range map[string]string{
		"A new bootstrap": between(t, text, "- **A new bootstrap.**", "Never with the password in `--from-literal`"),
		"the switch":      between(t, text, "At a switch of Keycloak", "nothing through a former URL."),
	} {
		if !strings.Contains(s, gate) || !strings.Contains(s, "keep the mark, and tell the owners.") &&
			!strings.Contains(s, "keep the mark, tell the owners and stop there.") {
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
		"foreignLegacyNote":      foreignLegacyNote("url:https://old.example.org", tag32Managed()),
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
		if name != "identity.md" && !strings.Contains(text, "nothing through a former URL") {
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
			"through a former URL. On this Keycloak, give lsn-operator-<platform> a new secret when steps d and c of identity.md, " +
			"The step of v0.5 on a former Keycloak, allow; then drop EndpointChanged in status.identityResiduals"},
		"recordMismatchText": {recordMismatchText, "the realms %s were recorded on another Keycloak than the one of SuitePlatform " +
			"%s now: the operator touches none of them; their clients there are a residual for the owner of that Keycloak, nothing " +
			"through a former URL (identity.md, Cleaning up by hand)"},
		"foreignLegacyNote": {foreignLegacyNote("kc-uid", tag32Managed()), "the step of the client lsn-operator of the operator v0.5 was recorded " +
			"for another Keycloak (a managed one), or for this one under another URL or Keycloak resource; the operator does not act " +
			"on it here, and retires no admin until the mark goes; whoever may write the Secret may write that mark: never take the " +
			"former Keycloak from it. What a former Keycloak holds is a residual for its owner: nothing through a former URL. On " +
			"this Keycloak (identity.md, The step of v0.5 on a former Keycloak): note the mark; on a Keycloak that the operator " +
			"runs, if another platform may log in with a tagged lsn-operator here, or you cannot tell, give the operator no admin, " +
			"keep the mark, tell the owners and stop there (step d); otherwise, after the strip of step d (remove from that lsn-operator the <realm>-realm roles of the realms that the records of this platform's Suites do not name; no other platform logs in with it), give lsn-operator-<platform> a new secret by the " +
			"delete of the Secret of the client of the operator, which drops the mark, never while it names lsn-operator; then the " +
			"client lsn-operator of v0.5 here (identity.md, The client of v0.5 by hand)"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q", name, c.got)
		}
	}
	// The order of the foreign note: the residual, step d, step c, the exception of v0.5, step e (N-2 of lsn-main's verdict on
	// 7fb78708).
	n := foreignLegacyNote("kc-uid", tag32Managed())
	idx := []int{strings.Index(n, "a residual for its owner"), strings.Index(n, "if another platform may log in"),
		strings.Index(n, "a new secret"), strings.Index(n, "never while it names"), strings.Index(n, "then the client lsn-operator of v0.5 here")}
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
		"until step c below deletes the Secret of the client (which drops the mark), the operator retires no admin",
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
			"nothing through a former URL: remove it once its residual is noted for the owner of that other Keycloak; on this " +
			"Keycloak, step c when steps d and c allow (identity.md, Cleaning up by hand, and The step of v0.5 on a former Keycloak)",
		"1 entries EndpointChanged: a live Suite on a changed URL of the Keycloak; its clients on the former Keycloak are a residual " +
			"for its owner, nothing through a former URL; remove each entry once it is noted (identity.md)",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("no %q in IdentityLeftovers: %q", want, msg)
		}
	}
	if want := "The clients of this Suite in that realm of the former Keycloak are a residual for its owner, as in **The step of " +
		"`v0.5` on a former Keycloak**: nothing through a former URL. On the Keycloak that the platform names now, give " +
		"`lsn-operator-<platform>` a new secret when steps d and c of that section allow. Remove the entry once the residual is " +
		"noted."; !strings.Contains(tag23Doc(t), want) {
		t.Errorf("no %q", want)
	}
}

// TestTheTag27DocSentences (MUST 2, H2-H4, S2-S8 and the NITs of lsn-main's verdict on 7fb78708): word for word.
func TestTheTag27DocSentences(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"If another platform still on `v0.5` logs in with it (another cluster on a shared Keycloak, for " +
			"instance), or you cannot tell, leave it in place,",
		"once the client of each other platform that already moved holds, after you tell its owner, the roles of " +
			"the realms",
		"unless another platform or a person logs in with that admin, or you cannot tell: then keep it, and tell " +
			"its owners.",
		"- Two clusters whose platforms use one Keycloak (an external one, or one that the operator of one " +
			"cluster runs and the other reaches through its Route or Ingress) shared the client `lsn-operator` of " +
			"`v0.5`.",
		"Move one cluster at a time, and give the",
		"(on a Keycloak that the operator runs, step d of **The step of `v0.5` on a former Keycloak** gives the operator no " +
			"admin while another platform may log in with that `lsn-operator`, or you cannot tell: no bootstrap-admin Secret, " +
			"and the initial admin of `<name>-keycloak-initial-admin` disabled, since the check also runs with the initial " +
			"admin alone; on an external one, the switch paragraph keeps a platform still on `v0.5` off a copy).",
		"of this cluster or of anothe",
		"- **A new bootstrap.** On a Keycloak that the operator runs: while a platform other than this one, of " +
			"any cluster and through any address (its Route or Ingress, a gateway in front of them, or a copy of its " +
			"data), may log in with a tagged `lsn-operator` there, or you cannot tell, give the operator no admin (no " +
			"bootstrap-admin Secret, and the initial admin of `<name>-keycloak-initial-admin` disabled: step d of **The " +
			"step of `v0.5` on a former Keycloak**) and do not delete the Secret `<name>-keycloak-operator-client` (its " +
			"step c); keep the mark, and tell the owners.",
		"A platform still on `v0.5` switched to a copy: its move logs in with the copied `lsn-operator`, copies every " +
			"`<realm>-realm` role that it holds and deletes it, at the first pass where its credentials log in and an admin " +
			"works, on an external Keycloak too; while a platform other than this one may log in with that `lsn-operator`, or " +
			"you cannot tell, do not switch it, tell the owners and stop there.",
		"At a switch of Keycloak (a new URL, a managed Keycloak to an external one, an external one to a managed " +
			"one, or the same URL that now reaches a copy, a restore or another server):",
		"The same URL that now reaches a copy, a restore or another server is a switch too, which the operator " +
			"cannot see: follow this section all the same.",
		// The doubt of a revocation stops first (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141).
		"if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: on a Keycloak that the operator runs, while another platform may log in with a tagged `lsn-operator` " +
			"there, or you cannot tell, or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never " +
			"delete this Secret, and give the operator no admin (step d). Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way out:",
		"To rotate the secret of the client, the operator running on: on a Keycloak that the operator runs, while another " +
			"platform may log in with a tagged `lsn-operator` there, or you cannot tell, or while step d of **The step of " +
			"`v0.5` on a former Keycloak** keeps the mark: never delete this Secret, and give the operator no admin (step d). " +
			"Then do not rotate; to cut a secret that may have leaked, regenerate it in Keycloak and keep this Secret (**To stop the operator**). Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), regenerate the secret in Keycloak,",
		"once its residual is noted for the owner of that other Keycloak, remove the entry `RecordMismatch` (as " +
			"for `EndpointChanged`), nothing in Keycloak;",
		"before any command on a Secret, check the current context with `KUBERC=off command kubectl config " +
			"current-context`, or name it with `--context`",
		"- On a copy of another Keycloak, the copied `lsn-operator` holds the `<realm>-realm` roles of every " +
			"realm of the copy, those of the platforms of the former server included: the step copies them all to " +
			"`lsn-operator-<platform>`, `impersonation` included when the copied client holds it,",
		"These residuals come with no mark too, when the platform was still on `v0.5` at the switch (its Secret " +
			"named `lsn-operator`): the move on the new Keycloak, where `lsn-operator` is not found, copies nothing " +
			"and leaves no mark, while the former Keycloak keeps `lsn-operator` with `create-realm` and the admin " +
			"roles of the realms of `v0.5`. The pass of that move says that `lsn-operator` is not on this Keycloak (a " +
			"Secret restored from before a move on this same Keycloak says it too, with nothing left).",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// TestARefusedClientOnAManagedKeycloakGivesTheGateFirst (H3 of lsn-main's verdict on 7fb78708, and its ruling on bdba4502): on every
// Keycloak that the operator runs, a client that stays refused gives step d before the order to delete its Secret, with "keep the
// mark" only when there is one; an external Keycloak gets no gate.
func TestARefusedClientOnAManagedKeycloakGivesTheGateFirst(t *testing.T) {
	const gate = "on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you " +
		"cannot tell: "
	const rest = "do not delete the Secret lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The " +
		"step of v0.5 on a former Keycloak, step d); otherwise, after the strip of step d, delete it first, for a new random secret"
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	managed := bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin", marker: "kc-uid"}
	for name, c := range map[string]struct {
		t    bootstrapTarget
		mark string
		want string
	}{
		"managed, a mark of another Keycloak": {managed, "url:https://old.example.org", gate + "keep the mark, " + rest},
		"managed, the mark of this target":    {managed, "kc-uid", gate + "keep the mark, " + rest},
		"managed, no mark":                    {managed, "", gate + rest},
	} {
		order := refusedClientOrder(sp, c.t, markedCreds(c.mark), keycloak.ClientCredentials{ClientID: "lsn-operator-dev"})
		if !strings.Contains(order, c.want) {
			t.Errorf("%s: no gate of step d right before the delete order: %q", name, order)
		}
	}
	for _, mark := range []string{"url:https://old.example.org", "kc-uid", ""} {
		if g := stepDGate(testTarget(), markedCreds(mark), "lasuite-dev/dev-keycloak-operator-client"); g != "" {
			t.Errorf("external, mark %q: a gate: %q", mark, g)
		}
	}
	// With the longest names, the order and its gate fit the cap of a condition message.
	long := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: dnsName253()},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: strings.Repeat("n", 63)}}
	if order := refusedClientOrder(long, bootstrapTarget{givenSecret: identity.BootstrapAdminSecretName(dnsName253()), marker: "kc-uid"},
		markedCreds("url:https://old.example.org"), keycloak.ClientCredentials{ClientID: identity.OperatorClientID(dnsName253())}); len(order) > maxConditionMessage {
		t.Errorf("the refused order with its gate at the longest names: %d bytes, over %d", len(order), maxConditionMessage)
	}
}

// TestAMoveSaysItsStepOnceInAnEvent (S6 of lsn-main's verdict on 7fb78708): an ordinary move from lsn-operator, with a recorder and
// no failure, gives exactly one event LegacyClientStepRan; a move whose delete answers 404 gives none.
func TestAMoveSaysItsStepOnceInAnEvent(t *testing.T) {
	for _, notFound := range []bool{false, true} {
		d := newD3(t)
		withKeycloak26(d)
		legacyClientOfV05(t, d)
		grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		v05Secret(t, d, "shared")
		if notFound {
			revb23NotFoundAdmin(d)
		}
		rec := events.NewFakeRecorder(16)
		d.r.Recorder = rec
		why, note, err := d.r.bootstrapOperatorClient(t.Context(), d.sp, testTarget())
		if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" ||
			d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
			t.Fatalf("404 %v: no move with its step: why %q err %v note %.200q", notFound, why, err, note)
		}
		n := 0
		for len(rec.Events) > 0 {
			if <-rec.Events == "Normal LegacyClientStepRan "+stepRanNote("lsn-operator-dev") {
				n++
			}
		}
		if want := map[bool]int{false: 1, true: 0}[notFound]; n != want {
			t.Errorf("404 %v: %d events LegacyClientStepRan, want %d", notFound, n, want)
		}
	}
}
