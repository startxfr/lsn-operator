/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on 3fbec79a (MUST 11, MUST 13, SHOULD 1-7 and the nits) and of its precision on the switch between
// a managed and an external Keycloak.

// tag23Doc is identity.md with its blanks folded, as the reader sees it.
func tag23Doc(t *testing.T) string {
	t.Helper()
	return strings.Join(strings.Fields(identityDoc(t)), " ")
}

// TestTheKeyTestNeverOverridesTheRecordsOfACopy (MUST 11): a new key that shows on the former URL proves only which server that URL
// reaches now; the records decide between the same Keycloak and a copy, in the test, in the branches, at EndpointChanged and in its
// Warning.
func TestTheKeyTestNeverOverridesTheRecordsOfACopy(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// EndpointChanged.
		"It is the same Keycloak only when the new key shows on the former URL and your records show no copy and " +
			"no former host name or proxy moved to the new server (one server under a new host name or path; a " +
			"redirect from the former URL to the new one counts only with records of one server renamed; a former " +
			"server on the same database is the same Keycloak too): do nothing to its clients, and remove the entry.",
		"If it is another Keycloak, or the former one of a copy (your records show a copy, or you cannot rule one out; " +
			"after a copy, first the admin passwords of the new Keycloak, and the other first steps of **A copy** there, whatever the platform), remove the clients of this Suite in that realm of the former one, at the address that your records give for it,",
		// The branch of another Keycloak needs the records too, in both directions (H1 of lsn-main's verdict on 4c1b6cdb).
		"- **Another Keycloak** (both URLs print a `kid` and none in common, and your records show no copy: " +
			"another Keycloak, under the guard above. With a copy in your records, or one you cannot rule out, it is " +
			"a copy (keys rotated after the copy show none in common too): **A copy**. Also no new `kid` at 2 and " +
			"your records show no copy, or another database that its owner showed (another server on the same " +
			"database is the same Keycloak); for a copy, the former one; always under the guard above):",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	if want := "realm %s, SuitePlatform %s: the Keycloak URL or key differs from the Suite record. In doubt, nothing through the " +
		"former URL. Same Keycloak only if the new key shows on the former URL and your records show no copy, no moved host or " +
		"proxy: do nothing but drop EndpointChanged in status.identityResiduals. Else (after a copy, first the admin passwords of " +
		"the new Keycloak) remove the clients of this Suite in this realm of the former one, at the address of your records, " +
		"under the guard of identity.md"; endpointChangedWarning != want {
		t.Errorf("the Warning IdentityEndpointChanged: %q", endpointChangedWarning)
	}
	// With a realm and a platform of the longest names, capNote never cuts the Warning (H3 of lsn-main's verdict on 4c1b6cdb; every
	// length: client_stop_r21_ewcut_test.go).
	if n := len(fmt.Sprintf(endpointChangedWarning, strings.Repeat("r", 255), strings.Repeat("p", 253))); n > eventNoteMax {
		t.Errorf("the Warning with the longest names is %d bytes, over %d: capNote cuts it", n, eventNoteMax)
	}
}

// TestNoKidPrintedIsADoubt (MUST 13 a): the read of the keys counts a URL only when it prints a kid; a redirect, an error, a page or an
// empty set is a doubt, never "another Keycloak", and no ~/.curlrc may add -k, -L or credentials.
func TestNoKidPrintedIsADoubt(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// command, SSL_CERT_DIR, the env form and strings (NITs of lsn-main's verdict on 4c1b6cdb).
		// -L with --max-redirs 0 and cat -vet (N-3 and N-4 of lsn-main's addendum 1 on 4c1b6cdb).
		"1. read the public keys of the master realm on each URL, with no credentials, both reads within a " +
			"minute: `command curl -q -fsS -L --max-redirs 0 --proto '=https' --noproxy '*' " +
			"'<url>/realms/master/protocol/openid-connect/certs' | command jq -r '.keys[].kid | strings' | command " +
			"cat -vet` (`command` skips a shell alias or function named `curl`, which could put flags before `-q`; " +
			"`-q` first, so that no `~/.curlrc` adds `-k`, `-L` or credentials; `-L` with `--max-redirs 0` turns any " +
			"redirect with a `Location` into an error (curl exits 47 and prints nothing), where without `-L` curl " +
			"prints the body of a redirect and exits 0, even under `-f`; a 3xx with no `Location` is not followed, " +
			"and curl prints its body; `cat -vet` ends each line with `$` and shows the control bytes of a `kid`, and " +
			"a `kid` that holds a newline prints as two lines, which only adds kids (the safe direction); `--noproxy " +
			"'*'` keeps `HTTPS_PROXY` and `ALL_PROXY` out; never `-k`, and the URL with no user information; a read " +
			"through a proxy, or under a CA that is not the usual one, such as `CURL_CA_BUNDLE`, `SSL_CERT_FILE` or " +
			"`SSL_CERT_DIR` set to another path, is a doubt; `env -u CURL_CA_BUNDLE -u SSL_CERT_FILE -u SSL_CERT_DIR` " +
			"in place of `command` drops those three and skips an alias too)",
		"A URL counts only when its read prints at least one `kid`: a redirect, an error, a TLS error, a page or an empty set " +
			"prints nothing (`jq` prints nothing for an empty input either), and no `kid` printed is a doubt (3), never \"no `kid` " +
			"in common\".",
		// The records first, in both directions (H1 of lsn-main's verdict on 4c1b6cdb).
		"Both URLs print a `kid` and none in common, and your records show no copy: another Keycloak, under the guard below. " +
			"With a copy in your records, or one you cannot rule out, it is a copy (keys rotated after the copy show none in common " +
			"too): **A copy**. A cache in front of the same server, or a rotation of its keys between the reads, shows none in " +
			"common too: the guard decides.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	n := 0
	for _, span := range codeSpans(identityDoc(t)) {
		if !strings.Contains(span, "curl ") {
			continue
		}
		n++
		if !strings.HasPrefix(span, "command curl -q ") || !strings.Contains(span, " --max-redirs 0 ") ||
			!strings.Contains(span, " --proto '=https' ") || !strings.Contains(span, " --noproxy '*' ") ||
			regexp.MustCompile(` (-k|--insecure|--location)\b`).MatchString(span) ||
			// -L only together with --max-redirs 0, which turns a redirect into an error (N-3 of lsn-main's addendum 1).
			strings.Contains(span, " -L ") && !strings.Contains(span, " -L --max-redirs 0 ") {
			t.Errorf("a curl of identity.md that a curlrc or a redirect can turn: %q", span)
		}
	}
	if n == 0 {
		t.Error("no read of the keys")
	}
	for _, bad := range []string{"No `kid` in common: another Keycloak", "--proto-redir", "curl -fsS", "`curl ", "'.keys[].kid' |"} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q", bad)
		}
	}
}

// TestTheGuardComesBeforeAnyChangeThroughAFormerAddress (MUST 13 b): before any change through a former address, its own console must
// not list the passive test key of the new Keycloak; the branches, EndpointChanged and the notes send to it.
func TestTheGuardComesBeforeAnyChangeThroughAFormerAddress(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// The guard opens with the records, the copy, the admin passwords and the host, before any password is typed (H2 of
		// lsn-main's verdict on 4c1b6cdb); its key read names the test provider (S7): client_stop_tag24_test.go pins the steps.
		"The guard, before any change through a former address (the clean-up of another Keycloak, the former one " +
			"of a copy, an entry `EndpointChanged` or `RecordMismatch`, or a delete that a note of the operator " +
			"names): keep the passive test key of 2 on the new Keycloak (add it now if you did not reach 2), and run " +
			"the read of 1 on the address you log in at, right before; the positive read below uses a `kid` that this " +
			"read printed, and \"the former host\" in 4 is the host of that address. Then, in this order, before any " +
			"password is typed:",
		"If the control or the positive read fails, or the test key is there, or the list cannot be read: stop, that address may " +
			"reach the new Keycloak; take the own address of the former server from your records, or it is a doubt (3). Delete the " +
			"test key only once the clean-up is done.",
		// The rule of the live server and the shared database, above the branches (A's rule and lsn-main's precision in its
		// addendum 1 on 3fbec79a).
		"A former URL where the key written through the new URL shows is the live server: never delete anything through it, whatever " +
			"your records say. Your records decide whether a former server runs somewhere else; the key decides what a given URL " +
			"reaches.",
		"A former server that uses the same database as the new one is the same Keycloak, whatever any test shows: never clean " +
			"up through it (a managed Keycloak on an external PostgreSQL that is the database of the former external Keycloak, or " +
			"two instances on one database; an instance of its own on the same database does not share the cache of the realms, " +
			"so its console may not list the test key for a while).",
		"On the former one, if it runs or its database or disks are kept, at the address that your records give for it and under " +
			"the guard above, the clean-up of another Keycloak below.",
		"through its own admin from your records, under the guard of that section; in doubt, nothing through the former URL.",
		"Clean the former one up by hand, at the address that your records give for it, through its own admin from your " +
			"records, over `https`, in this order:",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	foreign := foreignLegacyNote("url:https://old.example.org")
	if !strings.Contains(foreign, "give lsn-operator-<platform> nothing there, and delete it there once that address is shown not "+
		"to reach this Keycloak and not to share its database, and no platform of the same name uses it there;") {
		t.Errorf("the foreign note deletes with no guard: %q", foreign)
	}
	creds := markedCreds("url:https://old.example.org")
	if clause := legacyClauseOf(testTarget(), creds, false); !strings.Contains(clause, "clean that up by hand, deleting nothing "+
		"through an address before it is shown not to reach this Keycloak and not to share its database; after a copy, first the admin passwords of the new Keycloak (identity.md, The step of v0.5 on a former Keycloak)") {
		t.Errorf("the clause of a foreign mark: %q", clause)
	}
}

// TestTheTestKeyIsPassive (SHOULD 1): an active key of a low priority still signs for another algorithm, or when the other keys are
// passive; a passive key is published and never signs.
func TestTheTestKeyIsPassive(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"2. add a passive test key through the new URL only, with an admin of the new Keycloak (on a Keycloak " +
			"that the operator runs, an admin that you made (**The console**), never the initial admin, which is not " +
			"retired while a mark is there):",
		// Never an imported private key (S-E of lsn-security's R11 on 3fbec79a).
		"Add provider, `rsa-generated` only (never a provider that imports a private key: `rsa`, `rsa-enc` or `java-keystore`, " +
			"whose private part would let whoever holds it forge master tokens until the key is deleted), with a name of its own " +
			"(such as `lsn-test-<date>`), Enabled on, Active off (a passive key is published and never signs).",
		"Check first that its new `kid` shows on the new URL, as in 1, then read the former URL again as in 1, for a few minutes.",
		"Keep that test key until the clean-up is done, then delete its provider;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(text, "with a priority under those of its other keys") {
		t.Error("the test key is still an active key of a low priority")
	}
}

// TestEverySecretCommandTurnsTheKubercOff (SHOULD 2, and C's N1 of lsn-security's R11): every kubectl get, delete, create or
// annotate of a Secret in identity.md runs as KUBERC=off command kubectl: no default of a kuberc, and no shell alias or function
// named kubectl, adds a -v of 8 or more, which logs the answer, the whole Secret (a DELETE answers with the object), or a -o yaml.
func TestEverySecretCommandTurnsTheKubercOff(t *testing.T) {
	raw := strings.ReplaceAll(identityDoc(t), "\\\n", " ")
	// kubectl at the start of a line or of a code span too, then a separate check of what comes before it on its line (X9 of lsn-main's
	// addendum 2 on d11615fd: a span that began with a bare kubectl had a backtick before it, which the former regex never matched).
	cmd := regexp.MustCompile("(?m)(^|[\\s`])kubectl (-n <namespace> )?(get|delete|create|annotate) secrets?\\b")
	n := 0
	for _, loc := range cmd.FindAllStringIndex(raw, -1) {
		n++
		start := loc[0]
		if raw[start] != 'k' {
			start++ // the blank or the backtick before kubectl
		}
		line := raw[strings.LastIndex(raw[:start], "\n")+1 : start]
		if !strings.HasSuffix(line, "KUBERC=off command ") {
			t.Errorf("a command on a Secret without KUBERC=off command: %q", raw[start:min(len(raw), start+80)])
		}
	}
	// The real count, on purpose: a command on a Secret that loses its prefix changes it (X9), and any new command on a Secret in
	// identity.md must update this count, so that its prefix is checked by a person too.
	if n != 17 {
		t.Errorf("%d commands on a Secret, want 17: update this count with the doc", n)
	}
}

// TestAKeycloakMadeAgainIsToldByItsDatabase (SHOULD 3 and lsn-main's precision): only a Keycloak resource made again behind the same
// Service needs no key test; a switch between a managed and an external Keycloak is told as any other, never "always another".
func TestAKeycloakMadeAgainIsToldByItsDatabase(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"A Keycloak resource made again behind the same Service keeps its URL, which reaches the live server: never clean up " +
			"through it, and no test of the keys tells anything there. On its own database, kept in place, it is the same " +
			"Keycloak (below). On a restored database, your records decide: restored while the former database or server still " +
			"runs, or on another server, it is a copy (**A copy**); with no record of it, a doubt (3). On a new database, check `lsn-operator` on the live one (**The client of `v0.5` by hand**); the " +
			"former database (a CNPG cluster, a PVC, a backup) holds `lsn-operator` and `lsn-operator-<platform>` with their " +
			"secrets: delete it, or keep it offline.",
		"A switch from a managed Keycloak to an external one, or back, is most often another Keycloak, not always (the external " +
			"URL may be a route to the same Keycloak resource): tell it as any other switch.",
		"a move from the managed Keycloak to an external one is another Keycloak for the record, and gives `RecordMismatch`, " +
			"which proves no other server for a clean-up: **The step of `v0.5` on a former Keycloak** tells it)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	notes := []string{endpointChangedWarning, foreignLegacyNote("kc-uid"), keptForeignNote(testTarget(), false),
		otherLegacyNoteFor(bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin"}), legacyClauseOf(testTarget(),
			markedCreds("kc-uid"), true)}
	for _, s := range append(notes, text) {
		if strings.Contains(s, "always another") || strings.Contains(s, "is always another Keycloak") {
			t.Errorf("a text says that a switch is always another Keycloak: %q", s)
		}
	}
}

// TestNoRecordOfTheFormerKeycloakIsADoubt (SHOULD 4) and the residuals of a doubt (nit).
func TestNoRecordOfTheFormerKeycloakIsADoubt(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// S9 of lsn-main's verdict on 4c1b6cdb: records that cover the platform since v0.5, and the audit log of the operator.
		"With no record of the former Keycloak, it is a doubt (3 below): delete nothing through any former URL. If your records " +
			"cover the platform since `v0.5` and show no switch and no Keycloak resource made again, the mark is not of this " +
			"platform: a Secret restored or copied from another platform, or a write by someone who may write the Secret (read " +
			"the audit log of the cluster); then check `lsn-operator` on this Keycloak by hand (**The client of `v0.5` by " +
			"hand**), and remove the annotation (below). With no records, it is no record of the former Keycloak: a doubt (3). " +
			"If the audit log shows that the operator's service account wrote the mark, there was a switch that your records miss: " +
			"a doubt until they place it, never a reason to remove the mark.",
		"Until then the residuals stay: the mark, so the operator keeps the admins of this Keycloak; " +
			"`lsn-operator-<platform>` and `lsn-operator` there, with their secrets; with a mark of another Keycloak, " +
			"`lsn-operator-<platform>` of this Keycloak has the secret of the former one; and the former admin, whose " +
			"password is in old backups of the `adminSecretRef` Secret.",
		"reach it over `https` only (a former URL in `http` is read over `https`, or it is a doubt)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(text, "if it still runs") {
		t.Error("\"if it still runs\" forgets a database or disks that are kept")
	}
}

// TestACopyCopiesTheCredentials (SHOULD 5): a copy carries the admins and the clients of the master realm to the live Keycloak.
func TestACopyCopiesTheCredentials(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// The former admins are admins of this Keycloak: their passwords change first (S-B of lsn-security's R11 on 3fbec79a).
		"a copy carries the users of the master realm and the hashes of their passwords, so the former admins are admins of this " +
			"Keycloak too, and typing one at the former URL gives a password of the live server to whoever controls that URL.",
		// The steps of a copy, in order, are pinned by client_stop_tag24_test.go (H4 of lsn-main's verdict on 4c1b6cdb).
		"First, on the new Keycloak, before any clean-up through the former URL, in this order: 1. change the " +
			"passwords of the admins of the master realm, and delete only those that no platform of any cluster and " +
			"no person uses now.",
		"Never through a former URL where the new key shows: that is the live server.",
		"the keys of the realms, and the clients and the admins of the master realm with their secrets and passwords.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// TestTheTag23DocSentences (lsn-main's nits on 3fbec79a).
func TestTheTag23DocSentences(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		"on a Keycloak that the operator runs, its check runs the step only on an `lsn-operator` that `v0.5` made (tagged), at a " +
			"pass where an admin is about to go, with an admin that works, and unless another platform uses this Keycloak.",
		"A platform that switched away too gets nothing there: its client there may hold the `clientSecret` that its new " +
			"Keycloak uses;",
		"(`cat -vet` shows the control bytes of the client id, a tab as `^I`, and a trailing newline as `$`:",
		"not a secret; `cat -vet` shows its control bytes, a tab as `^I`, and a trailing newline as `$`);",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	for _, bad := range []string{"cat -A", "with nothing made", "the new `kid` there shows the same Keycloak"} {
		if strings.Contains(text, bad) {
			t.Errorf("identity.md still says %q", bad)
		}
	}
}

// markedCreds is a Secret of the client of the operator with the mark given.
func markedCreds(mark string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
		Annotations: map[string]string{annotationLegacyPending: mark}}}
}

// TestARebootstrapKeepsAnEqualMarkForTheStep (SHOULD 6): on an external Keycloak, a Secret that names lsn-operator-dev, gone in
// Keycloak, with a mark of this target, bootstraps again with the admin of adminSecretRef; the mark is kept through that bootstrap,
// so the step copies the roles of the tagged lsn-operator and deletes it, then the mark goes. A clear at the bootstrap would skip the
// step and leave lsn-operator with its roles.
func TestARebootstrapKeepsAnEqualMarkForTheStep(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-old", tg.marker)
	s := mustCreds(t, d)
	s.Annotations[annotationBootstrapped] = tg.marker
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	whys, notes := passes(t, d, tg, 1)
	if whys[0] != "" || d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev") == nil {
		t.Fatalf("no new bootstrap: %q %q", whys, notes)
	}
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		!holdsRealm(heldRoles(t, d), "other-realm") {
		t.Errorf("the step did not run after the new bootstrap: notes %q", notes)
	}
	if mark := d.annotations()[annotationLegacyPending]; mark != "" {
		t.Errorf("the mark stays after the step: %q", mark)
	}
}

// TestTheNotesOfAMoveFollowTheStepOfD3 (lsn-main's nit on 3fbec79a): on a Keycloak that the operator runs, a move from another
// client where the check of D3 then finds a tagged lsn-operator says that the step ran, never "check it by hand"; with no lsn-operator
// there, the note says when the check runs. On an external Keycloak, a kept foreign mark with lsn-operator gone never asks to check
// it here.
func TestTheNotesOfAMoveFollowTheStepOfD3(t *testing.T) {
	for _, present := range []bool{true, false} {
		d := newD3(t)
		withKeycloak26(d)
		if present {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
		}
		markedOperatorSecret(t, d, "fake-other", "fake-x", "")
		why, note := d.pass()
		if why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("present %v: no move: %q %q", present, why, note)
		}
		if present {
			if !strings.Contains(note, d3RanNote) || strings.Contains(note, "by hand (identity.md, The client of v0.5 by hand)") ||
				d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
				t.Errorf("a step of D3 in the pass of the move: %q", note)
			}
			continue
		}
		if !strings.Contains(note, otherLegacyNoteFor(managedTarget(d.sp, d.kc))) || strings.Contains(note, d3RanNote) ||
			strings.Contains(note, otherLegacyNote) {
			t.Errorf("no step of D3: %q", note)
		}
	}
	d := newD3(t)
	withKeycloak26(d)
	tg := testTarget()
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "url:https://old.example.org")
	whys, notes := passes(t, d, tg, 1)
	if whys[0] != "" || !strings.Contains(notes[0], keptForeignNote(tg, true)) || strings.Contains(notes[0], "once you remove that mark") {
		t.Errorf("a kept foreign mark with lsn-operator gone: %q %q", whys, notes)
	}
}

// TestAMarkWriteNeverOverwritesAConcurrentOne (R2's NIT-1 and lsn-main's nit on 3fbec79a): the mark of the check is written under
// the optimistic lock, so a mark that another writer put meanwhile gives a conflict, logged once, and stays.
func TestAMarkWriteNeverOverwritesAConcurrentOne(t *testing.T) {
	for _, value := range []string{testTarget().marker, ""} {
		d := newD3(t)
		markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", "")
		stale := mustCreds(t, d)
		fresh := mustCreds(t, d)
		fresh.Annotations[annotationLegacyPending] = "url:https://other.example.org"
		if err := d.c.Update(context.Background(), fresh); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var logs bytes.Buffer
		ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs})))
		if err := d.r.setLegacyPending(ctx, stale, value); !apierrors.IsConflict(err) {
			t.Errorf("value %q: a write over a concurrent mark: %v", value, err)
		}
		if got := d.annotations()[annotationLegacyPending]; got != "url:https://other.example.org" {
			t.Errorf("value %q: the concurrent mark is lost: %q", value, got)
		}
		mu.Lock()
		if n := strings.Count(logs.String(), "changed during the pass"); n != 1 {
			t.Errorf("value %q: the conflict is logged %d times: %q", value, n, logs.String())
		}
		mu.Unlock()
	}
}

// TestTheProofIsCutAtASpaceWithin64Bytes (lsn-main's nit on 3fbec79a): a space exactly 64 bytes before the bound is the cut, one 65
// bytes before is not.
func TestTheProofIsCutAtASpaceWithin64Bytes(t *testing.T) {
	cut := maxProof - len("…")
	at64 := strings.Repeat("x", cut-maxWordCut) + " " + strings.Repeat("y", 3000)
	if got := capProof(at64); got != at64[:cut-maxWordCut]+"…" {
		t.Errorf("a space at the bound minus 64: %d bytes, %q", len(got), got[max(0, len(got)-10):])
	}
	at65 := strings.Repeat("x", cut-maxWordCut-1) + " " + strings.Repeat("y", 3000)
	if got := capProof(at65); got != at65[:cut]+"…" {
		t.Errorf("a space at the bound minus 65: %d bytes, %q", len(got), got[max(0, len(got)-10):])
	}
}

// TestAWriteWithNoResourceVersionGivesAFixedError (B's NIT-1 of lsn-security's R11 on 3fbec79a): the error of controller-runtime for
// an optimistic lock with no resourceVersion prints the whole object, its data included; both writes under the lock give a fixed
// error instead, and write nothing.
func TestAWriteWithNoResourceVersionGivesAFixedError(t *testing.T) {
	d := newD3(t)
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own-secret", "")
	before := mustCreds(t, d)
	for name, write := range map[string]func(*corev1.Secret) error{
		"markBootstrapped": func(c *corev1.Secret) error {
			return d.r.markBootstrapped(context.Background(), c, keycloak.ClientCredentials{ClientID: "lsn-operator-dev",
				Secret: "fake-own-secret"}, testTarget().marker, false, setLegacyMark)
		},
		"setLegacyPending": func(c *corev1.Secret) error {
			return d.r.setLegacyPending(context.Background(), c, testTarget().marker)
		},
	} {
		creds := before.DeepCopy()
		creds.ResourceVersion = ""
		err := write(creds)
		if !errors.Is(err, errNoResourceVersion) || strings.Contains(err.Error(), "fake-own-secret") {
			t.Errorf("%s: %v", name, err)
		}
		if after := mustCreds(t, d); after.ResourceVersion != before.ResourceVersion {
			t.Errorf("%s: a write with no resourceVersion", name)
		}
	}
}
