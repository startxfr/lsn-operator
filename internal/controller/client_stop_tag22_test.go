/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on 6d5953e3 (MUST 10b, MUST 11, SHOULD 1-3 and the nits), and lsn-security's
// TestSec19AnEqualMarkOnASecretOfAnotherClientNeverRunsTheStep, adopted here with more cases and assertions.

// markedOperatorSecret writes the Secret of the client of the operator with the client id, the secret and the mark of the step of
// the client of v0.5 given.
func markedOperatorSecret(t *testing.T, d *d3, clientID, secret, mark string) {
	t.Helper()
	if err := d.c.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev"),
		Annotations: map[string]string{annotationLegacyPending: mark}},
		Data: map[string][]byte{keyClientID: []byte(clientID), keyClientSecret: []byte(secret)}}); err != nil {
		t.Fatal(err)
	}
}

// TestAnEqualMarkOnASecretOfAnotherClientNeverRunsTheStep (MUST 10b of lsn-main's verdict on 6d5953e3, lsn-security's
// TestSec19AnEqualMarkOnASecretOfAnotherClientNeverRunsTheStep): on an external Keycloak, a Secret that names another client than
// lsn-operator and carries a mark equal to this target (restored from another platform on the same URL) moves with no copy and no
// delete over three passes, the mark goes, and the note never says that lsn-operator is not on this Keycloak. The control: the Secret
// names lsn-operator, which logs in, and the step runs.
func TestAnEqualMarkOnASecretOfAnotherClientNeverRunsTheStep(t *testing.T) {
	for _, c := range []struct {
		name, id, secret string
		exists, control  bool
	}{
		{"the client of another platform, which logs in", "lsn-operator-other", "fake-x", true, false},
		{"a client id with a newline, gone", identity.LegacyOperatorClientID + "\n", "shared", false, false},
		{"another client, gone", "fake-other", "fake-x", false, false},
		{"control: lsn-operator that logs in", identity.LegacyOperatorClientID, "shared", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			legacyClientOfV05(t, d) // tagged true, its secret "shared"
			grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
			if c.exists {
				if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: c.id,
					Enabled: true, Secret: c.secret, ServiceAccountsEnabled: true}); err != nil {
					t.Fatal(err)
				}
			}
			tg := testTarget()
			markedOperatorSecret(t, d, c.id, c.secret, tg.marker)
			whys, notes := passes(t, d, tg, 3)
			if moved := string(mustCreds(t, d).Data[keyClientID]) == "lsn-operator-dev"; !moved || whys[0] != "" {
				t.Fatalf("the platform does not move: %q", whys)
			}
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			copied := holdsRealm(heldRoles(t, d), "other-realm")
			if c.control {
				if !gone || !copied {
					t.Errorf("control: lsn-operator gone %v, its roles copied %v (notes %q)", gone, copied, notes)
				}
				return
			}
			if gone || copied {
				t.Errorf("a Secret that names %q with a mark of this target: lsn-operator gone %v, its roles copied %v (notes %q)",
					c.id, gone, copied, notes)
			}
			if mark := d.annotations()[annotationLegacyPending]; mark != "" {
				t.Errorf("the mark of this target stays on a Secret that named %q: %q", c.id, mark)
			}
			if !strings.Contains(notes[0], otherLegacyNote) || strings.Contains(strings.Join(notes, " "), "is not on this Keycloak") {
				t.Errorf("the note of the move from %q: %q", c.id, notes[0])
			}
		})
	}
}

// appearingAt makes the client of v0.5 appear in Keycloak right after the lookup of it numbered at.
type appearingAt struct {
	keycloak.Admin
	f           *keycloak.Fake
	lookups, at *int
}

func (a appearingAt) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	c, err := a.Admin.FindClient(ctx, realm, clientID)
	if clientID == identity.LegacyOperatorClientID {
		if *a.lookups++; *a.lookups == *a.at {
			_, _ = a.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
				Enabled: true, Secret: "fake-appeared", ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}})
		}
	}
	return c, err
}

// TestAGoneMoveLeavesNoMark (lsn-main's nit on 6d5953e3): a move from lsn-operator that Keycloak said is gone writes no mark, and
// clears a mark of this target that the Secret carried, so no lookup of the step acts on a client that appears within the pass.
func TestAGoneMoveLeavesNoMark(t *testing.T) {
	for _, mark := range []string{"", testTarget().marker} {
		d := newD3(t)
		lookups, at := 0, 2 // the lookup of legacyGone, then the one of the roles: the client appears after them
		d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			if cc, ok := creds.(keycloak.ClientCredentials); ok {
				return keycloak26{Admin: d.fake, f: d.fake, creds: cc}, nil
			}
			return appearingAt{Admin: d.fake, f: d.fake, lookups: &lookups, at: &at}, nil
		}
		markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", mark)
		whys, notes := passes(t, d, testTarget(), 1)
		if whys[0] != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
			t.Fatalf("mark %q: no move: %q %q", mark, whys, notes)
		}
		if got := d.annotations()[annotationLegacyPending]; got != "" {
			t.Errorf("mark %q: a gone move leaves the mark %q", mark, got)
		}
		if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
			t.Errorf("mark %q: a client that appeared within the pass was deleted (lookups %d)", mark, lookups)
		}
		if !strings.Contains(notes[0], goneLegacyNote(keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID})) {
			t.Errorf("mark %q: note %q", mark, notes[0])
		}
	}
}

// TestAnInvalidRequestOfTheV05ClientIsAStop (SHOULD 3 of lsn-main's verdict on 6d5953e3): a disabled service-account user of
// lsn-operator is a stop, most likely: the reason and identity.md never tell a person to enable it to unblock the move.
func TestAnInvalidRequestOfTheV05ClientIsAStop(t *testing.T) {
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	why := legacyRefusedWhy(legacy, loginCodeWhy(legacy.ClientID, "invalid_request"))
	for _, want := range []string{"gets invalid_request, which Keycloak answers when its service-account user is disabled: a stop, " +
		"most likely; ask who did it, and never enable that user to unblock the move (it lifts the stop for every platform still " +
		"on v0.5 on that Keycloak, other clusters' included)", "(identity.md, A client of v0.5 that waits)"} {
		if !strings.Contains(why, want) {
			t.Errorf("no %q: %q", want, why)
		}
	}
	if strings.Contains(why, "A refused client") || strings.Contains(why, "the next pass asks again") {
		t.Errorf("invalid_request of lsn-operator reads as no verdict: %q", why)
	}
	if other := legacyRefusedWhy(legacy, loginCodeWhy(legacy.ClientID, "invalid_grant")); !strings.Contains(other,
		"the next pass asks again") {
		t.Errorf("another code is no verdict: %q", other)
	}
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	for _, want := range []string{
		"answers `invalid_request` (its service-account user disabled)",
		"Ask who did it, and never enable the service-account user of `lsn-operator`, nor give it back its secret, to unblock " +
			"the move: that lifts the stop for every platform still on `v0.5` on that Keycloak, other clusters' included;",
		"Otherwise, enable it (never the user of the client `lsn-operator` of `v0.5`: **A client of `v0.5` that waits**).",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// noAnswerRealm is the client of the operator, which logs in, on an Admin API that does not answer.
type noAnswerRealm struct{ keycloak26 }

func (a noAnswerRealm) GetRealm(context.Context, string) (*keycloak.Realm, error) {
	return nil, keycloak.TransportError("get realm", context.DeadlineExceeded)
}

// TestANoAnswerOfTheAdminAPICarriesTheLegacyClause (lsn-main's nit on 6d5953e3): a client that logs in on an Admin API that does not
// answer is a client that does not work; its reason says that the step of v0.5 is still to do, as identity.md promises for "no
// answer".
func TestANoAnswerOfTheAdminAPICarriesTheLegacyClause(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
		Enabled: true, Secret: "fake-own", ServiceAccountsEnabled: true}); err != nil {
		t.Fatal(err)
	}
	d.r.NewKeycloakAdmin = func(_ keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		cc, _ := creds.(keycloak.ClientCredentials)
		return noAnswerRealm{keycloak26{Admin: d.fake, f: d.fake, creds: cc}}, nil
	}
	creds := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"),
		Annotations: map[string]string{annotationLegacyPending: tg.marker}}}
	why, err := d.r.clientWorks(context.Background(), d.sp, tg, creds,
		keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake-own"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(why, "the Admin API does not answer") ||
		!strings.Contains(why, "; the step of the client lsn-operator of the operator v0.5 is still to do") {
		t.Errorf("%q", why)
	}
}

// TestTheMoveNotesSayWhatComesNext (lsn-main's nits on 6d5953e3): a kept foreign mark says what becomes of the lsn-operator of this
// Keycloak once the mark goes; the gone note names the false alarm of a restored Secret.
func TestTheMoveNotesSayWhatComesNext(t *testing.T) {
	managedTarget := bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin", retireAdmin: true, marker: "kc-uid"}
	external, managed := keptForeignNote(testTarget(), false), keptForeignNote(managedTarget, false)
	gone := keptForeignNote(managedTarget, true)
	for name, c := range map[string]struct{ note, want string }{
		"external": {external, "once you remove that mark, nothing deletes the lsn-operator of this Keycloak: check it by hand " +
			"(identity.md, The client of v0.5 by hand)"},
		// The conditions of the check (lsn-main's nit on 3fbec79a).
		"managed": {managed, "once you remove that mark, the check of the operator runs the step for the lsn-operator of this " +
			"Keycloak only on one that v0.5 made (tagged), at a pass where an admin is about to go, with an admin that works, and " +
			"unless another platform uses this Keycloak"},
		// Keycloak said that lsn-operator is gone: nothing of it to check here (lsn-main's nit on 3fbec79a).
		"gone": {gone, "; the lsn-operator of this Keycloak is gone (above)"},
	} {
		if !strings.HasPrefix(c.note, "the move keeps the mark of another Keycloak on the Secret of the client of the operator, and "+
			"does not run the step of the client lsn-operator of the operator v0.5 here; ") || !strings.HasSuffix(c.note, c.want) {
			t.Errorf("%s: %q", name, c.note)
		}
	}
	if gone := goneLegacyNote(keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}); !strings.HasSuffix(gone,
		"; a Secret restored from before a move on this same Keycloak says it too, with nothing left to clean") {
		t.Errorf("%q", gone)
	}
}

// TestTheSameKeycloakIsOneServerWithNothingCopied (MUST 11 of lsn-main's verdict on 6d5953e3, and its part (b) in addendum 1):
// identity.md tells the same server from another one or a copy with no admin on the former URL, which comes from your own records,
// never from the mark, over https only; a copy carries the keys, so only keys that differ prove another Keycloak, and a key written
// through the new URL proves the same one; in doubt, nothing is deleted through the former URL.
func TestTheSameKeycloakIsOneServerWithNothingCopied(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	i := strings.Index(text, "**The step of `v0.5` on a former Keycloak**.")
	j := strings.Index(text, "- **The same Keycloak**")
	if i < 0 || j < i {
		t.Fatal("no test before the branches of the mark")
	}
	head := text[i:j]
	for _, want := range []string{
		"whoever may write the Secret may write that annotation too, with a URL of their choice: never take the former URL from " +
			"the annotation or from a note of the operator.",
		"Take the former Keycloak, and its admin if a step needs one, from your own records",
		"reach it over `https` only (a former URL in `http` is read over `https`, or it is a doubt), and never give the admin of " +
			"this Keycloak to another URL.",
		// N-4 of lsn-main's addendum 1 on 4c1b6cdb: another Keycloak is another database.
		"Another Keycloak is one with another database (a former server on the same database is the same " +
			"Keycloak: the guard), a copy included: an export and import, or a database restored on another server or " +
			"replicated there, then cut off (no replication running), keeps the ids of the realms and of the users " +
			"(so that the users keep their `sub`), the keys of the realms, and the clients and the admins of the " +
			"master realm with their secrets and passwords.",
		"Otherwise, tell the case with no admin on the former URL, from your records first, then with the keys:",
		"Some or all in common prove nothing, since a copy carries them, unless its keys were rotated after it: go to 2;",
		"3. otherwise it is a doubt: a copy that your records cannot place, a former server that runs on its own, " +
			"or one that does not answer. Under doubt, delete nothing through any former URL, since it may be the " +
			"live server: its owner shuts it down or proves that it is another server on another database.",
		"show the same data, the same Keycloak or a copy, never which one (users of an identity provider or of LDAP are made " +
			"again at their next sign-in, with a new `createdTimestamp`)",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("no %q in the test of the mark", want)
		}
	}
	// No admin login on the former URL: no kcadm configuration of it, no admin of this Keycloak typed there.
	for _, bad := range []string{"--server <former-url>", "former.config", "new.config", "logged in on each", "`http` to `https`"} {
		if strings.Contains(head, bad) || strings.Contains(text, bad) {
			t.Errorf("the test of the mark still asks for %q", bad)
		}
	}
	// The order of the clean-up of another Keycloak: same name, the other platforms, lsn-operator, then its client; never the
	// Secret of the client of the operator, which serves the new Keycloak (SHOULD 1); through the former's own admin.
	k := strings.Index(text, "- **Another Keycloak** (both URLs print a `kid` and none in common, and your records show no copy: "+
		"another Keycloak, under the guard above.")
	l := strings.Index(text, "The clean-up of another Keycloak applies with no mark too")
	if k < 0 || l < k {
		t.Fatal("no branch of another Keycloak")
	}
	other := text[k:l]
	if !strings.Contains(other, "Clean the former one up by hand, at the address that your records give for it, through its own "+
		"admin from your records, over `https`, in this order:") {
		t.Errorf("the clean-up of another Keycloak does not say whose admin: %q", other)
	}
	last := -1
	for _, step := range []string{"1. rule out a platform of the same name there", "2. The client of each other platform still on " +
		"that Keycloak gets", "3. `lsn-operator`: if another platform still on `v0.5` logs in with it there, leave it in place",
		"4. Give `lsn-operator-<platform>` nothing, then delete it there, in the console: after the delete of the Secret at the " +
			"switch, its secret is only in the backups of that Secret",
		"5. after a switch away from an external Keycloak, delete the former `adminSecretRef` Secret, unless the platform now " +
			"names that same Secret (a name reused for the new Keycloak: keep it)"} {
		at := strings.Index(other, step)
		if at <= last {
			t.Errorf("step %q missing or out of order", step)
		}
		last = at
	}
	if strings.Contains(other, "steps 1 to 4") || strings.Contains(other, "**On a platform that no longer manages the realms**") {
		t.Errorf("the branch of another Keycloak imports the None steps whole: %q", other)
	}
	// S4: the step due on this Keycloak when the move kept a foreign mark.
	if !strings.Contains(text, "When the pass of a move said that it keeps the mark of another Keycloak, the step of the client "+
		"of `v0.5` is due on this Keycloak too, once the mark goes") {
		t.Error("no step due on this Keycloak after a kept foreign mark")
	}
}

// TestEveryWriteOfASecretPrintsItsNameOnly (SHOULD 2 of lsn-main's verdict on 6d5953e3): every kubectl create or annotate of a Secret
// in identity.md carries -o name, against a default output of a kuberc that would print the Secret.
func TestEveryWriteOfASecretPrintsItsNameOnly(t *testing.T) {
	raw := strings.ReplaceAll(identityDoc(t), "\\\n", " ")
	n := 0
	for _, cmd := range regexp.MustCompile("kubectl (create|annotate) secret[^`]*").FindAllString(raw, -1) {
		n++
		if !regexp.MustCompile(`(^| )-o name( |$)`).MatchString(cmd) {
			t.Errorf("a write of a Secret without -o name: %q", cmd)
		}
	}
	if n < 3 {
		t.Errorf("only %d writes of a Secret, want the two creates and the annotate", n)
	}
}

// TestTheTag22DocSentences (lsn-main's nits on 6d5953e3).
func TestTheTag22DocSentences(t *testing.T) {
	text := strings.Join(strings.Fields(identityDoc(t)), " ")
	for _, want := range []string{
		"(the new key shows on the former URL, and your records show no copy and no former host name or proxy " +
			"moved to the new server: one server under a new host name or path (a redirect to the new URL counts only " +
			"with records of one server renamed), or a Keycloak resource made again on its own database kept in " +
			"place; or a former server on the same database (the guard))",
		"unless another platform of the cluster uses this Keycloak, and runs the step only on an `lsn-operator` that `v0.5` made " +
			"(tagged)",
		"- **A copy** (your records show a copy, or you cannot rule one out: an export and import, a database " +
			"restored on another server or replicated there, then cut off (no replication running), or a former host " +
			"name or proxy moved to the new server):",
		// Its copied lsn-operator is now step 2 of the copy, before the delete of the Secret (H4 of lsn-main's verdict on 4c1b6cdb).
		"Then, on the new Keycloak, the steps of the same Keycloak above. Never through a former URL where the new key shows: that " +
			"is the live server.",
		"never delete the Secret `<name>-keycloak-operator-client` for that clean-up: it now serves the new Keycloak",
		"The client of each other platform still on this Keycloak, of this cluster or of another, gets only the",
		"then delete the Secret `<name>-keycloak-operator-client` at once, for a new random secret " +
			"(deleted first, a pass in between makes the client again on the former Keycloak with the new secret, which the new " +
			"Keycloak then uses too)",
		"for a new URL to the same server, a platform still on `v0.5` keeps that Secret instead: its move, proven there, writes a " +
			"random secret anyway",
		"the mark is written only at a move whose login this Keycloak accepted",
		"copies nothing and leaves no mark",
		"(refused as gone, not found, then found by the next lookup of the same pass: by then `lsn-operator-<platform>` is made, " +
			"with a random secret that is not stored, and the next bootstrap writes another)",
		"such as `kapp.k14s.io/original` or `objectset.rio.cattle.io/applied`",
		"saved events keep IP addresses and user names, with no expiry by default, and turning the saving off keeps those " +
			"already saved: set an expiration before you turn the saving on, or clear the user events after the check",
		"`kcadm.sh get events -r master -q client=admin-cli --fields type,clientId,userId,time --config <path>`",
		// A kuberc default named v stops kubectl 1.37: the -v and -o of a shell alias or function are what command skips (C's N1),
		// and KUBERC=off drops a credentialPluginPolicy too (S-C of lsn-security's R11 on 3fbec79a).
		"(keep `--save-config=false` on the command, against a default of a kuberc, and `-o name`, against a " +
			"default output such as `yaml`, which would print the password; `KUBERC=off` in front of `kubectl` turns " +
			"every default of a kuberc off, and `command` skips a shell alias or function named `kubectl`, which may " +
			"add a `-v` of 8 or more, which logs the request with the password; `KUBERC=off` also turns off a " +
			"`credentialPluginPolicy` of the kuberc, so that every exec plugin of the kubeconfig runs: if you rely on " +
			"one, put `KUBERC=<a file that holds only that policy>` in place of `KUBERC=off`, a valid kuberc with " +
			"`apiVersion: kubectl.config.k8s.io/v1beta1` and `kind: Preference`: kubectl refuses to run when that " +
			"path is missing or does not decode; an empty file, or a misspelled field (only a `kuberc:` warning), " +
			"leaves the policy out: check that kubectl prints no `kuberc:` line; before any command on a Secret, " +
			"check the current context with `KUBERC=off command kubectl config current-context`, or name it with " +
			"`--context`)",
		"(`-o name` keeps a default output, such as `yaml`, from printing the Secret; `KUBERC=off` turns every default of a " +
			"kuberc off, and `command` skips a shell alias or function named `kubectl`, which may add `-o yaml`, or a `-v` of 8 or " +
			"more, which logs the Secret too; `KUBERC=off` also turns off a `credentialPluginPolicy` of the kuberc: **A refused " +
			"client**)",
		"so `KUBERC=off` in front of a read of a Secret turns them all off at once, and `command` skips a shell alias or function " +
			"named `kubectl` (one that adds a `-v` of 8 or more logs the answer: the whole Secret)",
		"(`cat -vet` shows the control bytes of the client id, a tab as `^I`, and a trailing newline as `$`: `lsn-operator$` is " +
			"not `lsn-operator`)",
		// EndpointChanged uses the test of the mark: no admin on the former URL, records only, nothing in doubt (D29-endpoint).
		"Tell the case as in **The step of `v0.5` on a former Keycloak**, with no admin on the former URL.",
		"It is the same Keycloak only when the new key shows on the former URL and your records show no copy and " +
			"no former host name or proxy moved to the new server (one server under a new host name or path; a " +
			"redirect from the former URL to the new one counts only with records of one server renamed; a former " +
			"server on the same database is the same Keycloak too): do nothing to its clients, and remove the entry.",
		"If it is another Keycloak, or the former one of a copy (your records show a copy, or you cannot rule one out; " +
			"after a copy, first the admin passwords of the new Keycloak, and the other first steps of **A copy** there, whatever the platform), remove the clients of this Suite in that realm of the former one, at the address that your records give for it, through its own admin from your records, under the guard of that section; in doubt, nothing through the former URL. Never revoke " +
			"by hand the clients of a realm that a Suite still uses on the same Keycloak;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(text, "clears its own mark in the same pass") || strings.Contains(text, "(other data)") {
		t.Error("a text of 6d5953e3 that the verdict replaced is still there")
	}
}

// TestTheProofOfAWaitIsCutAtAWordAndARune (lsn-main's nit on 6d5953e3): a spaced proof over the bound ends at a word with "…", and
// a proof with no space keeps whole runes.
func TestTheProofOfAWaitIsCutAtAWordAndARune(t *testing.T) {
	spaced := capProof(strings.Repeat("word ", 200))
	if len(spaced) > maxProof || !strings.HasSuffix(spaced, " word…") || !strings.HasPrefix(spaced, "word word") {
		t.Errorf("a spaced proof: %d bytes, %q", len(spaced), spaced[max(0, len(spaced)-20):])
	}
	// A long token after one early space keeps its head, not only the words before it (lsn-main's addendum 1 on 6d5953e3).
	if token := capProof("no answer " + strings.Repeat("x", 3000)); len(token) < maxProof-len("…")-maxWordCut ||
		!strings.HasPrefix(token, "no answer xxx") {
		t.Errorf("a long token: %d bytes, %q", len(token), token[:min(len(token), 20)])
	}
	runes := capProof(strings.Repeat("a", maxProof-len("…")-1) + strings.Repeat("é", 10))
	if !utf8.ValidString(runes) || runes != strings.Repeat("a", maxProof-len("…")-1)+"…" {
		t.Errorf("a rune across the bound: valid %v, %d bytes", utf8.ValidString(runes), len(runes))
	}
}
