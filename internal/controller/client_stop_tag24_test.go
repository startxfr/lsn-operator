/*
Copyright 2026 STARTX.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package controller

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of lsn-main's verdict on 4c1b6cdb (H1-H4, S1-S9 and the nits). Fake data only (example.org, "fake" values).

// TestTheGuardOpensWithTheRecordsTheCopyThePasswordsAndTheHost (H2): before any password is typed at a former address, the records
// rule out one database, a copy has its first steps done, the former admin's name on the new Keycloak gets a new password there
// (stored first), and the address bar shows the former host over https. Then the key read names the test provider (S7).
func TestTheGuardOpensWithTheRecordsTheCopyThePasswordsAndTheHost(t *testing.T) {
	text := tag23Doc(t)
	guard := between(t, text, "The guard, before any change through a former address", "A former URL where the key written")
	steps := []string{
		"Then, in this order, before any password is typed:",
		// N-1 of lsn-main's addendum 1 on 4c1b6cdb: no replication that runs.
		"1. from your records only: the two use different databases, and no replication runs between them (stopped, and " +
			"checked). One database, or one that replicates to or from the new one: stop, it is the same Keycloak. No record of the " +
			"databases: a doubt (3);",
		"2. after a copy, or when you cannot rule one out: only once the first steps of **A copy** are done on the new Keycloak;",
		"3. whatever your records say: if the master realm of the new Keycloak has a user with the former admin's " +
			"name, and that user is the admin that this platform's operator uses (its `adminSecretRef`; on a Keycloak " +
			"that the operator runs, the initial admin `<name>-keycloak-initial-admin` while it is not retired, or a " +
			"bootstrap-admin Secret that waits; never a bootstrap-admin Secret on an external Keycloak), put the new " +
			"password in that Secret (from stdin, as in **A refused client** or **A new bootstrap**) and change it in " +
			"Keycloak, then check a login with it, all before step 3 of **A copy**. If another platform uses that " +
			"user, tell its owner, who does the same in its own Secret. Any other user of that name: change it in " +
			"Keycloak only;",
		"4. on the login page, before you type: the address bar shows the former host over `https`. Type the " +
			"password on no other host. A browser proxy (a PAC file, a TLS-inspecting proxy) or a CA added to the " +
			"browser is a doubt (3).",
		// S7 of lsn-main's addendum 1 on 4c1b6cdb: the control read, the positive read, then the absence, in the same view.
		"Then log in at the former address with its own admin from your records, and read the keys, the same view " +
			"in both consoles (master realm: Realm settings, Keys): Keys list with its default filter (named `Active " +
			"keys` in Keycloak 26.0.0, where it lists every key; the control read proves that the view shows the " +
			"passive test key). The `Passive keys` filter hides the former server's active keys: never use it for the " +
			"positive read; read it in addition for read 3 if you like:",
		"1. a control read, right before: the console of the new Keycloak lists the `kid` of the test key in that " +
			"view, and its Keys, Providers shows the test provider by its name;",
		"2. a positive read: the former console lists, in that view, a `kid` that the read of 1 on that address " +
			"printed, so that the view shows its keys;",
		"3. then the former console does not list the `kid` of the test key in that view, and Keys, Providers shows no provider " +
			"of its name (that read carries the token of the admin, so no cache answers it).",
	}
	at := -1
	for _, s := range steps {
		i := strings.Index(guard, s)
		if i < 0 {
			t.Errorf("no %q in the guard", s)
			continue
		}
		if i < at {
			t.Errorf("out of order in the guard: %q", s)
		}
		at = i
	}
	// The pointer of the copy where the doc and the operator send to the former one (H2).
	const ptr = "after a copy, first the admin passwords of the new Keycloak"
	for name, s := range map[string]string{
		"step 2": between(t, text, "2. add a passive test key", "3. otherwise it is a doubt"),
		"EndpointChanged": between(t, text, "gets the entry `EndpointChanged` and the Warning `IdentityEndpointChanged` instead.",
			"Never revoke by hand"),
		"Warning":           endpointChangedWarning,
		"foreignLegacyNote": foreignLegacyNote("url:https://old.example.org"),
		"legacyClauseOf":    legacyClauseOf(testTarget(), markedCreds("url:https://old.example.org"), false),
	} {
		if !strings.Contains(s, ptr) {
			t.Errorf("%s: no %q: %q", name, ptr, s)
		}
	}
	for name, s := range map[string]string{
		"foreignLegacyNote": foreignLegacyNote("kc-uid"),
		"legacyClauseOf":    legacyClauseOf(testTarget(), markedCreds("kc-uid"), true),
	} {
		if !strings.Contains(s, "shown not to reach this Keycloak and not to share its database") {
			t.Errorf("%s: no database in the guard of its delete: %q", name, s)
		}
	}
}

// TestACopyRetiresWhatItCarriesBeforeTheSecretGoes (H4, S4): on the new Keycloak, the admin passwords, then the copied lsn-operator by
// hand, and only then the delete of the Secret, whose effects are said; then the other platforms, master, and the residual of the
// realm keys.
func TestACopyRetiresWhatItCarriesBeforeTheSecretGoes(t *testing.T) {
	text := tag23Doc(t)
	cp := between(t, text, "- **A copy** (your records show a copy", "- **Another Keycloak**")
	steps := []string{
		"A copy also carries the private keys of every realm, the sessions, and the other confidential clients of master and of " +
			"the realms of the Suites, with their secrets.",
		"First, on the new Keycloak, before any clean-up through the former URL, in this order:",
		"1. change the passwords of the admins of the master realm, and delete only those that no platform of any " +
			"cluster and no person uses now. For an admin that a platform uses, its Secret gets the new password " +
			"first: for this platform, as in the guard; for another platform, tell its owner, who changes it in its " +
			"own Secret first;",
		"2. the copied `lsn-operator` there: remove its `<realm>-realm` roles of the realms that are not this " +
			"platform's, or delete it once no platform of any cluster logs in with it, and tell those owners (**The " +
			"client of `v0.5` by hand**). On a Keycloak that the operator runs, do step 2 of **A copy** before the " +
			"platform names the copy: a switch makes the next pass a bootstrap, whose check runs the step of the " +
			"client of `v0.5`;",
		"3. only then give the copied `lsn-operator-<platform>` of this platform a new secret: note the mark first (the names " +
			"only, as in **A refused client**: a reminder, never an address), then delete the Secret " +
			"`<name>-keycloak-operator-client`, with an admin that works (**A new bootstrap**): `KUBERC=off command kubectl -n " +
			"<namespace> delete secret <name>-keycloak-operator-client --dry-run=server -o name`, then the same without " +
			"`--dry-run=server`. That delete drops the mark. On a " +
			"Keycloak that the operator runs, the same pass retires its admins and, if the copied `lsn-operator` is still there " +
			"and tagged, the step of the client of `v0.5` copies every `<realm>-realm` role that it holds to " +
			"`lsn-operator-<platform>`, then deletes it (the operator sees the platforms of this cluster only): hence 2 first;",
		"4. delete the copied `lsn-operator-<platform>` of the platforms that do not use the new Keycloak, after telling their " +
			"owners (a password changed on the former server only leaves the copy valid);",
		"5. in master: add active generated keys (`rsa-generated`, `rsa-enc-generated`, `hmac-generated`, " +
			"`aes-generated`) and delete the copied key providers, but keep the passive test key until the clean-up " +
			"is done; sign out its sessions; regenerate the secrets of the other confidential clients that no " +
			"platform uses. For the `lsn-operator-<p>` of another platform on this Keycloak, tell its owner, who " +
			"gives it a new secret through its own way out (**A new bootstrap**); never regenerate `lsn-operator` " +
			"while a platform still on `v0.5` logs in with it (that is a stop: **To stop the operator**). The keys of " +
			"the realms of the platform are a residual, and so are the secrets of the confidential clients of the " +
			"realms of the Suites (`serviceaccount-messages` included, which can manage the users of its realm): as " +
			"long as the former copy, its database or its backups keep those realms, whoever holds them signs tokens " +
			"that the live realms accept, and logs in there as those clients. To end it: in each realm of the " +
			"platform, add active `rsa-generated` keys and delete the copied key providers, and give the clients of " +
			"the Suites new secrets through their own way out; or delete those realms on the former copy, its " +
			"database and its backups.",
		"Then, on the new Keycloak, the steps of the same Keycloak above. Never through a former URL where the new key shows: " +
			"that is the live server.",
	}
	at := -1
	for _, s := range steps {
		i := strings.Index(cp, s)
		if i < 0 {
			t.Errorf("no %q in the branch of a copy", s)
			continue
		}
		if i < at {
			t.Errorf("out of order in the branch of a copy: %q", s)
		}
		at = i
	}
	for _, want := range []string{
		// The residual of D3 on a copy, at the step of the client of v0.5.
		"- On a copy of another Keycloak, the copied `lsn-operator` holds the `<realm>-realm` roles of every " +
			"realm of the copy, those of the platforms of the former server included: the step copies them all to " +
			"`lsn-operator-<platform>`, `impersonation` included when the copied client holds it, a residual as the " +
			"others of this list (**A copy**, in **The step of `v0.5` on a former Keycloak**, removes the others by " +
			"hand first).",
		"Only once that clean-up is done, remove the annotation (when it is there; after a copy, the delete of " +
			"the Secret at step 3 of **A copy** has already removed it):",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// TestTheTag24DocSentences (S1, S2, S3, S5, S6 and the nits of lsn-main's verdict on 4c1b6cdb).
func TestTheTag24DocSentences(t *testing.T) {
	text := tag23Doc(t)
	for _, want := range []string{
		// S1.
		"one server under a new host name or path (a redirect to the new URL counts only with records of one " +
			"server renamed), or a Keycloak resource made again on its own database kept in place; or a former server " +
			"on the same database (the guard)):",
		"A former instance on the same database serves the live data, every admin and client included: its owner stops it or " +
			"cuts it from the database.",
		// S2.
		"At 2 as at 1, a read of the former URL that prints no `kid` is a doubt (3); \"no new `kid`\" means that it printed its " +
			"kids without the new one. A new `kid` that does not show on the new URL within a few minutes is a doubt too.",
		// S3.
		"If the Secret was not deleted at the switch (a mark of another Keycloak shows it; no mark does not prove " +
			"that it was), the client of the new Keycloak has the secret of the former one: it gets a new secret " +
			"before any login at the former address, by the paragraph before the guard (delete the Secret with an " +
			"admin that works: **A new bootstrap**); after a copy into a Keycloak that the operator runs, only after " +
			"step 2 of **A copy** on the copied `lsn-operator` there, since that delete lets its check copy every " +
			"`<realm>-realm` role of a tagged `lsn-operator`;",
		// S5: the form that reads a redirect, under the same rules.
		"A redirect stays a doubt here; to read where any redirect with a `Location` points (note its host and " +
			"path only: it may carry user information or a token), under the same rules: `command curl -q -sS -o " +
			"/dev/null --proto '=https' --max-redirs 0 --noproxy '*' -w '%{redirect_url}\\n' " +
			"'<former-url>/realms/master/protocol/openid-connect/certs' | command cat -vet`. If it prints the same " +
			"path on the new URL, the former host now sends there: never delete anything through it. The former " +
			"server may still run behind it. It is the same Keycloak only when your records show one server renamed " +
			"(the same server and the same database); a copy behind a redirect is **A copy**, a new Keycloak behind " +
			"one is **Another Keycloak**, and with no record of it, a doubt (3). Take the former server at the " +
			"address that your records give for it, under the guard. If the address of your records is the " +
			"redirecting name itself, guard step 4 stops: a doubt (3).",
		// S6.
		"The address to read for a managed Keycloak is its Route (its Ingress on Kubernetes), not its Service. " +
			"After a switch from a managed Keycloak to an external one, the Keycloak resource, its Route or Ingress " +
			"and its database keep running. If the test key of 2 shows through that address, or the external URL " +
			"reaches that Keycloak in any way (its Route or Ingress, a second Route, or a proxy, a WAF, a CDN or a " +
			"gateway in front of them), it is the live server: keep it. Keep them while another platform, of this " +
			"cluster or another, uses that Keycloak (its Route or Ingress as its external URL), and tell their " +
			"owners. Delete its database only when your records show that the external Keycloak runs on another " +
			"database (guard step 1); never in doubt. Otherwise, once the clean-up is done and the guard has passed " +
			"for that address and its database, delete them, or keep them offline. In doubt, keep them, as a residual " +
			"of the doubt (3): take them offline only after the test key, read through that address, does not show " +
			"there (scale the Keycloak resource to zero, or remove its Route or Ingress), and never delete its " +
			"database.",
		// S7: the test key has a name of its own.
		"with a name of its own (such as `lsn-test-<date>`), Enabled on, Active off",
		// A doubt drops the test key.
		"Under a doubt, delete the test key, and add a new one at the next test.",
		// H1 at the end of step 1.
		"Some or all in common prove nothing, since a copy carries them, unless its keys were rotated after it: go to 2;",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// TestTheMoveNotesFollowEachFactOfThePass (R2's nits of lsn-main's verdict on 4c1b6cdb): each case of moveNotes, so that every
// disjunct, and the condition of the kept foreign note, is held.
func TestTheMoveNotesFollowEachFactOfThePass(t *testing.T) {
	tg := testTarget()
	legacy := keycloak.ClientCredentials{ClientID: identity.LegacyOperatorClientID}
	const notHere = "is not on this Keycloak"
	for name, c := range map[string]struct {
		f        moveFacts
		want     []string
		never    []string
		wantNone bool
	}{
		"ran, gone, lsn-operator": {f: moveFacts{ran: true, gone: true, isLegacy: true},
			want: []string{d3RanNote, goneLegacyClauses}, never: []string{notHere, otherLegacyNote}},
		"ran, not gone, lsn-operator": {f: moveFacts{ran: true, isLegacy: true}, wantNone: true},
		"ran, gone, other": {f: moveFacts{ran: true, gone: true}, want: []string{d3RanNote},
			never: []string{goneLegacyClauses, notHere, otherLegacyNote}},
		"ran, other":             {f: moveFacts{ran: true}, want: []string{d3RanNote}, never: []string{goneLegacyClauses, otherLegacyNote}},
		"gone, lsn-operator":     {f: moveFacts{gone: true, isLegacy: true}, want: []string{goneLegacyNote(legacy)}, never: []string{d3RanNote}},
		"other":                  {f: moveFacts{}, want: []string{otherLegacyNoteFor(tg)}, never: []string{d3RanNote, goneLegacyClauses}},
		"not gone, lsn-operator": {f: moveFacts{isLegacy: true}, wantNone: true},
		// The check of D3 found an lsn-operator and its step did not run to its end (N-5 of lsn-main's addendum 1).
		"found, gone, lsn-operator": {f: moveFacts{found: true, gone: true, isLegacy: true}, want: []string{goneLegacyClauses},
			never: []string{notHere, d3RanNote}},
		"found, other": {f: moveFacts{found: true}, want: []string{otherLegacyNoteFor(tg)}, never: []string{d3RanNote, goneLegacyClauses}},
		"kept, gone, lsn-operator": {f: moveFacts{keptForeign: true, gone: true, isLegacy: true},
			want: []string{keptForeignNote(tg, true), goneLegacyNote(legacy)}, never: []string{"once you remove that mark"}},
		"kept, gone, other": {f: moveFacts{keptForeign: true, gone: true},
			want: []string{keptForeignNote(tg, false), otherLegacyNoteFor(tg)}, never: []string{"is gone (above)"}},
	} {
		note := moveNotes(tg, legacy, "", c.f)
		if c.wantNone && note != "" {
			t.Errorf("%s: a note: %q", name, note)
		}
		for _, w := range c.want {
			if !strings.Contains(note, w) {
				t.Errorf("%s: no %q in %q", name, w, note)
			}
		}
		for _, n := range c.never {
			if strings.Contains(note, n) {
				t.Errorf("%s: %q in %q", name, n, note)
			}
		}
	}
	if note := moveNotes(tg, legacy, "fake-pass-note", moveFacts{ran: true, gone: true, isLegacy: true}); !strings.HasPrefix(note,
		d3RanNote+"; "+goneLegacyClauses+"; fake-pass-note") {
		t.Errorf("the clauses of the gone note are not next to the note of D3: %q", note)
	}
}

// TestTheTextsOfTheStepOfD3AreFixed (R2's nit): literal pins of the note of D3 and of the note of another client.
func TestTheTextsOfTheStepOfD3AreFixed(t *testing.T) {
	if want := "the move copied no role from the client of the Secret; then the check of the operator found the client " +
		"lsn-operator of the operator v0.5 on this Keycloak, which it runs, and ran its step in this pass"; d3RanNote != want {
		t.Errorf("d3RanNote: %q", d3RanNote)
	}
	if want := "the Secret of the client of the operator named another client than lsn-operator (its client id differs, if only " +
		"by a blank or a control character): the move copies no role and deletes nothing; check the client lsn-operator of the " +
		"operator v0.5 on this Keycloak by hand (identity.md, The client of v0.5 by hand)"; otherLegacyNoteFor(testTarget()) != want {
		t.Errorf("otherLegacyNoteFor external: %q", otherLegacyNoteFor(testTarget()))
	}
	managed := bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin", marker: "kc-uid"}
	if want := "the Secret of the client of the operator named another client than lsn-operator (its client id differs, if only " +
		"by a blank or a control character): the move copies no role and deletes nothing; on this Keycloak, which the operator " +
		"runs, its check runs the step for the lsn-operator of the operator v0.5 only on one that v0.5 made (tagged), at a pass " +
		"where an admin is about to go, with no mark of another Keycloak, with an admin that works, and unless another platform " +
		"uses this Keycloak (identity.md, The client of v0.5 by hand)"; otherLegacyNoteFor(managed) != want {
		t.Errorf("otherLegacyNoteFor managed: %q", otherLegacyNoteFor(managed))
	}
	if want := "if this platform used another Keycloak before, clean that one up by hand (after a copy, first the admin passwords " +
		"of the new Keycloak), deleting nothing through an address before it is shown not to reach this Keycloak and not to " +
		"share its database (identity.md, The step of v0.5 on a " +
		"former Keycloak); if another platform of this Keycloak deleted the client lsn-operator first, the realms of this " +
		"platform from v0.5 lost their admin roles with it: give them back by hand (identity.md, The client of v0.5 by hand)"; goneLegacyClauses != want {
		t.Errorf("goneLegacyClauses: %q", goneLegacyClauses)
	}
}

// TestTheStepSaysThatItDeletedOnlyWhenItDid (R2's nit: ran = deleted): removeLegacyClient says that it deleted only when it deleted
// an lsn-operator in this call.
func TestTheStepSaysThatItDeletedOnlyWhenItDid(t *testing.T) {
	for name, c := range map[string]struct {
		make    func(t *testing.T, d *d3)
		deleted bool
	}{
		"none": {make: func(*testing.T, *d3) {}},
		"untagged": {make: func(t *testing.T, d *d3) {
			if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
				ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: "fake-untagged", ServiceAccountsEnabled: true}); err != nil {
				t.Fatal(err)
			}
		}},
		"tagged": {make: func(t *testing.T, d *d3) {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		}, deleted: true},
	} {
		d := newD3(t)
		if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-dev",
			Enabled: true, Secret: "fake-own", ServiceAccountsEnabled: true}); err != nil {
			t.Fatal(err)
		}
		c.make(t, d)
		_, shared, deleted, err := d.r.removeLegacyClient(context.Background(), d.sp, d.fake, "lsn-operator-dev")
		if err != nil || shared || deleted != c.deleted {
			t.Errorf("%s: shared %v deleted %v err %v", name, shared, deleted, err)
		}
	}
}

// tag24Vanishing removes lsn-operator at every lookup of an admin after the first: the check of D3 sees it, the step then does not.
type tag24Vanishing struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
}

func (a tag24Vanishing) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.lookups++
		if *a.lookups > 1 {
			a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// TestAMoveNeverSaysThatTheStepRanWhenItDeletedNothing (R2's nit: ran = deleted): on a Keycloak that the operator runs, the check of
// D3 sees a tagged lsn-operator, which is gone by the lookup of the step: the step deletes nothing, and the note of the move never says
// that it ran.
func TestAMoveNeverSaysThatTheStepRanWhenItDeletedNothing(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	lookups := 0
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.ClientCredentials); ok || err != nil {
			return a, err
		}
		return tag24Vanishing{Admin: a, f: d.fake, lookups: &lookups}, nil
	}
	legacyClientOfV05(t, d)
	markedOperatorSecret(t, d, "fake-other", "fake-x", "")
	why, note := d.pass()
	if why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: %q %q", why, note)
	}
	if lookups < 2 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: the step did not find lsn-operator gone (lookups %d)", lookups)
	}
	if strings.Contains(note, d3RanNote) {
		t.Errorf("the note says that the step ran, with nothing deleted: %q", note)
	}
}

// TestTheRecordOfTheMoveLogsAConflictOnce (R2's nit): markBootstrapped writes under the optimistic lock, and a conflict is logged once,
// with the concurrent mark kept.
func TestTheRecordOfTheMoveLogsAConflictOnce(t *testing.T) {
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
	err := d.r.markBootstrapped(ctx, stale, keycloak.ClientCredentials{ClientID: "lsn-operator-dev", Secret: "fake-own"},
		testTarget().marker, false, setLegacyMark)
	if !apierrors.IsConflict(err) {
		t.Errorf("a write over a concurrent mark: %v", err)
	}
	if got := d.annotations()[annotationLegacyPending]; got != "url:https://other.example.org" {
		t.Errorf("the concurrent mark is lost: %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(logs.String(), "changed during the pass"); n != 1 {
		t.Errorf("the conflict is logged %d times: %q", n, logs.String())
	}
}

// TestAStepOfD3OutsideAMoveSaysItRan (H4 ii of lsn-main's addendum 1 on 4c1b6cdb): on a Keycloak that the operator runs, a pass that is
// not a move, where the check of D3 finds a tagged lsn-operator and runs the step, says that it copied its roles and deleted it; a
// pass with no lsn-operator says nothing of it.
func TestAStepOfD3OutsideAMoveSaysItRan(t *testing.T) {
	for _, present := range []bool{true, false} {
		d := newD3(t)
		if why, _ := d.pass(); why != "" {
			t.Fatalf("first bootstrap: %q", why)
		}
		s := mustCreds(t, d)
		delete(s.Annotations, annotationAdminRetired) // an admin is about to go again: the check runs
		if err := d.c.Update(context.Background(), s); err != nil {
			t.Fatal(err)
		}
		if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
			t.Fatal(err)
		}
		if present {
			legacyClientOfV05(t, d)
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
		}
		why, note := d.pass()
		if why != "" {
			t.Fatalf("present %v: %q %q", present, why, note)
		}
		said := strings.Contains(note, stepRanNote("lsn-operator-dev"))
		gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
		if said != present || present && (!gone || !holdsRealm(heldRoles(t, d), "acme-realm")) {
			t.Errorf("present %v: said %v, lsn-operator gone %v, note %q", present, said, gone, note)
		}
	}
	if want := "the operator copied the roles of the client lsn-operator of the operator v0.5 that it may take over to " +
		"lsn-operator-dev, then deleted that client, in this pass (identity.md, The initial admin of a managed Keycloak)"; stepRanNote("lsn-operator-dev") != want {
		t.Errorf("stepRanNote: %q", stepRanNote("lsn-operator-dev"))
	}
}

// TestAFailedStepOfD3OutsideAMoveSaysNothingRan (H4 ii): the check of D3 finds a tagged lsn-operator outside a move, and its delete is
// refused: the step did not run to its end, so the pass never says that it ran.
func TestAFailedStepOfD3OutsideAMoveSaysNothingRan(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := d.fake.EnableUser(keycloak.MasterRealm, "temp-admin"); err != nil {
		t.Fatal(err)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	lookups, deletes := 0, 0
	revB21Wire(d, revB21Admin{f: d.fake, lookups: &lookups, deletes: &deletes, failDel: true})
	why, note := d.pass()
	if why != "" || deletes != 1 {
		t.Fatalf("no refused delete: why %q deletes %d note %q", why, deletes, note)
	}
	if strings.Contains(note, stepRanNote("lsn-operator-dev")) || !strings.Contains(note, "is not deleted yet") {
		t.Errorf("a failed step outside a move: %q", note)
	}
}

// TestTheClearAfterAConflictLeavesTheFreshSecret (N-6): once clearOwnMark cleared the mark through a fresh read, the Secret of the pass
// holds that fresh state (its resourceVersion, no mark), so that a later write of the pass never starts from the stale one.
func TestTheClearAfterAConflictLeavesTheFreshSecret(t *testing.T) {
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	fresh := mustCreds(t, d)
	fresh.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	if err := d.r.clearOwnMark(context.Background(), stale, tg); err != nil {
		t.Fatalf("the clear after a conflict: %v", err)
	}
	now := mustCreds(t, d)
	if now.Annotations[annotationLegacyPending] != "" || stale.ResourceVersion != now.ResourceVersion ||
		stale.Annotations[annotationLegacyPending] != "" || stale.Annotations["example.org/touched"] != "fake" {
		t.Errorf("the Secret of the pass after the clear: rv %q (server %q), annotations %v", stale.ResourceVersion,
			now.ResourceVersion, stale.Annotations)
	}
	// A mark of another Keycloak written meanwhile stays, and the conflict goes back to the pass.
	other := mustCreds(t, d)
	other.Annotations[annotationLegacyPending] = "url:https://other.example.org"
	if err := d.c.Update(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	old := now.DeepCopy()
	old.Annotations[annotationLegacyPending] = tg.marker
	if err := d.r.clearOwnMark(context.Background(), old, tg); !apierrors.IsConflict(err) ||
		mustCreds(t, d).Annotations[annotationLegacyPending] != "url:https://other.example.org" {
		t.Errorf("a foreign mark after the conflict: err %v, mark %q", err, mustCreds(t, d).Annotations[annotationLegacyPending])
	}
}
