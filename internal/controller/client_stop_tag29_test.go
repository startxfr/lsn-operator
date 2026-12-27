/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Specs of lsn-main's verdict on 5442041a, with lsn-security's addendum (RH1-RH4, S1-S9 and the NITs): the binding sentences word for
// word, and the notes of the step after a delete. Fake data only (example.org, fake-* names).

import (
	"context"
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

// tag29Wrap makes every admin of the master realm of d go through wrap.
func tag29Wrap(d *d3, wrap func(keycloak.Admin) keycloak.Admin) {
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return wrap(a), nil
		}
		return a, err
	}
}

// tag29Recorder gives d a recorder of events.
func tag29Recorder(d *d3) *events.FakeRecorder {
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	return rec
}

// tag29Newcomer: the delete takes effect, then an untagged lsn-operator of another id comes.
func tag29Newcomer(d *d3) {
	done := false
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin { return revb25Reappears{Admin: a, f: d.fake, done: &done} })
}

// tag29SameID: the delete answers 2xx and deletes nothing.
func tag29SameID(d *d3) {
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin { return tag28DeleteIgnored{Admin: a, f: d.fake} })
}

// tag29Gateway: the delete takes effect and answers 504.
func tag29Gateway(d *d3) {
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin { return revb24DeleteThen504{Admin: a, f: d.fake} })
}

// tag29EveryLeftoversBranch is IdentityLeftovers with Suites named, entries of deleted Suites, EndpointChanged and dropped entries.
func tag29EveryLeftoversBranch(t *testing.T) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"}}
	suite := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "fake-suite", Namespace: "fake-ns"},
		Spec: lasuitev1alpha1.SuiteSpec{PlatformRef: lasuitev1alpha1.PlatformReference{Name: "dev"}}}
	suite.Status.Conditions = []metav1.Condition{{Type: lasuitev1alpha1.ConditionIdentityLeftover, Status: metav1.ConditionFalse,
		Reason: lasuitev1alpha1.ReasonClientsKept, Message: "the clients fake-app are kept", LastTransitionTime: metav1.Now()}}
	r := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, suite).Build()}
	stored := sp.DeepCopy()
	stored.Status.IdentityResiduals = []lasuitev1alpha1.IdentityResidual{{Realm: "a", Reason: residualRecordMismatch},
		{Realm: "b", Reason: residualEndpointChanged}, {Realm: "c", Reason: residualForbidden}}
	stored.Status.IdentityResidualsDropped = 3
	if err := r.setIdentityLeftovers(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	for _, c := range stored.Status.Conditions {
		if c.Type == lasuitev1alpha1.ConditionIdentityLeftovers {
			for _, part := range []string{"still have clients in realms that they left", "deleted Suites left clients",
				"entries EndpointChanged", "were dropped"} {
				if !strings.Contains(c.Message, part) {
					t.Fatalf("setup: no %q in %q", part, c.Message)
				}
			}
			return c.Message
		}
	}
	t.Fatal("no IdentityLeftovers")
	return ""
}

// TestTheNotesOfADeleteThatTheCheckCannotConfirmAreFixed (S1, the 504, R2's NIT on the 404 with no count): word for word.
func TestTheNotesOfADeleteThatTheCheckCannotConfirmAreFixed(t *testing.T) {
	for _, c := range []struct {
		name  string
		admin func(*d3)
		want  string
		event int
	}{
		{"another id", tag29Newcomer, stepRanNote("lsn-operator-dev") + "; another client lsn-operator appeared since, under " +
			"another id" + newcomerTail, 1},
		{"the same id", tag29SameID, "the delete answered, but lsn-operator is still listed with the same id: the operator cannot tell " +
			"whether it is deleted; the roles it may take over were copied; the mark stays, so the operator keeps the admins of the " +
			"master realm that it holds, and the next pass looks again" + legacyNextPass, 0},
		{"a 504", tag29Gateway, "the delete of the client lsn-operator of the operator v0.5 got no verdict: it may have taken effect; " +
			"the roles it may take over were copied; the mark stays, so the operator keeps the admins of the master realm that it holds, and the next pass looks again: " +
			"Keycloak did not answer (the operator log has the error)" + legacyNextPass, 0},
		{"a 404, no count", revb23NotFoundAdmin, "the operator copied the roles of the client lsn-operator of the operator v0.5 " +
			"that it may take over to lsn-operator-dev; another writer deleted that client first", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := revb23StepSetup(t)
			c.admin(d)
			rec := tag29Recorder(d)
			tg := managedTarget(d.sp, d.kc)
			_, note := d.pass()
			exact, other := revb24Drain(rec)
			if note != c.want {
				t.Errorf("note:\n got %q\nwant %q", note, c.want)
			}
			if exact != c.event || other != 0 {
				t.Errorf("events LegacyClientStepRan: %d/%d, want %d", exact, other, c.event)
			}
			if a := d.annotations(); c.name != "a 404, no count" && (a[annotationLegacyPending] != tg.marker ||
				a[annotationAdminRetired] != "") {
				t.Errorf("not fail closed: %v", a)
			}
		})
	}
}

// TestTheGateOfDComesBeforeEveryWayOutAtTheLongestNames (RH1): the reason of unauthorized_client with the gate, at the longest names,
// whole within the cap of a condition, and the gate word for word.
func TestTheGateOfDComesBeforeEveryWayOutAtTheLongestNames(t *testing.T) {
	ns := strings.Repeat("n", 63)
	why := revb25UnauthorizedWhy(t, dnsName253(), ns, "", "this")
	secret := ns + "/" + identity.OperatorClientSecretName(dnsName253())
	// After the doubt of a revocation, in lower case (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141).
	gate := "on a Keycloak that the operator runs, while another platform may log in with a tagged lsn-operator here, or you cannot " +
		"tell: keep the mark, do not delete the Secret " + secret + " and give the operator no admin (identity.md, The step of v0.5 " +
		"on a former Keycloak, step d); otherwise, after the strip of step d, follow the way out. The way out: delete the Secret " + secret
	t.Logf("unauthorized_client at the longest names: %d of %d bytes", len(why), maxConditionMessage)
	if !strings.Contains(why, gate) || !strings.HasSuffix(why, "(identity.md, A refused client)") {
		t.Errorf("the reason at the longest names: %q", why)
	}
	if got, want := stepDGate(managedTarget(&lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}, revA24KC()),
		markedCreds(""), "lasuite-dev/dev-keycloak-operator-client"), "on a Keycloak that the operator runs, while another platform "+
		"may log in with a tagged lsn-operator here, or you cannot tell: do not delete the Secret "+
		"lasuite-dev/dev-keycloak-operator-client and give the operator no admin (identity.md, The step of v0.5 on a former Keycloak, "+
		"step d); otherwise, after the strip of step d, "; got != want {
		t.Errorf("stepDGate with no mark:\n got %q\nwant %q", got, want)
	}
}

// TestTheTag29DocSentences (RH1, RH2, S2-S9 and the NITs of lsn-main's verdict on 5442041a): word for word.
func TestTheTag29DocSentences(t *testing.T) {
	text := tag23Doc(t)
	const gate = "On a Keycloak that the operator runs, while another platform may log in with a tagged `lsn-operator` there, or " +
		"you cannot tell, or while step d of **The step of `v0.5` on a former Keycloak** keeps the mark: never delete this Secret, " +
		"and give the operator no admin (step d)."
	const s2 = "A copy or a restore brings back the admins of its source as they were there, an initial admin enabled with the " +
		"password of `<name>-keycloak-initial-admin` included, and the operator may use it at its first pass, before you can disable " +
		"it: under the doubt of d, never point the platform, its URL or its Keycloak resource at such a copy or restore; keep it " +
		"where it is, and tell the owners."
	// The rotation gives the gate in lower case after its colon, and the switch stops there (lsn-main's verdict on 2d669478).
	// S6 of lsn-main's verdict on 2cf66ab0 + 35f05141: the gate follows "if not: " in lower case in a secret changed and A refused
	// client; the rotation gives it in lower case too.
	for want, n := range map[string]int{gate: 0, "o" + gate[1:]: 3, s2: 0, strings.TrimSuffix(s2, "keep it where it is, and tell the owners.") +
		"keep it where it is, tell the owners and stop there.": 2} {
		if got := strings.Count(text, want); got != n {
			t.Errorf("%d times, want %d: %q", got, n, want)
		}
	}
	for _, want := range []string{
		// RH1.
		"(it may be the stop of another cluster that shares this Keycloak); if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: " + "o" + gate[1:] + " Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way out of **A refused " +
			"client**",
		"it may be a stop (To stop the operator, below), which the way out undoes; if it may be a revocation, or you cannot tell, keep " +
			"it as it is, tell the owner and stop there; if not: o" + gate[1:] + " Otherwise, after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), the way out:",
		"To rotate the secret of the client, the operator running on: o" + gate[1:] + " Then do not rotate; to cut a secret that " +
			"may have leaked, regenerate it in Keycloak and keep this Secret (**To stop the operator**). Otherwise, " +
			"after the strip of step d on a Keycloak that the operator runs (on an external one, nothing is stripped), regenerate the secret in Keycloak,",
		// RH2.
		"disable its former initial admin here (on a Keycloak that the operator runs, the user of " +
			"`<name>-keycloak-initial-admin`; never a password changed in Keycloak only), unless another platform or a person " +
			"uses it, or you cannot tell: tell its owner (on an external Keycloak, offer it to its owner); change or disable " +
			"the admins that your team gave it, unless another platform or a person uses them, or you cannot tell: tell its " +
			"owner.",
		"Disable the initial admin of this Keycloak: check in the master realm that it is that user (the Secret " +
			"`<name>-keycloak-initial-admin` names it, and whoever may write Secrets may change that name); if a person or " +
			"another platform may use it, or you cannot tell, keep it and tell its owner; otherwise disable it (with an admin " +
			"that you made: **The console**), and the operator then records it as retired; never delete the Secret " +
			"`<name>-keycloak-initial-admin`, and never write it by hand: it is the Keycloak operator's.",
		// S3.
		"Then delete the client `lsn-operator` only once no other platform of this Keycloak, of any cluster, may still log in with " +
			"it; if one may, or you cannot tell, keep it, and tell the owners",
		// S4, S5.
		"never delete this SuitePlatform while that may be so, for it or for any other reason (a re-creation included): that " +
			"deletes the realms that `Retain` kept, and their users; this guide gives no step that detaches that Keycloak from it.",
		"Its initial admin, which the mark kept enabled, and a used bootstrap-admin Secret stay in the namespace with their " +
			"passwords, and the operator no longer retires or deletes them: a residual for the owner of that Keycloak; when the " +
			"external URL may reach it, they are admins of the live Keycloak: disable them, at the URL that this platform names now " +
			"only, unless another platform or a person uses them, or you cannot tell: tell its owner.",
		// S6.
		"on that same Keycloak, unless another platform of this cluster names the same Admin URL; then check it by hand (**The " +
			"client of `v0.5` by hand**).",
		// S7.
		"disabled there with an admin of your own on this Keycloak, through the console of an admin that works (**The " +
			"console**). For that initial admin, read only its user name: `KUBERC=off command kubectl -n <namespace> get secret " +
			"<name>-keycloak-initial-admin --allow-missing-template-keys=true -o jsonpath='{.data.username}' | base64 -d | cat " +
			"-vet; echo` (never `-o yaml` or `-o json`), and find that user in the master realm. If that user carries the " +
			"attribute `is_temporary_admin` (console, master, Users, the user, Attributes) and its user name is `temp-admin`, " +
			"compared without case (the name that the Keycloak operator gives the initial admin; lsn-operator sets no " +
			"bootstrapAdmin), it is the operator's temporary admin (ADR-0025 D3): disable it in any case, and tell whoever may " +
			"use it. If not, or you cannot tell (no attribute shown, another name, an initial admin made before Keycloak 26): " +
			"never disable that user; while its credentials log in, the operator uses them at its next pass and runs the step, " +
			"and no step here prevents it: tell that user's owner now, who decides (a new password for that user stops it), and " +
			"the owners of d; keep the mark and stop there (a residual, named for that owner). On a Keycloak that the operator " +
			"runs, if no admin works, keep the mark, give no admin, tell the owners and stop. Do not switch a platform to that " +
			"Keycloak.",
		// The console, scoped to the doubt of step d (lsn-main's ruling on 2cf66ab0).
		"a residual for v0.12. Under the doubt of step d of **The step of `v0.5` on a former Keycloak**, on a Keycloak that the " +
			"operator runs, if no admin works, keep the mark, give no admin, tell the owners and stop.",
		"Make an admin of your own before you rely on the console, with the Keycloak command `bootstrap-admin` in a pod of " +
			"Keycloak",
		// S8.
		"do not do c: keep the mark (if any; the operator then retires no admin by itself), give the operator no admin (below), " +
			"tell the owners, and keep this as a residual; stop here:",
		// S9.
		"Otherwise, on a Keycloak that the operator runs, remove from that `lsn-operator`, on that Keycloak only, at its own address (never through an address " +
			"that still reaches the Keycloak that the platform leaves), the `<realm>-realm` roles of the realms that the " +
			"records of this platform's Suites do not name, as in step d: strip them before the switch, or give no admin until " +
			"you have.",
		// NITs.
		"(delete one that is there: `KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-bootstrap-admin " +
			"--dry-run=server -o name`, then the same without `--dry-run=server`)",
		"(`KUBERC=off command kubectl -n <namespace> delete secret <name>-keycloak-bootstrap-admin --dry-run=server -o name`, then " +
			"the same without `--dry-run=server`): an AlreadyExists",
		"one there, and you cannot tell who logs in with it: keep the mark (if any) and give the operator no admin.",
		"and the operator retires no admin until step c deletes the Secret of the client.",
		"it does not come while another platform of this cluster names the same Admin URL, since the check then asks nothing: " +
			"check by hand then, **The client of `v0.5` by hand**);",
		"on an external one, the switch paragraph keeps a platform still on `v0.5` off a copy).",
		"or you cannot tell, leave it in place, and, after you tell its owners, remove from it the `<realm>-realm` roles",
		"on a Keycloak that other platforms also use or may use, or when you cannot tell, tell their owners and wait for their word before you rotate master;",
		"A delete that answers `404` (another writer deleted it first) sends no event: the note says that the roles were copied, " +
			"and how many were not taken over; if another `lsn-operator` is listed then,",
		"A delete that answered and whose check failed sends the event: the note says that the check did not confirm it, and the " +
			"mark and the admins stay.",
		"A delete that answered while `lsn-operator` is still listed with the same id sends no event: the note says that " +
			"the operator cannot tell, and when a later pass finds it gone (a stale read), no event ever says that this pass " +
			"deleted it; listed under another id, another `lsn-operator` appeared since: the event comes, and the mark stays, " +
			"and if v0.5 tagged it, the next pass copies its roles and deletes it with the admins that the operator holds: on a " +
			"Keycloak that the operator runs, while another platform may log in with it, or you cannot tell, give the operator " +
			"no admin now (step d of **The step of `v0.5` on a former Keycloak**); on an external one, it acts there too, " +
			"within minutes, with the admin of `adminSecretRef`: to prevent it, delete this platform's Secret " +
			"`<adminSecretRef>` first (dry run first; it changes nothing in Keycloak, and the step cannot run without that " +
			"admin); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound; then tell the owner of that Keycloak, who decides; give it back (the stdin form of **A " +
			"refused client**) only once that owner decides that the step may run there (**Shared Keycloaks**, above).",
		"A delete with no verdict (a `3xx`, a `5xx` such as a `504` of a gateway, or no answer) may have taken effect: the note " +
			"says so, and that the roles were copied; the mark and the admins stay, and no event ever says it (a residual); " +
			"with no event and `lsn-operator` gone, read the role mapping of `lsn-operator-<platform>` (master realm, Clients, " +
			"`lsn-operator-<platform>`, Service accounts roles) to see what was copied.",
		"checked by their tag as in step 2 of **A refused client**: tell the team, then add the same active keys,",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q", want)
		}
	}
}

// tag29GoneThenNewcomer answers the delete of lsn-operator with a 404 after another writer deleted it and made another lsn-operator.
type tag29GoneThenNewcomer struct {
	keycloak.Admin
	f *keycloak.Fake
}

func (a tag29GoneThenNewcomer) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		if err := a.Admin.DeleteClient(ctx, realm, id); err != nil {
			return err
		}
		if _, err := a.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake-other", ServiceAccountsEnabled: true}); err != nil {
			return err
		}
		return keycloak.ErrNotFound
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestA404ThenANewcomerIsSaidAndFailsClosed (the survivor C90-404-newcomer, S1): another writer deleted lsn-operator first (a 404 at the
// delete) and another lsn-operator appeared under another id: no event, the note says both, and the mark and the admins stay.
func TestA404ThenANewcomerIsSaidAndFailsClosed(t *testing.T) {
	d := revb23StepSetup(t)
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin { return tag29GoneThenNewcomer{Admin: a, f: d.fake} })
	rec := tag29Recorder(d)
	tg := managedTarget(d.sp, d.kc)
	_, note := d.pass()
	exact, other := revb24Drain(rec)
	if want := "the operator copied the roles of the client lsn-operator of the operator v0.5 that it may take over to " +
		"lsn-operator-dev; another writer deleted that client first, and another lsn-operator appeared since, under another id" +
		"; the mark stays, and if v0.5 tagged it, the next pass copies its roles and deletes it with the admins that the operator holds: on a Keycloak that the operator runs, while another platform may log in with it, or you cannot tell, give the operator no admin now (identity.md, The step of v0.5 on a former Keycloak, step d); on an external one, it acts there too, " +
		"within minutes, with the admin of adminSecretRef: to prevent it, delete this platform's Secret <adminSecretRef> first (dry run first; it changes nothing in Keycloak); if anything makes that Secret again (a GitOps tool, an operator such as External Secrets, a script), take it out of there first; then check that it stays gone: `KUBERC=off command kubectl -n <namespace> get secret <adminSecretRef> -o name` answers NotFound; tell the owner of that Keycloak, who decides; give it back (the stdin form, identity.md, A refused client) only once that owner decides that the step may run there (identity.md, Shared Keycloaks)"; note != want {
		t.Errorf("note:\n got %q\nwant %q", note, want)
	}
	if exact+other != 0 {
		t.Errorf("events LegacyClientStepRan for a delete of another writer: %d/%d", exact, other)
	}
	if a := d.annotations(); a[annotationLegacyPending] != tg.marker || a[annotationAdminRetired] != "" {
		t.Errorf("not fail closed: %v", a)
	}
}
