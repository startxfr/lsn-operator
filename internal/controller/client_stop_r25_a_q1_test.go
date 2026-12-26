/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security's round on 5442041a (zz_reva25_q1_test.go), with the setup of
// TestRevA25FollowingTheUnauthorizedWayOutRunsD3 adapted to the gate that RH1 adds, and the guide's sentence in
// TestRevA25AnInitialAdminChangedInKeycloakOnlyStaysStale adapted to RH2; notes preallocated (prealloc); the end anchor of
// TestRevA25TheSwitchParagraphStripsBeforeAnAdminWorks follows S1 of lsn-main's verdict on 2d669478.
// Adapted again (lsn-main's verdict on 2cf66ab0 + 35f05141): the setup of the stale logins reads the S2 sentence; RA25 on
// unauthorized_client reads "the way out" case folded (S6).

// Reviewer A (threat model of the text) of lsn-security's gate on 5442041a. Doc specs read identity.md; code-path specs show the
// mechanism behind a text. Fake data only (example.org, fake-* names).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// RA25-1 (Q1 d). The residual bullet of a copy of a Keycloak that this platform's operator ran offers a password change "in Keycloak
// only (as in b)" for its former initial admin, the user that <name>-keycloak-initial-admin names. The binding ruling chose DISABLE
// for the initial admin; b disables it and changes only the OTHER admins in Keycloak only. Expected: FAILS on 5442041a.
func TestRevA25TheCopyResidualNeverChangesTheInitialAdminInKeycloakOnly(t *testing.T) {
	sec := tag26Section(t)
	b := between(t, sec, "- **b.**", "- **c.**")
	if !strings.Contains(b, "the initial admin of `<name>-keycloak-initial-admin` disabled") ||
		!strings.Contains(b, "change any other admin of this platform there in Keycloak only") {
		t.Fatalf("setup: b no longer disables the initial admin and changes the other admins: %q", b)
	}
	bullet := between(t, sec, "- After a copy of a Keycloak that this platform's operator ran",
		"- A former managed Keycloak after a switch")
	if strings.Contains(bullet, "initial admin") && strings.Contains(bullet, "change their passwords here, in Keycloak only") {
		t.Errorf("the residual bullet changes the former initial admin in Keycloak only (\"as in b\", which disables it): %q", bullet)
	}
}

// RA25-1, the mechanism. An initial admin whose password a person changed in Keycloak only (the Secret
// <name>-keycloak-initial-admin left stale) is never recorded as retired, logs in twice with the stale password at every pass, and
// the guide answers its note with "Put its new password in the Secret". The control: a disabled initial admin is recorded in one
// pass. PASSES on 5442041a (it shows the mechanism).
func TestRevA25AnInitialAdminChangedInKeycloakOnlyStaysStale(t *testing.T) {
	for _, c := range []struct {
		name  string
		plain bool
	}{{"changed in Keycloak only", true}, {"control: disabled", false}} {
		t.Run(c.name, func(t *testing.T) {
			d := newD3(t)
			if why, _ := d.pass(); why != "" {
				t.Fatalf("first bootstrap: %q", why)
			}
			s := mustCreds(t, d)
			delete(s.Annotations, annotationAdminRetired) // a copy: the record of the retire is not this Keycloak's
			if err := d.c.Update(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			d.initial, d.plain = true, c.plain
			d.logins = nil
			notes := make([]string, 0, 3)
			for range 3 {
				why, note := d.pass()
				if why != "" {
					t.Fatalf("why %q", why)
				}
				notes = append(notes, note)
			}
			recorded := d.annotations()[annotationAdminRetired] == "kc-uid"
			tries := 0
			for _, l := range d.logins {
				if l == "temp-admin" {
					tries++
				}
			}
			if !c.plain {
				if !recorded {
					t.Errorf("a disabled initial admin is not recorded: %q", notes)
				}
				return
			}
			if recorded {
				t.Error("an initial admin changed in Keycloak only was recorded as retired")
			}
			for i, n := range notes {
				if !strings.Contains(n, "refused, but not as a disabled account") {
					t.Errorf("pass %d: note %.400q", i+1, n)
				}
			}
			// The guide answers that note with the restore that step d forbids under its doubt.
			// Adapted (RH2 of lsn-main's verdict on 5442041a): the answer now names the gate of step d.
			// Adapted again (N1 of lsn-main's addendum 1 on 447957c4): the answer is the disable in Keycloak; the Secret of the
			// initial admin is never written by hand.
			// Adapted again (S2 of lsn-main's verdict on 2cf66ab0 + 35f05141): the initial admin is checked in the master realm first.
			if !strings.Contains(tag23Doc(t), "Disable the initial admin of this Keycloak: check in the master realm that it is that "+
				"user") || !strings.Contains(tag23Doc(t), "and the operator then records it as retired; never delete the Secret "+
				"`<name>-keycloak-initial-admin`, and never write it by hand") {
				t.Error("setup: the guide no longer answers that note with the disable of the initial admin")
			}
			if tries < 6 {
				t.Errorf("stale logins of the initial admin over 3 passes: %d, want 2 per pass", tries)
			}
			t.Logf("changed in Keycloak only: recorded %v, %d stale logins in 3 passes; note %.300q", recorded, tries, notes[0])
		})
	}
}

// RA25-2 (Q1 c, e). foreignLegacyNote, the note of every pass while the mark of another Keycloak is there, says "first rule out
// another platform ..., or give the operator no admin and keep the mark; then give lsn-operator-<platform> a new secret by the delete
// of the Secret ..., which drops the mark": the "then" follows the doubt branch too, so the note orders c in doubt and drops the mark
// that d keeps (step d: "stop here: no b on a Secret, no c and no e"). Expected: FAILS on 5442041a.
func TestRevA25TheForeignNoteStopsInDoubt(t *testing.T) {
	note := foreignLegacyNote("url:https://old.example.org", tag32Managed())
	i := strings.Index(note, "keep the mark")
	j := strings.Index(note, "which drops the mark")
	if i < 0 || j < 0 || j < i {
		t.Fatalf("setup: %q", note)
	}
	seg := note[i:j]
	if !strings.Contains(seg, "otherwise") && !strings.Contains(seg, "stop") && !strings.Contains(seg, "only once") &&
		!strings.Contains(seg, "only if") {
		t.Errorf("the delete that drops the mark follows \"keep the mark\" with no stop: %q", seg)
	}
}

// revA25UnauthorizedWhy is the reason of a pass whose recorded client Keycloak refuses with unauthorized_client. mark is "", "own"
// (the marker of this target) or a marker of another Keycloak.
func revA25UnauthorizedWhy(t *testing.T, mark string, external bool) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if external {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, "fake-admin-ref")
	}
	if mark == "own" {
		mark = target.marker
	}
	ann := map[string]string{annotationBootstrapped: target.marker}
	if mark != "" {
		ann[annotationLegacyPending] = mark
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: "lasuite-dev", Name: identity.OperatorClientSecretName("dev"), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID("dev")), keyClientSecret: []byte("fake")}}).Build()
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return refusing{Admin: f, refuse: func() bool { return true }, err: &keycloak.Error{Op: "log in to the master realm",
			Status: http.StatusUnauthorized, Login: true, Message: "unauthorized_client", LoginError: "unauthorized_client"}}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return why
}

// RA25-3 (Q1 c; the ruling "every other delete of the Secret <name>-keycloak-operator-client gets the d gate"). The reason of a
// refused secret (unauthorized_client, identity.md A refused client) orders "The way out: delete the Secret ... with an admin given in
// the Secret ...-bootstrap-admin ... in the same step" on a Keycloak that the operator runs, with no step d gate: with no mark none at
// all; with a mark only a clause after the order. Expected: FAILS on 5442041a for the three managed cases.
func TestRevA25TheUnauthorizedWayOutOnAManagedKeycloakGivesTheGateFirst(t *testing.T) {
	const gate = "(identity.md, The step of v0.5 on a former Keycloak, step d)"
	for _, c := range []struct {
		name, mark string
		external   bool
	}{
		{"managed, no mark", "", false},
		{"managed, a mark of another Keycloak", "url:https://old.example.org", false},
		{"managed, the mark of this target", "own", false},
		{"control: external, no mark", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			why := revA25UnauthorizedWhy(t, c.mark, c.external)
			// Adapted (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141): after the doubt of a revocation, an external Keycloak reads "the way out" in lower case.
			order := strings.Index(strings.ToLower(why), "the way out: delete the secret")
			if !strings.Contains(why, "(unauthorized_client)") || order < 0 {
				t.Fatalf("setup: %q", why)
			}
			g := strings.Index(why, gate)
			if c.external {
				if g >= 0 {
					t.Errorf("an external Keycloak got the gate: %q", why)
				}
				return
			}
			if g < 0 || g > order {
				t.Errorf("no step d gate before the delete order: %q", why)
			}
		})
	}
}

// RA25-3, the mechanism. On a Keycloak that the operator runs, a restore or a copy brings back a tagged lsn-operator that holds the
// roles of a realm of another platform, and the client of the operator with another secret (unauthorized_client). The person follows
// the reason of the pass word for word (delete the Secret, give an admin in the same step), as no gate stops it: the next pass runs
// the check of D3 with that admin, copies the other platform's realm roles to lsn-operator-dev and deletes lsn-operator. PASSES on
// 5442041a (it shows the mechanism).
func TestRevA25FollowingTheUnauthorizedWayOutRunsD3(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "fake-other-platform-realm")
	changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-older" })
	why, _ := d.pass()
	// Adapted (RH1 of lsn-main's verdict on 5442041a): the reason now gives step d before the way out; the mechanism below is what
	// the gate stops, for a person who skips it.
	if !strings.Contains(why, "(unauthorized_client)") || !strings.Contains(why, "The way out: delete the Secret") ||
		strings.Index(why, "step d)") > strings.Index(why, "The way out: delete the Secret") {
		t.Fatalf("setup: why %q", why)
	}
	if err := d.c.Delete(ctx, mustCreds(t, d)); err != nil {
		t.Fatal(err)
	}
	d.give()
	why, note := d.pass()
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	took := holdsRealm(heldRoles(t, d), "fake-other-platform-realm")
	if why != "" || !gone || !took {
		t.Errorf("the mechanism: why %q, lsn-operator gone %v, the other platform's realm roles taken %v; note %.300q", why, gone,
			took, note)
	}
	t.Logf("after the way out of unauthorized_client: lsn-operator gone %v, other platform's roles taken %v", gone, took)
}

// RA25-4 (Q1 c). Step d strips the roles of the other platforms' realms "before any admin works for the operator", but d is read
// after the switch; on a copy where the initial admin logs in, the first pass after the switch runs the check of D3 at once
// (TestRevA24AWorkingInitialAdminOnACopyRunsTheCheckWithNoAdminGiven), and the switch paragraph, read before the switch, asks for
// no strip and no withheld admin when no other platform logs in. Expected: FAILS on 5442041a.
func TestRevA25TheSwitchParagraphStripsBeforeAnAdminWorks(t *testing.T) {
	sw := between(t, tag23Doc(t), "At a switch of Keycloak", "Otherwise, when none of the doubts above holds (another platform on a tagged `lsn-operator`, a copy or a restore, a platform still on `v0.5`), switch the platform")
	if !strings.Contains(sw, "do not name") {
		t.Errorf("the switch paragraph does not ask to strip the roles of the realms that the records of this platform's Suites do "+
			"not name before an admin works: %q", sw)
	}
	// The mechanism, on the same copy: the first pass after the switch, before any manual step.
	d := revA24Copy(t, "", true)
	d.pass()
	if d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil ||
		!holdsRealm(heldRoles(t, d), "fake-other-platform-realm") {
		t.Error("setup: the first pass did not run the check of D3")
	}
}

// RA25-5 (Q1 e, NIT). The copy bullet of Shared Keycloaks says that, on an external Keycloak, the switch paragraph "gives the operator
// no admin"; the switch paragraph says "do not switch it" for an external Keycloak, and the operator always has the admin of
// adminSecretRef there. Expected: FAILS on 5442041a.
func TestRevA25TheCopyBulletPointsToWhatTheSwitchParagraphSays(t *testing.T) {
	text := tag23Doc(t)
	bullet := between(t, text, "- On a copy of another Keycloak, the copied `lsn-operator`", "**The client of `v0.5` by hand**.")
	if strings.Contains(bullet, "on an external one, the switch paragraph) gives the operator no admin") {
		t.Errorf("the bullet says that the switch paragraph gives no admin on an external Keycloak: %q", bullet)
	}
}

// Adaptation (3): "the operator later records it as retired". Under the mark of another Keycloak, with no bootstrap-admin Secret (d
// deletes it), a disabled initial admin is recorded in the next pass where the client works. PASSES on 5442041a.
func TestRevA25ADisabledInitialAdminIsRecordedUnderAForeignMark(t *testing.T) {
	d := newD3(t)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	s := mustCreds(t, d)
	delete(s.Annotations, annotationAdminRetired)
	s.Annotations[annotationLegacyPending] = "url:https://old.example.org"
	if err := d.c.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	d.initial, d.plain = true, false
	why, note := d.pass()
	if why != "" || d.annotations()[annotationAdminRetired] != "kc-uid" {
		t.Errorf("why %q, record %q, note %.300q", why, d.annotations()[annotationAdminRetired], note)
	}
}
