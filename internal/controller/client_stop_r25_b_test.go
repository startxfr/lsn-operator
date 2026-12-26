/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 5442041a (zz_revb25_test.go), with the call of stepDGate given the name of
// the Secret (its new argument, RH1) adapted.

// Reviewer B (code, RBAC and failure modes) of the gate on 5442041a. Fake data only (example.org, "fake" values).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revb25UnauthorizedWhy is the reason of a pass on a platform whose recorded client Keycloak refuses with unauthorized_client (the
// way out of A refused client), with the mark given (or none). external is the name of adminSecretRef, or "" for a managed Keycloak.
func revb25UnauthorizedWhy(t *testing.T, name, ns, external, mark string) string {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	target := managedTarget(sp, kc)
	if external != "" {
		target = externalTarget(keycloak.Config{URL: "https://kc.example.org"}, external)
	}
	ann := map[string]string{annotationBootstrapped: target.marker}
	switch mark {
	case "":
	case "this":
		ann[annotationLegacyPending] = target.marker
	default:
		ann[annotationLegacyPending] = mark
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp,
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: identity.OperatorClientSecretName(name), Annotations: ann},
			Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}}).Build()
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

// Q2 / the ruling "every other delete of the Secret <name>-keycloak-operator-client gets the d gate": the way out of an
// unauthorized_client on a Keycloak that the operator runs orders "delete the Secret ... with an admin given in the Secret ...
// bootstrap-admin", the same delete and admin as refusedClientOrder, which got stepDGate. The next pass makes the client again with
// that admin, and the check of D3 (no mark once the Secret is gone) copies the roles of a tagged lsn-operator and deletes it, before d
// decides. Expected: FAIL on 5442041a (no gate of step d in that order); the external control has none, as stepDGate.
func TestRevB25TheUnauthorizedWayOutOnAManagedKeycloakHasTheGateOfD(t *testing.T) {
	for _, mark := range []string{"", "this", "url:https://old.example.org"} {
		why := revb25UnauthorizedWhy(t, "dev", "lasuite-dev", "", mark)
		way := strings.Index(why, "The way out: delete the Secret")
		gate := strings.Index(why, "step d)")
		if way < 0 {
			t.Fatalf("mark %q: setup: no way out: %q", mark, why)
		}
		if gate < 0 || gate > way {
			t.Errorf("managed, mark %q: the way out of unauthorized_client orders the delete of the Secret and an admin with no gate of "+
				"step d before it: %q", mark, why)
		}
	}
	if why := revb25UnauthorizedWhy(t, "dev", "lasuite-dev", "dev-admin", ""); strings.Contains(why, "step d)") {
		t.Errorf("external: a gate of step d: %q", why)
	}
	// What a gate would cost at the longest names that the API server takes (the reason is capped at maxConditionMessage).
	ns := strings.Repeat("n", 63)
	long := revb25UnauthorizedWhy(t, dnsName253(), ns, "", "this")
	g := stepDGate(bootstrapTarget{givenSecret: "x"}, markedCreds("kc-uid"), ns+"/"+identity.OperatorClientSecretName(dnsName253()))
	t.Logf("managed, longest names: %d bytes; with the gate %d of %d", len(long), len(long)+len(g), maxConditionMessage)
}

// revb25Reappears deletes lsn-operator, then makes a new client of that clientId (another id), as a v0.5 operator of another
// cluster that shares this Keycloak, or a person, does, before the check of the delete.
type revb25Reappears struct {
	keycloak.Admin
	f      *keycloak.Fake
	tagged bool
	done   *bool
}

func (a revb25Reappears) DeleteClient(ctx context.Context, realm, id string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	err := a.Admin.DeleteClient(ctx, realm, id)
	if err == nil && c != nil && c.ID == id && !*a.done {
		*a.done = true
		attrs := map[string]string{}
		if a.tagged {
			attrs[keycloak.ManagedAttribute] = keycloak.LegacyOwner
		}
		if _, cerr := a.f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
			Enabled: true, Secret: "fake-other", ServiceAccountsEnabled: true, Attributes: attrs}); cerr != nil {
			panic(cerr)
		}
	}
	return err
}

// Q2 (removeLegacyClient: a client still listed after a 2xx delete gives deleted=false, what if another lsn-operator appeared in
// between?): the delete of old.ID answered 2xx and took effect, and the check lists an lsn-operator of ANOTHER id. The step ran (its
// roles copied, the client deleted), but no event says it and the note says "is not deleted yet". With an untagged newcomer, the next
// pass clears the mark and says nothing either: the delete is never said. Expected: FAIL on 5442041a; PASS on 7fb78708 for the event.
func TestRevB25ADeleteFollowedByANewcomerIsSaid(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		d := revb23StepSetup(t)
		oldID := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID).ID
		done := false
		inner := d.r.NewKeycloakAdmin
		d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
			a, err := inner(cfg, creds)
			if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
				return revb25Reappears{Admin: a, f: d.fake, tagged: tagged, done: &done}, nil
			}
			return a, err
		}
		rec := events.NewFakeRecorder(32)
		d.r.Recorder = rec
		_, note1 := d.pass()
		now := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		if !done || now == nil || now.ID == oldID {
			t.Fatalf("tagged %v: setup: the newcomer is not there (done %v)", tagged, done)
		}
		e1, o1 := revb24Drain(rec)
		_, note2 := d.pass()
		e2, o2 := revb24Drain(rec)
		t.Logf("tagged %v: pass 1 events %d/%d note %q", tagged, e1, o1, note1)
		t.Logf("tagged %v: pass 2 events %d/%d note %.300q", tagged, e2, o2, note2)
		if e1+o1 == 0 {
			t.Errorf("tagged %v: pass 1 deleted lsn-operator (id %s) and sent no event LegacyClientStepRan", tagged, oldID)
		}
		if strings.Contains(note1, "of the operator v0.5 is not deleted yet") {
			t.Errorf("tagged %v: pass 1 deleted lsn-operator and its note says that it is not deleted yet", tagged)
		}
	}
}

// revb25Stale answers the first lookup of lsn-operator after its delete with the client as it was (a replica that has not seen the
// delete yet); the delete itself took effect.
type revb25Stale struct {
	keycloak.Admin
	f       *keycloak.Fake
	old     *keycloak.OIDCClient
	deleted *bool
	served  *bool
}

func (a revb25Stale) DeleteClient(ctx context.Context, realm, id string) error {
	c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	err := a.Admin.DeleteClient(ctx, realm, id)
	if err == nil && c != nil && c.ID == id {
		*a.deleted = true
		c.Secret = ""
		*a.old = *c
	}
	return err
}

func (a revb25Stale) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID && *a.deleted && !*a.served {
		*a.served = true
		out := *a.old
		return &out, nil
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// Q2 (the same, the client listed with its own id: a stale read after a delete that took effect): pass 1 says "is not deleted yet"
// with no event, pass 2 finds it gone and clears the mark with no event and no note. The copy and the delete of this operator are
// never said, not even in its log (the log line comes after the check). Expected: FAIL on 5442041a; on 7fb78708 the event was sent.
func TestRevB25ADeleteHiddenByAStaleReadIsSaidOnce(t *testing.T) {
	d := revb23StepSetup(t)
	deleted, served := false, false
	old := &keycloak.OIDCClient{}
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		a, err := inner(cfg, creds)
		if _, ok := creds.(keycloak.AdminPassword); ok && err == nil {
			return revb25Stale{Admin: a, f: d.fake, old: old, deleted: &deleted, served: &served}, nil
		}
		return a, err
	}
	rec := events.NewFakeRecorder(32)
	d.r.Recorder = rec
	_, note1 := d.pass()
	if !deleted || !served || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil {
		t.Fatalf("setup: deleted %v, stale read %v", deleted, served)
	}
	e1, o1 := revb24Drain(rec)
	_, note2 := d.pass()
	e2, o2 := revb24Drain(rec)
	t.Logf("pass 1: events %d/%d note %q", e1, o1, note1)
	t.Logf("pass 2: events %d/%d note %.300q", e2, o2, note2)
	said := e1 + o1 + e2 + o2
	for _, n := range []string{note1, note2} {
		if strings.Contains(n, "answered") || strings.Contains(n, "copied the roles") {
			said++
		}
	}
	if said == 0 {
		t.Error("this operator copied the roles of lsn-operator and deleted it (a 2xx), and no event or note of either pass says it")
	}
	if e1+o1+e2+o2 > 1 {
		t.Errorf("events LegacyClientStepRan: %d, want at most 1", e1+o1+e2+o2)
	}
}

// Survey (always passes): the texts of the delta at the longest names, and the order of a refused client as a person reads it.
func TestRevB25SurveyOfTheNewTexts(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-dev"}}
	managed := bootstrapTarget{givenSecret: "dev-keycloak-bootstrap-admin", marker: "kc-uid"}
	own := keycloak.ClientCredentials{ClientID: "lsn-operator-dev"}
	for _, mark := range []string{"", "kc-uid", "url:https://old.example.org"} {
		t.Logf("refusedClientOrder managed, mark %q:\n%s", mark, refusedClientOrder(sp, managed, markedCreds(mark), own))
	}
	long := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: dnsName253()},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: strings.Repeat("n", 63)}}
	lt := bootstrapTarget{givenSecret: identity.BootstrapAdminSecretName(dnsName253()), marker: "kc-uid",
		adminSecret: identity.InitialAdminSecretName(dnsName253())}
	order := refusedClientOrder(long, lt, markedCreds("url:https://old.example.org"),
		keycloak.ClientCredentials{ClientID: identity.OperatorClientID(dnsName253())})
	t.Logf("refusedClientOrder at the longest names: %d bytes, + hint %d, of %d", len(order), len(order)+len(lt.hint())+600,
		maxConditionMessage)
	t.Logf("foreignLegacyNote: %d; keptForeignNote managed: %d; otherLegacyNoteFor managed: %d; stepRanNote longest: %d of %d",
		len(foreignLegacyNote("url:x", tag32Managed())), len(keptForeignNote(lt, false)), len(otherLegacyNoteFor(lt)),
		len(stepRanNote(identity.OperatorClientID(dnsName253()))), eventNoteMax)
}
