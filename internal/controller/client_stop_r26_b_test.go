/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's round on 2d669478 (zz_revb26_test.go), adapted to lsn-main's verdict on 2d669478: the
// continuation by reason and the hint with its own gate (no "after step d above") in the cap spec, the note of a 404 whose check
// fails in the table spec (the typed error of addendum 1), and gofmt.
// Adapted again (lsn-main's verdict on 2cf66ab0 + 35f05141): a refusal in Keycloak's words, and unauthorized_client, open their gate
// after the doubt of a revocation (S6); the refused order reads the doubt, the gate, then the stdin clause (MUST B, S1).

// Reviewer B (code, RBAC and failure modes) of the gate on 2d669478. Fake data only (example.org, "fake" values).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// revb26Pass runs one pass on a platform whose client is recorded on its target, at the names given. Every login (the client of the
// operator and every admin) gets loginErr. external is the name of adminSecretRef, or "" for a managed Keycloak; mark is "", "this"
// or another value; refusedBefore sets the record of a refusal; withAdmins makes the Secrets of the initial and the given admin.
func revb26Pass(t *testing.T, name, ns, external, mark string, loginErr error, refusedBefore, withAdmins bool) string {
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
	if refusedBefore {
		ann[annotationClientRefused] = target.marker
	}
	switch mark {
	case "":
	case "this":
		ann[annotationLegacyPending] = target.marker
	default:
		ann[annotationLegacyPending] = mark
	}
	objs := []runtime.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns,
		Name: identity.OperatorClientSecretName(name), Annotations: ann},
		Data: map[string][]byte{keyClientID: []byte(identity.OperatorClientID(name)), keyClientSecret: []byte("fake")}}}
	if withAdmins {
		for _, s := range []string{target.adminSecret, target.givenSecret} {
			if s != "" {
				objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: s},
					Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}})
			}
		}
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(objs...).Build()
	f := keycloak.NewFake()
	r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return refusing{Admin: f, refuse: func() bool { return true }, err: loginErr}, nil
	}
	why, _, err := r.bootstrapOperatorClient(context.Background(), sp, target)
	if err != nil {
		t.Fatal(err)
	}
	return capCondition(why) // as setIdentity writes it
}

func revb26Login(status int, code string) error {
	return &keycloak.Error{Op: "log in to the master realm", Status: status, Login: true, Message: code, LoginError: code}
}

// Q2 (stepDGateFirst in the `why + legacyClause` branch of clientWorks): on a Keycloak that the operator runs, every reason of that
// branch now ends its gate with "otherwise, follow identity.md, A refused client:", also when the login got no verdict (no answer, a
// 503 of a gateway, a 401 page of something in front of Keycloak). That branch said no order before; now it sends a person to the way
// out of A refused client (delete the Secret of the client, give an admin) for an outage, while identity.md says, for no verdict,
// that the next pass asks again by itself. Expected: FAIL on 2d669478 (misleading order on a no-verdict reason; it fails closed in
// the code: nothing is deleted by the operator).
func TestRevB26ANoVerdictLoginIsNeverSentToTheWayOut(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
	}{
		{"no answer", keycloak.TransportError("log in to the master realm", context.DeadlineExceeded)},
		{"a 503", &keycloak.Error{Op: "log in to the master realm", Status: http.StatusServiceUnavailable, Login: true}},
		{"a 401 page", &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true}},
	} {
		for _, mark := range []string{"", "this"} {
			why := revb26Pass(t, "dev", "lasuite-dev", "", mark, c.err, false, false)
			t.Logf("%s, mark %q: %q", c.name, mark, why)
			if strings.Contains(why, "follow identity.md, A refused client") {
				t.Errorf("%s, mark %q: a login with no verdict is sent to the way out of A refused client (delete the Secret, give an "+
					"admin): %.420q", c.name, mark, why)
			}
		}
	}
}

// Q2 (capCondition at the longest names: platform 253 bytes, namespace 63): every reason of clientWorks and the order of a refused
// client keep the gate of step d whole at their head (managed), and the clause of the mark whole, in every mark state. Expected: PASS.
func TestRevB26TheGateAndTheClauseOfTheMarkSurviveTheCapAtTheLongestNames(t *testing.T) {
	name, ns := dnsName253(), strings.Repeat("n", 63)
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
	kc := &unstructured.Unstructured{}
	kc.SetUID("kc-uid")
	tg := managedTarget(sp, kc)
	secret := ns + "/" + identity.OperatorClientSecretName(name)
	logins := map[string]error{
		"unauthorized_client":  revb26Login(http.StatusUnauthorized, "unauthorized_client"),
		"invalid_request":      revb26Login(http.StatusUnauthorized, "invalid_request"),
		"a 401 page":           &keycloak.Error{Op: "log in to the master realm", Status: http.StatusUnauthorized, Login: true},
		"a 400 invalid_client": revb26Login(http.StatusBadRequest, "invalid_client"),
		"no answer":            keycloak.TransportError("log in to the master realm", context.DeadlineExceeded),
	}
	for _, mark := range []string{"", "this", "url:https://old.example.org/" + strings.Repeat("p", 200)} {
		creds := markedCreds("")
		creds.Namespace, creds.Name = ns, identity.OperatorClientSecretName(name)
		switch mark {
		case "":
			creds.Annotations = nil
		case "this":
			creds.Annotations[annotationLegacyPending] = tg.marker
		default:
			creds.Annotations[annotationLegacyPending] = mark
		}
		gate := stepDGate(tg, creds, secret)
		clause := legacyClause(tg, creds)
		head := strings.ToUpper(gate[:1]) + gate[1:]
		for lname, err := range logins {
			why := revb26Pass(t, name, ns, "", mark, err, false, false)
			t.Logf("%s, mark %.8q: %d of %d bytes", lname, mark, len(why), maxConditionMessage)
			// Adapted to lsn-main's verdict on 2d669478: no answer and a page go to "give no admin while something else answers".
			cont := "follow identity.md, A refused client: "
			if lname == "a 401 page" || lname == "no answer" {
				cont = gateThenNoAnswer
			}
			gated := strings.HasPrefix(why, head+cont)
			// Adapted (S6 of lsn-main's verdict on 2cf66ab0 + 35f05141): a refusal in Keycloak's words, and unauthorized_client, open their gate after the doubt
			// of a revocation, in lower case.
			const doubt = "if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: "
			if cont != gateThenNoAnswer {
				gated = strings.HasPrefix(why, strings.ToUpper(doubt[:1])+doubt[1:]+gate+cont)
			}
			if lname == "unauthorized_client" {
				gated = strings.Contains(why, doubt+gate+"follow the way out. The way out: delete the Secret "+secret+" ")
			}
			if !gated || strings.HasSuffix(why, "…") || !strings.Contains(why, clause) {
				t.Errorf("%s, mark %.8q: the gate, or the clause of the mark, is cut or missing: %.300q ... %q", lname, mark, why,
					why[max(0, len(why)-200):])
			}
		}
		// The order of a refused client, the second refused pass, every admin refused.
		why := revb26Pass(t, name, ns, "", mark, revb26Login(http.StatusUnauthorized, "invalid_client"), true, true)
		t.Logf("refused order, mark %.8q: %d of %d bytes", mark, len(why), maxConditionMessage)
		g, del := strings.Index(why, gate), strings.Index(why, "delete it first")
		// Adapted: the hint has its own gate (adminAsk), in place of "after step d above".
		// Adapted (MUST B and S1 of lsn-main's verdict on 2cf66ab0 + 35f05141): the doubt of a revocation, the gate, then the stdin clause.
		after := strings.Index(why, "is refused by Keycloak: "+"if it may be a revocation, or you cannot tell, keep it as it is, tell the owner and stop there; if not: "+gate+"give an admin of the master realm, its password from stdin")
		if g < 0 || del < g || !strings.Contains(why, clause) || after < del || strings.HasSuffix(why, "…") {
			t.Errorf("refused order, mark %.8q: gate %d, delete %d, after step d %d: %.300q ... %q", mark, g, del, after, why,
				why[max(0, len(why)-200):])
		}
	}
}

// revb26GoneThenCheckFails answers the delete of lsn-operator with a 404 after another writer deleted it, then the lookup that checks
// the delete gets a 500 once.
type revb26GoneThenCheckFails struct {
	keycloak.Admin
	f            *keycloak.Fake
	gone, failed *bool
}

func (a revb26GoneThenCheckFails) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		*a.gone = true
		return &keycloak.Error{Op: "delete client", Status: http.StatusNotFound, Message: "fake not found"}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

func (a revb26GoneThenCheckFails) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID && *a.gone && !*a.failed {
		*a.failed = true
		return nil, &keycloak.Error{Op: "find client", Status: http.StatusInternalServerError, Message: "fake: no answer"}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

// Q2 (removeLegacyClient after a 404, the check fails): the step copied the roles of lsn-operator to lsn-operator-dev, another writer
// deleted lsn-operator first (404), and the lookup that checks it fails once. The note says "is not deleted yet" (legacyNote) and
// never that the roles were copied; the next pass finds it gone, clears the mark and says nothing. identity.md says that a 404 "sends
// no event: the note says that the roles were copied". Expected: FAIL on 2d669478 (the copy is never said; fails closed in pass 1).
func TestRevB26A404WhoseCheckFailsStillSaysTheCopy(t *testing.T) {
	d := revb23StepSetup(t)
	tg := managedTarget(d.sp, d.kc)
	gone, failed := false, false
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin {
		return revb26GoneThenCheckFails{Admin: a, f: d.fake, gone: &gone, failed: &failed}
	})
	rec := tag29Recorder(d)
	_, note1 := d.pass()
	if !gone || !failed || !holdsRealm(heldRoles(t, d), "acme-realm") {
		t.Fatalf("setup: gone %v, failed %v, note %q", gone, failed, note1)
	}
	e1, o1 := revb24Drain(rec)
	a1 := d.annotations()
	_, note2 := d.pass()
	e2, o2 := revb24Drain(rec)
	a2 := d.annotations()
	t.Logf("pass 1: events %d/%d, mark %q, note %q", e1, o1, a1[annotationLegacyPending], note1)
	t.Logf("pass 2: events %d/%d, mark %q, note %q", e2, o2, a2[annotationLegacyPending], note2)
	if a1[annotationLegacyPending] != tg.marker || a1[annotationAdminRetired] != "" || e1+o1+e2+o2 != 0 {
		t.Errorf("not fail closed in pass 1, or an event for a delete of another writer: %v, events %d", a1, e1+o1+e2+o2)
	}
	if !strings.Contains(note1, "copied the roles") && !strings.Contains(note2, "copied the roles") {
		t.Errorf("the copy of the roles of lsn-operator to lsn-operator-dev (a 404 at the delete, then a failed check) is never said: "+
			"pass 1 %q; pass 2 %q", note1, note2)
	}
}

// Q2 (removeLegacyClient, another id after a 2xx; what the next pass does): the delete took effect and the check lists another
// lsn-operator, tagged as v0.5 tags it (another cluster still on v0.5 that shares this Keycloak makes it again; it holds the roles of
// its own realm). Pass 1 says it and fails closed, "the next pass looks again". The next pass copies the roles of that newcomer
// (other-realm) to lsn-operator-dev and deletes it, with no gate of step d, though the newcomer is the very sign of "another platform
// may log in with a tagged lsn-operator here". Expected: FAIL on 2d669478, unless the note of pass 1 tells the person that the next
// pass copies and deletes such a newcomer, and step d.
func TestRevB26ATaggedNewcomerIsNotCopiedAndDeletedUnsaid(t *testing.T) {
	d := revb23StepSetup(t)
	tg := managedTarget(d.sp, d.kc)
	done := false
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin {
		return revb25Reappears{Admin: a, f: d.fake, tagged: true, done: &done}
	})
	rec := tag29Recorder(d)
	_, note1 := d.pass()
	newcomer := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	if !done || newcomer == nil {
		t.Fatalf("setup: no newcomer (done %v): %q", done, note1)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	e1, _ := revb24Drain(rec)
	a1 := d.annotations()
	_, note2 := d.pass()
	e2, _ := revb24Drain(rec)
	a2 := d.annotations()
	after := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
	copied := holdsRealm(heldRoles(t, d), "other-realm")
	t.Logf("pass 1: events %d, mark %q, retired %q, note %q", e1, a1[annotationLegacyPending], a1[annotationAdminRetired], note1)
	t.Logf("pass 2: events %d, mark %q, retired %q, newcomer deleted %v, its roles copied %v, note %q", e2,
		a2[annotationLegacyPending], a2[annotationAdminRetired], after == nil, copied, note2)
	if a1[annotationLegacyPending] != tg.marker || a1[annotationAdminRetired] != "" || e1 != 1 {
		t.Errorf("pass 1: not fail closed, or no event: %v, events %d", a1, e1)
	}
	said := strings.Contains(note1, "step d") || strings.Contains(note1, "copies its roles")
	if (after == nil || copied) && !said {
		t.Errorf("pass 2 copied the roles of the newcomer (%v) and deleted it (%v); pass 1 said only %q", copied, after == nil, note1)
	}
}

// revb26NotFoundKept answers the delete of lsn-operator with a 404 and deletes nothing: the check lists it with the same id.
type revb26NotFoundKept struct {
	keycloak.Admin
	f *keycloak.Fake
}

func (a revb26NotFoundKept) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		return &keycloak.Error{Op: "delete client", Status: http.StatusNotFound, Message: "fake not found"}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// revb26DeleteErr answers the delete of lsn-operator with err, after the delete when del is set.
type revb26DeleteErr struct {
	keycloak.Admin
	f   *keycloak.Fake
	err error
	del bool
}

func (a revb26DeleteErr) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		if a.del {
			if err := a.Admin.DeleteClient(ctx, realm, id); err != nil {
				return err
			}
		}
		return a.err
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// revb26StepNotes are the digests of the note of pass 1 of each error branch of the step, read whole (M7 of lsn-main's verdict on
// 55ee97a5).
var revb26StepNotes = map[string]string{
	"2xx, untagged newcomer": "f270e594a8953bd063880bf0707e37c3982baa965b1f28792650c66b02016e22",
	"2xx, tagged newcomer":   "f270e594a8953bd063880bf0707e37c3982baa965b1f28792650c66b02016e22",
	"404, newcomer":          "fe3cd3705f2d0a0f0466fc2e2c1301ccebdf78667a9e665868f908844b5f3a50",
	"2xx, same id":           "266cfb0678324b30df62a404266f1f0127542520dde1675bc5fb189a85367199",
	"404, same id":           "266cfb0678324b30df62a404266f1f0127542520dde1675bc5fb189a85367199",
	"504 after the delete":   "b756ceef3f5ad0aab09ea96ad1a2de492b4559bdac4bcaf79a5f14cc6e896511",
	"no answer, no delete":   "b756ceef3f5ad0aab09ea96ad1a2de492b4559bdac4bcaf79a5f14cc6e896511",
	"403":                    "12de9192fab71f88a35041697c1feab229827d61c9f04aedb52f20a126518ff2",
	"2xx, check fails":       "affb622b991cdbe512fbac982aa137a60967112abb857b417564d86ecfb7da55",
	"404, check fails":       "5074bf400987bc7d8cea278d7880d54e2b20709e7684e6b1a022314393eb7836",
}

// Q2 (every branch of removeLegacyClient and legacyStepErrNote, with a used given Secret there): the event LegacyClientStepRan exactly
// when this call deleted lsn-operator (a 2xx), the mark and every admin kept (the given Secret, the initial admin enabled and not
// recorded), and a note that never says "is not deleted yet" after a 2xx, nor that this pass deleted it without one. The next pass is
// logged. Expected: PASS.
func TestRevB26EveryErrorBranchOfTheStepFailsClosedAndSaysTheTruth(t *testing.T) {
	gw := &keycloak.Error{Op: "delete client", Status: http.StatusGatewayTimeout, Message: "fake gateway timeout"}
	for _, c := range []struct {
		name    string
		wrap    func(d *d3) func(keycloak.Admin) keycloak.Admin
		event   int
		want    string
		deleted bool // lsn-operator is gone after pass 1
	}{
		{"2xx, untagged newcomer", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			done := false
			return func(a keycloak.Admin) keycloak.Admin { return revb25Reappears{Admin: a, f: d.fake, done: &done} }
		}, 1, "another client lsn-operator appeared since, under another id", true},
		{"2xx, tagged newcomer", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			done := false
			return func(a keycloak.Admin) keycloak.Admin {
				return revb25Reappears{Admin: a, f: d.fake, tagged: true, done: &done}
			}
		}, 1, "another client lsn-operator appeared since, under another id", true},
		{"404, newcomer", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			return func(a keycloak.Admin) keycloak.Admin { return tag29GoneThenNewcomer{Admin: a, f: d.fake} }
		}, 0, "another writer deleted that client first, and another lsn-operator appeared since", true},
		{"2xx, same id", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			return func(a keycloak.Admin) keycloak.Admin { return tag28DeleteIgnored{Admin: a, f: d.fake} }
		}, 0, "is still listed with the same id: the operator cannot tell", false},
		{"404, same id", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			return func(a keycloak.Admin) keycloak.Admin { return revb26NotFoundKept{Admin: a, f: d.fake} }
		}, 0, "is still listed with the same id: the operator cannot tell", false},
		{"504 after the delete", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			return func(a keycloak.Admin) keycloak.Admin { return revb26DeleteErr{Admin: a, f: d.fake, err: gw, del: true} }
		}, 0, "got no verdict: it may have taken effect", true},
		{"no answer, no delete", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			return func(a keycloak.Admin) keycloak.Admin {
				return revb26DeleteErr{Admin: a, f: d.fake, err: keycloak.TransportError("delete client", context.DeadlineExceeded)}
			}
		}, 0, "got no verdict: it may have taken effect", false},
		{"403", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			return func(a keycloak.Admin) keycloak.Admin {
				return revb26DeleteErr{Admin: a, f: d.fake, err: &keycloak.Error{Op: "delete client", Status: http.StatusForbidden,
					Message: "fake forbidden"}}
			}
		}, 0, "of the operator v0.5 is not deleted yet", false},
		{"2xx, check fails", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			deleted, failed := false, false
			return func(a keycloak.Admin) keycloak.Admin {
				return revb23LookupAfterDelete{Admin: a, f: d.fake, deleted: &deleted, failed: &failed}
			}
		}, 1, "answered, but the check after it did not confirm it", true},
		{"404, check fails", func(d *d3) func(keycloak.Admin) keycloak.Admin {
			gone, failed := false, false
			return func(a keycloak.Admin) keycloak.Admin {
				return revb26GoneThenCheckFails{Admin: a, f: d.fake, gone: &gone, failed: &failed}
			}
		}, 0, "another writer deleted that client first, and the check after it failed", true}, // adapted: the typed error of the addendum
	} {
		t.Run(c.name, func(t *testing.T) {
			d := revb23StepSetup(t)
			usedGivenAdmin(t, d)
			tg := managedTarget(d.sp, d.kc)
			oldID := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID).ID
			tag29Wrap(d, c.wrap(d))
			rec := tag29Recorder(d)
			why1, note1 := d.pass()
			e1, o1 := revb24Drain(rec)
			a1 := d.annotations()
			now := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID)
			if gone := now == nil || now.ID != oldID; why1 != "" || gone != c.deleted {
				t.Fatalf("setup: why %q, old lsn-operator gone %v, want %v", why1, gone, c.deleted)
			}
			if a1[annotationLegacyPending] != tg.marker || a1[annotationAdminRetired] != "" || a1[annotationGivenUsed] != tg.marker ||
				!d.given() || d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin") {
				t.Errorf("pass 1 not fail closed: annotations %v, given Secret there %v, initial admin disabled %v", a1, d.given(),
					d.fake.UserDisabled(keycloak.MasterRealm, "temp-admin"))
			}
			if e1 != c.event || o1 != 0 {
				t.Errorf("events LegacyClientStepRan in pass 1: %d/%d, want %d", e1, o1, c.event)
			}
			if !strings.Contains(note1, c.want) {
				t.Errorf("pass 1 note: no %q in %q", c.want, note1)
			}
			// M7 of lsn-main's verdict on 55ee97a5 (R2 M31): the note of each error branch of the step, whole, by its digest.
			if sum := sha256.Sum256([]byte(note1)); hex.EncodeToString(sum[:]) != revb26StepNotes[c.name] {
				t.Errorf("the note of %q changed (digest %s): read it whole, then update its digest: %q", c.name,
					hex.EncodeToString(sum[:]), note1)
			}
			ranSaid := strings.Contains(note1, stepRanNote("lsn-operator-dev"))
			if ranSaid != (c.event == 1) || c.event == 1 && strings.Contains(note1, "is not deleted yet") {
				t.Errorf("pass 1 note contradicts the delete of this call (event %d): %q", c.event, note1)
			}
			why2, note2 := d.pass()
			e2, o2 := revb24Drain(rec)
			a2 := d.annotations()
			t.Logf("pass 2: why %q, events %d/%d, mark %q, retired %q, given %v, lsn-operator listed %v, note %.300q", why2, e2, o2,
				a2[annotationLegacyPending], a2[annotationAdminRetired], d.given(),
				d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil, note2)
		})
	}
}

// Q2 (the move pass, another id after a 2xx): the Secret names lsn-operator, the move marks the step, which copies, deletes, and the
// check lists another lsn-operator. The event is sent once; the note of the move is logged (stepRanNote is not part of a move's note:
// "another client lsn-operator appeared since" then has no delete before it in the condition). Expected: PASS for the event; the note
// is logged (NIT).
func TestRevB26ANewcomerInAMovePass(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	markedOperatorSecret(t, d, identity.LegacyOperatorClientID, "shared", "")
	done := false
	tag29Wrap(d, func(a keycloak.Admin) keycloak.Admin { return revb25Reappears{Admin: a, f: d.fake, done: &done} })
	rec := tag29Recorder(d)
	why, note := d.pass()
	e, o := revb24Drain(rec)
	t.Logf("move pass: why %q, events %d/%d, done %v, note %q", why, e, o, done, note)
	if !done || e != 1 || o != 0 {
		t.Errorf("the move pass: done %v, events %d/%d, want 1", done, e, o)
	}
	if a := d.annotations(); a[annotationLegacyPending] != "kc-uid" || a[annotationAdminRetired] != "" {
		t.Errorf("the move pass: not fail closed: %v", a)
	}
}
