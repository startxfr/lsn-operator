/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security's round on d11615fd (zz_revc22_code_test.go), unchanged but this line and "Scratch specs." taken out of its header.

// Reviewer C (secrets, manual commands, test strength) of the gate on d11615fd: clearOwnMark (N-6) read live, the N-5 note measured
// through a real pass (step.found), and the new texts of the fold (clearOwnMark's conflict logs, stepRanNote, goneLegacyClauses)
// fed with fake secrets. Fake data only (example.org, "fake" values).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// revC22LaggingCache is the cached client of the manager right after another writer changed the Secret: its Get still answers the
// copy that the pass read (the informer has not seen that write yet); its writes go to the API server.
type revC22LaggingCache struct {
	client.Client
	stale *corev1.Secret
}

func (c revC22LaggingCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if s, ok := obj.(*corev1.Secret); ok && key.Name == c.stale.Name && key.Namespace == c.stale.Namespace {
		c.stale.DeepCopyInto(s)
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// revC22CountingReader is the APIReader: it reads the API server, and counts.
type revC22CountingReader struct {
	client.Reader
	n *int
}

func (r revC22CountingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	*r.n++
	return r.Reader.Get(ctx, key, obj, opts...)
}

// TestRevC22TheClearRereadsTheAPIServerNotTheCache (N-6, test strength): the re-read of clearOwnMark is what closes the window, and
// it must be live: the cache that answers right after the conflicting write is the stale copy, whose resourceVersion conflicts again,
// so the mark of a deleted client stays and the next pass acts on an lsn-operator that appeared after. The specs of d11615fd build the
// reconciler with no APIReader, where reader() is the client itself: the mutant `r.reader()` -> `r.Client` survives them.
// Expected: PASS on d11615fd; FAIL on that mutant.
func TestRevC22TheClearRereadsTheAPIServerNotTheCache(t *testing.T) {
	ctx := context.Background()
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	cur := mustCreds(t, d)
	cur.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	reads := 0
	d.r.Client = revC22LaggingCache{Client: d.c, stale: stale.DeepCopy()}
	d.r.APIReader = revC22CountingReader{Reader: d.c, n: &reads}
	err := d.r.clearOwnMark(ctx, stale, tg)
	now := mustCreds(t, d)
	if err != nil || reads != 1 || now.Annotations[annotationLegacyPending] != "" || now.Annotations["example.org/touched"] != "fake" {
		t.Errorf("the clear after a conflict, with a cache that lags: err %v, live reads %d, mark %q, other write %q", err, reads,
			now.Annotations[annotationLegacyPending], now.Annotations["example.org/touched"])
	}
}

// revC22Admin is the admin of the master realm: lsn-operator vanishes at the first lookup (the gone verdict of the move), and its
// delete is refused (the step of D3 does not run to its end).
type revC22Admin struct {
	keycloak.Admin
	f       *keycloak.Fake
	lookups *int
	deletes *int
}

func (a revC22Admin) FindClient(ctx context.Context, realm, clientID string) (*keycloak.OIDCClient, error) {
	if clientID == identity.LegacyOperatorClientID {
		*a.lookups++
		if *a.lookups == 1 {
			a.f.RemoveClient(keycloak.MasterRealm, identity.LegacyOperatorClientID)
		}
	}
	return a.Admin.FindClient(ctx, realm, clientID)
}

func (a revC22Admin) DeleteClient(ctx context.Context, realm, id string) error {
	if c := a.f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID); c != nil && c.ID == id {
		*a.deletes++
		return &keycloak.Error{Op: "delete client", Status: http.StatusForbidden, Message: "fake forbidden"}
	}
	return a.Admin.DeleteClient(ctx, realm, id)
}

// TestRevC22AGoneMoveWhoseStepOfD3FailsSaysTheClausesThroughAPass (N-5, measured by a pass, test strength): on a Keycloak that the
// operator runs, a move from lsn-operator gets the gone verdict (lookup not found, then invalid_client), then another cluster's v0.5
// makes a tagged lsn-operator again (the managed D3 check asks Keycloak again by design), the check finds it, and the delete of its
// step is refused. The note of the pass says "is not deleted yet": the move must say the gone clauses, never "is not on this
// Keycloak". The mutant that drops `step.found = true` is also killed by the adopted TestRevB21TheNotesOfAGoneMoveFollowWhatTheStepDid
// (case (a)); this spec is kept for its leak check (revc20Check). Expected: PASS on d11615fd; FAIL on that mutant.
func TestRevC22AGoneMoveWhoseStepOfD3FailsSaysTheClausesThroughAPass(t *testing.T) {
	d := newD3(t)
	c := revc20New(t, d)
	lookups, deletes, made := 0, 0, false
	inner := d.r.NewKeycloakAdmin
	d.r.NewKeycloakAdmin = func(cfg keycloak.Config, creds keycloak.Credentials) (keycloak.Admin, error) {
		if cc, ok := creds.(keycloak.ClientCredentials); ok {
			return sec21Reappear{keycloak26: keycloak26{Admin: d.fake, f: d.fake, creds: cc}, lookups: &lookups, made: &made}, nil
		}
		a, err := inner(cfg, creds)
		return revC22Admin{Admin: a, f: d.fake, lookups: &lookups, deletes: &deletes}, err
	}
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
		ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, revc20LegacySecret)
	tg := managedTarget(d.sp, d.kc)
	why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, tg)
	if err != nil || why != "" || string(mustCreds(t, d).Data[keyClientID]) != "lsn-operator-dev" {
		t.Fatalf("no move: why %q err %v note %q", why, err, note)
	}
	if !made || deletes != 1 || d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Fatalf("setup: the gone verdict, the client made again, its delete refused: made %v deletes %d lookups %d, note %q", made,
			deletes, lookups, note)
	}
	if !strings.Contains(note, "is not deleted yet") || !strings.Contains(note, goneLegacyClauses) ||
		strings.Contains(note, "is not on this Keycloak") || strings.Contains(note, d3RanNote) {
		t.Errorf("a gone move whose step of D3 found lsn-operator and failed: %q", note)
	}
	revc20Check(t, "N-5 through a pass", c, []string{why, note}, revc20OwnInKeycloak(d))
}

// TestRevC22NoSecretInTheConflictPathOfClearOwnMark (secrets): the step deleted lsn-operator, then a write makes the clear a
// conflict; (a) clearOwnMark clears the mark through its live read, (b) a second write right after that read makes the clear under
// the lock a conflict too, and the pass ends with that conflict. The texts of the pass, its error and its log carry no part of the
// Secret (base64, decimal bytes, a whole object, the clientSecret), and the log names the Secret only.
func TestRevC22NoSecretInTheConflictPathOfClearOwnMark(t *testing.T) {
	for _, twice := range []bool{false, true} {
		t.Run(map[bool]string{false: "one conflict", true: "a second conflict after the live read"}[twice], func(t *testing.T) {
			d := newD3(t)
			withKeycloak26(d)
			c := revc20New(t, d)
			ctx := context.Background()
			tg := testTarget()
			if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{
				ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
				t.Fatal(err)
			}
			grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
			v05Secret(t, d, revc20LegacySecret)
			touched := 0
			d.r.Client = injectingClient{Client: d.c, before: func(obj client.Object) {
				sec, ok := obj.(*corev1.Secret)
				if !ok || string(sec.Data[keyClientID]) != "lsn-operator-dev" || sec.Annotations[annotationLegacyPending] != "" ||
					mustCreds(t, d).Annotations[annotationLegacyPending] != tg.marker || touched >= map[bool]int{false: 1, true: 2}[twice] {
					return
				}
				touched++ // a write of the Secret right before each clear
				cur := mustCreds(t, d)
				cur.Annotations["example.org/touched"] = "fake-" + string(rune('0'+touched))
				if err := d.c.Update(ctx, cur); err != nil {
					t.Fatal(err)
				}
			}}
			why, note, err := d.r.bootstrapOperatorClient(c.ctx, d.sp, tg)
			texts := []string{why, note}
			if err != nil {
				texts = append(texts, err.Error())
			}
			mark := d.annotations()[annotationLegacyPending]
			gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			c.mu.Lock()
			conflicts := strings.Count(c.logs.String(), "changed during the pass")
			c.mu.Unlock()
			t.Logf("err %v, mark %q, lsn-operator gone %v, conflict logs %d", err, mark, gone, conflicts)
			switch {
			case !gone:
				t.Errorf("setup: the step did not delete lsn-operator")
			case !twice && (err != nil || mark != "" || conflicts != 1):
				t.Errorf("one conflict: err %v, mark %q, conflict logs %d", err, mark, conflicts)
			case twice && (!apierrors.IsConflict(err) || mark != tg.marker):
				t.Errorf("a second conflict: err %v, mark %q", err, mark)
			}
			revc20Check(t, "clearOwnMark", c, texts, revc20OwnInKeycloak(d))
		})
	}
}

// TestRevC22NoSecretInStepRanNote (secrets): a step of D3 outside a move says stepRanNote with own.ClientID only, which is
// OperatorClientID(sp.Name) at both call sites of finishBootstrap (a Secret that names another client moves first); fed with fake
// secrets in the Secret of the client, the initial admin and lsn-operator.
func TestRevC22NoSecretInStepRanNote(t *testing.T) {
	d := newD3(t)
	c := revc20New(t, d)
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
	if _, err := d.fake.CreateClient(context.Background(), keycloak.MasterRealm, keycloak.OIDCClient{
		ClientID: identity.LegacyOperatorClientID, Enabled: true, Secret: revc20LegacySecret, ServiceAccountsEnabled: true,
		Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
		t.Fatal(err)
	}
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	texts := revc20Passes(t, d, c, managedTarget(d.sp, d.kc), 2)
	if !strings.Contains(strings.Join(texts, " "), stepRanNote("lsn-operator-dev")) {
		t.Errorf("no stepRanNote: %q", texts)
	}
	revc20Check(t, "stepRanNote", c, texts, revc20OwnInKeycloak(d), string(mustCreds(t, d).Data[keyClientSecret]))
}

// TestRevC22ARegeneratedClientStopsItsPlatform (Q1, the behaviour behind the doc spec): a regenerate of lsn-operator-<platform> in
// Keycloak (what copy step 5 does to the clients of the other platforms) is unauthorized_client: the platform waits with the way out,
// and the client is never made again with the clientSecret of its Secret, even with an admin given: a stop, not an undo of the
// rotation (residual (a) needs a later bootstrap). Expected: PASS on d11615fd (evidence for Q1).
func TestRevC22ARegeneratedClientStopsItsPlatform(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	if why, _ := d.pass(); why != "" {
		t.Fatalf("first bootstrap: %q", why)
	}
	old := string(mustCreds(t, d).Data[keyClientSecret])
	changeOperatorClient(t, d, func(c *keycloak.OIDCClient) { c.Secret = "fake-regenerated" })
	d.give()
	why, note := d.pass()
	kc := d.fake.ClientByClientID(keycloak.MasterRealm, "lsn-operator-dev")
	if !strings.Contains(why, "unauthorized_client") || kc == nil || kc.Secret != "fake-regenerated" || old == "fake-regenerated" {
		t.Errorf("a regenerated client: why %.160q note %.80q, secret in Keycloak realigned %v", why, note, kc != nil && kc.Secret == old)
	}
}

// revC22ReadThenWrite is the APIReader, after which another writer puts a mark of another Keycloak on the Secret right away.
type revC22ReadThenWrite struct {
	client.Reader
	write func()
}

func (r revC22ReadThenWrite) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := r.Reader.Get(ctx, key, obj, opts...)
	r.write()
	return err
}

// TestRevC22AForeignMarkWrittenRightAfterTheLiveReadStays (N-6, test strength): clearOwnMark clears "under the lock with that fresh
// resourceVersion". A mark of another Keycloak written between its live read and its clear must stay (a conflict back to the pass).
// The mutant that clears with setAnnotation (a merge patch with no lock) deletes that foreign mark, and the operator then retires the
// admins that the foreign mark keeps; it survives every spec of d11615fd that touches the step code. Expected: PASS on d11615fd.
func TestRevC22AForeignMarkWrittenRightAfterTheLiveReadStays(t *testing.T) {
	const foreign = "url:https://old.example.org"
	ctx := context.Background()
	d := newD3(t)
	tg := testTarget()
	markedOperatorSecret(t, d, "lsn-operator-dev", "fake-own", tg.marker)
	stale := mustCreds(t, d)
	cur := mustCreds(t, d)
	cur.Annotations["example.org/touched"] = "fake"
	if err := d.c.Update(ctx, cur); err != nil {
		t.Fatal(err)
	}
	d.r.APIReader = revC22ReadThenWrite{Reader: d.c, write: func() {
		s := mustCreds(t, d)
		s.Annotations[annotationLegacyPending] = foreign
		if err := d.c.Update(ctx, s); err != nil {
			t.Fatal(err)
		}
	}}
	err := d.r.clearOwnMark(ctx, stale, tg)
	if got := d.annotations()[annotationLegacyPending]; !apierrors.IsConflict(err) || got != foreign {
		t.Errorf("a foreign mark written right after the live read: err %v, mark %q", err, got)
	}
}
