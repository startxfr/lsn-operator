/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer C of lsn-security, round 4 of decision I (proofs on df5b2558, M1, M2, S3-S5, NITs), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// Proof tests of reviewer C, round 4 of decision I (head df5b2558). NOT RUN by the reviewer: the coordinator compiles and runs them.
// A test that FAILS on df5b2558 proves a finding; a test that PASSES on df5b2558 is a mutant killer (the mutation is named on it).

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// rev4cNoOperatorClient removes the Secret of the client of the operator: realmAdmin then gives a why ("not bootstrapped yet"), as
// for an HTTPS hold, an external config that waits, or a read of the platform that fails.
func rev4cNoOperatorClient(ctx context.Context, t *testing.T, r *SuiteReconciler, sp *lasuitev1alpha1.SuitePlatform) {
	t.Helper()
	if err := r.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace,
		Name: identity.OperatorClientSecretName(sp.Name)}}); err != nil {
		t.Fatal(err)
	}
}

// rev4cNotes drains the events of r.
func rev4cNotes(r *SuiteReconciler) []string {
	var notes []string
	rec := r.Recorder.(*events.FakeRecorder)
	for len(rec.Events) > 0 {
		notes = append(notes, <-rec.Events)
	}
	return notes
}

// FINDING (MUST, R3-1): EXPECTED TO FAIL on df5b2558. A deleted Suite whose realms are all revoked (Retain), or whose only realm is
// a look or a guess, is released AT ONCE when realmAdmin cannot give a client (why or error): cleanupWait sees no held realm and
// returns nil (suite_identity_delete.go:121-128, :293-295), so revokeSyncAtDeletion never runs and the identity sync client of
// Messages (manage-users) stays, with no hold, no entry and, for a record, no Warning. A 503 on the same list holds the Suite
// (revokeSyncAtDeletion); an unreachable admin releases it: the fallback fails open. For the guess, the Warning IdentityNotChecked
// also tells the admin to "revoke its clients there by hand" in a realm that may be another team's (R3-3).
func TestRev4CUnreachableAdminHoldsTheSyncClient(t *testing.T) {
	ctx := context.Background()
	for name, guess := range map[string]bool{"a recorded realm whose clients are revoked": false, "a guess": true} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			func(s *lasuitev1alpha1.Suite) {
				if guess {
					connectsOnly(s)
				}
				deleting(s)
			})
		realm := identity.RealmName(s)
		if !guess {
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		rev4cNoOperatorClient(ctx, t, r, sp)
		err := r.cleanUpIdentityOf(ctx, s, sp, nil)
		if !syncLeft(f, realm) {
			t.Fatalf("%s: the premise fails: the identity sync client went", name)
		}
		if err == nil {
			t.Errorf("%s: released while the identity sync client of Messages (manage-users) is still in realm %s and Keycloak was "+
				"never asked: a failure must hold the Suite (R3-1)", name, realm)
		}
		if notes := rev4cNotes(r); guess && slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "by hand") }) {
			t.Errorf("%s: a Warning tells the admin to revoke by hand in a guess, which may be another team's (R3-3): %q", name, notes)
		}
	}
}

// FINDING (MUST, R3-1, past the bound): EXPECTED TO FAIL on df5b2558. Same world, the namespace gone past the bound: the recorded
// realm, where the identity sync client may be, gets no entry (realms is empty: leaveOrLook writes nothing), and no Warning names
// it. The ruling: past the bound, an entry for a recorded realm.
func TestRev4CPastTheBoundAnUnreachableAdminLeavesAnEntryForARecordedRealm(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: uidMine}, deleting)
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	rev4cNoOperatorClient(ctx, t, r, sp)
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	if !syncLeft(f, realm) {
		t.Fatal("the premise fails: the identity sync client went")
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e == nil {
		t.Errorf("released past the bound with the identity sync client in recorded realm %s, and no entry (R3-1)", realm)
	}
}

// FINDING (SHOULD, R3-3 and the API text of identityResiduals): EXPECTED TO FAIL on df5b2558. A guess (a connection-only Suite, the
// realm of its spec, tagged with it, no UID) on a platform that has not begun the marking, released past the bound, gets the
// entry MarkingNotBegun of the shared list (notBegunAtDeletion, suite_identity_delete.go:274-275). R3-3: a guess never gets an
// entry; the CRD says "never a realm that only the spec of a Suite named and that carries no Suite UID"; identity.md:502 says "a
// Warning" while identity.md:300 says "an entry".
func TestRev4CAGuessGetsNoEntryWhileTheMarkingHasNotBegun(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), nil, map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
	realm := identity.RealmName(s)
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
		t.Errorf("a guess (only the spec names it, no Suite UID) got the entry %+v of the shared list", e)
	}
}

// FINDING (NIT, R3-4 "every entry FromSpec, Verified or not" with R3-3 "a guess never gets an entry"): EXPECTED TO FAIL on
// df5b2558. realmLook.held still lifts a Verified FromSpec entry of a connection-only Suite out of the looks (suite_identity_delete.go
// :106, :476), so the generic paths (a bounded wait, RecordMismatch, RealmsNotManaged, an unseen realm, NotEnrolled) write an entry
// of the shared list for that guess, with the Warning "revoke them by hand". A Verified bit that v0.11 set by the tag alone may name
// a realm of the team before.
func TestRev4CAVerifiedGuessGetsNoEntryWhenKeycloakCannotBeReached(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true, Verified: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	rev4cNoOperatorClient(ctx, t, r, sp)
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
		t.Errorf("a guess (FromSpec, Verified) got the entry %+v of the shared list", e)
	}
}

// FINDING (SHOULD, liveness of R3-1): EXPECTED TO FAIL on df5b2558. A connection-only Suite whose realm of the spec does not exist,
// on a platform whose client sees no realm (Keycloak answers 404 and refuses the list of the realms: RealmListRefused), is held
// for ever when only the Suite is deleted (no bound): revokeSyncIn gives syncUnsure, and revokeSyncAtDeletion holds on unsure
// (suite_identity_delete.go:188-195). The cleanup of the same look releases on that answer (cleanupUnseen -> IdentityNotChecked),
// and no client can be in a realm that is not there. The flag is never persisted at deletion, so a pass after a realm was deleted
// meets the same 404 and stalls before the rest of the cleanup.
func TestRev4CAnUnconfirmedNotFoundNeverHoldsADeletionForEver(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		connectsOnly(s)
		deleting(s)
	})
	realm := identity.RealmName(s)
	f.Fail = func(op string) error {
		if op == "list the clients of realm "+realm || op == "read realm "+realm {
			return &keycloak.Error{Op: op, Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true}
		}
		return nil
	}
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
		t.Errorf("held, with no bound, on a realm that is not there and holds no client: %v", err)
	}
}

// FINDING (SHOULD, lsn-main's item "a record of another Keycloak", R3-1 "the spec realm"). Adapted (N4 of lsn-main, ruled as
// documentation only in round 3 and round 4): a deleted Suite whose record names another Keycloak is released with no call on the
// Keycloak of the platform now; identity.md says so, and what the cluster admin does with the identity sync client there.
func TestRev4CARecordOfAnotherKeycloakStillRevokesTheSyncClientHere(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "user-guide", "identity.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(raw)), " ")
	for _, want := range []string{
		"a deleted Suite whose record names another Keycloak is released with no call on this one, and that client may stay in " +
			"the realm of its spec here",
		"only `serviceaccount-messages` tagged with the Suite exactly",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("identity.md does not say the residual of a record of another Keycloak (N4): %q", want)
		}
	}
}

// FINDING (NIT, bounds of identityResiduals): EXPECTED TO FAIL on df5b2558. Past the bound, with Keycloak answering 500, each
// recorded realm is written twice: once from revokeSyncAtDeletion (left), once from the wait of the loop, whose open list is
// residualRealms(left) + realms[i:] (suite_identity_delete.go:136, :150). Two recorded realms give four entries of 32.
func TestRev4CPastTheBoundEachRealmGetsOneEntry(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, deleting)
	for _, realm := range []string{"ra", "rb"} {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: realm, Attributes: map[string]string{
			keycloak.ManagedAttribute: identity.Owner(s), identity.StampAttribute: uidMine}}); err != nil {
			t.Fatal(err)
		}
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "ra"}, {Name: "rb"}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	f.Fail = func(op string) error {
		if strings.HasPrefix(op, "list the clients of realm ") || strings.HasPrefix(op, "read realm ") {
			return &keycloak.Error{Op: op, Status: http.StatusInternalServerError}
		}
		return nil
	}
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(sp), live); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, e := range live.Status.IdentityResiduals {
		if e.Suite == identity.Owner(s) {
			count[e.Realm]++
		}
	}
	for _, realm := range []string{"ra", "rb"} {
		if count[realm] != 1 {
			t.Errorf("realm %s has %d entries of the bounded list, want 1 (all: %+v)", realm, count[realm], live.Status.IdentityResiduals)
		}
	}
}

// FINDING (NIT, C3 / N9 of round 3): EXPECTED TO FAIL on df5b2558. slimError cuts Op, Message and KeycloakError, not LoginError, the
// "error" member of a refused login (up to maxErrorBody, 4 KiB): a login refused on every read keeps the pass going (401 is an
// answer) and every realm remembers up to 4 KiB: about 16 MiB at onceRealmsMax.
func TestRev4CALoginErrorIsRememberedSmall(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	if err := f.CreateRealm(ctx, keycloak.Realm{Name: "r", Attributes: map[string]string{keycloak.ManagedAttribute: "team/x"}}); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("e", 4<<10)
	failOnOp(f, "read realm r", &keycloak.Error{Status: http.StatusUnauthorized, Login: true, LoginError: long})
	o := &onceRealms{Admin: f, reads: map[string]realmRead{}}
	_, _ = o.GetRealm(ctx, "r")
	_, again := o.GetRealm(ctx, "r")
	var kerr *keycloak.Error
	if !errors.As(again, &kerr) {
		t.Fatalf("the error remembered is not a keycloak.Error: %v", again)
	}
	if len(kerr.LoginError) > maxSlimText {
		t.Errorf("the pass remembers a login error of %d bytes, want at most %d", len(kerr.LoginError), maxSlimText)
	}
}

// MUTANT KILLER (passes on df5b2558). Kills suiteplatform_stamping.go:543 `maxSlimText = 256` -> `1 << 20` (TestR3AnErrorIsRememberedSmall
// compares with the constant itself), :538 `mark: slimValue(mark)` -> `mark: mark` (no spec bounds the remembered mark), and :507
// `onceRealmsMax = 4096` -> `1 << 30` (every spec sets its own value). C3: the cached error is cut at the slim value bound (320).
func TestRev4CTheSlimBoundsStayAtTheSlimValueBound(t *testing.T) {
	for name, v := range map[string]int{"maxSlimText": maxSlimText, "maxSlimValue": maxSlimValue} {
		if v > 320 {
			t.Errorf("%s is %d, over the slim value bound of 320", name, v)
		}
	}
	if onceRealmsMax > 4096 {
		t.Errorf("onceRealmsMax is %d, want at most 4096", onceRealmsMax)
	}
	x := slimRead(&keycloak.Realm{Name: "r", Attributes: map[string]string{keycloak.ManagedAttribute: "team/x",
		identity.StampAttribute: strings.Repeat("u", maxSlimValue+1)}}, nil)
	if x.mark != tooLong || !x.marked {
		t.Errorf("a mark over the bound is remembered as %d bytes, marked %v", len(x.mark), x.marked)
	}
}

// MUTANT KILLER (passes on df5b2558), K7 of round 3: suiteplatform_stamping.go:463 `got.Name != name || len(got.Attributes) == 0` ->
// `len(got.Attributes) == 0` SURVIVES TestR3TheFreshReadMustNameTheRealm (with no record, RecordAllows refuses the renamed realm and
// the re-verdict of :466 stops it). Here the record names both realms, so only the name check stops the mark of the other realm.
func TestRev4CTheFreshReadMustNameTheRealmTheRecordNamesBoth(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	f := &renamedOnFresh{Fake: keycloak.NewFake()}
	realm := identity.RealmName(old)
	other := realm + "-other"
	for _, name := range []string{realm, other} {
		if err := f.CreateRealm(ctx, identity.DesiredRealm(name, identity.Owner(old))); err != nil {
			t.Fatal(err)
		}
	}
	rec := &lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}, {Name: other}}}
	since := stampT0
	done, marked, err := stampRealmWith(ctx, f, old, rec, identity.StampState{Since: &since, FirstStart: &since}, realm)
	if done || marked || !errors.Is(err, errStampOpen) {
		t.Errorf("done %v marked %v %v: want open, not marked", done, marked, err)
	}
	if slicesHasPrefix(f.Calls, "update realm") {
		t.Errorf("a realm was written on an answer that names another realm: %v", f.Calls)
	}
}

// MUTANT KILLER (passes on df5b2558), R3-2 "never master" for the realms of a record: suite_identity_left.go:785 `add(x.Name)` ->
// `realms = append(realms, x.Name)` SURVIVES TestR3ARevokedRealmStillHoldsTheFlag (its 503 on old-done is syncHung: the loop stops
// before master) and the Ginkgo M2 spec (master as the realm of the spec only). Here old-done answers, so master would be asked.
func TestRev4CTheSyncRevokeNeverAsksMasterOfARecord(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
	if err := f.CreateRealm(ctx, keycloak.Realm{Name: "old-done", Attributes: map[string]string{
		keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, "old-done", keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID,
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
		t.Fatal(err)
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "old-done", Revoked: true}, {Name: keycloak.MasterRealm, Revoked: true}}}
	f.Calls = nil
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if syncLeft(f, "old-done") {
		t.Errorf("the identity sync client stays in a revoked realm of the record: %v", f.Calls)
	}
	for _, op := range f.Calls {
		if strings.HasSuffix(op, " "+keycloak.MasterRealm) {
			t.Errorf("master was asked: %v", f.Calls)
		}
	}
}

// MUTANT KILLER (passes on df5b2558), item 6 of round 4 (R3-5): suiteplatform_stamping.go:103 `return stampingRetry` -> `return 0`
// SURVIVES TestR3AFailedFirstStartAsksAgainOnDeletion, where reconcileStamping fails on the same List and asks again by itself. Here
// only the first start fails: the list does not show the platform (errSelfNotListed), which the start on a Keycloak does not need.
func TestRev4CADeletingPlatformAsksAgainWhenOnlyItsFirstStartFails(t *testing.T) {
	ctx := context.Background()
	held := stampSuiteOf("held", uidOld, stampT0.Add(-time.Hour))
	funcs := &interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if err := c.List(ctx, list, o...); err != nil {
			return err
		}
		if l, ok := list.(*lasuitev1alpha1.SuitePlatformList); ok {
			l.Items = slices.DeleteFunc(l.Items, func(x lasuitev1alpha1.SuitePlatform) bool { return x.Name == "p" })
		}
		return nil
	}}
	r, cl, _, sp, _ := newStampingFixture(t, funcs, held)
	sp.Finalizers = append(sp.Finalizers, lasuitev1alpha1.Finalizer)
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := cl.Delete(ctx, sp); err != nil {
		t.Fatal(err)
	}
	res, err := r.reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(sp)})
	if err != nil || res.RequeueAfter != stampingRetry {
		t.Errorf("%+v %v, want a pass again in %v", res, err, stampingRetry)
	}
}

// MUTANT KILLER (passes on df5b2558), lsn-main's item "the guess with a nil record": suite_identity_left.go:372
// `return realm == identity.RealmName(s)` -> `return false` has no spec (no caller of revokeIn passes a nil record today).
func TestRev4CANilRecordMakesTheRealmOfTheSpecAGuess(t *testing.T) {
	s, sp := kindsSuite()
	connectsOnly(s)
	sp.Spec.Identity.Keycloak.Managed = true
	if !guessedRealm(s, sp, nil, identity.RealmName(s)) {
		t.Error("with no record, the realm of the spec of a connection-only Suite is not a guess")
	}
	if guessedRealm(s, sp, nil, "another-realm") {
		t.Error("with no record, another realm is a guess")
	}
}

// MUTANT KILLER (passes on df5b2558), R3-3: suite_identity_left.go:395 `case guess && err != nil:` -> `case false:` is killed only
// by the Ginkgo C2 spec (envtest); no unit spec makes the READ of a guess fail (TestR3AGuessThatGetsNoAnswerHoldsTheDeletion fails
// its list). Adapted (lsn-main's final ruling of round 5, S4 narrows N8): a 503 on the read, or an invalid list, holds the deletion
// until the bound (the 503 row kills the mutant); a 403 on the read or on the list, and each list that Keycloak filters for the
// token (NoView), is a verdict: the Warning IdentityNotChecked, no entry, and the Suite is released, never silently.
func TestRev4CAGuessWhoseReadFailsHoldsTheDeletion(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, op string
		answer   *keycloak.Error
		holds    bool
	}{
		{name: "503 on the read", op: "read realm ", answer: &keycloak.Error{Status: http.StatusServiceUnavailable}, holds: true},
		{name: "an invalid list", op: "list the clients of realm ", answer: &keycloak.Error{Status: http.StatusOK,
			Message: "not a list of clients"}, holds: true},
		{name: "403 on the read", op: "read realm ", answer: &keycloak.Error{Status: http.StatusForbidden}},
		{name: "403 on the list", op: "list the clients of realm ", answer: &keycloak.Error{Status: http.StatusForbidden}},
		// The three lists that Keycloak filters for the token (keycloak.ListClients), each pinned on its own.
		{name: "a client listed without its attributes", op: "list the clients of realm ", answer: &keycloak.Error{
			Status: http.StatusOK, NoView: true, Message: "a client listed without its attributes: not a list of whole clients"}},
		{name: "a list without the own client", op: "list the clients of realm ", answer: &keycloak.Error{Status: http.StatusOK,
			NoView: true, Message: "a list of all the clients without realm-management: not the whole list"}},
		{name: "an empty list", op: "list the clients of realm ", answer: &keycloak.Error{Status: http.StatusOK, NoView: true,
			Message: "an empty list of all the clients: not the whole list"}},
	} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			IdentitySyncRevoked: true}
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		realm := identity.RealmName(s)
		failOnOp(f.Fake, c.op+realm, c.answer)
		err := r.cleanUpIdentityOf(ctx, s, sp, nil)
		switch {
		case c.holds && err == nil:
			t.Errorf("%s of a guess: released before the bound", c.name)
		case !c.holds && err != nil:
			t.Errorf("%s of a guess: held, while a refusal is permanent as long as the namespace lives: %v", c.name, err)
		case !c.holds && !warned(r.Recorder.(*events.FakeRecorder), "IdentityNotChecked"):
			t.Errorf("%s of a guess: released with no Warning IdentityNotChecked", c.name)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
			t.Errorf("%s: an entry for a guess: %+v", c.name, e)
		}
	}
}
