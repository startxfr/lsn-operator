/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security, round 4 of decision I (proofs on df5b2558, M1-M3, S2, S4, NITs), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// Proof tests of reviewer B, round 4 of decision I (head df5b2558): RBAC, failure modes and gates of the deletion path. Not run by
// the reviewer: each one states what it expects of a fold that meets the round-3 rulings, and fails on df5b2558 where a finding says
// so.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// rev4bEvents drains the events that the fake recorder of r holds.
func rev4bEvents(r *SuiteReconciler) []string {
	rec, ok := r.Recorder.(*events.FakeRecorder)
	if !ok {
		return nil
	}
	var out []string
	for len(rec.Events) > 0 {
		out = append(out, <-rec.Events)
	}
	return out
}

// rev4bNoAdmin makes the Admin client of r impossible to make, as realmAdmin sees it when the client of the operator cannot be built.
func rev4bNoAdmin(r *SuiteReconciler) {
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
		return nil, errors.New("the client of the operator cannot be made")
	}
}

// F1 (MUST, R3-1): a deleted Suite whose record realms are all revoked, with the identity sync client of Messages not shown gone
// (IdentitySyncRevoked unset), is released at once, with no Warning about that client, when realmAdmin fails or gives a reason to
// wait (HTTPS hold, client of the operator not bootstrapped or not made, external CA missing): revokeSyncAtDeletion runs only after
// realmAdmin, and wait() with no held realm in work releases. Past the bound, the recorded realm gets no entry either.
func TestRev4BSyncClientHoldsWhenNoAdminCanBeMade(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name              string
		bounded, noSecret bool
	}{
		{name: "the client of the operator cannot be made"},
		{name: "the client of the operator is not bootstrapped", noSecret: true},
		{name: "past the bound, the client of the operator cannot be made", bounded: true},
	} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			deleting)
		realm := identity.RealmName(s)
		// A recorded realm whose other clients are revoked (R3-2: the identity sync client may still live there).
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, Revoked: true}}}
		if err := r.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
		if c.noSecret {
			sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace,
				Name: identity.OperatorClientSecretName(sp.Name)}}
			if err := r.Delete(ctx, sec); err != nil {
				t.Fatal(err)
			}
		} else {
			rev4bNoAdmin(r)
		}
		var since *time.Time
		if c.bounded {
			at := time.Now().Add(-time.Hour)
			since = &at
		}
		err := r.cleanUpIdentityOf(ctx, s, sp, since)
		if !syncLeft(f, realm) {
			t.Fatalf("%s: the fixture lost the identity sync client (calls %v)", c.name, f.Calls)
		}
		switch {
		case !c.bounded && err == nil:
			t.Errorf("%s: the deleted Suite is released while the identity sync client of Messages may live in its recorded realm %s, "+
				"which was never asked (R3-1: a failed realm holds the Suite); events %q", c.name, realm, rev4bEvents(r))
		case c.bounded && residualOf(t, r.Client, sp, identity.Owner(s), realm) == nil:
			t.Errorf("%s: past the bound, no entry for the recorded realm %s whose identity sync client was never asked (R3-1: an "+
				"entry for a recorded realm)", c.name, realm)
		}
	}
}

// F2 (MUST, R3-3 and R3-4): an entry FromSpec with Verified or Kept is still "held" by realmLook (followedRealm), so that it gets a
// platform entry on the branches that do not go through revokeAtDeletion's guess cases: a record of another Keycloak (RecordMismatch),
// a realm that answers 404 to an operator that sees no realm (Forbidden), a namespace that is not enrolled (NotEnrolled), and past the
// bound when Keycloak cannot be asked (Unreachable). R3-4: every entry FromSpec, Verified or not, takes the guess verdict; R3-3: a
// guess never gets a platform entry.
func TestRev4BAVerifiedOrKeptEntryFromSpecGetsNoPlatformEntry(t *testing.T) {
	ctx := context.Background()
	entries := map[string]lasuitev1alpha1.RecordedRealm{
		"verified": {FromSpec: true, Verified: true},
		"kept":     {FromSpec: true, Revoked: true, Kept: []string{"docs"}},
	}
	branches := []string{"a record of another Keycloak", "a realm unseen", "a namespace not enrolled", "past the bound, no admin"}
	for name, entry := range entries {
		for _, branch := range branches {
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
				func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
			realm := identity.RealmName(s)
			x := entry
			x.Name = realm
			x.Kept = slices.Clone(entry.Kept)
			rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp), IdentitySyncRevoked: true,
				Realms: []lasuitev1alpha1.RecordedRealm{x}}
			if branch == "a record of another Keycloak" {
				rec.Endpoint = "https://sso.other.example.org"
			}
			s.Status.ManagedIdentity = rec
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			var err error
			switch branch {
			case "a realm unseen":
				failOnOp(f.Fake, "read realm "+realm, &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
					ProbeForbidden: true})
				err = r.cleanUpIdentityOf(ctx, s, sp, nil)
			case "a namespace not enrolled":
				err = r.residualsWhenNotEnrolledOf(ctx, s, sp)
			case "past the bound, no admin":
				rev4bNoAdmin(r)
				at := time.Now().Add(-time.Hour)
				err = r.cleanUpIdentityOf(ctx, s, sp, &at)
			default:
				err = r.cleanUpIdentityOf(ctx, s, sp, nil)
			}
			if err != nil {
				t.Fatalf("%s entry, %s: %v", name, branch, err)
			}
			if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
				t.Errorf("%s entry FromSpec, %s: a platform entry for a guess (R3-3, R3-4): %+v", name, branch, e)
			}
		}
	}
}

// F3 (SHOULD, R3-3; identity.md:300 against :502): a guess whose platform has not begun the marking holds the deletion, and past the
// bound it is released with an entry MarkingNotBegun (notBegunAtDeletion), where R3-3 rules a Warning and no entry for a guess, and
// identity.md:502 says "past the bound, each is released with a Warning".
func TestRev4BANotBegunGuessGetsNoEntryPastTheBound(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), nil, map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatalf("past the bound: %v", err)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), identity.RealmName(s)); e != nil {
		t.Errorf("a guess on a platform that has not begun the marking gets a platform entry past the bound: %+v", e)
	}
}

// F4 (SHOULD): a recorded realm that answers 404 to an operator that sees no realm (RealmListRefused: the realm is probably gone, as
// after a delete by hand or by an earlier pass of this deletion) makes revokeSyncIn unsure on every pass; the deletion path never
// writes IdentitySyncRevoked, so it holds the Suite on every pass, with the Warning "not revoked yet", and no bound applies while the
// namespace lives. The cleanup of a realm gives that same answer an entry (cleanupUnseen) and releases.
func TestRev4BAnUnsureSyncRealmDoesNotHoldTheDeletionForEver(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, deleting)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "gone", Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	failOnOp(f.Fake, "list the clients of realm gone", &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
		ProbeForbidden: true})
	var err error
	for pass := 0; pass < 3; pass++ {
		if err = r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
			break
		}
	}
	if err != nil {
		t.Errorf("3 passes of the deletion all hold on a realm that is probably gone, with no bound while the namespace lives: %v; "+
			"events %q", err, rev4bEvents(r))
	}
}

// F4b (SHOULD): the same stall for a Suite that never had a realm on the Keycloak of its platform (connection only, or an external
// provider), on a Keycloak where the client of the operator sees no realm (no realm that it made is left): the realm of its spec
// answers 404 and the list of the realms is refused, so revokeSyncIn is unsure on every pass, before and after the upgrade. Before
// round 4 that look gave IdentityNotChecked and the Suite was released; now its deletion holds while its namespace lives. Same for a
// realm of its spec that the client of the operator may not read (a realm that it did not make: 403 for good), through the sync step
// and through guessedAtDeletion.
func TestRev4BASuiteWithNoRealmHereIsNotHeldForEver(t *testing.T) {
	ctx := context.Background()
	for name, answer := range map[string]*keycloak.Error{
		"404 that the operator cannot confirm": {Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true},
		"403 for good":                         {Status: http.StatusForbidden, JSONBody: true},
	} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil,
			func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
		realm := identity.RealmName(s)
		f.Fail = func(op string) error {
			if op == "list the clients of realm "+realm || op == "read realm "+realm {
				e := *answer
				e.Op = op
				return &e
			}
			return nil
		}
		var err error
		for pass := 0; pass < 3; pass++ {
			if err = r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
				break
			}
		}
		if err != nil {
			t.Errorf("%s: 3 passes of the deletion of a Suite with no realm of its own on this Keycloak all hold: %v; events %q", name,
				err, rev4bEvents(r))
		}
	}
}

// F5 (SHOULD, R3-2): the gate IdentitySyncRevoked measures "gone in every realm that the record still names". recordRealm drops a
// revoked entry from a full record (8 realms) to make room, and a revoked entry FromSpec may still hold the identity sync client
// (R3-2). Once dropped, that realm is never asked again, and the flag is set while the client lives there.
func TestRev4BTheFlagIsNotSetForARealmThatTheFullRecordDropped(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
	if err := f.CreateRealm(ctx, keycloak.Realm{Name: "former", Attributes: map[string]string{
		keycloak.ManagedAttribute: "other-ns/other"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, "former", keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID,
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
		t.Fatal(err)
	}
	realms := []lasuitev1alpha1.RecordedRealm{{Name: "former", FromSpec: true, Revoked: true}}
	for i := 1; len(realms) < maxRecordedRealms; i++ {
		realms = append(realms, lasuitev1alpha1.RecordedRealm{Name: fmt.Sprintf("recorded-%d", i)})
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: realms}
	failOnOp(f.Fake, "list the clients of realm former", &keycloak.Error{Status: http.StatusServiceUnavailable})
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if s.Status.ManagedIdentity.IdentitySyncRevoked {
		t.Fatal("fixture: the flag is set while the list of realm former fails")
	}
	if err := r.recordRealm(ctx, s, sp, "renamed", true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if s.Status.ManagedIdentity.IdentitySyncRevoked && syncLeft(f, "former") {
		t.Errorf("the flag is set while the identity sync client of Messages lives in realm former, which the full record "+
			"dropped: %+v", s.Status.ManagedIdentity.Realms)
	}
}

// F6 (NIT): past the bound, a recorded realm whose identity sync client could not be revoked is in left (revokeSyncAtDeletion) and
// again in realms[i:], so that a wait of the loop writes two identical entries for it in the bounded shared list.
func TestRev4BOneRealmGetsOneEntryPastTheBound(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: uidMine}, func(s *lasuitev1alpha1.Suite) {
		s.Spec.DeletionPolicy = lasuitev1alpha1.DeletionPolicyDelete
		deleting(s)
	})
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	f.Fail = func(string) error { return &keycloak.Error{Status: http.StatusServiceUnavailable} }
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatalf("past the bound: %v", err)
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(sp), live); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range live.Status.IdentityResiduals {
		if e.Suite == identity.Owner(s) && e.Realm == realm {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d entries for realm %s: %+v", n, realm, live.Status.IdentityResiduals)
	}
}

// F8 (NIT, S8 of the R11 re-check): restoreUnchecked no longer puts back a kept guess whose list got no answer (res.guessed is set
// on a failure too): the record loses Revoked and Kept on a pass with no verdict, and IdentityLeftover says that Keycloak "did not
// revoke" clients that the operator never revokes in a guess.
func TestRev4BAKeptGuessThatGetsNoAnswerStaysAsRecorded(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		connectsOnly)
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, FromSpec: true, Revoked: true,
			Kept: []string{"docs"}}}}
	failOnOp(f.Fake, "list the clients of realm "+realm, &keycloak.Error{Status: http.StatusInternalServerError})
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	if x := s.Status.ManagedIdentity.Realms[0]; !x.Revoked || len(x.Kept) != 1 {
		t.Errorf("a pass with no verdict on a kept guess changed its record: %+v", x)
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover); c != nil &&
		strings.Contains(c.Message, "did not revoke") {
		t.Errorf("a guess, where the operator never revokes, is reported as a revocation that failed: %q", c.Message)
	}
}

// F13 (SHOULD, R3-3 texts): at deletion, a guess that the operator could not look at gets the Warning IdentityNotChecked, whose text
// says "revoke its clients there by hand, if any": the text that R3-3 removed from the reports of a guess, since the realm may be
// another team's.
func TestRev4BTheWarningOfAGuessNeverSaysToRevokeByHand(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	rev4bNoAdmin(r)
	_ = r.cleanUpIdentityOf(ctx, s, sp, nil)
	for _, e := range rev4bEvents(r) {
		if strings.Contains(e, "by hand") {
			t.Errorf("a Warning on a guess tells to act by hand in a realm that may be another team's: %q", e)
		}
	}
}

// F9 (NIT, K5 and identity.md:344-345): a guess whose mark is present and empty is a realm marked with a value that is not a UID
// (RealmOwnership: NotOwned, "another mark"), which identity.md says is done with no report; the guess branch of leftRealm tests the
// mark with == "" and lists its clients, then reports them.
func TestRev4BAGuessWithAnEmptyMarkIsDoneWithNoReport(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
		identity.StampAttribute: ""}, connectsOnly)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true}
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover); c != nil {
		t.Errorf("a guess marked with a value that is not a UID is reported: %+v", c)
	}
}
