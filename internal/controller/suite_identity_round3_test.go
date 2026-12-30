/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of round 3 of the reviews of decision I (head a9fd0756), the round-4 list of lsn-main: R3-1 to R3-4, items 5 to 7, and
// lsn-security's N5.
//
// Adopted from lsn-main's merged round-4 list and lsn-security's round-3 findings. Adapted anchors: the fixtures of this package
// (syncWorldOf, stampingFixture, newStampingFixture, connectsOnly, residualOf, warned).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// deleting marks a Suite as deleted an hour ago.
func deleting(s *lasuitev1alpha1.Suite) {
	gone := metav1.NewTime(time.Now().Add(-time.Hour))
	s.DeletionTimestamp = &gone
}

// TestR3TheSyncClientGoesAtDeletion holds R3-1 of round 3: a deleted Suite revokes the identity sync client of Messages in every
// realm where it may be, without a read of the realm, before it is released; a record that says it is gone asks nothing.
func TestR3TheSyncClientGoesAtDeletion(t *testing.T) {
	ctx := context.Background()
	for name, revoked := range map[string]bool{"not revoked yet": false, "the flag set": true} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
			identity.StampAttribute: uidOther}, func(s *lasuitev1alpha1.Suite) {
			deleting(s)
			if revoked {
				s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{IdentitySyncRevoked: true}
			}
		})
		if revoked {
			s.Status.ManagedIdentity.PlatformUID, s.Status.ManagedIdentity.Endpoint = sp.UID, identity.KeycloakKey(sp)
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		realm := identity.RealmName(s)
		if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if syncLeft(f, realm) == !revoked {
			t.Errorf("%s: the identity sync client is left %v (calls %v)", name, syncLeft(f, realm), f.Calls)
		}
		if slicesHasPrefix(f.Calls, "update realm") {
			t.Errorf("%s: the realm was written: %v", name, f.Calls)
		}
	}
}

// TestR3ASyncRevokeThatFailsHoldsTheDeletion holds R3-1: a list of the clients that fails holds the deleted Suite; past the bound it
// is released with an entry for a recorded realm and a Warning for a look.
func TestR3ASyncRevokeThatFailsHoldsTheDeletion(t *testing.T) {
	ctx := context.Background()
	for _, bounded := range []bool{false, true} {
		r, s, sp, f := syncWorldOf(t, markT0.Add(time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			deleting)
		realm := identity.RealmName(s)
		failOnOp(f.Fake, "list the clients of realm "+realm, &keycloak.Error{Status: http.StatusServiceUnavailable})
		var since *time.Time
		if bounded {
			at := time.Now().Add(-time.Hour)
			since = &at
		}
		err := r.cleanUpIdentityOf(ctx, s, sp, since)
		switch {
		case !bounded && err == nil:
			t.Error("released while the identity sync client could not be revoked")
		case bounded && err != nil:
			t.Errorf("past the bound: %v", err)
		case bounded && !warned(r.Recorder.(*events.FakeRecorder), "IdentitySyncNotRevoked"):
			t.Error("past the bound, a look gives no Warning")
		case bounded && residualOf(t, r.Client, sp, identity.Owner(s), realm) != nil:
			t.Error("past the bound, a look gives an entry")
		}
		if !syncLeft(f, realm) {
			t.Errorf("bounded %v: the client went", bounded)
		}
	}
}

// TestR3ARevokedRealmStillHoldsTheFlag holds R3-2 of round 3: a realm of the record whose other clients are revoked is asked for the
// identity sync client until the flag is set, and a failure there leaves the flag unset.
func TestR3ARevokedRealmStillHoldsTheFlag(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
	for _, realm := range []string{"old-done", keycloak.MasterRealm} {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: realm, Attributes: map[string]string{keycloak.ManagedAttribute: "ns/acme"}}); err != nil && realm != keycloak.MasterRealm {
			t.Fatal(err)
		}
	}
	if _, err := f.CreateClient(ctx, "old-done", keycloak.OIDCClient{ClientID: identity.IdentitySyncClientID,
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
		t.Fatal(err)
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "old-done", Revoked: true}, {Name: keycloak.MasterRealm, Revoked: true}}}
	failOnOp(f.Fake, "list the clients of realm old-done", &keycloak.Error{Status: http.StatusServiceUnavailable})
	f.Calls = nil
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if !slicesHasPrefix(f.Calls, "list the clients of realm old-done") {
		t.Errorf("a revoked realm of the record was not asked: %v", f.Calls)
	}
	if slicesHasPrefix(f.Calls, "list the clients of realm "+keycloak.MasterRealm) {
		t.Errorf("master was asked: %v", f.Calls)
	}
	if s.Status.ManagedIdentity.IdentitySyncRevoked {
		t.Error("the flag is set while the identity sync client could not be revoked in a revoked realm")
	}
}

// TestR3GuessesWriteNoPlatformStatus holds R3-3 of round 3: 33 live Suites with clients left in their guesses write nothing on their
// platform, whose bounded list a team must not fill; each says it on itself.
func TestR3GuessesWriteNoPlatformStatus(t *testing.T) {
	ctx := context.Background()
	writes := 0
	funcs := interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, p client.Patch,
			o ...client.SubResourcePatchOption) error {
			if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
				writes++
			}
			return c.SubResource(sub).Patch(ctx, obj, p, o...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			o ...client.SubResourceUpdateOption) error {
			if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
				writes++
			}
			return c.SubResource(sub).Update(ctx, obj, o...)
		},
	}
	_, sp := kindsSuite()
	sp.Spec.Namespace = "plat"
	sp.Spec.Identity.Keycloak.Managed = true
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled, Message: "ready"})
	st := complete()
	st.Key = identity.StampKey(sp)
	first := st.Since
	sp.Status.IdentityStamping, sp.Status.IdentityFirstStart = st, &first
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "plat", Name: identity.OperatorClientSecretName(sp.Name)},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-p"), keyClientSecret: []byte("fake")}}
	objs := []client.Object{sp, sec}
	suites := make([]*lasuitev1alpha1.Suite, 0, 33)
	f := &updateRecorder{Fake: keycloak.NewFake()}
	for i := 0; i < 33; i++ {
		s, _ := kindsSuite()
		s.Name, s.UID = fmt.Sprintf("s%02d", i), types.UID("u-"+fmt.Sprint(i))
		connectsOnly(s)
		s.CreationTimestamp = metav1.NewTime(markT0.Add(-time.Hour))
		realm := identity.RealmName(s)
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: realm, Attributes: map[string]string{
			keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Attributes: map[string]string{
			keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
			t.Fatal(err)
		}
		suites, objs = append(suites, s), append(objs, s)
	}
	scheme := recordScheme(t)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(objs[0], suites[0]).
		WithInterceptorFuncs(funcs).Build()
	r := &SuiteReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(200),
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }}
	for _, s := range suites {
		if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
			t.Fatal(err)
		}
		if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover); c == nil ||
			c.Message != guessedLeftText([]string{identity.RealmName(s)}) {
			t.Errorf("%s: %+v", s.Name, c)
		}
	}
	if writes != 0 || len(f.updates) != 0 {
		t.Errorf("%d status writes of the platform, %d writes of realms: want none", writes, len(f.updates))
	}
}

// TestR3AGuessThatGetsNoAnswerHoldsTheDeletion holds R3-3: at deletion, a list of the clients of a guess that answers 500 or 503
// holds the Suite; past the bound, it is released with the Warning and no entry.
func TestR3AGuessThatGetsNoAnswerHoldsTheDeletion(t *testing.T) {
	ctx := context.Background()
	for _, status := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable} {
		for _, bounded := range []bool{false, true} {
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
				func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				IdentitySyncRevoked: true}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			realm := identity.RealmName(s)
			failOnOp(f.Fake, "list the clients of realm "+realm, &keycloak.Error{Status: status})
			var since *time.Time
			if bounded {
				at := time.Now().Add(-time.Hour)
				since = &at
			}
			err := r.cleanUpIdentityOf(ctx, s, sp, since)
			if (err == nil) != bounded {
				t.Errorf("%d, bounded %v: %v", status, bounded, err)
			}
			if bounded && !warned(r.Recorder.(*events.FakeRecorder), "IdentityLeftUntouched") {
				t.Errorf("%d: released with no Warning", status)
			}
			if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
				t.Errorf("%d: an entry for a guess: %+v", status, e)
			}
		}
	}
}

// TestR3EveryEntryFromSpecIsAGuess holds R3-4 of round 3: an entry FromSpec that was shown as the Suite's, or that keeps clients,
// takes the verdict of a guess on the left path and at deletion: its clients are reported, never revoked, and no entry is written.
func TestR3EveryEntryFromSpecIsAGuess(t *testing.T) {
	ctx := context.Background()
	for name, entry := range map[string]lasuitev1alpha1.RecordedRealm{
		"verified": {FromSpec: true, Verified: true},
		"kept":     {FromSpec: true, Revoked: true, Kept: []string{"docs"}},
	} {
		for _, path := range []string{"left", "deletion"} {
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
				func(s *lasuitev1alpha1.Suite) {
					connectsOnly(s)
					if path == "deletion" {
						deleting(s)
					}
				})
			realm := identity.RealmName(s)
			entry.Name = realm
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{entry}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			f.Calls = nil
			var err error
			if path == "left" {
				_, err = r.leftRealms(ctx, s, sp, "")
			} else {
				err = r.cleanUpIdentityOf(ctx, s, sp, nil)
			}
			if err != nil {
				t.Fatalf("%s, %s: %v", name, path, err)
			}
			if f.ClientByClientID(realm, "docs") == nil || slicesHasPrefix(f.Calls, "delete ") || len(f.updates) != 0 {
				t.Errorf("%s, %s: a write in a guess: %v", name, path, f.Calls)
			}
			if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
				t.Errorf("%s, %s: an entry for a guess: %+v", name, path, e)
			}
			if path == "left" {
				if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover); c == nil ||
					c.Message != guessedLeftText([]string{realm}) {
					t.Errorf("%s: %+v, want the report of a guess", name, c)
				}
			} else if !warned(r.Recorder.(*events.FakeRecorder), "IdentityLeftUntouched") {
				t.Errorf("%s: the deletion does not report it", name)
			}
		}
	}
}

// TestR3AnEmptyListIsNoVerdictOnAGuess holds item 7 of round 4 (the empty list of guessedClients): an empty list of all the clients
// of a guess is no verdict: the record keeps the realm.
func TestR3AnEmptyListIsNoVerdictOnAGuess(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		connectsOnly)
	r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return emptyClients{f}, nil }
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	if x := s.Status.ManagedIdentity; x == nil || x.Realms[0].Revoked {
		t.Errorf("an empty list revoked the guess: %+v", x)
	}
}

// emptyClients answers an empty list of all the clients of every realm.
type emptyClients struct{ *updateRecorder }

func (emptyClients) ListClients(context.Context, string) ([]keycloak.OIDCClient, error) {
	return nil, nil
}

// changingRealm answers the first read of a realm as it is, and the next ones marked with another UID: the realm changed between the
// read of the pass and the fresh read before its mark.
type changingRealm struct {
	*keycloak.Fake
	reads int
}

func (c *changingRealm) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	got, err := c.Fake.GetRealm(ctx, name)
	if c.reads++; err == nil && c.reads > 1 {
		got.Attributes[identity.StampAttribute] = uidNear
	}
	return got, err
}

// TestR3TheFreshReadGivesTheVerdict holds item 7 (the verdict on the fresh read): a realm that another Suite marked between the read
// of the pass and the fresh read is not marked.
func TestR3TheFreshReadGivesTheVerdict(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	f := &changingRealm{Fake: keycloak.NewFake()}
	realm := identity.RealmName(old)
	if err := f.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(old))); err != nil {
		t.Fatal(err)
	}
	since := stampT0
	done, marked, err := stampRealmWith(ctx, f, old, nil, identity.StampState{Since: &since, FirstStart: &since}, realm)
	if marked || done || !errors.Is(err, errStampOpen) {
		t.Errorf("done %v marked %v %v: want open, not marked", done, marked, err)
	}
	if slicesHasPrefix(f.Calls, "update realm") {
		t.Errorf("written: %v", f.Calls)
	}
}

// TestR3AFailedFirstStartAsksAgainOnDeletion holds item 6 of round 4: a platform that is being deleted asks for a pass again when
// its first start could not be written.
func TestR3AFailedFirstStartAsksAgainOnDeletion(t *testing.T) {
	ctx := context.Background()
	held := stampSuiteOf("held", uidOld, stampT0.Add(-time.Hour))
	funcs := &interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if _, ok := list.(*lasuitev1alpha1.SuitePlatformList); ok {
			return errors.New("refused")
		}
		return c.List(ctx, list, o...)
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

// TestR3ThePeakOfAPassIsFlat holds item 7 (a heap spec): the heap that a marking pass holds does not grow with the number of the
// realms that it read, whatever they hold. Fixtures: 24 realms of 64 KiB, 1.5 MiB in all.
// On its own it is vacuous (A and B of round 4: the fake shares its strings); TestRev4BThePeakOfAPassIsFlatWithFreshAnswers, adopted
// in round 5, is the spec that measures it.
func TestR3ThePeakOfAPassIsFlat(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	pad := strings.Repeat("x", 64<<10)
	const n = 24
	for i := 0; i < n; i++ {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: fmt.Sprintf("p%02d", i), Attributes: map[string]string{
			keycloak.ManagedAttribute: "team/x", "pad": pad}}); err != nil {
			t.Fatal(err)
		}
	}
	o := &onceRealms{Admin: f, reads: map[string]realmRead{}}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base := heap()
	peak := base
	for i := 0; i < n; i++ {
		if _, err := o.GetRealm(ctx, fmt.Sprintf("p%02d", i)); err != nil {
			t.Fatal(err)
		}
		if h := heap(); h > peak {
			peak = h
		}
	}
	runtime.KeepAlive(o)
	if grown := int64(peak) - int64(base); grown > 512<<10 {
		t.Errorf("the heap grew by %d bytes over %d reads: the pass remembers the realms whole", grown, n)
	}
}

// TestR3TheWarningOfAnOpenMarkingIsWhole holds N5 of round 3: the Warning of a marking that stays open for its realms is the fixed
// text, word for word.
func TestR3TheWarningOfAnOpenMarkingIsWhole(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, _, f, sp, rec := stampingFixture(t, old)
	stampRealmOf(t, f, old)
	failOnOp(f, "read realm "+identity.RealmName(old), &keycloak.Error{Status: http.StatusServiceUnavailable})
	stampPass(ctx, t, r, sp)
	want := "Warning IdentityStampingIncomplete the realms of 1 Suites are not marked with the UID of their Suite yet (team/old): " +
		"the operator log has why, and the next pass tries again (identity.md)"
	var got []string
	for len(rec.Events) > 0 {
		got = append(got, <-rec.Events)
	}
	if len(got) != 1 || got[0] != want {
		t.Errorf("events %q, want %q", got, want)
	}
}

// TestR3AnErrorIsRememberedSmall holds N9 of round 3: what a marking pass remembers of an error is bounded, the body of an error of
// Keycloak (up to 4 KiB) included, and still reads as the same error.
func TestR3AnErrorIsRememberedSmall(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	if err := f.CreateRealm(ctx, keycloak.Realm{Name: "r", Attributes: map[string]string{keycloak.ManagedAttribute: "team/x"}}); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("e", 4<<10)
	failOnOp(f, "read realm r", &keycloak.Error{Status: http.StatusForbidden, Message: long, KeycloakError: long})
	o := &onceRealms{Admin: f, reads: map[string]realmRead{}}
	_, first := o.GetRealm(ctx, "r")
	_, again := o.GetRealm(ctx, "r")
	var kerr *keycloak.Error
	if !errors.As(again, &kerr) || len(kerr.Message) > maxSlimText || len(kerr.KeycloakError) > maxSlimText ||
		!errors.Is(again, keycloak.ErrForbidden) || !errors.Is(first, keycloak.ErrForbidden) {
		t.Errorf("the error remembered: %v", again)
	}
}

// TestR3TheSyncSecretWaitsForTheFlag holds N12 of round 3: the Secret of the identity sync client of Messages goes only once the
// record says that its client is gone everywhere.
func TestR3TheSyncSecretWaitsForTheFlag(t *testing.T) {
	ctx := context.Background()
	for _, flag := range []bool{false, true} {
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, nil)
		s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			IdentitySyncRevoked: flag}
		name := clientSecretName(s, identity.IdentitySyncClientID)
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: name}}
		if err := controllerutil.SetControllerReference(s, sec, r.Scheme); err != nil {
			t.Fatal(err)
		}
		if err := r.Create(ctx, sec); err != nil {
			t.Fatal(err)
		}
		r.pruneLeftSecrets(ctx, s)
		err := r.Get(ctx, client.ObjectKeyFromObject(sec), &corev1.Secret{})
		if gone := apierrors.IsNotFound(err); gone != flag {
			t.Errorf("flag %v: the Secret gone %v (%v)", flag, gone, err)
		}
	}
}

// TestR3PastTheBoundOnlyARecordedRealmGetsAnEntry holds item 1b of round 4: a deleted Suite whose identity sync client could not be
// revoked is released past the bound with an entry only for a recorded realm (an entry of its record without FromSpec); the realm of
// its spec, even one that it may take by the legacy rule, an entry FromSpec with Verified set, and any realm whose list failed but
// is not recorded get the Warning and no entry.
func TestR3PastTheBoundOnlyARecordedRealmGetsAnEntry(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0)},
		map[string]string{keycloak.ManagedAttribute: "ns/acme"}, deleting)
	spec := identity.RealmName(s) // tagged, unmarked, in the window: the Suite may take it by the legacy rule
	for _, realm := range []string{"recorded", "verified-guess"} {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: realm, Attributes: map[string]string{
			keycloak.ManagedAttribute: identity.Owner(s), identity.StampAttribute: string(s.UID)}}); err != nil {
			t.Fatal(err)
		}
	}
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded", Revoked: true},
			{Name: "verified-guess", FromSpec: true, Verified: true, Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	f.Fail = func(op string) error {
		if strings.HasPrefix(op, "list the clients of realm ") {
			return &keycloak.Error{Status: http.StatusServiceUnavailable}
		}
		return nil
	}
	at := time.Now().Add(-time.Hour)
	if err := r.cleanUpIdentityOf(ctx, s, sp, &at); err != nil {
		t.Fatal(err)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), "recorded"); e == nil || e.Reason != residualUnreachable {
		t.Errorf("the recorded realm: %+v, want an entry Unreachable", e)
	}
	for _, realm := range []string{spec, "verified-guess"} {
		if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
			t.Errorf("%s: an entry %+v, want none", realm, e)
		}
	}
	if !warned(r.Recorder.(*events.FakeRecorder), "IdentitySyncNotRevoked") {
		t.Error("no Warning for the realms that the record does not name")
	}
}

// TestR3TheMemoryOfAPassKeepsWhatAVerdictNeeds holds K5 and K6 of lsn-security's round 3: what a pass remembers of a realm keeps a
// mark that is present and empty (another mark, not none), and that the realm showed attributes with no tag nor mark.
func TestR3TheMemoryOfAPassKeepsWhatAVerdictNeeds(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	for name, attrs := range map[string]map[string]string{
		"empty-mark": {keycloak.ManagedAttribute: "team/x", identity.StampAttribute: ""},
		"no-tag":     {"frontendUrl": "https://sso.example.org"},
	} {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: name, Attributes: attrs}); err != nil {
			t.Fatal(err)
		}
	}
	o := &onceRealms{Admin: f, reads: map[string]realmRead{}}
	for _, name := range []string{"empty-mark", "no-tag"} {
		if _, err := o.GetRealm(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := o.GetRealm(ctx, "empty-mark")
	if mark, ok := got.Attributes[identity.StampAttribute]; !ok || mark != "" {
		t.Errorf("an empty mark is remembered as %q, %v: want present and empty", mark, ok)
	}
	if got, _ := o.GetRealm(ctx, "no-tag"); len(got.Attributes) == 0 {
		t.Error("a realm that showed attributes is remembered without them")
	}
}

// renamedOnFresh answers the first read of a realm as it is, and the next ones under another name.
type renamedOnFresh struct {
	*keycloak.Fake
	reads int
}

func (x *renamedOnFresh) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	got, err := x.Fake.GetRealm(ctx, name)
	if x.reads++; err == nil && x.reads > 1 {
		got.Name = name + "-other"
	}
	return got, err
}

// TestR3TheFreshReadMustNameTheRealm holds K7 of lsn-security's round 3: a fresh read before the mark that names another realm marks
// nothing.
func TestR3TheFreshReadMustNameTheRealm(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	f := &renamedOnFresh{Fake: keycloak.NewFake()}
	realm := identity.RealmName(old)
	if err := f.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(old))); err != nil {
		t.Fatal(err)
	}
	since := stampT0
	if done, marked, err := stampRealmWith(ctx, f, old, nil, identity.StampState{Since: &since, FirstStart: &since}, realm); done ||
		marked || !errors.Is(err, errStampOpen) {
		t.Errorf("done %v marked %v %v: want open", done, marked, err)
	}
	if slicesHasPrefix(f.Calls, "update realm") {
		t.Errorf("written: %v", f.Calls)
	}
}
