/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of round 2 of the reviews of decision I (head 7150abd4): ruling B (a guess is never written unless it carries the UID of
// the Suite) and B4 of lsn-security's reviewer B (a platform that is being deleted writes its starts).
//
// Adopted from lsn-main's rulings and the findings of round 2 (F2, and lsn-security's reviewer B: B4). Adapted anchors: the
// fixtures of this package (syncWorldOf, stampingFixture, stampSuiteOf); the scenario of a namespace given to another team, whose
// Suite only connects.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// connectsOnly makes a Suite that does not use the managed identity: no app signs in.
func connectsOnly(s *lasuitev1alpha1.Suite) { s.Spec.Apps = lasuitev1alpha1.SuiteApps{} }

// residualOf is the entry of the platform for the Suite and realm, or nil.
func residualOf(t *testing.T, cl client.Client, sp *lasuitev1alpha1.SuitePlatform, suite, realm string) *lasuitev1alpha1.IdentityResidual {
	t.Helper()
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(sp), live); err != nil {
		t.Fatal(err)
	}
	for i := range live.Status.IdentityResiduals {
		if e := &live.Status.IdentityResiduals[i]; e.Suite == suite && e.Realm == realm {
			return e
		}
	}
	return nil
}

// warned tells whether rec holds an event of reason.
func warned(rec *events.FakeRecorder, reason string) bool {
	found := false
	for len(rec.Events) > 0 {
		found = strings.Contains(<-rec.Events, reason) || found
	}
	return found
}

// TestR2AGuessIsNeverWritten holds ruling B of round 2 with R3-3 of round 3: the realm that only the spec of a Suite names, when the
// Suite does not use the managed identity and has no record (a guess), is never written unless it carries the UID of the Suite, on
// the left path and at deletion; the identity sync client of Messages goes all the same (ruling A, R3-1). Unmarked in the window, or
// kept before v0.12 once the marking is complete: its clients are listed, read only; when one of the Suite is left, the live Suite
// reports it in IdentityLeftover with the fixed text, and a deletion with a Warning, never with an entry of the platform; the
// record is not revoked. When none is left, it is done. Marked with the UID of the Suite, it is revoked as before.
func TestR2AGuessIsNeverWritten(t *testing.T) {
	ctx := context.Background()
	begun := func() *lasuitev1alpha1.IdentityStamping {
		return &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0)}
	}
	for name, c := range map[string]struct {
		st      *lasuitev1alpha1.IdentityStamping
		mark    string
		left    bool // a client of the Suite stays there
		revoked bool // the Suite revokes its clients there
	}{
		"in the window, a client left":     {st: begun(), left: true},
		"in the window, none left":         {st: begun()},
		"kept before v0.12, a client left": {st: complete(), left: true},
		"kept before v0.12, none left":     {st: complete()},
		"marked with the Suite":            {st: complete(), mark: uidMine, left: true, revoked: true},
		"marked by another Suite":          {st: complete(), mark: uidOther, left: true},
	} {
		for _, path := range []string{"left", "deletion"} {
			attrs := map[string]string{keycloak.ManagedAttribute: "ns/acme"}
			if c.mark != "" {
				attrs[identity.StampAttribute] = c.mark
			}
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), c.st, attrs, func(s *lasuitev1alpha1.Suite) {
				connectsOnly(s)
				if path == "deletion" {
					gone := metav1.NewTime(time.Now())
					s.DeletionTimestamp = &gone
				}
			})
			realm := identity.RealmName(s)
			if f.ClientByClientID(realm, "docs") == nil {
				t.Fatal("no client docs")
			}
			if !c.left {
				if err := f.DeleteClient(ctx, realm, f.ClientByClientID(realm, "docs").ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "of-another", Attributes: map[string]string{
				keycloak.ManagedAttribute: "ns/other"}}); err != nil {
				t.Fatal(err)
			}
			syncID := f.ClientByClientID(realm, identity.IdentitySyncClientID).ID
			f.Calls = nil
			rec := r.Recorder.(*events.FakeRecorder)
			var err error
			if path == "left" {
				_, err = r.leftRealms(ctx, s, sp, "")
			} else {
				err = r.cleanUpIdentityOf(ctx, s, sp, nil)
			}
			if err != nil {
				t.Fatalf("%s, %s: %v", name, path, err)
			}
			checkGuess(t, name+", "+path, r, s, sp, f, rec, syncID, path == "left", c.left, c.revoked, c.left && !c.revoked && c.mark == "")
			if m := mustRealm(t, f.Fake, realm).Attributes[identity.StampAttribute]; m != c.mark {
				t.Errorf("%s, %s: the realm got the mark %q", name, path, m)
			}
		}
	}
}

// TestR2AListThatFailsOnAGuessSetsNoFlag holds ruling B (6): on the left path, a list of the clients of a guess that fails is no
// verdict: the record is not revoked, and the next pass asks again.
func TestR2AListThatFailsOnAGuessSetsNoFlag(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		connectsOnly)
	failOnOp(f.Fake, "list the clients of realm "+identity.RealmName(s), &keycloak.Error{Status: http.StatusServiceUnavailable})
	after, err := r.leftRealms(ctx, s, sp, "")
	if err != nil || after == 0 {
		t.Errorf("%v %v, want a retry", after, err)
	}
	if x := s.Status.ManagedIdentity; x == nil || x.Realms[0].Revoked {
		t.Errorf("the record %+v, want not revoked", x)
	}
	if len(f.updates) != 0 || slicesHasPrefix(f.Calls, "delete ") {
		t.Errorf("writes %v", f.Calls)
	}
}

// TestR2ARecordedRealmKeepsTheLegacyRule holds ruling B (5): a realm that the record of the Suite on this Keycloak names, unmarked
// in the window, is marked with the UID of the Suite, then its clients are revoked, as the pass would mark it.
func TestR2ARecordedRealmKeepsTheLegacyRule(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0)},
		map[string]string{keycloak.ManagedAttribute: "ns/acme"}, connectsOnly)
	realm := identity.RealmName(s)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}}}
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	if m := mustRealm(t, f.Fake, realm).Attributes[identity.StampAttribute]; m != uidMine {
		t.Errorf("a recorded realm in the window: mark %q, want the UID of the Suite", m)
	}
	if f.ClientByClientID(realm, "docs") != nil {
		t.Errorf("its client stays: %v", f.Calls)
	}
}

// TestR2OneRealmGetsOneVerdictOnThreePaths holds ruling B (9) of round 2 and its amendment 2: the realm that only the spec of a
// connection-only Suite names, tagged with it and unmarked, gets one verdict on the three paths. In this order: the Suite waits
// while its platform has not begun the marking, and saves its record (an entry FromSpec); the pass of the platform then runs and
// completes, and never names that entry; the left path and the cleanup then report the client left there. Nothing is written in
// the realm on any path.
func TestR2OneRealmGetsOneVerdictOnThreePaths(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	connectsOnly(old)
	pr, cl, f, sp, _ := newStampingFixture(t, nil, old)
	realm := identity.RealmName(old)
	stampRealmOf(t, f, old)
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs", Attributes: map[string]string{
		keycloak.ManagedAttribute: identity.Owner(old)}}); err != nil {
		t.Fatal(err)
	}
	r := &SuiteReconciler{Client: cl, Scheme: pr.Scheme, Recorder: events.NewFakeRecorder(50),
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }}
	live := func() *lasuitev1alpha1.Suite {
		t.Helper()
		x := &lasuitev1alpha1.Suite{}
		if err := cl.Get(ctx, client.ObjectKeyFromObject(old), x); err != nil {
			t.Fatal(err)
		}
		return x
	}
	f.Calls = nil
	// 1. The Suite waits: no start yet. It saves its record, an entry FromSpec.
	s := live()
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	if x := s.Status.ManagedIdentity; x == nil || len(x.Realms) != 1 || !x.Realms[0].FromSpec || x.Realms[0].Revoked {
		t.Fatalf("the record saved while waiting: %+v", x)
	}
	if err := cl.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	// 2. The pass of the platform: it names no realm of that Suite, and completes.
	stampPass(ctx, t, pr, sp)
	stampPass(ctx, t, pr, sp)
	if !sp.Status.IdentityStamping.Complete {
		t.Fatal("not complete")
	}
	if got := namedRealms(live(), sp); len(got) != 0 {
		t.Errorf("the pass names %v", got)
	}
	// 3. The left path and the cleanup: the report, nothing written.
	s = live()
	if _, err := r.leftRealms(ctx, s, sp, ""); err != nil {
		t.Fatal(err)
	}
	if x := s.Status.ManagedIdentity; x == nil || x.Realms[0].Revoked {
		t.Errorf("the left path revoked the guess: %+v", x)
	}
	if c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover); c == nil ||
		c.Message != guessedLeftText([]string{realm}) {
		t.Errorf("the left path does not report the guess: %+v", c)
	}
	gone := metav1.NewTime(time.Now())
	s.DeletionTimestamp = &gone
	rec := r.Recorder.(*events.FakeRecorder)
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
		t.Fatal(err)
	}
	// N10 of round 3: the cleanup reports it too, with the Warning, and the Suite is released with no entry (R3-3).
	if !warned(rec, "IdentityLeftUntouched") {
		t.Error("the cleanup does not report the guess")
	}
	if e := residualOf(t, cl, sp, identity.Owner(old), realm); e != nil {
		t.Errorf("an entry of the platform for a guess: %+v", e)
	}
	if slicesHasPrefix(f.Calls, "update ") || slicesHasPrefix(f.Calls, "delete ") {
		t.Errorf("a write: %v", f.Calls)
	}
	if _, marked := markOf(t, f, realm); marked || f.ClientByClientID(realm, "docs") == nil {
		t.Errorf("the realm is marked %v, or its client went", marked)
	}
}

// TestR2ADeletingPlatformWritesItsStarts holds B4 of lsn-security's reviewer B on 7150abd4: a platform that is being deleted when
// v0.12 starts writes its first start and its start on its Keycloak, so that the deletions of its Suites do not wait for them for
// ever.
func TestR2ADeletingPlatformWritesItsStarts(t *testing.T) {
	ctx := context.Background()
	held := stampSuiteOf("held", uidOld, stampT0.Add(-time.Hour))
	r, cl, _, sp, _ := newStampingFixture(t, nil, held)
	if !controllerutil.ContainsFinalizer(sp, lasuitev1alpha1.Finalizer) {
		sp.Finalizers = append(sp.Finalizers, lasuitev1alpha1.Finalizer)
		if err := cl.Update(ctx, sp); err != nil {
			t.Fatal(err)
		}
	}
	if err := cl.Delete(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if _, err := r.reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(sp)}); err != nil {
		t.Fatal(err)
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), live); err != nil {
		t.Fatal(err)
	}
	if live.DeletionTimestamp.IsZero() {
		t.Fatal("the platform is not being deleted")
	}
	if st := identity.Stamping(live); st.FirstStart == nil || st.Since == nil {
		t.Errorf("a platform that is being deleted wrote no start: %+v", st)
	}
}

// TestR3TheReadMemoryOfAPassIsBounded holds the new MUST of round 2: what a marking pass remembers of a realm is bounded, whatever
// the realm holds (a padded realm of a tenant), and so is the number of realms that it remembers; a second reader still gets the
// name, the tag and the mark. Fixtures: 24 realms of 64 KiB, 1.5 MiB in all.
func TestR3TheReadMemoryOfAPassIsBounded(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	pad := strings.Repeat("x", 64<<10)
	const n = 24
	for i := 0; i < n; i++ {
		name := "padded-" + string(rune('a'+i))
		attrs := map[string]string{keycloak.ManagedAttribute: "team/" + name, identity.StampAttribute: uidOld, "pad": pad}
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: name, Attributes: attrs}); err != nil {
			t.Fatal(err)
		}
	}
	old := onceRealmsMax
	t.Cleanup(func() { onceRealmsMax = old })
	onceRealmsMax = n - 4
	o := &onceRealms{Admin: f, reads: map[string]realmRead{}}
	for pass := 0; pass < 2; pass++ {
		for i := 0; i < n; i++ {
			name := "padded-" + string(rune('a'+i))
			got, err := o.GetRealm(ctx, name)
			if err != nil || got.Name != name || got.Owner() != "team/"+name || got.Attributes[identity.StampAttribute] != uidOld {
				t.Fatalf("pass %d, %s: %+v %v", pass, name, got, err)
			}
		}
	}
	if len(o.reads) > onceRealmsMax {
		t.Errorf("%d realms remembered, want at most %d", len(o.reads), onceRealmsMax)
	}
	kept := 0
	for name, x := range o.reads {
		kept += len(name) + len(x.name) + len(x.owner) + len(x.mark)
		got, _ := x.realm()
		if _, ok := got.Attributes["pad"]; ok {
			t.Fatalf("%s: the pass remembers the whole realm", name)
		}
	}
	if kept > onceRealmsMax*(2*maxSlimValue+64) {
		t.Errorf("%d bytes remembered for %d realms", kept, len(o.reads))
	}
	// A tag or a mark over the bound is remembered as one that matches nothing.
	if x := slimRead(&keycloak.Realm{Name: "r", Attributes: map[string]string{keycloak.ManagedAttribute: pad[:maxSlimValue+1]}},
		nil); x.owner != tooLong || !x.shown {
		t.Errorf("a long tag is remembered as %q", x.owner)
	}
}

// TestR3AStartInTheFutureIsNotAdopted holds item 3 of round 2: a first start, or a start on the Keycloak, that only the annotation
// holds (the first pass of v0.12, a restore) is taken only up to what the operator would write now; a restore of a past value keeps
// it.
func TestR3AStartInTheFutureIsNotAdopted(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		at   time.Time
		want time.Time
	}{
		"a start in the future": {stampT0.Add(48 * time.Hour), stampT0},
		"a start in the past":   {stampT0.Add(-48 * time.Hour), stampT0.Add(-48 * time.Hour)},
	} {
		r, cl, _, sp, _ := newStampingFixture(t, nil)
		key := identity.StampKey(sp)
		sp.Annotations = map[string]string{identity.AnnotationFirstStart: c.at.Format(time.RFC3339),
			identity.AnnotationStampingSince: key + "@" + c.at.Format(time.RFC3339)}
		if err := cl.Update(ctx, sp); err != nil {
			t.Fatal(err)
		}
		r.ensureFirstStart(ctx, sp)
		if at := sp.Status.IdentityFirstStart; at == nil || !at.Time.Equal(c.want) {
			t.Errorf("%s: the first start %v, want %v", name, at, c.want)
		}
		r.reconcileStamping(ctx, sp)
		if st := sp.Status.IdentityStamping; st == nil || !st.Since.Time.Equal(c.want) {
			t.Errorf("%s: the start on the Keycloak %+v, want %v", name, st, c.want)
		}
	}
}

// TestR3AMarkKeepsEveryAttribute holds D4 with the bounded memory of a pass: the mark is written from a fresh read of the realm, with
// every attribute that the operator does not know, even when the pass read that realm before for another Suite.
func TestR3AMarkKeepsEveryAttribute(t *testing.T) {
	ctx := context.Background()
	other := stampSuiteOf("other", uidNear, stampT0.Add(-time.Hour))
	other.Spec.Identity.Realm = "shared"
	owner := stampSuiteOf("owner", uidOld, stampT0.Add(-time.Hour))
	owner.Spec.Identity.Realm = "shared"
	r, _, f, sp, _ := stampingFixture(t, other, owner)
	want := identity.DesiredRealm("shared", identity.Owner(owner))
	want.Attributes["frontendUrl"] = "https://sso.example.org"
	if err := f.CreateRealm(ctx, want); err != nil {
		t.Fatal(err)
	}
	stampPass(ctx, t, r, sp)
	got := mustRealm(t, f, "shared")
	if got.Attributes[identity.StampAttribute] != uidOld || got.Attributes["frontendUrl"] != "https://sso.example.org" ||
		got.Owner() != identity.Owner(owner) {
		t.Errorf("the marked realm %v, want the mark with every attribute as read", got.Attributes)
	}
}

// TestR3AnUncheckedFirstStartMarksNothing holds item 3 of round 2: a first start that only the annotation holds, which
// ensureFirstStart could not check against the platforms of the cluster (its list failed), marks nothing.
func TestR3AnUncheckedFirstStartMarksNothing(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-30*time.Minute))
	fail := false
	funcs := &interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if _, ok := list.(*lasuitev1alpha1.SuitePlatformList); ok && fail {
			return errors.New("refused")
		}
		return c.List(ctx, list, o...)
	}}
	r, cl, f, sp, _ := newStampingFixture(t, funcs, old)
	stampPass(ctx, t, r, sp)
	stampRealmOf(t, f, old)
	// A restore: the status lost the first start, the annotation keeps it; the start on the Keycloak is in the status.
	sp.Status.IdentityFirstStart = nil
	if err := cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	fail = true
	stampPass(ctx, t, r, sp)
	if _, marked := markOf(t, f, identity.RealmName(old)); marked || len(realmWrites(f)) != 0 {
		t.Errorf("a first start that its list could not check marked: %v", f.Calls)
	}
}

// checkGuess checks what a guess gave on one path: no write but the delete of the identity sync client unless revoked, the client
// of the Suite revoked or left, never an entry of the platform, and the report exactly when one is due: on the left path the record
// kept and IdentityLeftover with the fixed text, at deletion the fixed Warning.
func checkGuess(t *testing.T, name string, r *SuiteReconciler, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	f *updateRecorder, rec *events.FakeRecorder, syncID string, left, clientLeft, revoked, report bool) {
	t.Helper()
	realm := identity.RealmName(s)
	if !revoked && (len(f.updates) != 0 || !onlySyncDeleted(f.Calls, realm, syncID)) {
		t.Errorf("%s: a write in a guess: %v", name, f.Calls)
	}
	if got := f.ClientByClientID(realm, "docs") == nil; clientLeft && got != revoked {
		t.Errorf("%s: the client of the Suite revoked %v, want %v", name, got, revoked)
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
		t.Errorf("%s: an entry of the platform for a guess: %+v", name, e)
	}
	if got := warned(rec, "IdentityLeftUntouched"); got != (report && !left) {
		t.Errorf("%s: the Warning %v, want %v", name, got, report && !left)
	}
	if !left {
		return
	}
	if x := s.Status.ManagedIdentity; x == nil || len(x.Realms) != 1 || x.Realms[0].Revoked == report {
		t.Errorf("%s: the record %+v, want revoked %v", name, x, !report)
	}
	leftover := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
	if want := guessedLeftText([]string{realm}); report && (leftover == nil || leftover.Status != metav1.ConditionTrue ||
		leftover.Message != want) {
		t.Errorf("%s: IdentityLeftover %+v, want the text %q", name, leftover, want)
	}
}
