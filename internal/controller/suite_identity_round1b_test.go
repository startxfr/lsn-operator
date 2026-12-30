/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of lsn-security's addendum to round 1 of the reviews of decision I (its mutants MD13, MD16, MD20, MD22, MD30, MD33,
// MD34 that survived on 1dbec8a2) and of its conditions on the fold (M1, M2 (a) and (c), M3, S2).
//
// Adopted from lsn-security's addendum (verdict-op-di-r1-1dbec8a.md and its mutant list). Adapted anchors: the fixtures of this
// package (stampingFixture, markWorld, realmOf, syncWorld, failOnOp); each surviving mutant gets the behavioural spec that the
// addendum names.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/platform"
)

// TestMD13AMarkThatIsNoUIDIsNeverGiven: a realm whose mark is not a UID is refused even with the entry that names that value, and
// the value is never printed.
func TestMD13AMarkThatIsNoUIDIsNeverGiven(t *testing.T) {
	ctx := context.Background()
	const junk = "not-a-uid"
	r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), complete())
	name := identity.RealmName(s)
	realmOf(t, f, s, name, identity.Owner(s), junk)
	sp.Annotations = map[string]string{identity.AnnotationAdoptReleasedRealms: identity.ReleasedEntry(identity.Owner(s), name, junk)}
	if out, err := r.ownRealm(ctx, f, s, sp, mustRealm(t, f.Fake, name)); err != nil || out != nil {
		t.Fatalf("taken: %v %v", out, err)
	}
	reason, msg := identityReason(s)
	if reason != lasuitev1alpha1.ReasonRealmReleased || strings.Contains(msg, junk) {
		t.Errorf("%s %q: want RealmReleased, without the value of the mark", reason, msg)
	}
	if len(f.updates) != 0 {
		t.Errorf("writes %v", f.Calls)
	}
}

// TestMD16AListed404KeepsTheMarkingOpen: a 404 while the list of the realms names the realm (a proxy in front of Keycloak) is no
// verdict: the marking stays open.
func TestMD16AListed404KeepsTheMarkingOpen(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, _, f, sp, _ := stampingFixture(t, old)
	stampRealmOf(t, f, old)
	failOnOp(f, "read realm "+identity.RealmName(old), &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
		ProbeListed: true})
	stampPass(ctx, t, r, sp)
	if sp.Status.IdentityStamping.Complete {
		t.Error("complete on a listed 404")
	}
}

// TestMD20AListOfTheSuitesThatFailsSetsNoFlag: the list of the Suites fails: no flag in that pass, and the Warning says it (S5).
func TestMD20AListOfTheSuitesThatFailsSetsNoFlag(t *testing.T) {
	ctx := context.Background()
	funcs := &interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if _, ok := list.(*lasuitev1alpha1.SuiteList); ok {
			return errors.New("refused")
		}
		return c.List(ctx, list, o...)
	}}
	r, cl, f, sp, rec := newStampingFixture(t, funcs)
	r.ensureFirstStart(ctx, sp)
	r.reconcileStamping(ctx, sp)
	if err := cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	stampPass(ctx, t, r, sp)
	if sp.Status.IdentityStamping.Complete {
		t.Error("complete with a list of the Suites that failed")
	}
	if len(f.Calls) != 0 {
		t.Errorf("Keycloak was asked %v", f.Calls)
	}
	// C4 of round 2: the Warning is the fixed text, word for word, never the error.
	const want = "Warning IdentityStampingIncomplete the marking of the realms of the Suites with the UID of their Suite cannot go " +
		"on in this pass: the operator log has why, and the next pass tries again (identity.md)"
	got := []string{}
	for len(rec.Events) > 0 {
		got = append(got, <-rec.Events)
	}
	if !slices.Contains(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}

// pagedSuites answers each list of the Suites one Suite per page, with continue tokens.
func pagedSuites(pages *int) *interceptor.Funcs {
	return &interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		out, ok := list.(*lasuitev1alpha1.SuiteList)
		if !ok {
			return c.List(ctx, list, o...)
		}
		all := &lasuitev1alpha1.SuiteList{}
		if err := c.List(ctx, all); err != nil {
			return err
		}
		at := 0
		if cont := (&client.ListOptions{}).ApplyOptions(o).Continue; cont != "" {
			at = int(cont[0] - '0')
		}
		out.Items = all.Items[at : at+1]
		if at+1 < len(all.Items) {
			out.Continue = string(rune('0' + at + 1))
		}
		*pages++
		return nil
	}}
}

// TestMD22TheListOfTheSuitesFollowsItsPages: a Suite on the second page of the list is marked too.
func TestMD22TheListOfTheSuitesFollowsItsPages(t *testing.T) {
	ctx := context.Background()
	a := stampSuiteOf("a", uidOld, stampT0.Add(-time.Hour))
	b := stampSuiteOf("b", uidNear, stampT0.Add(-time.Hour))
	pages := 0
	r, cl, f, sp, _ := newStampingFixture(t, pagedSuites(&pages), a, b)
	r.ensureFirstStart(ctx, sp)
	r.reconcileStamping(ctx, sp)
	if err := cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	stampRealmOf(t, f, a)
	stampRealmOf(t, f, b)
	pages = 0
	stampPass(ctx, t, r, sp)
	if m, _ := markOf(t, f, identity.RealmName(b)); m != uidNear || pages < 2 {
		t.Errorf("the Suite of the second page: mark %q, %d pages read", m, pages)
	}
	if !sp.Status.IdentityStamping.Complete {
		t.Error("not complete")
	}
}

// TestMD33AStartThatTheCacheLacksIsNotTheLiveOne: the platform of the pass holds no start (a cache behind the API server) and the
// API server holds an earlier one: the start that this pass computes is not the live one, and nothing is written in Keycloak.
func TestMD33AStartThatTheCacheLacksIsNotTheLiveOne(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, cl, f, sp, _ := stampingFixture(t, old)
	stampRealmOf(t, f, old)
	live := sp.DeepCopy()
	live.Status.IdentityStamping.Since = metav1.NewTime(stampT0.Add(-30 * time.Minute)) // S0, as a restore of the annotation gave
	if err := cl.Status().Update(ctx, live); err != nil {
		t.Fatal(err)
	}
	stale := sp.DeepCopy()
	stale.Status.IdentityStamping = nil
	delete(stale.Annotations, identity.AnnotationStampingSince)
	if r.stampAfterBootstrap(ctx, stale, stampConfig) {
		t.Fatal("complete")
	}
	if w := realmWrites(f); len(w) != 0 || len(f.Calls) != 0 {
		t.Errorf("writes %v, calls %v: want none", w, f.Calls)
	}
}

// renamed is a Keycloak that answers the read of a realm with another name: always (from 0), or from the read after a write.
type renamed struct {
	*keycloak.Fake
	afterWrite bool
	written    bool
}

func (x *renamed) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	got, err := x.Fake.GetRealm(ctx, name)
	if err == nil && (!x.afterWrite || x.written) {
		c := *got
		c.Name = name + "-other"
		return &c, nil
	}
	return got, err
}

func (x *renamed) UpdateRealm(ctx context.Context, r keycloak.Realm) error {
	x.written = true
	return x.Fake.UpdateRealm(ctx, r)
}

// TestMD30AndMD34AnAnswerForAnotherRealmIsNoRealm: the read of a realm answers another name: the pass does not count it done, and a
// mark read back under another name is no mark.
func TestMD30AndMD34AnAnswerForAnotherRealmIsNoRealm(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	since := stampT0
	st := identity.StampState{Since: &since, FirstStart: &since}
	for name, afterWrite := range map[string]bool{"the read (MD30)": false, "the read of the mark (MD34)": true} {
		f := &renamed{Fake: keycloak.NewFake(), afterWrite: afterWrite}
		realm := identity.RealmName(old)
		if err := f.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(old))); err != nil {
			t.Fatal(err)
		}
		done, marked, err := stampRealmWith(ctx, f, old, nil, st, realm)
		if done || marked || err == nil {
			t.Errorf("%s: done %v marked %v %v: want open, with an error", name, done, marked, err)
		}
		if afterWrite && !errors.Is(err, errMarkNotShown) {
			t.Errorf("%s: %v, want the mark not shown", name, err)
		}
	}
}

// TestR1ANewStartTakesTheEarliestFirstStart holds lsn-security's condition (a) on M2: the start on a new Keycloak is the earliest of
// now, of the first start of the platform and of the first start of every other platform on that Keycloak, from a live list; a list
// that fails writes nothing, and nothing is marked.
func TestR1ANewStartTakesTheEarliestFirstStart(t *testing.T) {
	ctx := context.Background()
	other := externalPlatform(lasuitev1alpha1.RealmManagementManaged)
	other.Name, other.UID, other.Spec.Namespace = "other", "uid-other", "lasuite-other"
	other.Spec.Identity.Keycloak.External.URL = "https://sso.example.org"
	early := metav1.NewTime(stampT0.Add(-24 * time.Hour))
	other.Status.IdentityFirstStart = &early
	fail := false
	funcs := &interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if _, ok := list.(*lasuitev1alpha1.SuitePlatformList); ok && fail {
			return errors.New("refused")
		}
		return c.List(ctx, list, o...)
	}}
	old := stampSuiteOf("old", uidOld, stampT0.Add(-30*time.Minute))
	r, cl, f, sp, _ := newStampingFixture(t, funcs, old)
	stampPass(ctx, t, r, sp) // the first start at T0, and the start of its Keycloak
	// Another platform, on another Keycloak, with an earlier first start, made afterwards: the first start of this one stays.
	if err := cl.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := cl.Status().Update(ctx, other); err != nil {
		t.Fatal(err)
	}
	stampRealmOf(t, f, old)
	if at := identity.FirstStart(sp); at == nil || !at.Equal(stampT0) {
		t.Fatalf("the first start %v", at)
	}
	stampNow = func() time.Time { return stampT0.Add(3 * time.Hour) }
	sp.Spec.Identity.Keycloak = other.Spec.Identity.Keycloak
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	fail = true
	if r.stampAfterBootstrap(ctx, sp, stampConfig) {
		t.Fatal("complete with a list that failed")
	}
	if st := sp.Status.IdentityStamping; st != nil && st.Key == identity.StampKey(sp) {
		t.Fatalf("a start was written with a list that failed: %+v", st)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("Keycloak was asked %v", f.Calls)
	}
	fail = false
	stampPass(ctx, t, r, sp)
	if st := sp.Status.IdentityStamping; st == nil || !st.Since.Time.Equal(early.Time) {
		t.Fatalf("the start on the Keycloak of the other platform: %+v, want its first start %v", st, early.Time)
	}
	stampPass(ctx, t, r, sp)
	// The window is the earliest start: the Suite made 30 minutes before the first start of this platform takes nothing.
	if m, marked := markOf(t, f, identity.RealmName(old)); marked {
		t.Errorf("marked %q against a start later than the one of the other platform", m)
	}
}

// TestR1TheFirstStartOfARefusedPlatform holds condition (c) on M2: the first start is written before the namespace is checked: a
// platform whose namespace is refused has one.
func TestR1TheFirstStartOfARefusedPlatform(t *testing.T) {
	ctx := context.Background()
	r, cl, _, sp, _ := newStampingFixture(t, nil)
	r.Detector = platform.Static(lasuitev1alpha1.PlatformKubernetes)
	if _, err := r.reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(sp)}); err != nil {
		t.Fatal(err)
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), live); err != nil {
		t.Fatal(err)
	}
	if c := findCondition(live.Status.Conditions, lasuitev1alpha1.ConditionAvailable); c == nil || c.Status == metav1.ConditionTrue {
		t.Fatalf("the namespace is not refused: %+v", live.Status.Conditions)
	}
	if at := identity.FirstStart(live); at == nil || !at.Equal(stampT0) {
		t.Errorf("the first start of a refused platform: %v", at)
	}
}

// findCondition is the condition typ of conds, or nil.
func findCondition(conds []metav1.Condition, typ string) *metav1.Condition {
	for i := range conds {
		if conds[i].Type == typ {
			return &conds[i]
		}
	}
	return nil
}

// TestR1ASkippedPassStillWritesTheStarts holds lsn-security's condition on S2: a pass inside the retry reads no realm, and still
// writes the first start, the start and their annotations.
func TestR1ASkippedPassStillWritesTheStarts(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, cl, f, sp, _ := stampingFixture(t, old)
	stampRealmOf(t, f, old)
	failOnOp(f, "read realm "+identity.RealmName(old), &keycloak.Error{Status: http.StatusServiceUnavailable})
	stampPassKeepingTheMemo(ctx, t, r, sp)
	f.Calls = nil
	delete(sp.Annotations, identity.AnnotationFirstStart)
	delete(sp.Annotations, identity.AnnotationStampingSince)
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	stampNow = func() time.Time { return stampT0.Add(time.Minute) }
	stampPassKeepingTheMemo(ctx, t, r, sp)
	if len(f.Calls) != 0 {
		t.Errorf("a pass inside the retry asked %v", f.Calls)
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), live); err != nil {
		t.Fatal(err)
	}
	if live.Annotations[identity.AnnotationFirstStart] != stampT0.Format(time.RFC3339) ||
		live.Annotations[identity.AnnotationStampingSince] != identity.StampKey(sp)+"@"+stampT0.Format(time.RFC3339) {
		t.Errorf("the annotations are not written again: %v", live.Annotations)
	}
}

// TestR1TheSyncClientOfAnotherOwnerInATeamRealmStays holds M1 with lsn-main's ruling: in a realm with no tag of the operator, only
// the identity sync client tagged with the Suite exactly goes.
func TestR1TheSyncClientOfAnotherOwnerInATeamRealmStays(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorld(t, markT0.Add(-time.Hour), complete(), nil)
	realm := identity.RealmName(s)
	if err := f.CreateRealm(ctx, keycloak.Realm{Name: realm, Enabled: true,
		Attributes: map[string]string{"frontendUrl": "https://sso.example.org"}}); err != nil {
		t.Fatal(err)
	}
	for id, owner := range map[string]string{identity.IdentitySyncClientID: "ns/other", "docs": identity.Owner(s)} {
		if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: id, Enabled: true,
			Attributes: map[string]string{keycloak.ManagedAttribute: owner}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
		t.Fatal(err)
	}
	if !syncLeft(f, realm) {
		t.Errorf("the identity sync client of another owner went: %v", f.Calls)
	}
}

// TestR1TheReleasedMessageSaysToAskTheOwner holds M6 and S5, with A5 of round 2: the message of RealmReleased says who the earlier
// Suite may be (deleted with Retain, or live on another cluster on this Keycloak), to add the entry only for one's own restore or
// re-creation after asking its owner, and to remove it; for a realm kept before v0.12 it says that the realm may be the Suite's own.
func TestR1TheReleasedMessageSaysToAskTheOwner(t *testing.T) {
	_, s, sp, _ := markWorld(t, markT0, complete())
	for mark, wants := range map[string][]string{
		uidOther: {"of an earlier Suite of that name that kept it (deleted with Retain, or with Delete while another Suite kept " +
			"the realm or Keycloak refused its delete, or one that only named it), or a Suite of that name live on another " +
			"cluster that uses this Keycloak"},
		identity.StampKeptBeforeV012: {"by this Suite if it was made less than 2 minutes before its platform began to mark the realms",
			"did not use the managed identity or had a record that named other realms when the marking ran",
			"else by an earlier Suite of that name that kept it"},
	} {
		msg := releasedMessage(s, sp, "acme", mark)
		for _, want := range append(wants, "add it only for your own restore, your own re-creation by GitOps or the same owner",
			"after asking the owner of the Suite that kept it", "remove it once the realm is taken") {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: %q lacks %q", mark, msg, want)
			}
		}
	}
}
