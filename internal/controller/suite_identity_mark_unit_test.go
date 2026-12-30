/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of the Suite side of decision I: the one ownership rule in reconcile, in the left path and at deletion.

const (
	uidMine  = "55555555-5555-5555-5555-555555555555"
	uidOther = "66666666-6666-6666-6666-666666666666"
)

var markT0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// updateRecorder is a fake Keycloak that keeps each realm that UpdateRealm writes, whole.
type updateRecorder struct {
	*keycloak.Fake
	updates []keycloak.Realm
}

func (u *updateRecorder) UpdateRealm(ctx context.Context, r keycloak.Realm) error {
	c := r
	c.Attributes = make(map[string]string, len(r.Attributes))
	for k, v := range r.Attributes {
		c.Attributes[k] = v
	}
	u.updates = append(u.updates, c)
	return u.Fake.UpdateRealm(ctx, r)
}

// markWorld is a Suite (UID uidMine, created at created), its platform with the given state of the marking, and a fake Keycloak.
func markWorld(t *testing.T, created time.Time, st *lasuitev1alpha1.IdentityStamping) (*SuiteReconciler,
	*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform, *updateRecorder) {
	t.Helper()
	s, sp := kindsSuite()
	s.UID = types.UID(uidMine)
	s.CreationTimestamp = metav1.NewTime(created)
	if st != nil {
		st.Key = identity.StampKey(sp)
		first := st.Since // the first start of the platform: the start on its Keycloak
		sp.Status.IdentityFirstStart = &first
	}
	sp.Status.IdentityStamping = st
	scheme := recordScheme(t)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp).WithStatusSubresource(s, sp).Build()
	r := &SuiteReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(20)}
	return r, s, sp, &updateRecorder{Fake: keycloak.NewFake()}
}

// complete is a marking complete on the current Keycloak.
func complete() *lasuitev1alpha1.IdentityStamping {
	return &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0), Complete: true}
}

// realmOf makes realm in f, tagged with owner, marked with mark (none when empty), with an attribute that the operator does not know,
// and a client of the Suite s in it.
func realmOf(t *testing.T, f *updateRecorder, s *lasuitev1alpha1.Suite, realm, owner, mark string) {
	t.Helper()
	ctx := context.Background()
	want := identity.DesiredRealm(realm, owner)
	want.Attributes["frontendUrl"] = "https://sso.example.org"
	if mark != "" {
		want.Attributes[identity.StampAttribute] = mark
	}
	if err := f.CreateRealm(ctx, want); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: "docs",
		Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
		t.Fatal(err)
	}
}

func identityReason(s *lasuitev1alpha1.Suite) (string, string) {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil {
		return "", ""
	}
	return c.Reason, c.Message
}

// TestMarkAnotherMarkTakesThePathOfS8: a realm tagged with the Suite and marked by another Suite of its name is not the Suite's
// (decision I), and takes the path of a realm of another owner (S8 of lsn-main's review of a979a23f), as lsn-main accepted for the
// rebase on c48cee0d: a realm that the record follows cannot be verified, one that only the spec named is done, and at deletion it
// cannot be verified either. Nothing is revoked or deleted in any of the three.
func TestMarkAnotherMarkTakesThePathOfS8(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), complete())
	realmOf(t, f, s, "followed", identity.Owner(s), uidOther)
	realmOf(t, f, s, "looked", identity.Owner(s), uidOther)
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "followed", Verified: true}, {Name: "looked", FromSpec: true}}}
	results := r.revokePending(ctx, f, s, sp, rec, []int{0, 1}, nil, "")
	if got := results["followed"]; !got.unverified || got.done || got.owned {
		t.Errorf("a followed realm marked by another Suite: %+v, want unverified (CannotVerify)", got)
	}
	if got := results["looked"]; !got.done || got.unverified || got.owned {
		t.Errorf("a realm that only the spec named, marked by another Suite: %+v, want done", got)
	}
	// At deletion the revoke tells that the realm is not the Suite's; cleanUpIdentityOf gives a followed realm CannotVerify and a
	// look nothing (ruling B of round 2: TestR2ADeletionOfARealmMarkedByAnother).
	if outcome, verified, err := r.revokeAtDeletion(ctx, f, s, sp, rec, "followed"); err != nil ||
		outcome != cleanupNotTheSuites || verified {
		t.Errorf("at deletion: %v %v %v, want cleanupNotTheSuites", outcome, verified, err)
	}
	if outcome, err := r.deleteRecordedRealm(ctx, f, s, sp, rec, "followed"); err != nil || outcome != cleanupUnverified {
		t.Errorf("the delete of the recorded realm: %v %v, want cleanupUnverified", outcome, err)
	}
	for _, realm := range []string{"followed", "looked"} {
		if !f.HasRealm(realm) || f.ClientByClientID(realm, "docs") == nil {
			t.Errorf("realm %s or its client went", realm)
		}
	}
	if len(f.updates) != 0 {
		t.Errorf("writes %v, want none", f.updates)
	}
}

// TestMarkC19ALegacyRealmGetsTheTagAndTheMarkInOneWrite holds C19 of lsn-security's kit: a realm of the operator v0.5 that the
// cluster admin gives the Suite gets the tag of the Suite and its UID in the same write, every other attribute as read; after the
// marking is complete, it is still the Suite's (it never counts as kept before v0.12).
func TestMarkC19ALegacyRealmGetsTheTagAndTheMarkInOneWrite(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), complete())
	name := identity.RealmName(s)
	realmOf(t, f, s, name, keycloak.LegacyOwner, "")
	sp.Annotations = map[string]string{identity.AnnotationAdoptLegacyRealms: identity.Owner(s) + "=" + name}
	got, err := f.GetRealm(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.ownRealm(ctx, f, s, sp, got)
	if err != nil || out == nil {
		t.Fatalf("ownRealm: %v %v", out, err)
	}
	if len(f.updates) != 1 {
		t.Fatalf("writes %d, want one", len(f.updates))
	}
	w := f.updates[0].Attributes
	if w[keycloak.ManagedAttribute] != identity.Owner(s) || w[identity.StampAttribute] != uidMine ||
		w["frontendUrl"] != "https://sso.example.org" {
		t.Fatalf("the write %v, want the tag, the UID and the attribute as read together", w)
	}
	if own, _ := realmOwnership(out, s, sp, nil); own != identity.Owned {
		t.Fatalf("after the complete marking the adopted realm is %v, want Owned", own)
	}
}

// TestMarkAReleasedRealmNeedsTheExactEntry: a realm tagged with the Suite and marked by another Suite of its name, or unmarked once
// the marking is complete, is refused (RealmReleased, the exact entry to add, nothing written); an entry for another UID, realm or
// Suite takes nothing; the exact entry takes it, marked with the UID of the Suite, every other attribute as read.
func TestMarkAReleasedRealmNeedsTheExactEntry(t *testing.T) {
	ctx := context.Background()
	for _, mark := range []string{uidOther, ""} {
		r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), complete())
		name := identity.RealmName(s)
		realmOf(t, f, s, name, identity.Owner(s), mark)
		stamp := mark
		if stamp == "" {
			stamp = identity.StampKeptBeforeV012
		}
		entry := identity.ReleasedEntry(identity.Owner(s), name, stamp)
		for _, wrong := range []string{"", identity.ReleasedEntry(identity.Owner(s), name, uidGone),
			identity.ReleasedEntry(identity.Owner(s), "another", stamp), identity.ReleasedEntry("ns/other", name, stamp)} {
			sp.Annotations = map[string]string{identity.AnnotationAdoptReleasedRealms: wrong}
			got, _ := f.GetRealm(ctx, name)
			out, err := r.ownRealm(ctx, f, s, sp, got)
			if err != nil || out != nil {
				t.Fatalf("%q with %q: taken (%v %v)", stamp, wrong, out, err)
			}
			reason, msg := identityReason(s)
			if reason != lasuitev1alpha1.ReasonRealmReleased || !strings.Contains(msg, entry) ||
				!strings.Contains(msg, identity.AnnotationAdoptReleasedRealms) || !strings.Contains(msg, "SuitePlatform "+sp.Name) {
				t.Fatalf("%q with %q: %s %q", stamp, wrong, reason, msg)
			}
		}
		if len(f.updates) != 0 {
			t.Fatalf("%q: writes %v before the entry", stamp, f.updates)
		}
		sp.Annotations = map[string]string{identity.AnnotationAdoptReleasedRealms: "ns/x=y@" + uidGone + "," + entry}
		got, _ := f.GetRealm(ctx, name)
		out, err := r.ownRealm(ctx, f, s, sp, got)
		if err != nil || out == nil {
			t.Fatalf("%q with the entry: %v %v", stamp, out, err)
		}
		if out.Attributes[identity.StampAttribute] != uidMine || out.Attributes["frontendUrl"] != "https://sso.example.org" ||
			out.Owner() != identity.Owner(s) {
			t.Fatalf("%q taken: %v", stamp, out.Attributes)
		}
	}
}

// TestMarkTheReleasedMessageAtTheLongestNames: with a namespace of 63 bytes, a name of 253 and a realm of 255, the entry is exact,
// at most 610 bytes, and the whole message stays under the cut of a condition: the entry is never cut. A mark that is not a UID is
// never printed.
func TestMarkTheReleasedMessageAtTheLongestNames(t *testing.T) {
	s, sp := kindsSuite()
	s.Namespace, s.Name = strings.Repeat("n", 63), strings.Repeat("a", 253)
	sp.Name = strings.Repeat("p", 253)
	realm := strings.Repeat("r", 255)
	for _, mark := range []string{uidOther, identity.StampKeptBeforeV012} {
		entry := s.Namespace + "/" + s.Name + "=" + realm + "@" + mark
		if got := identity.ReleasedEntry(identity.Owner(s), realm, mark); got != entry || len(entry) > 610 {
			t.Fatalf("entry %d bytes: %q", len(got), got)
		}
		msg := releasedMessage(s, sp, realm, mark)
		if !strings.Contains(msg, entry) || len(msg) > maxConditionMessage || capCondition(msg) != msg {
			t.Fatalf("%s: %d bytes, the entry is cut or missing", mark, len(msg))
		}
	}
	if msg := releasedMessage(s, sp, realm, "secret-value-of-someone"); strings.Contains(msg, "secret-value-of-someone") {
		t.Fatalf("a mark that is not a UID is printed: %q", msg)
	}
}

// TestMarkWaitsWhileTheMarkingHasNotBegun: an unmarked realm of the Suite while the platform has no start (none, or a zero time): no
// verdict and no write: RealmMarkingPending in reconcile, notBegun in the left path, cleanupNotBegun at deletion, the realm kept.
func TestMarkWaitsWhileTheMarkingHasNotBegun(t *testing.T) {
	ctx := context.Background()
	for name, st := range map[string]*lasuitev1alpha1.IdentityStamping{"no start": nil, "zero time": {}} {
		r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), st)
		realm := identity.RealmName(s)
		realmOf(t, f, s, realm, identity.Owner(s), "")
		got, _ := f.GetRealm(ctx, realm)
		if out, err := r.ownRealm(ctx, f, s, sp, got); err != nil || out != nil {
			t.Fatalf("%s: taken (%v %v)", name, out, err)
		}
		if reason, _ := identityReason(s); reason != lasuitev1alpha1.ReasonRealmMarkingPending {
			t.Fatalf("%s: %s, want RealmMarkingPending", name, reason)
		}
		rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
			Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm, Verified: true}}}
		if res := r.revokePending(ctx, f, s, sp, rec, []int{0}, nil, "")[realm]; !res.notBegun || res.done || res.owned {
			t.Fatalf("%s: the left path %+v, want notBegun", name, res)
		}
		if outcome, err := r.deleteRecordedRealm(ctx, f, s, sp, rec, realm); err != nil || outcome != cleanupNotBegun {
			t.Fatalf("%s: at deletion %v %v, want cleanupNotBegun", name, outcome, err)
		}
		if !f.HasRealm(realm) || f.ClientByClientID(realm, "docs") == nil || len(f.updates) != 0 {
			t.Fatalf("%s: the realm, its client or no write: %v", name, f.updates)
		}
	}
}

// TestMarkTheWindowOfTheLegacyRule: an unmarked realm of the Suite before the marking is complete is the Suite's only when the Suite
// was made before the start less the margin of the clocks, and named by its record if it has one: it is marked first, then its
// clients go (left path). A Suite made after the start, or inside the margin, is refused, on every pass.
func TestMarkTheWindowOfTheLegacyRule(t *testing.T) {
	ctx := context.Background()
	begun := func() *lasuitev1alpha1.IdentityStamping {
		return &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0)}
	}
	for name, c := range map[string]struct {
		created time.Duration
		owned   bool
	}{
		"made long before":  {-time.Hour, true},
		"made 3 min before": {-3 * time.Minute, true},
		"made 2 min before": {-2 * time.Minute, false}, // strictly before the start less the margin
		"inside the margin": {-time.Minute, false},
		"made after":        {time.Minute, false},
	} {
		r, s, sp, f := markWorld(t, markT0.Add(c.created), begun())
		realm := identity.RealmName(s)
		realmOf(t, f, s, realm, identity.Owner(s), "")
		for pass := 0; pass < 2; pass++ {
			got, _ := f.GetRealm(ctx, realm)
			out, err := r.ownRealm(ctx, f, s, sp, got)
			if err != nil || (out != nil) != c.owned {
				t.Fatalf("%s, pass %d: %v %v, want owned %v", name, pass, out, err, c.owned)
			}
			if !c.owned {
				if reason, msg := identityReason(s); reason != lasuitev1alpha1.ReasonRealmReleased ||
					!strings.Contains(msg, "@"+identity.StampKeptBeforeV012) {
					t.Fatalf("%s, pass %d: %s %q", name, pass, reason, msg)
				}
			}
		}
		if m, _ := f.GetRealm(ctx, realm); (m.Attributes[identity.StampAttribute] == uidMine) != c.owned {
			t.Fatalf("%s: mark %q", name, m.Attributes[identity.StampAttribute])
		}
	}

	// The left path marks an unmarked realm of an eligible Suite before it revokes anything.
	r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), begun())
	realmOf(t, f, s, "left", identity.Owner(s), "")
	f.Calls = nil
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "left", Verified: true}}}
	res := r.revokePending(ctx, f, s, sp, rec, []int{0}, nil, "x")["left"]
	if !res.done || !res.owned {
		t.Fatalf("the left realm: %+v", res)
	}
	marked, deleted := -1, -1
	for i, op := range f.Calls {
		switch {
		case op == "update realm left" && marked < 0:
			marked = i
		case strings.HasPrefix(op, "delete client ") && deleted < 0:
			deleted = i
		}
	}
	if marked < 0 || deleted < 0 || marked > deleted {
		t.Fatalf("calls %v: the mark must come before the revocation", f.Calls)
	}
}

// otherMarkOnCreate is a Keycloak where the realm that answers its create is, read again, marked by another Suite of the name (made
// at the same moment by someone else).
type otherMarkOnCreate struct{ *updateRecorder }

func (o otherMarkOnCreate) CreateRealm(ctx context.Context, r keycloak.Realm) error {
	r.Attributes = identity.Marked(r.Attributes, uidOther)
	return o.Fake.CreateRealm(ctx, r)
}

// TestMarkTheReadAfterTheCreateNeedsTheUID holds C1 of lsn-security's kit on the read after CreateRealm: a realm that answered its
// create and, read again, carries the tag of the Suite but another UID is not the Suite's: nothing goes into it.
func TestMarkTheReadAfterTheCreateNeedsTheUID(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), complete())
	name := identity.RealmName(s)
	made, _, err := r.createRealm(ctx, otherMarkOnCreate{f}, s, sp, identity.StampedRealm(name, s), false)
	if err != nil || made {
		t.Fatalf("made %v (%v), want refused", made, err)
	}
	if reason, msg := identityReason(s); reason != lasuitev1alpha1.ReasonRealmConflict ||
		!strings.Contains(msg, "does not show this Suite as its owner") {
		t.Fatalf("%s %q", reason, msg)
	}
	// The control: a realm read again with the UID of the Suite is made.
	r, s, sp, f = markWorld(t, markT0.Add(-time.Hour), complete())
	if made, _, err := r.createRealm(ctx, f, s, sp, identity.StampedRealm(name, s), false); err != nil || !made {
		t.Fatalf("the control: made %v (%v)", made, err)
	}
}

// markDropped is a Keycloak that accepts a write of a realm and keeps it without the mark.
type markDropped struct{ *updateRecorder }

func (m markDropped) UpdateRealm(ctx context.Context, r keycloak.Realm) error {
	r.Attributes = identity.Marked(r.Attributes, "")
	delete(r.Attributes, identity.StampAttribute)
	return m.updateRecorder.UpdateRealm(ctx, r)
}

// TestMarkAMarkThatDoesNotShowIsNoMark: Keycloak accepts the mark and, read again, the realm does not carry it: the realm is not
// taken (reconcile), and the marking of the platform stays open; the effect is read, not the answer.
func TestMarkAMarkThatDoesNotShowIsNoMark(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := markWorld(t, markT0.Add(-time.Hour), &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0)})
	name := identity.RealmName(s)
	realmOf(t, f, s, name, identity.Owner(s), "")
	got, _ := f.GetRealm(ctx, name)
	if out, _ := r.ownRealm(ctx, markDropped{f}, s, sp, got); out != nil {
		t.Fatalf("taken: %v", out.Attributes)
	}
	if reason, msg := identityReason(s); reason == "" || !strings.Contains(msg, "cannot mark realm "+name) {
		t.Fatalf("%s %q, want the problem of the mark", reason, msg)
	}
	done, marked, err := stampRealmWith(ctx, markDropped{f}, s, identity.RecordOn(s.Status.ManagedIdentity, sp), identity.Stamping(sp),
		name)
	if done || marked || err == nil {
		t.Fatalf("the marking pass: done %v, marked %v, %v: want open", done, marked, err)
	}
}
