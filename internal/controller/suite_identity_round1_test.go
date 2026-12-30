/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of round 1 of the reviews of decision I (head 1dbec8a2): each MUST and SHOULD with the probe that showed it, turned
// into an assertion.
//
// Adopted from lsn-main's probes of round 1 (zz_r1_probe_test.go, zz_r1_probe2_test.go, zz_r1_probe3_test.go, zz_r2_probe_test.go)
// and from the proofs of lsn-security's reviewers A and B (zz_rev_a_test.go, zz_rev_b_test.go). Adapted anchors: the fixtures of
// this package (kindsSuite, stampingFixture, markWorld, realmOf, failOnOp); the platforms hold a first start (M2); a probe that only
// logged asserts the behaviour that the fold gives; reviewer B's helpers are inlined.

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// syncWorld is a platform p whose Keycloak is ready and whose marking state is st (with its first start), a Suite ns/acme (UID
// uidMine) made at created, and in f its default realm with attrs (nil: no realm), holding the identity sync client of Messages
// and the client docs, both tagged with the Suite.
func syncWorld(t *testing.T, created time.Time, st *lasuitev1alpha1.IdentityStamping, attrs map[string]string) (*SuiteReconciler,
	*lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform, *updateRecorder) {
	t.Helper()
	return syncWorldOf(t, created, st, attrs, nil)
}

// syncWorldOf is syncWorld with edit, when set, applied to the Suite before the client holds it.
func syncWorldOf(t *testing.T, created time.Time, st *lasuitev1alpha1.IdentityStamping, attrs map[string]string,
	edit func(*lasuitev1alpha1.Suite)) (*SuiteReconciler, *lasuitev1alpha1.Suite, *lasuitev1alpha1.SuitePlatform, *updateRecorder) {
	t.Helper()
	ctx := context.Background()
	s, sp := kindsSuite()
	if edit != nil {
		edit(s)
	}
	s.UID = types.UID(uidMine)
	s.CreationTimestamp = metav1.NewTime(created)
	s.Finalizers = []string{lasuitev1alpha1.Finalizer}
	sp.Spec.Namespace = "plat"
	sp.Spec.Identity.Keycloak.Managed = true
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled, Message: "ready"})
	if st != nil {
		st.Key = identity.StampKey(sp)
		first := st.Since
		sp.Status.IdentityFirstStart = &first
	}
	sp.Status.IdentityStamping = st
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "plat", Name: identity.OperatorClientSecretName(sp.Name)},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-p"), keyClientSecret: []byte("fake")}}
	scheme := recordScheme(t)
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, sec).WithStatusSubresource(s, sp).Build()
	f := &updateRecorder{Fake: keycloak.NewFake()}
	r := &SuiteReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(50),
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }}
	if attrs != nil {
		realm := identity.RealmName(s)
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: realm, Enabled: true, Attributes: attrs}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{identity.IdentitySyncClientID, "docs"} {
			if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: id, Enabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: identity.Owner(s)}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.Calls = nil
	return r, s, sp, f
}

// syncLeft tells whether the identity sync client of Messages is still in realm.
func syncLeft(f *updateRecorder, realm string) bool {
	return f.ClientByClientID(realm, identity.IdentitySyncClientID) != nil
}

// onlySyncDeleted tells that the only write in realm among calls is the delete of the identity sync client, whose ID was syncID: no
// update of the realm, no client made, changed or deleted but that one.
func onlySyncDeleted(calls []string, realm, syncID string) bool {
	for _, c := range calls {
		switch {
		case c == "delete client "+syncID+" in realm "+realm:
		case strings.HasPrefix(c, "update realm "), strings.HasPrefix(c, "delete "), strings.HasPrefix(c, "create client"),
			strings.HasPrefix(c, "update client"), strings.HasPrefix(c, "create realm"):
			return false
		}
	}
	return true
}

// TestR1ARefusedSuiteRevokesOnlyTheSyncClientOfAKeptRealm holds ruling A of round 2 (it flips M1 of round 1, lsn-main's probes
// R1-1 and R2-3, reviewer A's P1 and reviewer B's B6, for that client only): a Suite made again under the name, refused on the
// realm that the former Suite kept (marked with its UID, or kept before v0.12 once the marking is complete), revokes there the
// identity sync client of Messages tagged with the name, an unused credential with manage-users, on the first pass of the left
// path and in revokeIdentitySync itself, without reading the realm. That delete is the only write: the client docs of the former
// Suite stays, and the realm is not written.
func TestR1ARefusedSuiteRevokesOnlyTheSyncClientOfAKeptRealm(t *testing.T) {
	ctx := context.Background()
	for name, mark := range map[string]string{"marked by the former Suite": uidOther, "kept before v0.12": ""} {
		attrs := map[string]string{keycloak.ManagedAttribute: "ns/acme"}
		if mark != "" {
			attrs[identity.StampAttribute] = mark
		}
		for _, via := range []string{"reconcileLeftIdentity", "revokeIdentitySync"} {
			r, s, sp, f := syncWorld(t, markT0.Add(time.Hour), complete(), attrs)
			realm := identity.RealmName(s)
			if own, _ := realmOwnership(mustRealm(t, f.Fake, realm), s, sp, nil); own != identity.NotOwned {
				t.Fatalf("%s: the premise fails: %v", name, own)
			}
			syncID := f.ClientByClientID(realm, identity.IdentitySyncClientID).ID
			var err error
			if via == "reconcileLeftIdentity" {
				_, err = r.reconcileLeftIdentity(ctx, s, sp)
			} else {
				_, err = r.revokeIdentitySync(ctx, s, sp)
			}
			if err != nil {
				t.Fatalf("%s, %s: %v", name, via, err)
			}
			if syncLeft(f, realm) || f.ClientByClientID(realm, "docs") == nil {
				t.Errorf("%s, %s: sync client left %v, docs %v (calls %v)", name, via, syncLeft(f, realm),
					f.ClientByClientID(realm, "docs") != nil, f.Calls)
			}
			if len(f.updates) != 0 || !onlySyncDeleted(f.Calls, realm, syncID) {
				t.Errorf("%s, %s: another write in the kept realm: %v", name, via, f.Calls)
			}
		}
	}
}

// TestR1TheSyncClientGoesFromEveryRealmTheSuiteNames holds ruling A of round 2: the identity sync client of Messages, exact client
// ID and exact tag of the Suite, goes from every realm that the Suite names on this Keycloak, without a read of the realm, whatever
// its mark or tag and whether or not the marking has begun; nothing else is written. A client of another client ID or another tag
// stays. The flag is set only once a new list shows it gone; a list that fails sets none.
func TestR1TheSyncClientGoesFromEveryRealmTheSuiteNames(t *testing.T) {
	ctx := context.Background()
	begun := func() *lasuitev1alpha1.IdentityStamping {
		return &lasuitev1alpha1.IdentityStamping{Since: metav1.NewTime(markT0)}
	}
	for name, c := range map[string]struct {
		st    *lasuitev1alpha1.IdentityStamping
		attrs map[string]string
	}{
		"tagged and marked with the Suite": {complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme",
			identity.StampAttribute: uidMine}},
		"tagged, unmarked, inside the window":     {begun(), map[string]string{keycloak.ManagedAttribute: "ns/acme"}},
		"tagged, unmarked, the marking not begun": {nil, map[string]string{keycloak.ManagedAttribute: "ns/acme"}},
		"a realm of the team, no tag":             {complete(), map[string]string{"frontendUrl": "https://sso.example.org"}},
		"tagged with another Suite":               {complete(), map[string]string{keycloak.ManagedAttribute: "ns/other"}},
		"tagged by the operator v0.5":             {complete(), map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}},
	} {
		r, s, sp, f := syncWorld(t, markT0.Add(-time.Hour), c.st, c.attrs)
		realm := identity.RealmName(s)
		syncID := f.ClientByClientID(realm, identity.IdentitySyncClientID).ID
		for id, owner := range map[string]string{identity.IdentitySyncClientID + "-x": identity.Owner(s), "x-sync": "ns/other"} {
			if _, err := f.CreateClient(ctx, realm, keycloak.OIDCClient{ClientID: id,
				Attributes: map[string]string{keycloak.ManagedAttribute: owner}}); err != nil {
				t.Fatal(err)
			}
		}
		f.Calls = nil
		if _, err := r.revokeIdentitySync(ctx, s, sp); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if syncLeft(f, realm) {
			t.Errorf("%s: the identity sync client stays (calls %v)", name, f.Calls)
		}
		for _, id := range []string{"docs", identity.IdentitySyncClientID + "-x", "x-sync"} {
			if f.ClientByClientID(realm, id) == nil {
				t.Errorf("%s: the client %s went", name, id)
			}
		}
		if slicesHasPrefix(f.Calls, "read realm ") || len(f.updates) != 0 || !onlySyncDeleted(f.Calls, realm, syncID) {
			t.Errorf("%s: a read or another write of the realm: %v", name, f.Calls)
		}
		if rec := s.Status.ManagedIdentity; rec == nil || !rec.IdentitySyncRevoked {
			t.Errorf("%s: the flag is not set once the client is gone", name)
		}
	}
	// A list that fails: no flag, and the next pass asks again.
	r, s, sp, f := syncWorld(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"})
	failOnOp(f.Fake, "list the clients of realm "+identity.RealmName(s), &keycloak.Error{Status: http.StatusServiceUnavailable})
	if after, err := r.revokeIdentitySync(ctx, s, sp); err != nil || after == 0 {
		t.Errorf("a failed list: %v %v, want a retry", after, err)
	}
	if rec := s.Status.ManagedIdentity; rec != nil && rec.IdentitySyncRevoked {
		t.Error("the flag is set after a failed list")
	}
}

// slicesHasPrefix tells whether one of calls starts with prefix.
func slicesHasPrefix(calls []string, prefix string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// TestR1AKeyChangeNeverReopensTheWindow holds M2 on the Suite side (lsn-main's probe R1-2, reviewer A's Q3): a Suite made after the
// first start, refused on a realm kept before v0.12, stays refused when the platform names its Keycloak again under another URL (a
// new key, a new start): ownRealm takes nothing, and the pass does not mark the realm.
func TestR1AKeyChangeNeverReopensTheWindow(t *testing.T) {
	ctx := context.Background()
	old := stampNow
	t.Cleanup(func() { stampNow = old })
	r, s, sp, f := markWorld(t, markT0.Add(time.Hour), nil)
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
		URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementManaged}}
	first := metav1.NewTime(markT0)
	sp.Status.IdentityFirstStart = &first
	sp.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(sp), Since: first, Complete: true}
	name := identity.RealmName(s)
	realmOf(t, f, s, name, identity.Owner(s), "")
	if out, err := r.ownRealm(ctx, f, s, sp, mustRealm(t, f.Fake, name)); err != nil || out != nil {
		t.Fatalf("before the edit: taken %v %v", out, err)
	}
	for _, url := range []string{"https://sso.example.org:443", "https://sso.example.org/"} {
		sp.Spec.Identity.Keycloak.External.URL = url
		stampNow = func() time.Time { return markT0.Add(3 * time.Hour) }
		st, ok := ensureStampStart(ctx, sp)
		if !ok || st.Since == nil || st.Complete || !st.FirstStart.Equal(markT0) {
			t.Fatalf("%s: the new start %+v %v", url, st, ok)
		}
		if out, err := r.ownRealm(ctx, f, s, sp, mustRealm(t, f.Fake, name)); err == nil && out != nil {
			t.Errorf("%s: taken with no entry after the edit, mark %q", url, out.Attributes[identity.StampAttribute])
		}
		if done, marked, err := stampRealmWith(ctx, f, s, nil, st, name); marked || !done || err != nil {
			t.Errorf("%s: the pass: done %v marked %v %v", url, done, marked, err)
		}
	}
	if m, ok := mustRealm(t, f.Fake, name).Attributes[identity.StampAttribute]; ok {
		t.Errorf("the realm got the mark %q", m)
	}
}

// TestR1TheFirstStartHoldsAcrossKeycloaks holds M2 on the platform side (lsn-main's probe R1-3, reviewer B's B3): whatever the
// platform names afterwards (an alias with :443, managed to external and back, A-B-A), its own passes never mark a realm kept before
// v0.12 for a Suite made after the first start, and the first start never moves; a Suite made before it keeps its window on the new
// Keycloak until that one is complete.
func TestR1TheFirstStartHoldsAcrossKeycloaks(t *testing.T) {
	ctx := context.Background()
	external := func(url string) lasuitev1alpha1.KeycloakSpec {
		return lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{URL: url,
			RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}}
	}
	for name, moves := range map[string][]lasuitev1alpha1.KeycloakSpec{
		"an alias with :443":  {external("https://sso.example.org"), external("https://sso.example.org:443")},
		"managed to external": {external("https://sso.example.org")},
		"A-B-A":               {external("https://sso.example.org"), external("https://other.example.org"), external("https://sso.example.org")},
	} {
		young := stampSuiteOf("young", uidYoung, stampT0.Add(5*time.Minute)) // made after the first start
		older := stampSuiteOf("older", uidOld, stampT0.Add(-time.Hour))      // made before it
		r, cl, f, sp, _ := stampingFixture(t, young, older)
		stampRealmOf(t, f, young)
		stampPass(ctx, t, r, sp)
		if !sp.Status.IdentityStamping.Complete {
			t.Fatalf("%s: the first Keycloak is not complete", name)
		}
		if _, marked := markOf(t, f, identity.RealmName(young)); marked {
			t.Fatalf("%s: the young Suite was marked on the first Keycloak", name)
		}
		stampRealmOf(t, f, older) // a realm of the older Suite that the new Keycloak shows, unmarked
		for i, kc := range moves {
			stampNow = func() time.Time { return stampT0.Add(time.Duration(i+1) * time.Hour) }
			sp.Spec.Identity.Keycloak = kc
			if err := cl.Update(ctx, sp); err != nil {
				t.Fatal(err)
			}
			if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
				t.Fatal(err)
			}
			stampPass(ctx, t, r, sp) // writes the start of that Keycloak
			stampPass(ctx, t, r, sp) // reads it back, marks
			if at := identity.FirstStart(sp); at == nil || !at.Equal(stampT0) {
				t.Fatalf("%s, move %d: the first start moved: %v", name, i, at)
			}
			if m, marked := markOf(t, f, identity.RealmName(young)); marked {
				t.Errorf("%s, move %d: the pass marked the realm of a Suite made after the first start (%q)", name, i, m)
			}
		}
		if m, _ := markOf(t, f, identity.RealmName(older)); m != uidOld {
			t.Errorf("%s: the Suite made before the first start: mark %q, want its UID", name, m)
		}
	}
}

// TestR1TheFirstStartIsTheEarliestOfTheCluster holds M2 with lsn-main's additions and ruling C of round 2: the first start of a
// platform is the earliest of now and of the first start of every other SuitePlatform of the cluster, whatever its Keycloak, read
// live and whole (continue tokens); a value of another platform that does not parse never counts; a list that fails, or that does
// not show the platform itself, writes nothing, and nothing is marked; once written it never moves later. Complete is not
// inherited: the second platform marks its own Suites made before that time.
func TestR1TheFirstStartIsTheEarliestOfTheCluster(t *testing.T) {
	ctx := context.Background()
	old := stampNow
	t.Cleanup(func() { stampNow = old })
	onKeycloak := func(name, url string) *lasuitev1alpha1.SuitePlatform {
		sp := externalPlatform(lasuitev1alpha1.RealmManagementManaged)
		sp.Name, sp.UID, sp.Spec.Namespace = name, types.UID("uid-"+name), "lasuite-"+name
		sp.Spec.Identity.Keycloak.External.URL = url
		return sp
	}
	first := onKeycloak("first", "https://sso.example.org")
	firstAt := metav1.NewTime(stampT0)
	first.Status.IdentityFirstStart = &firstAt
	garbage := onKeycloak("garbage", "https://sso.example.org")
	garbage.Annotations = map[string]string{identity.AnnotationFirstStart: "2020-01-01"}
	elsewhere := onKeycloak("elsewhere", "https://other.example.org")
	elsewhereAt := metav1.NewTime(stampT0.Add(-24 * time.Hour))
	elsewhere.Status.IdentityFirstStart = &elsewhereAt
	second := onKeycloak("second", "https://sso.example.org")
	build := func(funcs *interceptor.Funcs) (*SuitePlatformReconciler, client.Client) {
		scheme := recordScheme(t)
		objs := []client.Object{first.DeepCopy(), garbage.DeepCopy(), elsewhere.DeepCopy(), second.DeepCopy()}
		b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(objs...)
		if funcs != nil {
			b = b.WithInterceptorFuncs(*funcs)
		}
		cl := b.Build()
		return &SuitePlatformReconciler{Client: cl, Scheme: scheme}, cl
	}
	stampNow = func() time.Time { return stampT0.Add(3 * time.Hour) }

	// A list that fails: nothing is written.
	r, _ := build(&interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
		return errors.New("refused")
	}})
	sp := second.DeepCopy()
	r.ensureFirstStart(ctx, sp)
	if sp.Status.IdentityFirstStart != nil || sp.Annotations[identity.AnnotationFirstStart] != "" {
		t.Fatalf("a failed list wrote a first start: %v %v", sp.Status.IdentityFirstStart, sp.Annotations)
	}
	// A list that does not show the platform itself: nothing is written (ruling C).
	r, _ = build(&interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if err := c.List(ctx, list, o...); err != nil {
			return err
		}
		if l, ok := list.(*lasuitev1alpha1.SuitePlatformList); ok {
			l.Items = slices.DeleteFunc(l.Items, func(x lasuitev1alpha1.SuitePlatform) bool { return x.Name == "second" })
		}
		return nil
	}})
	sp = second.DeepCopy()
	r.ensureFirstStart(ctx, sp)
	if sp.Status.IdentityFirstStart != nil {
		t.Fatalf("a list without the platform itself wrote a first start: %v", sp.Status.IdentityFirstStart)
	}
	if st := identity.Stamping(sp); st.FirstStart != nil {
		t.Fatalf("a first start after a failed list: %v", st.FirstStart)
	}

	// Pages of one platform: the continue token is followed.
	pages := 0
	r, cl := build(&interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList,
		o ...client.ListOption) error {
		if _, ok := list.(*lasuitev1alpha1.SuitePlatformList); !ok {
			return c.List(ctx, list, o...)
		}
		all := &lasuitev1alpha1.SuitePlatformList{}
		if err := c.List(ctx, all); err != nil {
			return err
		}
		opts := (&client.ListOptions{}).ApplyOptions(o)
		at := 0
		if opts.Continue != "" {
			at = int(opts.Continue[0] - '0')
		}
		out := list.(*lasuitev1alpha1.SuitePlatformList)
		out.Items = all.Items[at : at+1]
		if at+1 < len(all.Items) {
			out.Continue = string(rune('0' + at + 1))
		}
		pages++
		return nil
	}})
	sp = &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKey{Name: "second"}, sp); err != nil {
		t.Fatal(err)
	}
	r.ensureFirstStart(ctx, sp)
	if pages != 4 {
		t.Errorf("%d pages read, want 4", pages)
	}
	// The earliest of the cluster: the platform on another Keycloak counts too (ruling C), garbage does not.
	if at := identity.FirstStart(sp); at == nil || !at.Equal(elsewhereAt.Time) {
		t.Fatalf("the first start of the second platform: %v, want the earliest of the cluster (%v)", at, elsewhereAt.Time)
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := cl.Get(ctx, client.ObjectKey{Name: "second"}, live); err != nil {
		t.Fatal(err)
	}
	if got := live.Annotations[identity.AnnotationFirstStart]; got != elsewhereAt.UTC().Format(time.RFC3339) {
		t.Fatalf("the annotation %q", got)
	}

	// Never moved later: a later pass, a later first start of another platform.
	stampNow = func() time.Time { return stampT0.Add(9 * time.Hour) }
	r.ensureFirstStart(ctx, sp)
	if at := identity.FirstStart(sp); !at.Equal(elsewhereAt.Time) {
		t.Fatalf("the first start moved to %v", at)
	}

	// Complete is not inherited, and the window is the first start: a Suite of the second platform made between the two is not
	// eligible, one made before is.
	sp.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(sp),
		Since: metav1.NewTime(stampT0.Add(3 * time.Hour))}
	if identity.StampKey(sp) != identity.StampKey(first) {
		t.Fatal("the platforms do not share the Keycloak")
	}
	st := identity.Stamping(sp)
	if st.Complete {
		t.Fatal("complete inherited")
	}
	between := stampSuiteOf("between", uidNear, stampT0.Add(-time.Hour)) // after the earliest first start of the cluster
	before := stampSuiteOf("before", uidOld, elsewhereAt.Add(-time.Hour))
	if identity.LegacyEligible(between, st) || !identity.LegacyEligible(before, st) {
		t.Errorf("eligible: made after the earliest first start %v, before it %v", identity.LegacyEligible(between, st),
			identity.LegacyEligible(before, st))
	}
}

// failingDetector fails the detection of the platform: the pass stops before its namespace and its Keycloak.
type failingDetector struct{}

func (failingDetector) Detect(context.Context) (lasuitev1alpha1.PlatformType, error) {
	return "", errors.New("no discovery")
}

// TestR1TheFirstStartOfAPlatformThatWaits holds M2: the first start is written at the first pass of the platform, before anything
// that may stop it (a platform blocked at the upgrade), and whatever it does with the realms (None). Unblocked hours later, or moved
// to Managed, it marks nothing for a Suite made in between.
func TestR1TheFirstStartOfAPlatformThatWaits(t *testing.T) {
	ctx := context.Background()
	for name, edit := range map[string]func(*lasuitev1alpha1.SuitePlatform){
		"blocked at the upgrade": func(*lasuitev1alpha1.SuitePlatform) {},
		"under None": func(sp *lasuitev1alpha1.SuitePlatform) {
			sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
				URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		},
	} {
		young := stampSuiteOf("young", uidYoung, stampT0.Add(time.Hour))
		r, cl, f, sp, _ := newStampingFixture(t, nil, young)
		edit(sp)
		if err := cl.Update(ctx, sp); err != nil {
			t.Fatal(err)
		}
		r.Detector = failingDetector{}
		if _, err := r.reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(sp)}); err == nil {
			t.Fatalf("%s: the pass did not stop", name)
		}
		live := &lasuitev1alpha1.SuitePlatform{}
		if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), live); err != nil {
			t.Fatal(err)
		}
		if at := identity.FirstStart(live); at == nil || !at.Equal(stampT0) {
			t.Fatalf("%s: the first start of a pass that stopped: %v", name, at)
		}
		// Hours later: unblocked, and managing the realms.
		*sp = *live
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementManaged,
			AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}}
		if err := cl.Update(ctx, sp); err != nil {
			t.Fatal(err)
		}
		stampRealmOf(t, f, young)
		stampNow = func() time.Time { return stampT0.Add(5 * time.Hour) }
		stampPass(ctx, t, r, sp)
		stampPass(ctx, t, r, sp)
		if st := sp.Status.IdentityStamping; st == nil || !st.Complete {
			t.Fatalf("%s: not complete: %+v", name, st)
		}
		if m, marked := markOf(t, f, identity.RealmName(young)); marked {
			t.Errorf("%s: a Suite made after the first start got the mark %q", name, m)
		}
	}
}

// TestR1TheFirstStartIsReadBackBeforeAnyMark holds C8 for the first start (M2): a first start that the API server does not hold
// yet, or holds with another time, marks nothing.
func TestR1TheFirstStartIsReadBackBeforeAnyMark(t *testing.T) {
	ctx := context.Background()
	older := stampSuiteOf("older", uidOld, stampT0.Add(-time.Hour))
	r, _, f, sp, _ := stampingFixture(t, older)
	stampRealmOf(t, f, older)
	other := metav1.NewTime(stampT0.Add(-time.Minute))
	sp.Status.IdentityFirstStart = &other // in memory only: the API server holds stampT0
	if r.stampAfterBootstrap(ctx, sp, stampConfig) {
		t.Fatal("complete")
	}
	if len(f.Calls) != 0 {
		t.Fatalf("Keycloak was asked %v, want nothing", f.Calls)
	}
}

// TestR1AnOversizedRealmCompletesTheMarking holds M3 (reviewer A's oversized realm, reviewer B's B2): the realm asked, over the bounds
// of the operator, counts as done, and a realm admin of a tenant realm cannot hold the marking of the platform open; a 200 for
// another realm, or an answer that is not the realm, keeps it open.
func TestR1AnOversizedRealmCompletesTheMarking(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		err      *keycloak.Error
		complete bool
	}{
		"more attributes than the operator reads": {&keycloak.Error{Status: http.StatusOK, Message: "the answer is not realm",
			Oversized: true}, true},
		"an answer that is not the realm": {&keycloak.Error{Status: http.StatusOK, Message: "the answer is not realm"}, false},
	} {
		held := stampSuiteOf("held", uidOld, stampT0.Add(-time.Hour))
		other := stampSuiteOf("other", uidNear, stampT0.Add(-time.Hour))
		r, _, f, sp, _ := stampingFixture(t, held, other)
		stampRealmOf(t, f, held)
		stampRealmOf(t, f, other)
		failOnOp(f, "read realm "+identity.RealmName(held), c.err)
		stampPass(ctx, t, r, sp)
		if sp.Status.IdentityStamping.Complete != c.complete {
			t.Errorf("%s: complete %v, want %v", name, sp.Status.IdentityStamping.Complete, c.complete)
		}
		f.Fail = nil
		if m, _ := markOf(t, f, identity.RealmName(other)); m != uidNear {
			t.Errorf("%s: the other realm: mark %q", name, m)
		}
	}
	// The read of a realm by the operator over the bounds, without the platform: done, not marked.
	young := stampSuiteOf("young", uidYoung, stampT0.Add(time.Hour))
	f := keycloak.NewFake()
	realm := identity.RealmName(young)
	if err := f.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(young))); err != nil {
		t.Fatal(err)
	}
	failOnOp(f, "read realm "+realm, &keycloak.Error{Status: http.StatusOK, Oversized: true})
	since := stampT0
	if done, marked, err := stampRealmWith(ctx, f, young, nil, identity.StampState{Since: &since, FirstStart: &since}, realm); !done ||
		marked || err != nil {
		t.Errorf("an oversized realm: done %v marked %v %v", done, marked, err)
	}
}

// TestR1ATransient4xxKeepsTheMarkingOpen holds S1 (lsn-main's probe R2-1, reviewer A's 429, reviewer B's B1): 401, 408, 425 and 429
// on the read of the realm of an eligible Suite keep the marking open, as a 5xx; another 4xx is a refusal for good.
func TestR1ATransient4xxKeepsTheMarkingOpen(t *testing.T) {
	ctx := context.Background()
	for status, complete := range map[int]bool{http.StatusUnauthorized: false, http.StatusRequestTimeout: false,
		http.StatusTooEarly: false, http.StatusTooManyRequests: false, http.StatusBadRequest: true, http.StatusForbidden: true} {
		old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
		r, _, f, sp, _ := stampingFixture(t, old)
		stampRealmOf(t, f, old)
		failOnOp(f, "read realm "+identity.RealmName(old), &keycloak.Error{Status: status})
		stampPass(ctx, t, r, sp)
		if sp.Status.IdentityStamping.Complete != complete {
			t.Errorf("%d: complete %v, want %v", status, sp.Status.IdentityStamping.Complete, complete)
		}
		f.Fail = nil
		if !complete {
			stampPass(ctx, t, r, sp)
			if m, _ := markOf(t, f, identity.RealmName(old)); m != uidOld {
				t.Errorf("%d: once the read works: mark %q", status, m)
			}
		}
	}
}

// TestR1APassMarksOnlyARealmThatTheSuiteUses holds M4 (reviewer B's B4): the realm of the spec is marked only for a Suite that uses
// the managed identity of the platform, or whose record on that Keycloak names it.
func TestR1APassMarksOnlyARealmThatTheSuiteUses(t *testing.T) {
	ctx := context.Background()
	none := stampSuiteOf("none", uidOld, stampT0.Add(-time.Hour)) // no app signs in
	none.Spec.Apps = lasuitev1alpha1.SuiteApps{}
	team := stampSuiteOf("team", uidNear, stampT0.Add(-time.Hour)) // connects to the provider of its team
	team.Spec.Identity.External = &lasuitev1alpha1.ExternalOIDC{IssuerURL: "https://idp.example.com/realms/team"}
	uses := stampSuiteOf("uses", uidYoung, stampT0.Add(-time.Hour))
	r, _, f, sp, _ := stampingFixture(t, none, team, uses)
	for _, s := range []*lasuitev1alpha1.Suite{none, team, uses} {
		stampRealmOf(t, f, s)
	}
	stampPass(ctx, t, r, sp)
	for _, s := range []*lasuitev1alpha1.Suite{none, team} {
		if m, marked := markOf(t, f, identity.RealmName(s)); marked {
			t.Errorf("%s: a realm that the Suite does not use got the mark %q", s.Name, m)
		}
	}
	if m, _ := markOf(t, f, identity.RealmName(uses)); m != uidYoung {
		t.Errorf("the Suite that uses the managed identity: mark %q", m)
	}
	if !sp.Status.IdentityStamping.Complete {
		t.Error("not complete")
	}
	got := mustRealm(t, f, identity.RealmName(none))
	if own, mark := identity.RealmOwnership(got, none, identity.Stamping(sp), nil); own != identity.NotOwned ||
		mark != identity.StampKeptBeforeV012 {
		t.Errorf("after the flag the unmarked realm is %v %q, want kept before v0.12", own, mark)
	}
}

// TestR1MasterIsNeverRead holds S3 (lsn-main's probe R2-2): a Suite that names master: the pass neither reads nor writes it.
func TestR1MasterIsNeverRead(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	old.Spec.Identity.Realm = keycloak.MasterRealm
	r, _, f, sp, _ := stampingFixture(t, old)
	f.SetRealmSettings(keycloak.MasterRealm, func(x *keycloak.Realm) { x.Attributes[keycloak.ManagedAttribute] = identity.Owner(old) })
	f.Calls = nil
	stampPass(ctx, t, r, sp)
	for _, op := range f.Calls {
		if strings.HasSuffix(op, " "+keycloak.MasterRealm) {
			t.Errorf("master was asked: %v", f.Calls)
		}
	}
}

// TestR1AHungKeycloakStopsThePass holds S2 (lsn-main's probe R2-5): a Keycloak that does not answer costs one timeout per pass.
func TestR1AHungKeycloakStopsThePass(t *testing.T) {
	ctx := context.Background()
	suites := make([]*lasuitev1alpha1.Suite, 0, 5)
	for i := 0; i < 5; i++ {
		suites = append(suites, stampSuiteOf("s"+string(rune('a'+i)), "1111111"+string(rune('a'+i))+"-1111-1111-1111-111111111111",
			stampT0.Add(-time.Hour)))
	}
	r, _, f, sp, _ := stampingFixture(t, suites...)
	f.Fail = func(op string) error {
		if strings.HasPrefix(op, "read realm ") {
			return context.DeadlineExceeded
		}
		return nil
	}
	f.Calls = nil
	stampPass(ctx, t, r, sp)
	reads := 0
	for _, op := range f.Calls {
		if strings.HasPrefix(op, "read realm ") {
			reads++
		}
	}
	if reads != 1 || sp.Status.IdentityStamping.Complete {
		t.Errorf("%d reads that got no answer in one pass, complete %v: want 1, not complete", reads,
			sp.Status.IdentityStamping.Complete)
	}
}

// TestR1EachRealmIsReadOncePerPass holds S2: a realm that several Suites name is read once in a pass, and read again after a write.
func TestR1EachRealmIsReadOncePerPass(t *testing.T) {
	ctx := context.Background()
	a := stampSuiteOf("a", uidOld, stampT0.Add(-time.Hour))
	a.Spec.Identity.Realm = "shared"
	b := stampSuiteOf("b", uidNear, stampT0.Add(-time.Hour))
	b.Spec.Identity.Realm = "shared"
	r, _, f, sp, _ := stampingFixture(t, a, b)
	if err := f.CreateRealm(ctx, identity.DesiredRealm("shared", identity.Owner(a))); err != nil {
		t.Fatal(err)
	}
	f.Calls = nil
	stampPass(ctx, t, r, sp)
	reads := 0
	for _, op := range f.Calls {
		if op == "read realm shared" {
			reads++
		}
	}
	// One read, a fresh read before the mark of a (item 2 of round 2: the pass remembers no realm whole), the mark, the read of
	// the mark (markRealm), and none for b.
	if reads != 3 || len(realmWrites(f)) != 1 {
		t.Errorf("calls %v: want the realm read once, again fresh before its mark, written once, read again once", f.Calls)
	}
	if m, _ := markOf(t, f, "shared"); m != uidOld {
		t.Errorf("mark %q", m)
	}
}

// TestStampingReadsTheRealmsOncePerRetry holds S2: while the marking is incomplete, the realms are read at most once per
// stampingRetry, at once on another Keycloak; the memo goes once the marking is complete.
func TestStampingReadsTheRealmsOncePerRetry(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, cl, f, sp, _ := stampingFixture(t, old)
	stampRealmOf(t, f, old)
	failOnOp(f, "read realm "+identity.RealmName(old), &keycloak.Error{Status: http.StatusServiceUnavailable})
	reads := func() int {
		n := 0
		for _, op := range f.Calls {
			if strings.HasPrefix(op, "read realm ") {
				n++
			}
		}
		f.Calls = nil
		return n
	}
	stampPassKeepingTheMemo(ctx, t, r, sp)
	if n := reads(); n != 1 {
		t.Fatalf("the first pass read %d realms", n)
	}
	stampNow = func() time.Time { return stampT0.Add(stampingRetry - time.Second) }
	stampPassKeepingTheMemo(ctx, t, r, sp)
	if n := reads(); n != 0 {
		t.Errorf("a pass inside the retry read %d realms", n)
	}
	stampNow = func() time.Time { return stampT0.Add(stampingRetry) }
	stampPassKeepingTheMemo(ctx, t, r, sp)
	if n := reads(); n != 1 {
		t.Errorf("a pass after the retry read %d realms", n)
	}
	// Another Keycloak: at once.
	sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{URL: "https://sso.example.org",
		RealmManagement: lasuitev1alpha1.RealmManagementManaged, AdminSecretRef: &corev1.LocalObjectReference{Name: "kc-admin"}}}
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	stampPassKeepingTheMemo(ctx, t, r, sp) // writes the start of that Keycloak
	stampPassKeepingTheMemo(ctx, t, r, sp)
	if n := reads(); n != 1 {
		t.Errorf("a pass on another Keycloak read %d realms", n)
	}
	f.Fail = nil
	stampNow = func() time.Time { return stampT0.Add(2 * stampingRetry) }
	stampPassKeepingTheMemo(ctx, t, r, sp)
	if !sp.Status.IdentityStamping.Complete {
		t.Fatal("not complete")
	}
	if _, ok := r.stampPasses.Load(sp.UID); ok {
		t.Error("the memo stays once complete")
	}
}

// TestR1ADeletionWaitsWhileTheMarkingHasNotBegun holds M5 (lsn-main's probe R2-4): a deleted Suite with no record (before v0.12),
// on a platform that has not begun the marking, is held, its clients kept; once its namespace goes away past the bound, it is
// released with the Warning and no entry: the realm of its spec is a look (M1 of round 4, which R3-3 of round 3 holds here too). Its
// realm is never deleted.
func TestR1ADeletionWaitsWhileTheMarkingHasNotBegun(t *testing.T) {
	ctx := context.Background()
	for name, going := range map[string]bool{"held": false, "released past the bound": true} {
		s, _ := kindsSuite()
		s.UID = types.UID(uidMine)
		deleted := metav1.NewTime(time.Now().Add(-time.Hour))
		s.DeletionTimestamp, s.Finalizers = &deleted, []string{lasuitev1alpha1.Finalizer}
		sp := newSuitePlatform("p")
		// Its Keycloak is ready: the cleanup reaches the realm (a Keycloak that is not ready is a look that never holds).
		meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
			Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled, Message: "ready"})
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: identity.OperatorClientSecretName("p")},
			Data: map[string][]byte{keyClientID: []byte("lsn-operator"), keyClientSecret: []byte("op-secret")}}
		scheme := recordScheme(t)
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(s, sp, sec).WithStatusSubresource(s, sp).Build()
		f := &updateRecorder{Fake: keycloak.NewFake()}
		r := &SuiteReconciler{Client: cl, Scheme: scheme, Recorder: events.NewFakeRecorder(20),
			NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }}
		realm := identity.RealmName(s)
		realmOf(t, f, s, realm, identity.Owner(s), "")
		var since *time.Time
		if going {
			at := time.Now().Add(-time.Hour)
			since = &at
		}
		err := r.cleanUpIdentityOf(ctx, s, sp, since)
		stored := &lasuitev1alpha1.SuitePlatform{}
		if gerr := cl.Get(ctx, client.ObjectKey{Name: sp.Name}, stored); gerr != nil {
			t.Fatal(gerr)
		}
		if f.ClientByClientID(realm, "docs") == nil || !f.HasRealm(realm) {
			t.Errorf("%s: a client or the realm went", name)
		}
		if !going && !warned(r.Recorder.(*events.FakeRecorder), "IdentityCleanupWaiting") {
			t.Errorf("%s: no Warning says why the deletion waits (A7 of round 2)", name)
		}
		switch {
		case !going && err == nil:
			t.Errorf("%s: released at once", name)
		case !going && len(stored.Status.IdentityResiduals) != 0:
			t.Errorf("%s: entries %v", name, stored.Status.IdentityResiduals)
		case going && err != nil:
			t.Errorf("%s: %v", name, err)
		case going && len(stored.Status.IdentityResiduals) != 0:
			t.Errorf("%s: entries %+v, want none", name, stored.Status.IdentityResiduals)
		case going && !warned(r.Recorder.(*events.FakeRecorder), "IdentityLeftUntouched"):
			t.Errorf("%s: released with no Warning", name)
		}
	}
}
