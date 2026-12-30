/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

var stampT0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// stampSuiteOf is a Suite of platform p, in namespace team, created at created.
func stampSuiteOf(name, uid string, created time.Time) *lasuitev1alpha1.Suite {
	s, _ := kindsSuite()
	s.Namespace, s.Name, s.UID = "team", name, types.UID(uid)
	s.Spec.PlatformRef.Name = "p"
	s.CreationTimestamp = metav1.NewTime(created)
	s.Status = lasuitev1alpha1.SuiteStatus{}
	return s
}

// stampingFixture is a platform p that manages the realms, with a ready Keycloak (f) and the client of the operator, and suites. The
// marking has begun at stampT0, and the API server holds that start (a first pass wrote it): the passes of the specs read it back.
func stampingFixture(t *testing.T, suites ...*lasuitev1alpha1.Suite) (*SuitePlatformReconciler, client.Client, *keycloak.Fake,
	*lasuitev1alpha1.SuitePlatform, *events.FakeRecorder) {
	t.Helper()
	r, cl, f, sp, rec := newStampingFixture(t, nil, suites...)
	ctx := context.Background()
	r.ensureFirstStart(ctx, sp)
	r.reconcileStamping(ctx, sp)
	if err := cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	return r, cl, f, sp, rec
}

// newStampingFixture is stampingFixture before any pass: the platform carries no start. funcs, when set, intercept the calls of
// the client to the API server.
func newStampingFixture(t *testing.T, funcs *interceptor.Funcs, suites ...*lasuitev1alpha1.Suite) (*SuitePlatformReconciler,
	client.Client, *keycloak.Fake, *lasuitev1alpha1.SuitePlatform, *events.FakeRecorder) {
	t.Helper()
	old := stampNow
	stampNow = func() time.Time { return stampT0 }
	t.Cleanup(func() { stampNow = old })
	sp := newSuitePlatform("p")
	meta.SetStatusCondition(&sp.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityReady,
		Status: metav1.ConditionTrue, Reason: lasuitev1alpha1.ReasonReconciled, Message: "ready"})
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: identity.OperatorClientSecretName("p")},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator"), keyClientSecret: []byte("op-secret")}}
	objs := make([]client.Object, 0, 2+len(suites))
	objs = append(objs, sp, sec)
	status := make([]client.Object, 0, 1+len(suites))
	status = append(status, sp)
	for _, s := range suites {
		objs, status = append(objs, s), append(status, s)
	}
	scheme := recordScheme(t)
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(status...)
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	cl := b.Build()
	if err := cl.Get(context.Background(), client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	f := keycloak.NewFake()
	rec := events.NewFakeRecorder(20)
	r := &SuitePlatformReconciler{Client: cl, Scheme: scheme, Recorder: rec,
		NewKeycloakAdmin: func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) { return f, nil }}
	return r, cl, f, sp, rec
}

// stampConfig is the config of the bootstrap that the passes of the specs reuse.
var stampConfig = keycloak.Config{URL: "http://keycloak.lasuite-p.svc:8080"}

// stampPass is a pass of the platform whose client works: the first start, the realms read with the config of the bootstrap, the
// state mirrored, then the status written, as the reconcile does. It forgets the last pass first (stampPassDue): each pass of a spec
// reads the realms; TestStampingReadsTheRealmsOncePerRetry holds the memo.
func stampPass(ctx context.Context, t *testing.T, r *SuitePlatformReconciler, sp *lasuitev1alpha1.SuitePlatform) {
	t.Helper()
	r.stampPasses.Delete(sp.UID)
	stampPassKeepingTheMemo(ctx, t, r, sp)
}

// stampPassKeepingTheMemo is stampPass with the memo of the last pass as it is.
func stampPassKeepingTheMemo(ctx context.Context, t *testing.T, r *SuitePlatformReconciler, sp *lasuitev1alpha1.SuitePlatform) {
	t.Helper()
	r.ensureFirstStart(ctx, sp)
	r.stampAfterBootstrap(ctx, sp, stampConfig)
	r.reconcileStamping(ctx, sp)
	if err := r.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
}

func markOf(t *testing.T, f *keycloak.Fake, realm string) (string, bool) {
	t.Helper()
	got, err := f.GetRealm(context.Background(), realm)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := got.Attributes[identity.StampAttribute]
	return m, ok
}

const (
	uidOld   = "11111111-1111-1111-1111-111111111111"
	uidNear  = "22222222-2222-2222-2222-222222222222"
	uidYoung = "33333333-3333-3333-3333-333333333333"
	uidGone  = "44444444-4444-4444-4444-444444444444"
)

// TestStampingBeginsOnceAndIsMirrored: the start is written once for a Keycloak, never moved, mirrored in the annotation, and a new
// Keycloak starts again, not complete, from the earliest of now and the first start of the platform (condition (a) on M2).
func TestStampingBeginsOnceAndIsMirrored(t *testing.T) {
	ctx := context.Background()
	r, _, _, sp, _ := stampingFixture(t)
	stampPass(ctx, t, r, sp)
	key := identity.StampKey(sp)
	if st := sp.Status.IdentityStamping; st == nil || st.Key != key || !st.Since.Time.Equal(stampT0) || !st.Complete {
		t.Fatalf("first pass: %+v, want the start at T0, complete (no Suite)", st)
	}
	if got := sp.Annotations[identity.AnnotationStampingSince]; got != key+"@"+stampT0.Format(time.RFC3339) {
		t.Fatalf("since annotation %q", got)
	}
	if got := sp.Annotations[identity.AnnotationStampsComplete]; got != key {
		t.Fatalf("complete annotation %q", got)
	}
	stampNow = func() time.Time { return stampT0.Add(time.Hour) }
	stampPass(ctx, t, r, sp)
	if !sp.Status.IdentityStamping.Since.Time.Equal(stampT0) {
		t.Fatalf("the start moved: %v", sp.Status.IdentityStamping.Since)
	}
	// Another Keycloak: the status and the annotations of the former one count as absent.
	sp.Status.IdentityStamping.Key = strings.Repeat("0", 32)
	sp.Annotations[identity.AnnotationStampingSince] = strings.Repeat("0", 32) + "@" + stampT0.Format(time.RFC3339)
	sp.Annotations[identity.AnnotationStampsComplete] = strings.Repeat("0", 32)
	r.reconcileStamping(ctx, sp) // its client does not work there yet: nothing is read, and it is not complete
	if st := sp.Status.IdentityStamping; st.Key != key || !st.Since.Time.Equal(stampT0) || st.Complete {
		t.Fatalf("a new Keycloak: %+v, want a new start at the first start, not complete", st)
	}
	if _, ok := sp.Annotations[identity.AnnotationStampsComplete]; ok {
		t.Fatalf("the complete annotation of the former Keycloak stays: %v", sp.Annotations)
	}
}

// TestStampingMarksOnlyWhatASuiteMayTake: a realm tagged with a Suite and carrying no mark is marked with its UID only when that
// Suite may take it without an entry (created before the start less the clock margin); the others stay unmarked, and the marking
// is complete all the same.
func TestStampingMarksOnlyWhatASuiteMayTake(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-3*time.Minute))
	near := stampSuiteOf("near", uidNear, stampT0.Add(-time.Minute))
	young := stampSuiteOf("young", uidYoung, stampT0.Add(time.Hour))
	r, _, f, sp, _ := stampingFixture(t, old, near, young)
	for _, s := range []*lasuitev1alpha1.Suite{old, near, young} {
		got := identity.DesiredRealm(identity.RealmName(s), identity.Owner(s))
		got.Attributes["frontendUrl"] = "https://sso.example.org"
		if err := f.CreateRealm(ctx, got); err != nil {
			t.Fatal(err)
		}
	}
	stampPass(ctx, t, r, sp)
	if m, _ := markOf(t, f, identity.RealmName(old)); m != uidOld {
		t.Errorf("the realm of the old Suite: mark %q, want its UID", m)
	}
	got, _ := f.GetRealm(ctx, identity.RealmName(old))
	if got.Attributes["frontendUrl"] != "https://sso.example.org" || got.Owner() != "team/old" {
		t.Errorf("the mark lost an attribute: %v", got.Attributes)
	}
	for _, s := range []*lasuitev1alpha1.Suite{near, young} {
		if m, ok := markOf(t, f, identity.RealmName(s)); ok {
			t.Errorf("the realm of %s: mark %q, want none", s.Name, m)
		}
	}
	if !sp.Status.IdentityStamping.Complete {
		t.Error("not complete")
	}
}

// TestStampingCompleteness holds R2: a realm gone, refused, without attributes or of another owner is done; a 5xx, a 404 that the
// list contradicts, or a mark that does not take keeps the marking open, with a Warning on the platform.
func TestStampingCompleteness(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		prepare  func(f *keycloak.Fake, realm string)
		complete bool
	}{
		"gone": {func(*keycloak.Fake, string) {}, true},
		"refused": {func(f *keycloak.Fake, realm string) {
			failOnOp(f, "read realm "+realm, &keycloak.Error{Status: http.StatusForbidden})
		}, true},
		"list refused": {func(f *keycloak.Fake, realm string) {
			failOnOp(f, "read realm "+realm, &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true, ProbeForbidden: true})
		}, true},
		"no attributes": {func(f *keycloak.Fake, realm string) {
			_ = f.CreateRealm(ctx, identity.DesiredRealm(realm, "team/old"))
			f.Stripped = map[string]bool{realm: true}
		}, true},
		"another owner": {func(f *keycloak.Fake, realm string) {
			_ = f.CreateRealm(ctx, identity.DesiredRealm(realm, "team/other"))
		}, true},
		"5xx": {func(f *keycloak.Fake, realm string) {
			failOnOp(f, "read realm "+realm, &keycloak.Error{Status: http.StatusBadGateway})
		}, false},
		"listed 404": {func(f *keycloak.Fake, realm string) {
			failOnOp(f, "read realm "+realm, &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true})
		}, false},
		"login 403": {func(f *keycloak.Fake, realm string) {
			failOnOp(f, "read realm "+realm, &keycloak.Error{Status: http.StatusForbidden, Login: true})
		}, false},
		"mark refused": {func(f *keycloak.Fake, realm string) {
			_ = f.CreateRealm(ctx, identity.DesiredRealm(realm, "team/old"))
			failOnOp(f, "update realm "+realm, &keycloak.Error{Status: http.StatusForbidden})
		}, false},
	} {
		old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
		r, _, f, sp, rec := stampingFixture(t, old)
		c.prepare(f, identity.RealmName(old))
		stampPass(ctx, t, r, sp)
		if sp.Status.IdentityStamping.Complete != c.complete {
			t.Errorf("%s: complete %v, want %v", name, sp.Status.IdentityStamping.Complete, c.complete)
		}
		warned := false
		for len(rec.Events) > 0 {
			warned = warned || strings.Contains(<-rec.Events, "IdentityStampingIncomplete")
		}
		if warned == c.complete {
			t.Errorf("%s: Warning %v", name, warned)
		}
	}
}

// failOnOp makes the fake answer err to op.
func failOnOp(f *keycloak.Fake, op string, err *keycloak.Error) {
	f.Fail = func(got string) error {
		if got == op {
			e := *err
			e.Op = got
			return &e
		}
		return nil
	}
}

// TestStampingCoversDeletingSuitesAndTheirRecords holds Q1: a Suite that is being deleted is marked too (before its cleanup needs
// the rule), the realms of a record are read, a realm that the record does not name is not the Suite's to take, and a Suite of
// another platform is not looked at. A record of another Keycloak counts as none: only the realm of the spec (S4 of the reviews of
// decision I, round 1).
func TestStampingCoversDeletingSuitesAndTheirRecords(t *testing.T) {
	ctx := context.Background()
	going := stampSuiteOf("going", uidOld, stampT0.Add(-time.Hour))
	now := metav1.NewTime(stampT0)
	going.DeletionTimestamp, going.Finalizers = &now, []string{lasuitev1alpha1.Finalizer}
	recorded := stampSuiteOf("recorded", uidNear, stampT0.Add(-time.Hour))
	elsewhere := stampSuiteOf("elsewhere", uidYoung, stampT0.Add(-time.Hour))
	elsewhere.Spec.PlatformRef.Name = "other"
	moved := stampSuiteOf("moved", uidGone, stampT0.Add(-time.Hour))
	r, cl, f, sp, _ := stampingFixture(t, going, recorded, elsewhere, moved)
	recorded.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "kept-one"}}}
	moved.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: "https://sso.example.org",
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "of-another-keycloak"}}}
	for _, s := range []*lasuitev1alpha1.Suite{recorded, moved} {
		if err := cl.Status().Update(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	for realm, owner := range map[string]string{identity.RealmName(going): "team/going", "kept-one": "team/recorded",
		identity.RealmName(recorded): "team/recorded", identity.RealmName(elsewhere): "team/elsewhere",
		identity.RealmName(moved): "team/moved", "of-another-keycloak": "team/moved"} {
		if err := f.CreateRealm(ctx, identity.DesiredRealm(realm, owner)); err != nil {
			t.Fatal(err)
		}
	}
	stampPass(ctx, t, r, sp)
	if m, _ := markOf(t, f, identity.RealmName(moved)); m != uidGone {
		t.Errorf("the realm of the spec of a Suite whose record names another Keycloak: mark %q", m)
	}
	if m, ok := markOf(t, f, "of-another-keycloak"); ok {
		t.Errorf("a realm of a record of another Keycloak: mark %q", m)
	}
	if m, _ := markOf(t, f, identity.RealmName(going)); m != uidOld {
		t.Errorf("the deleting Suite: mark %q", m)
	}
	if m, _ := markOf(t, f, "kept-one"); m != uidNear {
		t.Errorf("the realm of the record: mark %q", m)
	}
	if m, ok := markOf(t, f, identity.RealmName(recorded)); ok {
		t.Errorf("a realm that the record does not name: mark %q", m)
	}
	if m, ok := markOf(t, f, identity.RealmName(elsewhere)); ok {
		t.Errorf("a Suite of another platform: mark %q", m)
	}
	if !sp.Status.IdentityStamping.Complete {
		t.Error("not complete")
	}
}

// TestStampingNeverRewritesAMark: a realm marked with another UID (a Suite restored as a new object, created before the start) is
// done as it is: the pass never writes over a mark.
func TestStampingNeverRewritesAMark(t *testing.T) {
	ctx := context.Background()
	restored := stampSuiteOf("restored", uidOld, stampT0.Add(-time.Hour))
	r, _, f, sp, _ := stampingFixture(t, restored)
	got := identity.DesiredRealm(identity.RealmName(restored), "team/restored")
	got.Attributes[identity.StampAttribute] = uidGone
	if err := f.CreateRealm(ctx, got); err != nil {
		t.Fatal(err)
	}
	stampPass(ctx, t, r, sp)
	if m, _ := markOf(t, f, identity.RealmName(restored)); m != uidGone {
		t.Errorf("mark %q, want the former UID kept", m)
	}
	if !sp.Status.IdentityStamping.Complete {
		t.Error("not complete")
	}
}

// TestStampingWaitsForHTTPS: a Suite on HTTPS while the platform does not say that HTTPS is recorded: nothing is asked of Keycloak.
func TestStampingWaitsForHTTPS(t *testing.T) {
	ctx := context.Background()
	s := stampSuiteOf("https", uidOld, stampT0.Add(-time.Hour))
	s.Status.IdentityTransport = identity.TransportHTTPS
	r, _, f, sp, _ := stampingFixture(t, s)
	stampPass(ctx, t, r, sp)
	if len(f.Calls) != 0 || sp.Status.IdentityStamping.Complete {
		t.Fatalf("calls %v, complete %v", f.Calls, sp.Status.IdentityStamping.Complete)
	}
}
