/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The specs of C8 (lsn-security's kit on decision I, confirmed by lsn-main): the pass marks a realm only with a start that the API
// server holds, read back live for the same Keycloak.

// stampRealmOf makes in f the realm of s, tagged with s and without a mark, as a Suite before v0.12 left it.
func stampRealmOf(t *testing.T, f *keycloak.Fake, s *lasuitev1alpha1.Suite) {
	t.Helper()
	if err := f.CreateRealm(context.Background(), identity.DesiredRealm(identity.RealmName(s), identity.Owner(s))); err != nil {
		t.Fatal(err)
	}
	f.Calls = nil
}

// realmWrites are the writes of realms that f got.
func realmWrites(f *keycloak.Fake) []string {
	return slices.DeleteFunc(slices.Clone(f.Calls), func(op string) bool { return !strings.HasPrefix(op, "update realm ") })
}

// TestC8AStartThatIsLostMarksNothing: the status write of every pass is lost (a v0.11 CRD prunes the field) and the annotation that
// mirrors it fails too. Each pass makes a new start, later and later; a Suite made after the first one counts as made before the
// later ones. No pass asks Keycloak anything, and the API server never holds a start.
func TestC8AStartThatIsLostMarksNothing(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))          // eligible against any start
	young := stampSuiteOf("young", uidYoung, stampT0.Add(5*time.Minute)) // made after the first start, before the later ones
	lost := errors.New("lost")
	funcs := &interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, p client.Patch, o ...client.PatchOption) error {
			if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
				return lost
			}
			return c.Patch(ctx, obj, p, o...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			o ...client.SubResourceUpdateOption) error {
			if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
				return lost
			}
			return c.Status().Update(ctx, obj, o...)
		},
	}
	r, cl, f, sp, _ := newStampingFixture(t, funcs, old, young)
	stampRealmOf(t, f, old)
	stampRealmOf(t, f, young)
	for i, at := range []time.Duration{0, 10 * time.Minute, 20 * time.Minute, time.Hour} {
		stampNow = func() time.Time { return stampT0.Add(at) }
		if r.stampAfterBootstrap(ctx, sp, stampConfig) {
			t.Fatalf("pass %d: complete with a start that the API server does not hold", i)
		}
		r.reconcileStamping(ctx, sp)
		if err := r.Status().Update(ctx, sp); !errors.Is(err, lost) {
			t.Fatalf("pass %d: the status write: %v, want it lost", i, err)
		}
		// The next pass starts from what the API server holds, as a reconcile does.
		if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
			t.Fatal(err)
		}
		if sp.Status.IdentityStamping != nil || sp.Annotations[identity.AnnotationStampingSince] != "" {
			t.Fatalf("pass %d: the API server holds a start: %+v %v", i, sp.Status.IdentityStamping, sp.Annotations)
		}
	}
	if len(f.Calls) != 0 {
		t.Fatalf("Keycloak was asked %v, want nothing", f.Calls)
	}
	for _, s := range []*lasuitev1alpha1.Suite{old, young} {
		if m, ok := markOf(t, f, identity.RealmName(s)); ok {
			t.Errorf("the realm of %s: mark %q, want none", s.Name, m)
		}
	}
}

// TestC8TheStartOfThisPassMarksNothing: the writes work, and the pass that makes the start still marks nothing (zero UpdateRealm);
// the next pass reads the start back and marks the realm of the eligible Suite.
func TestC8TheStartOfThisPassMarksNothing(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, _, f, sp, _ := newStampingFixture(t, nil, old)
	stampRealmOf(t, f, old)
	stampPass(ctx, t, r, sp)
	if w := realmWrites(f); len(w) != 0 || len(f.Calls) != 0 {
		t.Fatalf("the pass that made the start: writes %v, calls %v, want none", w, f.Calls)
	}
	if st := sp.Status.IdentityStamping; st == nil || !st.Since.Time.Equal(stampT0) || st.Complete {
		t.Fatalf("after the first pass: %+v, want the start at T0, not complete", st)
	}
	stampNow = func() time.Time { return stampT0.Add(time.Hour) }
	stampPass(ctx, t, r, sp)
	if m, _ := markOf(t, f, identity.RealmName(old)); m != uidOld {
		t.Fatalf("the second pass: mark %q, want the UID of the Suite", m)
	}
	if st := sp.Status.IdentityStamping; !st.Since.Time.Equal(stampT0) || !st.Complete {
		t.Fatalf("after the second pass: %+v, want the start at T0 and complete", st)
	}
}

// c8FailingReader answers err to every read.
type c8FailingReader struct {
	client.Reader
	err error
}

func (f c8FailingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return f.err
}

// TestC8ALiveReadThatFailsMarksNothing: the live read of the platform fails (403, 404, a timeout): no realm is read or written, and
// the marking stays open; once the read works, the pass marks.
func TestC8ALiveReadThatFailsMarksNothing(t *testing.T) {
	ctx := context.Background()
	gr := schema.GroupResource{Group: lasuitev1alpha1.GroupVersion.Group, Resource: "suiteplatforms"}
	for name, err := range map[string]error{
		"forbidden": apierrors.NewForbidden(gr, "p", errors.New("no")),
		"not found": apierrors.NewNotFound(gr, "p"),
		"timeout":   apierrors.NewTimeoutError("slow", 1),
		"conflict":  apierrors.NewConflict(gr, "p", errors.New("changed")),
	} {
		old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
		r, _, f, sp, _ := stampingFixture(t, old)
		stampRealmOf(t, f, old)
		r.APIReader = c8FailingReader{Reader: r.Client, err: err}
		if r.stampAfterBootstrap(ctx, sp, stampConfig) || sp.Status.IdentityStamping.Complete {
			t.Fatalf("%s: complete", name)
		}
		if len(f.Calls) != 0 {
			t.Fatalf("%s: Keycloak was asked %v, want nothing", name, f.Calls)
		}
		r.APIReader = nil
		if !r.stampAfterBootstrap(ctx, sp, stampConfig) {
			t.Fatalf("%s: the read works again and the marking is not complete", name)
		}
		if m, _ := markOf(t, f, identity.RealmName(old)); m != uidOld {
			t.Fatalf("%s: mark %q once the read works", name, m)
		}
	}
}

// TestC8AStartOfAnotherKeycloakMarksNothing: read again, the platform names another Keycloak, and its status holds the same start
// for that one: the start of this pass is not the one that the API server holds for the Keycloak of the config, and nothing is
// read or marked.
func TestC8AStartOfAnotherKeycloakMarksNothing(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	r, cl, f, sp, _ := stampingFixture(t, old)
	stampRealmOf(t, f, old)
	live := sp.DeepCopy()
	live.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
		URL: "https://sso.example.org"}}
	if err := cl.Update(ctx, live); err != nil {
		t.Fatal(err)
	}
	live.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(live), Since: metav1.NewTime(stampT0)}
	if err := cl.Status().Update(ctx, live); err != nil {
		t.Fatal(err)
	}
	if identity.StampKey(live) == identity.StampKey(sp) {
		t.Fatal("the spec does not name another Keycloak")
	}
	if r.stampAfterBootstrap(ctx, sp, stampConfig) {
		t.Fatal("complete")
	}
	if len(f.Calls) != 0 {
		t.Fatalf("Keycloak was asked %v, want nothing", f.Calls)
	}
}

// TestC8TheStatusWinsOverTheMirror: the status and the annotation that mirrors it disagree on the start: the status wins (a Suite
// made between the two starts is eligible by the status), and the annotation is written again from the status.
func TestC8TheStatusWinsOverTheMirror(t *testing.T) {
	ctx := context.Background()
	between := stampSuiteOf("between", uidOld, stampT0.Add(-30*time.Minute))
	r, cl, f, sp, _ := stampingFixture(t, between)
	stampRealmOf(t, f, between)
	key := identity.StampKey(sp)
	sp.Annotations[identity.AnnotationStampingSince] = key + "@" + stampT0.Add(-time.Hour).Format(time.RFC3339)
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	if st := identity.Stamping(sp); st.Since == nil || !st.Since.Equal(stampT0) {
		t.Fatalf("the state read: %+v, want the start of the status", st)
	}
	stampPass(ctx, t, r, sp)
	if m, _ := markOf(t, f, identity.RealmName(between)); m != uidOld {
		t.Fatalf("mark %q: the start of the annotation was used", m)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	if got, want := sp.Annotations[identity.AnnotationStampingSince], key+"@"+stampT0.Format(time.RFC3339); got != want {
		t.Fatalf("the annotation %q, want it written again from the status (%q)", got, want)
	}
}

// TestP3CompleteIsSticky: once complete, the status keeps it: the annotation that mirrors it removed, the next pass is still
// complete, reads no realm, and writes the annotation again.
func TestP3CompleteIsSticky(t *testing.T) {
	ctx := context.Background()
	r, cl, f, sp, _ := stampingFixture(t)
	stampPass(ctx, t, r, sp)
	if !sp.Status.IdentityStamping.Complete {
		t.Fatal("not complete")
	}
	delete(sp.Annotations, identity.AnnotationStampsComplete)
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	f.Calls = nil
	stampPass(ctx, t, r, sp)
	if !sp.Status.IdentityStamping.Complete || len(f.Calls) != 0 {
		t.Fatalf("complete %v, calls %v: want complete and no read", sp.Status.IdentityStamping.Complete, f.Calls)
	}
	if err := cl.Get(ctx, client.ObjectKeyFromObject(sp), sp); err != nil {
		t.Fatal(err)
	}
	if sp.Annotations[identity.AnnotationStampsComplete] != identity.StampKey(sp) {
		t.Fatalf("the annotation is not written again: %v", sp.Annotations)
	}
}
