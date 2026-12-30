/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security, round 4 of decision I (proofs on df5b2558, R3-7, S3), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// Proof tests of reviewer B, round 4 of decision I (head df5b2558): the marking pass (R3-7 survivors, the heap spec, N9/C3). Not run
// by the reviewer. Each amplification stays under 2 MiB.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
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
)

// rev4bRenamedTo answers the reads of realm from after the first one with the realm to: a fresh read that names another realm.
type rev4bRenamedTo struct {
	*keycloak.Fake
	from, to string
	reads    int
}

func (x *rev4bRenamedTo) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if name == x.from {
		if x.reads++; x.reads > 1 {
			return x.Fake.GetRealm(ctx, x.to)
		}
	}
	return x.Fake.GetRealm(ctx, name)
}

// K7 of R3-7 (SHOULD): TestR3TheFreshReadMustNameTheRealm does not kill the mutant that drops `got.Name != name ||` from
// stampRealmWith (suiteplatform_stamping.go:463): with no record, the verdict on the fresh read refuses the renamed realm anyway
// (RecordAllows compares got.Name with the realm of the spec). With a record that names both realms, only the name check stops the
// mark of the other realm.
func TestRev4BTheFreshReadMustNameTheRealmWhenBothAreRecorded(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	f := &rev4bRenamedTo{Fake: keycloak.NewFake(), from: "rec-a", to: "rec-b"}
	for _, realm := range []string{"rec-a", "rec-b"} {
		if err := f.CreateRealm(ctx, identity.DesiredRealm(realm, identity.Owner(old))); err != nil {
			t.Fatal(err)
		}
	}
	rec := &lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: "rec-a"}, {Name: "rec-b"}}}
	since := stampT0
	done, marked, err := stampRealmWith(ctx, f, old, rec, identity.StampState{Since: &since, FirstStart: &since}, "rec-a")
	if done || marked || !errors.Is(err, errStampOpen) {
		t.Errorf("done %v marked %v %v: want open, nothing marked", done, marked, err)
	}
	if slicesHasPrefix(f.Calls, "update realm") {
		t.Errorf("a realm was written: %v", f.Calls)
	}
}

// rev4bFreshValues answers each read of a realm with values allocated anew, as the decode of a real answer does. The fake shares the
// strings of its store, so that a memo that keeps them costs nothing on the heap, and TestR3ThePeakOfAPassIsFlat cannot see it.
type rev4bFreshValues struct{ *keycloak.Fake }

func (x rev4bFreshValues) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	got, err := x.Fake.GetRealm(ctx, name)
	if err != nil {
		return got, err
	}
	got.Name = strings.Clone(got.Name)
	attrs := make(map[string]string, len(got.Attributes))
	for k, v := range got.Attributes {
		attrs[strings.Clone(k)] = strings.Clone(v)
	}
	got.Attributes = attrs
	return got, nil
}

// rev4bHeap is the live heap after a collection.
func rev4bHeap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// R3-7 heap spec (SHOULD): the heap of a pass stays flat when each read brings fresh values, a mark of 64 KiB included (slimValue).
// Mutation that it kills and TestR3ThePeakOfAPassIsFlat does not: suiteplatform_stamping.go:527 `return tooLong` -> `return v`.
// 24 reads of 64 KiB: 1.5 MiB allocated in all.
func TestRev4BThePeakOfAPassIsFlatWithFreshAnswers(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	big := strings.Repeat("m", 64<<10)
	const n = 24
	for i := 0; i < n; i++ {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: fmt.Sprintf("h%02d", i), Attributes: map[string]string{
			keycloak.ManagedAttribute: "team/x", identity.StampAttribute: big}}); err != nil {
			t.Fatal(err)
		}
	}
	o := &onceRealms{Admin: rev4bFreshValues{f}, reads: map[string]realmRead{}}
	base := rev4bHeap()
	for i := 0; i < n; i++ {
		if _, err := o.GetRealm(ctx, fmt.Sprintf("h%02d", i)); err != nil {
			t.Fatal(err)
		}
	}
	grown := int64(rev4bHeap()) - int64(base)
	runtime.KeepAlive(o)
	if grown > 512<<10 {
		t.Errorf("the heap grew by %d bytes over %d reads with fresh values: the pass keeps the values whole", grown, n)
	}
}

// N9 of round 3 and C3 (NIT, claimed fixed): what a pass remembers of an error is bounded in what it holds, not only in the length
// that it shows. slimText cuts a string by slicing it, which keeps the whole backing array alive, and slimError does not cut
// LoginError (up to 4 KiB of the body of a refused login, read again for each realm). 128 errors of 4000 bytes per case: 1 MiB in all.
func TestRev4BAnErrorIsRememberedSmallOnTheHeap(t *testing.T) {
	ctx := context.Background()
	for name, fresh := range map[string]func(op string) *keycloak.Error{
		"KeycloakError": func(op string) *keycloak.Error {
			return &keycloak.Error{Op: op, Status: http.StatusForbidden, JSONBody: true, KeycloakError: strings.Repeat("e", 4000)}
		},
		"LoginError": func(op string) *keycloak.Error {
			return &keycloak.Error{Op: op, Status: http.StatusBadRequest, Login: true, LoginError: strings.Repeat("l", 4000)}
		},
	} {
		f := keycloak.NewFake()
		f.Fail = func(op string) error {
			if strings.HasPrefix(op, "read realm ") {
				return fresh(op)
			}
			return nil
		}
		o := &onceRealms{Admin: f, reads: map[string]realmRead{}}
		const n = 128
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("e%03d", i)
		}
		base := rev4bHeap()
		for _, realm := range names {
			if _, err := o.GetRealm(ctx, realm); err == nil {
				t.Fatalf("%s: no error for realm %s", name, realm)
			}
		}
		grown := int64(rev4bHeap()) - int64(base)
		runtime.KeepAlive(o)
		if grown > 160<<10 {
			t.Errorf("%s: %d errors of 4000 bytes keep %d bytes in the memory of a pass: the texts are cut in length, not in what "+
				"they hold", name, n, grown)
		}
	}
}

// R3-5 (SHOULD, a spec gap): TestR3AFailedFirstStartAsksAgainOnDeletion fails the list of the SuitePlatforms, which makes both
// ensureFirstStart and reconcileStamping ask again: the mutant suiteplatform_stamping.go:103 `return stampingRetry` -> `return 0`
// survives it. Here the start on the Keycloak is in the status already, so that only the first start is missing.
func TestRev4BADeletingPlatformAsksAgainForItsFirstStartAlone(t *testing.T) {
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
	sp.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(sp), Since: metav1.NewTime(stampT0)}
	if err := cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	sp.Finalizers = append(sp.Finalizers, lasuitev1alpha1.Finalizer)
	if err := cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := cl.Delete(ctx, sp); err != nil {
		t.Fatal(err)
	}
	res, err := r.reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(sp)})
	if err != nil || res.RequeueAfter != stampingRetry {
		t.Errorf("%+v %v, want a pass again in %v for the first start alone", res, err, stampingRetry)
	}
}
