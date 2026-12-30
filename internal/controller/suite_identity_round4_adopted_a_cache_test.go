/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security, round 4 of decision I (proofs on df5b2558, R3-7), as specs of round 5 (S5 of the round-4 verdict). Adapted anchors: the file name (zz_* of the review tree);
// the line numbers that the comments below cite are those of df5b2558; "FAILS on df5b2558" means the defect of that head, which
// round 5 removes, so each test passes from round 5 on.

// Reviewer A, round 4 of decision I (head df5b2558): proofs on R3-7 (K7 and the heap spec). NOT run by the reviewer. Both PASS on
// df5b2558; each one kills a mutant that the round-4 specs let live:
//   - K7, suiteplatform_stamping.go:463 `case got.Name != name || len(got.Attributes) == 0:` -> `case len(got.Attributes) == 0:`.
//     TestR3TheFreshReadMustNameTheRealm (record nil) does not kill it: RecordAllows(nil, s, got.Name) compares the fresh name with
//     the realm of the spec, so the re-verdict refuses the renamed realm all the same (an equivalent mutant there).
//   - the mark kept whole, suiteplatform_stamping.go:538 `mark: slimValue(mark)` -> `mark: mark`. TestR3ThePeakOfAPassIsFlat does not
//     kill it: its 64 KiB is in an attribute that realmRead never keeps, and keycloak.Fake shares the strings of a realm between its
//     reads (maps.Clone copies string headers), so even a memory of the whole realm would not grow the heap there. The round-2 cache
//     spec checks the bound of the tag only (its marks are 36 bytes). The same holds for `if len(v) > maxSlimValue {` -> `if false {`
//     (suiteplatform_stamping.go:526) as far as the heap spec goes (the round-2 spec kills that one by the tag).

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRev4ATheFreshNameCountsWithARecordThatNamesBoth (K7): with a record that names both the realm asked and the one that the fresh
// read names, only the name check of the fresh read stops the mark of the other realm.
func TestRev4ATheFreshNameCountsWithARecordThatNamesBoth(t *testing.T) {
	ctx := context.Background()
	old := stampSuiteOf("old", uidOld, stampT0.Add(-time.Hour))
	f := &renamedOnFresh{Fake: keycloak.NewFake()}
	realm := identity.RealmName(old)
	for _, name := range []string{realm, realm + "-other"} {
		if err := f.CreateRealm(ctx, identity.DesiredRealm(name, identity.Owner(old))); err != nil {
			t.Fatal(err)
		}
	}
	rec := &lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: realm}, {Name: realm + "-other"}}}
	since := stampT0
	done, marked, err := stampRealmWith(ctx, f, old, rec, identity.StampState{Since: &since, FirstStart: &since}, realm)
	if done || marked || !errors.Is(err, errStampOpen) {
		t.Errorf("done %v marked %v %v: want open, not marked", done, marked, err)
	}
	if slicesHasPrefix(f.Calls, "update realm") {
		t.Errorf("a fresh read that named another realm led to a write: %v", f.Calls)
	}
}

// freshPad answers each read of a realm with a tag, a mark and a pad of 64 KiB made at that read, as a JSON decoder does.
type freshPad struct{ *keycloak.Fake }

func (x freshPad) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	got, err := x.Fake.GetRealm(ctx, name)
	if err != nil {
		return got, err
	}
	pad := strings.Repeat("y", 16<<10)
	got.Attributes[keycloak.ManagedAttribute] = "team/" + pad
	got.Attributes[identity.StampAttribute] = pad + "-mark"
	got.Attributes["pad"] = pad + "-pad"
	return got, nil
}

// TestRev4AThePeakOfAPassIsFlatWithFreshStrings (R3-7, the heap spec): what onceRealms remembers of 24 realms whose tag, mark and
// pad are 64 KiB each, new at each read, stays under 512 KiB.
func TestRev4AThePeakOfAPassIsFlatWithFreshStrings(t *testing.T) {
	ctx := context.Background()
	f := keycloak.NewFake()
	const n = 24
	for i := 0; i < n; i++ {
		if err := f.CreateRealm(ctx, keycloak.Realm{Name: fmt.Sprintf("q%02d", i), Attributes: map[string]string{
			keycloak.ManagedAttribute: "team/x"}}); err != nil {
			t.Fatal(err)
		}
	}
	o := &onceRealms{Admin: freshPad{f}, reads: map[string]realmRead{}}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base := heap()
	peak := base
	for i := 0; i < n; i++ {
		if _, err := o.GetRealm(ctx, fmt.Sprintf("q%02d", i)); err != nil {
			t.Fatal(err)
		}
		if h := heap(); h > peak {
			peak = h
		}
	}
	runtime.KeepAlive(o)
	if grown := int64(peak) - int64(base); grown > 128<<10 {
		t.Errorf("the heap grew by %d bytes over %d reads of realms with fresh 64 KiB values: the pass keeps them", grown, n)
	}
}
