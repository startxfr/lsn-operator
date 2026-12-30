/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

var stampStart = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// otherKey is the key of another Keycloak.
var otherKey = strings.Repeat("0", 32)

func stampSuite(created time.Time) *lasuitev1alpha1.Suite {
	s := &lasuitev1alpha1.Suite{}
	s.Namespace, s.Name, s.UID = "team", "acme", "11111111-1111-1111-1111-111111111111"
	s.Spec.Identity.Realm = "acme"
	s.CreationTimestamp = metav1.NewTime(created)
	return s
}

func taggedRealm(owner string, mark ...string) *keycloak.Realm {
	r := &keycloak.Realm{Name: "acme", Attributes: map[string]string{keycloak.ManagedAttribute: owner}}
	if len(mark) > 0 {
		r.Attributes[StampAttribute] = mark[0]
	}
	return r
}

// TestRealmOwnership holds the ownership rule of decision I, with lsn-security's conditions on the refinement: the mark decides,
// an unmarked realm is taken without an entry only by a Suite created before the marking began (less a clock margin, strictly)
// while it is not complete, and a zero start is no start.
func TestRealmOwnership(t *testing.T) {
	since := stampStart
	begun := StampState{Since: &since, FirstStart: &since}
	old := stampSuite(since.Add(-3 * time.Minute))
	inMargin := stampSuite(since.Add(-time.Minute))
	atMargin := stampSuite(since.Add(-StampClockMargin))
	// M2 of the reviews of decision I, round 1: a new start on another Keycloak, an hour after the first start of the platform.
	first := since.Add(-time.Hour)
	moved := StampState{Since: &since, FirstStart: &first}
	defaultRealm := stampSuite(since.Add(-3 * time.Minute))
	defaultRealm.Spec.Identity.Realm = ""
	for name, c := range map[string]struct {
		got  *keycloak.Realm
		s    *lasuitev1alpha1.Suite
		st   StampState
		rec  *lasuitev1alpha1.IdentityRecord
		want Ownership
		mark string
	}{
		"its own mark":                {taggedRealm("team/acme", string(old.UID)), old, StampState{Complete: true}, nil, Owned, string(old.UID)},
		"another UID":                 {taggedRealm("team/acme", "22222222-2222-2222-2222-222222222222"), old, begun, nil, NotOwned, "22222222-2222-2222-2222-222222222222"},
		"an empty mark":               {taggedRealm("team/acme", ""), stampSuite(since), begun, nil, NotOwned, ""},
		"another tag":                 {taggedRealm("team/other", string(old.UID)), old, begun, nil, NotOwned, ""},
		"no realm":                    {nil, old, begun, nil, NotOwned, ""},
		"unmarked, created before":    {taggedRealm("team/acme"), old, begun, nil, OwnedUnmarked, ""},
		"unmarked, inside the margin": {taggedRealm("team/acme"), inMargin, begun, nil, NotOwned, StampKeptBeforeV012},
		"unmarked, at the margin":     {taggedRealm("team/acme"), atMargin, begun, nil, NotOwned, StampKeptBeforeV012},
		"unmarked, created after":     {taggedRealm("team/acme"), stampSuite(since.Add(time.Hour)), begun, nil, NotOwned, StampKeptBeforeV012},
		"unmarked, complete":          {taggedRealm("team/acme"), old, StampState{Since: &since, Complete: true}, nil, NotOwned, StampKeptBeforeV012},
		"unmarked, not begun":         {taggedRealm("team/acme"), old, StampState{}, nil, MarkingNotBegun, ""},
		"unmarked, the record names it": {taggedRealm("team/acme"), old, begun,
			&lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: "acme"}}}, OwnedUnmarked, ""},
		"unmarked, the record names another": {taggedRealm("team/acme"), old, begun,
			&lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: "other"}}}, NotOwned, StampKeptBeforeV012},
		"unmarked, no creation time": {taggedRealm("team/acme"), stampSuite(time.Time{}), begun, nil, NotOwned, StampKeptBeforeV012},
		"unmarked, no first start":   {taggedRealm("team/acme"), old, StampState{Since: &since}, nil, MarkingNotBegun, ""},
		"unmarked, a start but only the first start": {taggedRealm("team/acme"), old, StampState{FirstStart: &since}, nil,
			MarkingNotBegun, ""},
		"unmarked, created between the first start and a later start": {taggedRealm("team/acme"),
			stampSuite(first.Add(30 * time.Minute)), moved, nil, NotOwned, StampKeptBeforeV012},
		"unmarked, created before the first start": {taggedRealm("team/acme"), stampSuite(first.Add(-3 * time.Minute)), moved, nil,
			OwnedUnmarked, ""},
		"unmarked, inside the margin of the first start": {taggedRealm("team/acme"), stampSuite(first.Add(-time.Minute)), moved, nil,
			NotOwned, StampKeptBeforeV012},
		"unmarked, a first start later than the start": {taggedRealm("team/acme"), stampSuite(since.Add(-30 * time.Minute)),
			StampState{Since: &first, FirstStart: &since}, nil, NotOwned, StampKeptBeforeV012},
		// S4: with no record, or one that names no realm, only the realm of the spec.
		"unmarked, no record, not the realm of the spec": {taggedRealm("team/acme"), defaultRealm, begun, nil, NotOwned,
			StampKeptBeforeV012},
		"unmarked, a record with no realm, the realm of the spec": {taggedRealm("team/acme"), old, begun,
			&lasuitev1alpha1.IdentityRecord{IdentitySyncRevoked: true}, OwnedUnmarked, ""},
		"unmarked, a record with no realm, not the realm of the spec": {taggedRealm("team/acme"), defaultRealm, begun,
			&lasuitev1alpha1.IdentityRecord{IdentitySyncRevoked: true}, NotOwned, StampKeptBeforeV012},
		"unmarked, the record names another, the realm of the spec": {taggedRealm("team/acme"), old, begun,
			&lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: "other"}}}, NotOwned,
			StampKeptBeforeV012},
	} {
		got, mark := RealmOwnership(c.got, c.s, c.st, c.rec)
		if got != c.want || mark != c.mark {
			t.Errorf("%s: %v %q, want %v %q", name, got, mark, c.want, c.mark)
		}
	}
}

// TestStamping: the status of the current Keycloak wins, a zero start in it is no start, and the annotations count only when they
// parse exactly with the key of the current Keycloak (lsn-security's conditions 2 and 4 on the refinement of decision I).
func TestStamping(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	sp.Spec.Namespace = "lasuite"
	key := StampKey(sp)
	if len(key) != 32 {
		t.Fatalf("key %q", key)
	}
	at := func(t time.Time) string { return key + "@" + t.Format(time.RFC3339) }
	for name, c := range map[string]struct {
		status      *lasuitev1alpha1.IdentityStamping
		annotations map[string]string
		since       *time.Time
		complete    bool
	}{
		"nothing": {},
		"status":  {status: &lasuitev1alpha1.IdentityStamping{Key: key, Since: metav1.NewTime(stampStart)}, since: &stampStart},
		"status wins over a later annotation": {status: &lasuitev1alpha1.IdentityStamping{Key: key, Since: metav1.NewTime(stampStart)},
			annotations: map[string]string{AnnotationStampingSince: at(stampStart.Add(time.Hour))}, since: &stampStart},
		"a zero start in the status": {status: &lasuitev1alpha1.IdentityStamping{Key: key},
			annotations: map[string]string{AnnotationStampingSince: at(stampStart)}},
		"the status of another Keycloak": {status: &lasuitev1alpha1.IdentityStamping{Key: otherKey,
			Since: metav1.NewTime(stampStart), Complete: true}},
		"the annotation":                    {annotations: map[string]string{AnnotationStampingSince: at(stampStart)}, since: &stampStart},
		"an annotation of another Keycloak": {annotations: map[string]string{AnnotationStampingSince: otherKey + "@" + stampStart.Format(time.RFC3339)}},
		"an annotation that is not exact": {annotations: map[string]string{
			AnnotationStampingSince: key + "@" + stampStart.Format(time.RFC3339Nano) + " "}},
		"an annotation with a zone": {annotations: map[string]string{
			AnnotationStampingSince: key + "@" + stampStart.In(time.FixedZone("x", 3600)).Format(time.RFC3339)}},
		"a zero annotation": {annotations: map[string]string{AnnotationStampingSince: key + "@0001-01-01T00:00:00Z"}},
		"complete by the status": {status: &lasuitev1alpha1.IdentityStamping{Key: key, Since: metav1.NewTime(stampStart),
			Complete: true}, since: &stampStart, complete: true},
		"complete by the annotation":   {annotations: map[string]string{AnnotationStampsComplete: key}, complete: true},
		"complete of another Keycloak": {annotations: map[string]string{AnnotationStampsComplete: otherKey}},
		"complete with garbage":        {annotations: map[string]string{AnnotationStampsComplete: key + " "}},
	} {
		sp.Status.IdentityStamping, sp.Annotations = c.status, c.annotations
		st := Stamping(sp)
		if (st.Since == nil) != (c.since == nil) || (st.Since != nil && !st.Since.Equal(*c.since)) || st.Complete != c.complete {
			t.Errorf("%s: %v %v, want %v %v", name, st.Since, st.Complete, c.since, c.complete)
		}
	}
}

// TestFirstStart: the status wins, then the annotation when it parses exactly; garbage, a zone or a zero time is absent; it is
// read whatever the Keycloak of the platform, and Stamping gives it (M2 of the reviews of decision I, round 1).
func TestFirstStart(t *testing.T) {
	later := stampStart.Add(time.Hour)
	status := metav1.NewTime(stampStart)
	zero := metav1.Time{}
	for name, c := range map[string]struct {
		status      *metav1.Time
		annotations map[string]string
		want        *time.Time
	}{
		"nothing":                       {},
		"the status":                    {status: &status, want: &stampStart},
		"the status wins":               {status: &status, annotations: map[string]string{AnnotationFirstStart: later.Format(time.RFC3339)}, want: &stampStart},
		"a zero status, the annotation": {status: &zero, annotations: map[string]string{AnnotationFirstStart: later.Format(time.RFC3339)}, want: &later},
		"the annotation":                {annotations: map[string]string{AnnotationFirstStart: stampStart.Format(time.RFC3339)}, want: &stampStart},
		"garbage":                       {annotations: map[string]string{AnnotationFirstStart: "soon"}},
		"not exact":                     {annotations: map[string]string{AnnotationFirstStart: stampStart.Format(time.RFC3339Nano) + " "}},
		"a zone":                        {annotations: map[string]string{AnnotationFirstStart: stampStart.In(time.FixedZone("x", 3600)).Format(time.RFC3339)}},
		"a zero annotation":             {annotations: map[string]string{AnnotationFirstStart: "0001-01-01T00:00:00Z"}},
		"with a key":                    {annotations: map[string]string{AnnotationFirstStart: otherKey + "@" + stampStart.Format(time.RFC3339)}},
	} {
		sp := &lasuitev1alpha1.SuitePlatform{}
		sp.Status.IdentityFirstStart, sp.Annotations = c.status, c.annotations
		for _, got := range []*time.Time{FirstStart(sp), Stamping(sp).FirstStart} {
			if (got == nil) != (c.want == nil) || got != nil && !got.Equal(*c.want) {
				t.Errorf("%s: %v, want %v", name, got, c.want)
			}
		}
	}
}

// TestAdoptsReleasedRealm: only the exact entry, for that Suite, that realm and that mark.
func TestAdoptsReleasedRealm(t *testing.T) {
	sp := &lasuitev1alpha1.SuitePlatform{}
	sp.Annotations = map[string]string{AnnotationAdoptReleasedRealms: "team/acme=acme@uid-1, other/x=y@" + StampKeptBeforeV012}
	for entry, want := range map[[3]string]bool{
		{"team/acme", "acme", "uid-1"}:             true,
		{"other/x", "y", StampKeptBeforeV012}:      true,
		{"team/acme", "acme", "uid-2"}:             false,
		{"team/acme", "acme", ""}:                  false,
		{"team/acme", "acme2", "uid-1"}:            false,
		{"team/acm", "acme", "uid-1"}:              false,
		{"other/x", "y", "kept-before-v0.11"}:      false,
		{"team/acme", "acme", StampKeptBeforeV012}: false,
	} {
		if got := AdoptsReleasedRealm(sp, entry[0], entry[1], entry[2]); got != want {
			t.Errorf("%v: %v", entry, got)
		}
	}
	if got := ReleasedEntry("team/acme", "acme", "uid-1"); got != "team/acme=acme@uid-1" {
		t.Errorf("entry %q", got)
	}
}

// TestMarkedKeepsEveryAttribute: the mark is written with every attribute as read (D4).
func TestMarkedKeepsEveryAttribute(t *testing.T) {
	in := map[string]string{keycloak.ManagedAttribute: "team/acme", "frontendUrl": "https://sso.example.org", StampAttribute: "old"}
	out := Marked(in, "new")
	if len(out) != 3 || out["frontendUrl"] != "https://sso.example.org" || out[keycloak.ManagedAttribute] != "team/acme" ||
		out[StampAttribute] != "new" || in[StampAttribute] != "old" {
		t.Fatalf("%v (in %v)", out, in)
	}
	s := stampSuite(stampStart)
	if r := StampedRealm("acme", s); r.Attributes[StampAttribute] != string(s.UID) || r.Owner() != "team/acme" {
		t.Fatalf("stamped %v", r.Attributes)
	}
}

// TestAStartInTheFutureIsAbsent holds item 5 of round 4: a start that only an annotation holds, later than now, counts as absent on
// every side: the Suite waits (MarkingNotBegun), and the platform writes a start of its own.
func TestAStartInTheFutureIsAbsent(t *testing.T) {
	old := Now
	t.Cleanup(func() { Now = old })
	Now = func() time.Time { return stampStart }
	sp := &lasuitev1alpha1.SuitePlatform{}
	key := StampKey(sp)
	later := stampStart.Add(time.Hour).Format(time.RFC3339)
	sp.Annotations = map[string]string{AnnotationFirstStart: later, AnnotationStampingSince: key + "@" + later}
	if st := Stamping(sp); st.FirstStart != nil || st.Since != nil {
		t.Fatalf("a start in the future counts: %+v", st)
	}
	if own, _ := RealmOwnership(taggedRealm("team/acme"), stampSuite(stampStart.Add(-48*time.Hour)), Stamping(sp), nil); own !=
		MarkingNotBegun {
		t.Errorf("%v, want MarkingNotBegun", own)
	}
	now := stampStart.Format(time.RFC3339)
	sp.Annotations = map[string]string{AnnotationFirstStart: now, AnnotationStampingSince: key + "@" + now}
	if st := Stamping(sp); st.FirstStart == nil || st.Since == nil {
		t.Errorf("a start of now does not count: %+v", st)
	}
}

// TestRecordAllowsIgnoresGuesses holds amendment 2 of ruling B and item 7 of round 4: an entry FromSpec is never a record: a record
// of only such entries counts as none (the realm of the spec only), and next to a recorded realm it allows nothing.
func TestRecordAllowsIgnoresGuesses(t *testing.T) {
	s := stampSuite(stampStart)
	guessOnly := &lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: "guess", FromSpec: true}}}
	mixed := &lasuitev1alpha1.IdentityRecord{Realms: []lasuitev1alpha1.RecordedRealm{{Name: "guess", FromSpec: true},
		{Name: "recorded"}}}
	for name, c := range map[string]struct {
		rec   *lasuitev1alpha1.IdentityRecord
		realm string
		want  bool
	}{
		"only guesses, the realm of the spec": {guessOnly, "acme", true},
		"only guesses, the guess":             {guessOnly, "guess", false},
		"a recorded realm":                    {mixed, "recorded", true},
		"a guess next to it":                  {mixed, "guess", false},
		"the realm of the spec next to it":    {mixed, "acme", false},
	} {
		if got := RecordAllows(c.rec, s, c.realm); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
