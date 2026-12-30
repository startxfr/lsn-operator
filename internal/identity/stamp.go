/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// Decision I (F23): a realm that the operator makes or takes carries the UID of its Suite, next to the ownership tag. The tag
// (namespace/name) outlives the Suite: a Suite made again under the same name, by a team, a restore or GitOps, has another UID, and
// takes a realm that an earlier Suite kept (Retain) only when the cluster admin names that realm and that UID for it.

// StampAttribute is the realm attribute that holds the UID of the Suite that made or took the realm.
const StampAttribute = "lasuite.startx.fr/suite-uid"

// StampKeptBeforeV012 is what a realm tagged with a Suite and carrying no UID counts as once every realm of the platform is
// marked: a realm that a Suite before v0.12 kept. The operator never writes it; only an entry of the cluster admin names it.
const StampKeptBeforeV012 = "kept-before-v0.12"

// AnnotationAdoptReleasedRealms is the annotation of a SuitePlatform where the cluster admin names the realms that a Suite may take
// although another Suite marked them: namespace/name=realm@<UID of that Suite, or kept-before-v0.12>, separated by commas or
// spaces. Only the exact entry counts. A team cannot write a SuitePlatform.
const AnnotationAdoptReleasedRealms = "lasuite.startx.fr/adopt-released-realms"

// The annotations that mirror status.identityStamping, for a restore that drops the status: "<key>@<RFC 3339 time>" and "<key>".
// Only the operator writes them; the cluster admin and the platform admin can (identity.md). Anything that does not parse
// exactly, with the key of the current Keycloak, counts as absent.
const (
	AnnotationStampingSince  = "lasuite.startx.fr/identity-stamping-since"
	AnnotationStampsComplete = "lasuite.startx.fr/identity-stamps-complete"
)

// AnnotationFirstStart mirrors status.identityFirstStart: when the first pass of an operator v0.12 on the platform began, as an
// RFC 3339 time in UTC, whatever its Keycloak. Anything that does not parse exactly counts as absent (M2 of the reviews of
// decision I, round 1).
const AnnotationFirstStart = "lasuite.startx.fr/identity-first-start"

// exactTime parses an RFC 3339 time in UTC that is written exactly as the operator writes it, and not zero; anything else is nil.
func exactTime(at string) *time.Time {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil || t.IsZero() || t.UTC().Format(time.RFC3339) != at {
		return nil
	}
	t = t.UTC()
	return &t
}

// Now is the clock that caps a start read from an annotation; a variable for the specs only.
var Now = time.Now

// fromAnnotation is the start of an annotation at: a start later than now counts as absent (item 5 of round 4): the Suite waits
// (MarkingNotBegun), and the platform writes a start of its own, the earliest of now and its list rule (item 3 of round 2).
func fromAnnotation(at string) *time.Time {
	t := exactTime(at)
	if t != nil && t.After(Now().UTC()) {
		return nil
	}
	return t
}

// FirstStart is when the first pass of an operator v0.12 on sp began, on any Keycloak: status.identityFirstStart, else the
// annotation that mirrors it when it is not later than now, else nil. It never moves once written, a change of Keycloak included: a Suite made after it
// never takes a realm with no mark without the entry of the cluster admin, whatever Keycloak the platform names later.
func FirstStart(sp *lasuitev1alpha1.SuitePlatform) *time.Time {
	if x := sp.Status.IdentityFirstStart; x != nil && !x.IsZero() {
		t := x.UTC()
		return &t
	}
	return fromAnnotation(sp.Annotations[AnnotationFirstStart])
}

// annotationEntries splits an annotation of entries separated by commas or white space.
func annotationEntries(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
}

// ReleasedEntry is the entry of AnnotationAdoptReleasedRealms that lets the Suite owner (namespace/name) take realm, marked with
// stamp (the UID of the Suite that marked it, or StampKeptBeforeV012).
func ReleasedEntry(owner, realm, stamp string) string { return owner + "=" + realm + "@" + stamp }

// AdoptsReleasedRealm tells whether the cluster admin named realm, marked with stamp, for the Suite owner.
func AdoptsReleasedRealm(sp *lasuitev1alpha1.SuitePlatform, owner, realm, stamp string) bool {
	return slices.Contains(annotationEntries(sp.Annotations[AnnotationAdoptReleasedRealms]), ReleasedEntry(owner, realm, stamp))
}

// StampClockMargin is how much earlier than the start of the marking a Suite must be created to take an unmarked realm without an
// entry: the start comes from the clock of the operator, creationTimestamp from the one of the API server. A Suite created inside
// the margin needs the entry: that fails closed (lsn-security on the refinement of decision I).
const StampClockMargin = 2 * time.Minute

// StampKey is the key of the Keycloak of a platform in status.identityStamping and its annotations: the first 32 hexadecimal digits
// of the SHA-256 of KeycloakKey.
func StampKey(sp *lasuitev1alpha1.SuitePlatform) string {
	sum := sha256.Sum256([]byte(KeycloakKey(sp)))
	return hex.EncodeToString(sum[:])[:32]
}

// StampState is where the marking stands on the current Keycloak of a platform.
type StampState struct {
	// Since is when it began, or nil when the platform has not begun it on this Keycloak yet.
	Since *time.Time
	// Complete says that every realm that a Suite of the platform names is marked, or not the Suite's to mark.
	Complete bool
	// FirstStart is when the first pass of an operator v0.12 on the platform began, whatever its Keycloak (FirstStart), or nil.
	FirstStart *time.Time
}

// windowStart is the start that a Suite is compared with: the earlier of the first start of the platform and the start on its
// Keycloak, or nil while either is missing.
func (st StampState) windowStart() *time.Time {
	if st.Since == nil || st.FirstStart == nil {
		return nil
	}
	if st.FirstStart.Before(*st.Since) {
		return st.FirstStart
	}
	return st.Since
}

// Stamping reads the state of the marking of sp, for its current Keycloak: the status when it names that Keycloak, else the
// annotations when they parse exactly with its key. Anything else is absent.
func Stamping(sp *lasuitev1alpha1.SuitePlatform) StampState {
	key := StampKey(sp)
	var st StampState
	if x := sp.Status.IdentityStamping; x != nil && x.Key == key {
		// The status of the current Keycloak wins over the annotation; a zero time in it is no time: the platform has not begun.
		if !x.Since.IsZero() {
			since := x.Since.UTC()
			st.Since = &since
		}
		st.Complete = x.Complete
	} else if k, at, ok := strings.Cut(sp.Annotations[AnnotationStampingSince], "@"); ok && k == key {
		st.Since = fromAnnotation(at)
	}
	if sp.Annotations[AnnotationStampsComplete] == key {
		st.Complete = true
	}
	st.FirstStart = FirstStart(sp)
	return st
}

// Ownership is how a realm tagged with a Suite stands for that Suite.
type Ownership int

const (
	// NotOwned: tagged with another Suite or with none, marked with another UID, or kept before v0.12. The operator touches
	// nothing in it for this Suite; reconcileIdentity may take it with the entry of the cluster admin.
	NotOwned Ownership = iota
	// Owned: tagged with the Suite and marked with its UID.
	Owned
	// OwnedUnmarked: tagged with the Suite, with no mark, and the Suite may take it without an entry (created before the marking
	// began, which is not complete yet, and named by its record: RecordAllows). The operator marks it before anything else.
	OwnedUnmarked
	// MarkingNotBegun: tagged with the Suite, with no mark, and the platform has not written when it began the marking on this
	// Keycloak, or its first start: no verdict yet.
	MarkingNotBegun
)

// RealmOwnership tells how got stands for s, from its tag, its mark, the state of the marking on the platform and the record of s
// on the Keycloak of the platform (nil when it has none there: a record of another Keycloak counts as none), and gives the mark that it counts got as carrying (its UID, StampKeptBeforeV012, or empty when the tag is
// not the one of s). It is the one ownership rule of the operator: reconcile, revocation and deletion all read it, and a record that
// names a realm never makes it the Suite's on its own (lsn-security's design review of decision I).
func RealmOwnership(got *keycloak.Realm, s *lasuitev1alpha1.Suite, st StampState,
	rec *lasuitev1alpha1.IdentityRecord) (Ownership, string) {
	if got == nil || got.Owner() != Owner(s) {
		return NotOwned, ""
	}
	if mark, ok := got.Attributes[StampAttribute]; ok {
		if mark == string(s.UID) && mark != "" {
			return Owned, mark
		}
		return NotOwned, mark
	}
	switch {
	case st.Complete:
		return NotOwned, StampKeptBeforeV012
	case st.windowStart() == nil:
		return MarkingNotBegun, ""
	case LegacyEligible(s, st) && RecordAllows(rec, s, got.Name):
		return OwnedUnmarked, ""
	default:
		return NotOwned, StampKeptBeforeV012
	}
}

// LegacyEligible tells whether s may take a realm with no mark, by when it was created: strictly before the earlier of the first
// start of the platform and the start on its Keycloak, less StampClockMargin. A new start on another Keycloak never opens the window
// again (M2 of the reviews of decision I, round 1). A zero creation time (never set by the API server) is not eligible.
func LegacyEligible(s *lasuitev1alpha1.Suite, st StampState) bool {
	start := st.windowStart()
	return start != nil && !st.Complete && !s.CreationTimestamp.IsZero() &&
		s.CreationTimestamp.Time.Before(start.Add(-StampClockMargin))
}

// RecordOn is rec when it names the Keycloak of sp (its UID and its Keycloak key), else nil: a record of another Keycloak counts as
// none for the ownership rule. The marking pass and the Suite both read the record through it (S4 of the reviews of decision I,
// round 1).
func RecordOn(rec *lasuitev1alpha1.IdentityRecord, sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.IdentityRecord {
	if rec == nil || rec.PlatformUID != sp.UID || rec.Endpoint != KeycloakKey(sp) {
		return nil
	}
	return rec
}

// RecordAllows tells whether the record of s on the Keycloak of its platform lets s take realm without a mark: with no record
// there, or one that names no realm, only the realm of its spec; else only a realm that the record names (S4 of the reviews of
// decision I, round 1). An entry FromSpec is a guess, never a record: a record that holds only such entries counts as none
// (amendment 2 to ruling B of round 2).
func RecordAllows(rec *lasuitev1alpha1.IdentityRecord, s *lasuitev1alpha1.Suite, realm string) bool {
	recorded := func(x lasuitev1alpha1.RecordedRealm) bool { return !x.FromSpec }
	if rec == nil || !slices.ContainsFunc(rec.Realms, recorded) {
		return realm == RealmName(s)
	}
	return slices.ContainsFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return recorded(x) && x.Name == realm })
}

// Marked is a copy of the attributes of a realm with the mark of the Suite uid: every other attribute as read (D4: the realm is
// written as a whole map, and an attribute that the operator does not know survives).
func Marked(attributes map[string]string, uid string) map[string]string {
	out := make(map[string]string, len(attributes)+1)
	for k, v := range attributes {
		out[k] = v
	}
	out[StampAttribute] = uid
	return out
}

// StampedRealm is DesiredRealm marked with the UID of its Suite: the realm that the operator makes.
func StampedRealm(name string, s *lasuitev1alpha1.Suite) keycloak.Realm {
	want := DesiredRealm(name, Owner(s))
	want.Attributes[StampAttribute] = string(s.UID)
	return want
}
