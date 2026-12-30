/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// stampingRetry is when the marking pass runs again while it is not complete.
const stampingRetry = 2 * time.Minute

// stampNow is the clock of the start of the marking; a variable for the specs only.
var stampNow = time.Now

// ensureStampStart sets status.identityStamping of a platform that manages the realms, for its current Keycloak: when the marking
// began there (written once per Keycloak, never moved: the time of the status, else the one of the annotation that mirrors it, a
// restore, else now), and whether it is complete. It tells the state, and false for a platform that does not manage the realms.
func ensureStampStart(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (identity.StampState, bool) {
	st, ok, _ := ensureStampStartFrom(ctx, sp, func() (time.Time, error) { return stampNow().UTC().Truncate(time.Second), nil })
	return st, ok
}

// ensureStampStartFrom is ensureStampStart with start, the time that a new start on the Keycloak of sp takes. An error of start
// writes nothing, and is returned.
func ensureStampStartFrom(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	start func() (time.Time, error)) (identity.StampState, bool, error) {
	if !identity.RealmsManaged(sp) {
		return identity.StampState{}, false, nil
	}
	st := identity.Stamping(sp)
	if x := sp.Status.IdentityStamping; st.Since == nil || x == nil || x.Key != identity.StampKey(sp) || x.Since.IsZero() {
		// No start in the status for this Keycloak: a new one, or the one of the annotation (a restore), taken only up to what the
		// operator would write now (item 3 of lsn-main's round 2).
		at, err := start()
		if err != nil {
			return st, true, err
		}
		if st.Since == nil {
			logf.FromContext(ctx).Info("the marking of the realms begins on this Keycloak", "since", at.Format(time.RFC3339))
		}
		if st.Since == nil || at.Before(*st.Since) {
			st.Since = &at
		}
	}
	sp.Status.IdentityStamping = &lasuitev1alpha1.IdentityStamping{Key: identity.StampKey(sp), Since: metav1.NewTime(*st.Since),
		Complete: st.Complete}
	return st, true, nil
}

// stampStart is ensureStampStart for the reconcile: a new start on the Keycloak of sp is the earliest of now, of the first start of
// sp and of the first start of every other SuitePlatform whose Keycloak is that one, from a live and whole list (lsn-security's
// condition (a) on M2 of the reviews of decision I, round 1). A list that fails writes nothing, and then nothing is marked.
func (r *SuitePlatformReconciler) stampStart(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) (identity.StampState, bool,
	error) {
	return ensureStampStartFrom(ctx, sp, func() (time.Time, error) {
		at, err := r.earliestFirstStart(ctx, sp, true)
		if err != nil {
			return time.Time{}, err
		}
		if own := identity.FirstStart(sp); own != nil && own.Before(at) {
			at = *own
		}
		return at, nil
	})
}

// ensureFirstStart writes, at the first pass of an operator v0.12 on sp, when that pass began (status.identityFirstStart), and
// mirrors it in the annotation AnnotationFirstStart; a status that lost it takes it back from the annotation. The time is the
// earliest of now and of the first start of every other SuitePlatform of the cluster, whatever its Keycloak, read live and whole:
// a platform added later never opens the window again for the Suites made since the first pass of v0.12 on the cluster (M2 of the
// reviews of decision I, round 1; ruling C of round 2). A value of another platform that does not parse counts as absent; a list
// that fails, or that does not show sp itself, writes nothing, and then nothing is marked. It is never moved later, whatever the platform does with the realms, and calls no Keycloak. Its
// errors are logged: it never fails the pass, and it tells when to try again (item 6 of round 4).
func (r *SuitePlatformReconciler) ensureFirstStart(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) time.Duration {
	log := logf.FromContext(ctx)
	at := identity.FirstStart(sp)
	if x := sp.Status.IdentityFirstStart; x == nil || x.IsZero() {
		// Not in the status: the first pass, or a restore. A value of the annotation is taken only up to what the operator would
		// write now: a first start in the future would open the window at the next Keycloak (item 3 of lsn-main's round 2).
		first, err := r.earliestFirstStart(ctx, sp, false)
		if err != nil {
			log.Error(err, "cannot list the SuitePlatforms to write the first start of the marking of the realms: nothing is "+
				"marked until it is written")
			return stampingRetry
		}
		if at == nil {
			log.Info("the first pass of the operator v0.12 on this platform begins", "firstStart", first.Format(time.RFC3339))
		}
		if at == nil || first.Before(*at) {
			at = &first
		}
	}
	if x := sp.Status.IdentityFirstStart; x == nil || !x.Equal(&metav1.Time{Time: *at}) {
		t := metav1.NewTime(*at)
		sp.Status.IdentityFirstStart = &t
	}
	if err := r.mirrorFirstStart(ctx, sp, *at); err != nil {
		log.Error(err, "cannot mirror the first start of the marking of the realms in the annotations of the platform")
		return stampingRetry
	}
	return 0
}

// errSelfNotListed is a list of the SuitePlatforms that does not show the platform of the pass: it is not the whole list.
var errSelfNotListed = errors.New("the list of the SuitePlatforms does not show this platform")

// earliestFirstStart is the earliest of now and of the first start of every other SuitePlatform, from a live and whole list: of the
// cluster (ruling C), or, with sameKey, on the Keycloak of sp only (the start on a Keycloak: condition (a)). The first start needs
// sp itself in the list (errSelfNotListed otherwise).
func (r *SuitePlatformReconciler) earliestFirstStart(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	sameKey bool) (time.Time, error) {
	first := stampNow().UTC().Truncate(time.Second)
	key := identity.StampKey(sp)
	self := false
	opts := []client.ListOption{client.Limit(500)}
	for {
		list := &lasuitev1alpha1.SuitePlatformList{}
		if err := r.reader().List(ctx, list, opts...); err != nil {
			return time.Time{}, err
		}
		for i := range list.Items {
			other := &list.Items[i]
			if other.UID == sp.UID {
				self = true
				continue
			}
			if sameKey && identity.StampKey(other) != key {
				continue
			}
			if at := identity.FirstStart(other); at != nil && at.Before(first) {
				first = *at
			}
		}
		if list.Continue == "" {
			if !self && !sameKey {
				return time.Time{}, errSelfNotListed
			}
			return first, nil
		}
		opts = []client.ListOption{client.Limit(500), client.Continue(list.Continue)}
	}
}

// mirrorFirstStart writes the annotation that mirrors the first start, when it differs, through a copy (as mirrorStamping).
func (r *SuitePlatformReconciler) mirrorFirstStart(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, at time.Time) error {
	want := at.UTC().Format(time.RFC3339)
	if sp.Annotations[identity.AnnotationFirstStart] == want {
		return nil
	}
	m := sp.DeepCopy()
	base := m.DeepCopy()
	if m.Annotations == nil {
		m.Annotations = map[string]string{}
	}
	m.Annotations[identity.AnnotationFirstStart] = want
	if err := r.Patch(ctx, m, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return err
	}
	sp.Annotations, sp.ResourceVersion = m.Annotations, m.ResourceVersion
	return nil
}

// reconcileStamping writes when the marking of decision I began on the Keycloak of the platform, and mirrors the state of the
// marking in the annotations of the platform, for a restore that drops the status. It calls no Keycloak: the realms are read by
// stampAfterBootstrap, once the client of the operator works. It returns when to look again; its errors are logged.
func (r *SuitePlatformReconciler) reconcileStamping(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) time.Duration {
	switch _, ok, err := r.stampStart(ctx, sp); {
	case !ok:
		return 0
	case err != nil:
		logf.FromContext(ctx).Error(err, "cannot list the SuitePlatforms to write the start of the marking of the realms on this "+
			"Keycloak: nothing is marked until it is written")
		return stampingRetry
	}
	if err := r.mirrorStamping(ctx, sp); err != nil {
		logf.FromContext(ctx).Error(err, "cannot mirror the marking of the realms in the annotations of the platform")
		return stampingRetry
	}
	return 0
}

// stampAfterBootstrap is the marking pass of decision I on the Keycloak of a platform that manages the realms (lsn-security's design
// review, Q1-Q4 and R1-R2, and its conditions on the refinement), run right after the client of the operator was bootstrapped with
// cfg, which it reuses (over HTTPS, the CA of the service alone):
//
//   - Until it is complete, it reads every realm that a Suite of the platform names (refused and deleting Suites included,
//     namedRealms): the realm of its spec when it uses the managed identity, and the realms that its record on this Keycloak names
//     (an entry FromSpec apart). A realm tagged with that Suite, with no mark, is marked with the UID of the Suite, and read again,
//     fresh, only when that Suite may take it without an entry (created before the window start, less the clock margin, and named
//     by its record, or the realm of its spec with no record). Any other such realm is left unmarked: once the marking is
//     complete, it counts as kept before v0.12.
//   - It is complete once every such realm is gone (a confirmed 404, or one that the operator cannot confirm because it sees no
//     realm), refused or unreadable for good (a 4xx that is not about the login and not 401, 408, 425 or 429), over the bounds of
//     the operator (keycloak.RealmOversized), shown without attributes, tagged
//     with another owner, marked, or not the Suite's to mark. A transport error, a 5xx, a 404 that the list contradicts or that
//     got no answer, an answer that the operator cannot use, or a mark that did not take keeps it open. So does a list of the
//     Suites that fails.
//   - Complete is sticky for this Keycloak.
//   - It marks nothing with a start that the API server does not hold yet (C8 of lsn-security's kit on decision I): the start of
//     this pass must be the one that a live read of the platform gives, for the same Keycloak, from its status or, when the status
//     is gone, from the annotation that mirrors it. A start made in this pass, or one that the status and the annotation both
//     lost, marks nothing until a later pass reads it back; so does a live read that fails. A start that is only in memory would
//     move forward at each pass, and a Suite made after the true start would count as made before it.
//
// It tells whether the marking is complete; its errors are logged: the marking never fails the reconcile of the platform.
func (r *SuitePlatformReconciler) stampAfterBootstrap(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, cfg keycloak.Config) bool {
	st, ok, err := r.stampStart(ctx, sp)
	switch {
	case !ok || err == nil && st.Complete:
		r.stampPasses.Delete(sp.UID)
		return true
	case err != nil:
		logf.FromContext(ctx).Error(err, "cannot list the SuitePlatforms to write the start of the marking of the realms on this "+
			"Keycloak: nothing is marked in this pass")
		return false
	}
	if st.FirstStart == nil || sp.Status.IdentityFirstStart == nil {
		// Only the status that ensureFirstStart wrote counts: an annotation that it could not check (its list failed) marks nothing.
		logf.FromContext(ctx).Info("the first start of the marking of the realms is not written yet: nothing is marked in this pass")
		return false
	}
	switch written, err := r.stampStartWritten(ctx, sp, st); {
	case err != nil:
		logf.FromContext(ctx).Error(err, "cannot read the platform again to check the start of the marking: nothing is marked "+
			"in this pass")
		return false
	case !written:
		logf.FromContext(ctx).Info("the start of the marking of the realms is not read back from the API server yet: nothing is " +
			"marked in this pass")
		return false
	}
	if !r.stampPassDue(sp, st) {
		return false // the last pass read the realms less than stampingRetry ago, on this Keycloak and with this first start
	}
	complete, err := r.stampRealms(ctx, sp, st, cfg)
	if err != nil {
		// A list of the Suites that fails, the HTTPS guard, or a client of the operator that cannot be made: the Warning says it
		// too, with a fixed text (S5 of the reviews of decision I, round 1); the log has the error.
		logf.FromContext(ctx).Error(err, "the marking of the realms is not complete yet")
		if r.Recorder != nil {
			r.Recorder.Eventf(sp, nil, corev1.EventTypeWarning, "IdentityStampingIncomplete", "Reconcile", "the marking of the "+
				"realms of the Suites with the UID of their Suite cannot go on in this pass: the operator log has why, and the next "+
				"pass tries again (identity.md)")
		}
	}
	if complete {
		r.stampPasses.Delete(sp.UID)
		sp.Status.IdentityStamping.Complete = true
		logf.FromContext(ctx).Info("the marking of the realms is complete on this Keycloak")
	}
	return complete
}

// stampMemo is the last marking pass that read the realms of a platform: when, on which Keycloak, with which first start.
type stampMemo struct {
	at, first time.Time
	key       string
}

// stampPassDue tells whether the marking pass of sp may read the realms now, and records it when it may: once per stampingRetry
// while the marking is incomplete, at once on another Keycloak or another first start (S2 of the reviews of decision I, round 1).
// Every event of a Suite of the platform starts a pass of the platform: without it, each one would read every realm again.
func (r *SuitePlatformReconciler) stampPassDue(sp *lasuitev1alpha1.SuitePlatform, st identity.StampState) bool {
	now := stampNow()
	want := stampMemo{at: now, first: *st.FirstStart, key: identity.StampKey(sp)}
	if v, ok := r.stampPasses.Load(sp.UID); ok {
		if last := v.(stampMemo); last.key == want.key && last.first.Equal(want.first) && now.Before(last.at.Add(stampingRetry)) {
			return false
		}
	}
	r.stampPasses.Store(sp.UID, want)
	return true
}

// stampStartWritten tells whether the API server holds st.Since as the start of the marking on the current Keycloak of sp: a live
// read of the platform (never the cache) whose Keycloak is the same and whose state, by identity.Stamping (the status, else the
// annotation that mirrors it), has that start. Any error of the read is returned: the caller marks nothing then.
func (r *SuitePlatformReconciler) stampStartWritten(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	st identity.StampState) (bool, error) {
	if st.Since == nil {
		return false, nil
	}
	live := &lasuitev1alpha1.SuitePlatform{}
	if err := r.reader().Get(ctx, client.ObjectKey{Name: sp.Name}, live); err != nil {
		return false, err
	}
	if identity.StampKey(live) != identity.StampKey(sp) {
		return false, nil // the platform read again names another Keycloak: its start is not the one of this pass
	}
	held := identity.Stamping(live)
	// The first start too (M2 of the reviews of decision I, round 1): the window is measured from it.
	return held.Since != nil && held.Since.Equal(*st.Since) && held.FirstStart != nil && st.FirstStart != nil &&
		held.FirstStart.Equal(*st.FirstStart), nil
}

// mirrorStamping writes the annotations that mirror status.identityStamping, when they differ. The patch goes through a copy, so
// that the status that this pass computed is not replaced by the one of the answer.
func (r *SuitePlatformReconciler) mirrorStamping(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) error {
	st := sp.Status.IdentityStamping
	want := map[string]string{identity.AnnotationStampingSince: st.Key + "@" + st.Since.UTC().Format(time.RFC3339)}
	if st.Complete {
		want[identity.AnnotationStampsComplete] = st.Key
	}
	if sp.Annotations[identity.AnnotationStampingSince] == want[identity.AnnotationStampingSince] &&
		(!st.Complete || sp.Annotations[identity.AnnotationStampsComplete] == st.Key) {
		return nil
	}
	m := sp.DeepCopy()
	base := m.DeepCopy()
	if m.Annotations == nil {
		m.Annotations = map[string]string{}
	}
	for k, v := range want {
		m.Annotations[k] = v
	}
	if !st.Complete && m.Annotations[identity.AnnotationStampsComplete] != "" &&
		m.Annotations[identity.AnnotationStampsComplete] != st.Key {
		// The value of another Keycloak: it counts as absent, and goes.
		delete(m.Annotations, identity.AnnotationStampsComplete)
	}
	if err := r.Patch(ctx, m, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		return err
	}
	sp.Annotations, sp.ResourceVersion = m.Annotations, m.ResourceVersion
	return nil
}

// stampRealms reads, and marks where it must, every realm that a Suite of sp names, and tells whether all of them are done.
func (r *SuitePlatformReconciler) stampRealms(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	st identity.StampState, cfg keycloak.Config) (bool, error) {
	suites, err := r.suitesOf(ctx, sp)
	if err != nil {
		return false, err
	}
	for i := range suites {
		if !strings.HasPrefix(cfg.URL, "https://") && suites[i].Status.IdentityTransport == identity.TransportHTTPS {
			// A Suite already on HTTPS while the platform does not say that HTTPS is recorded: the URL would be the HTTP one, and the
			// secret of the client of the operator would go to it in clear text. Nothing is asked.
			return false, errors.New("a Suite of the platform uses HTTPS and the platform does not say that HTTPS is recorded")
		}
	}
	admin, err := r.stampingAdmin(ctx, sp, cfg)
	if err != nil {
		return false, err
	}
	open := map[string]bool{}
	marked := 0
	reads := &onceRealms{Admin: admin, reads: map[string]realmRead{}}
	hung := false
suites:
	for i := range suites {
		x := &suites[i]
		for _, name := range namedRealms(x, sp) {
			done, mark, err := stampRealmWith(ctx, reads, x, recordHere(x, sp), st, name)
			if mark {
				marked++
			}
			if err != nil {
				logf.FromContext(ctx).Info("a realm of a Suite of the platform is not marked yet", "suite", identity.Owner(x),
					"realm", name, "error", err.Error())
			}
			if !done {
				open[identity.Owner(x)] = true
			}
			if err != nil && !errors.Is(err, errStampOpen) && !errors.Is(err, errMarkNotShown) && !keycloakAnswered(err) {
				// A Keycloak that does not answer costs one timeout per pass (S2 of the reviews of decision I, round 1).
				hung = true
				break suites
			}
		}
	}
	if hung {
		logf.FromContext(ctx).Info("Keycloak did not answer: the marking pass stops, and the next one tries again")
	}
	logf.FromContext(ctx).Info("marking pass on the realms of the Suites of the platform", "suites", len(suites), "marked", marked,
		"suitesNotDone", len(open))
	if len(open) > 0 {
		names := slices.Sorted(func(yield func(string) bool) {
			for n := range open {
				if !yield(n) {
					return
				}
			}
		})
		if r.Recorder != nil {
			r.Recorder.Eventf(sp, nil, corev1.EventTypeWarning, "IdentityStampingIncomplete", "Reconcile", "%s", capNote(fmt.Sprintf(
				"the realms of %d Suites are not marked with the UID of their Suite yet (%s): the operator log has why, and the "+
					"next pass tries again (identity.md)", len(names), cappedNames(names))))
		}
		return false, nil
	}
	return true, nil
}

// errStampOpen is an answer of Keycloak that keeps the marking open and that the operator made the error of: Keycloak answered.
var errStampOpen = errors.New("the marking stays open")

// transient4xx are the answers 4xx that say nothing for good about the realm: a token refused after its refresh, a timeout, too
// early, too many requests. They keep the marking open, as a 5xx (S1 of the reviews of decision I, round 1).
var transient4xx = []int{http.StatusUnauthorized, http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests}

// stampRealmWith reads one realm that the Suite x names and marks it when it must, with rec the record of x on the Keycloak of the
// platform (recordHere): done says that the realm needs nothing more for the marking to be complete, and mark that it was marked
// now.
func stampRealmWith(ctx context.Context, admin keycloak.Admin, x *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord,
	st identity.StampState, name string) (done, mark bool, err error) {
	got, err := admin.GetRealm(ctx, name)
	var kerr *keycloak.Error
	switch {
	case errors.Is(err, keycloak.ErrNotFound), keycloak.RealmListRefused(err):
		return true, false, nil
	case keycloak.RealmOversized(err):
		// The realm asked, over the bounds of the operator (more than its attributes, or a body over its bound): no Suite can
		// take it either, and a realm admin of a tenant realm cannot hold the marking of the platform open with it (M3 of the
		// reviews of decision I, round 1). Complete only refuses: this fails closed.
		return true, false, nil
	case errors.As(err, &kerr) && kerr.Status >= http.StatusBadRequest && kerr.Status < http.StatusInternalServerError &&
		!kerr.Login && !kerr.Unconfirmed && !slices.Contains(transient4xx, kerr.Status):
		// Refused or unreadable for good: the Suite cannot take it either (its own read fails the same way).
		return true, false, nil
	case err != nil:
		return false, false, err
	case got.Name != name:
		// An answer for another realm than the one asked: the operator cannot use it, and the marking stays open.
		return false, false, fmt.Errorf("the answer for realm %q names realm %q: %w", name, capText(got.Name), errStampOpen)
	case len(got.Attributes) == 0:
		return true, false, nil
	}
	// The one ownership rule (C1 of lsn-security's kit on decision I): only a realm that the Suite may take without an entry is
	// marked. Marked by the Suite or by another one, tagged with another owner, or not the Suite's to take: done as it is; left
	// unmarked, such a realm counts as kept before v0.12 once the marking is complete.
	switch own, _ := identity.RealmOwnership(got, x, st, rec); own {
	case identity.OwnedUnmarked:
	case identity.MarkingNotBegun:
		return false, false, fmt.Errorf("the marking has no start: %w", errStampOpen) // never with a start; fails closed all the same
	default:
		return true, false, nil
	}
	// The realm is written as a whole map: it is read again, fresh, and must still be the Suite's to mark.
	got, err = freshRealm(ctx, admin, name)
	switch {
	case err != nil:
		return false, false, err
	case got.Name != name || len(got.Attributes) == 0:
		return false, false, fmt.Errorf("realm %q changed before its mark: %w", name, errStampOpen)
	}
	if own, _ := identity.RealmOwnership(got, x, st, rec); own != identity.OwnedUnmarked {
		return false, false, fmt.Errorf("realm %q changed before its mark: %w", name, errStampOpen)
	}
	if _, err := markRealm(ctx, admin, got, x); err != nil {
		return false, false, err
	}
	return true, true, nil
}

// namedRealms are the realms that a Suite names on the Keycloak of sp, without duplicates and never master: the realm of its spec
// when the Suite uses the managed identity of the platform (M4 of the reviews of decision I, round 1: a mark makes a realm the
// Suite's for good, and a Suite that never signed in there never made it), and the realms that its record on that Keycloak names,
// an entry FromSpec apart (a guess, never a record). A Suite of neither kind names no realm: once the marking is complete, a realm
// tagged with it counts as kept before v0.12.
func namedRealms(x *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) []string {
	var names []string
	add := func(n string) {
		if n != "" && n != keycloak.MasterRealm && len(n) <= maxRealmNameLength && !slices.Contains(names, n) {
			names = append(names, n) // master is Keycloak's own (S3 of the reviews of decision I, round 1)
		}
	}
	if identity.UsesManagedIdentity(x, sp) {
		add(identity.RealmName(x))
	}
	if rec := recordHere(x, sp); rec != nil {
		for _, r := range rec.Realms {
			if !r.FromSpec { // an entry FromSpec is a guess, never a record (amendment 2 to ruling B of round 2)
				add(r.Name)
			}
		}
	}
	return names
}

// recordHere is the record of x when it names the Keycloak of sp, else nil: a record of another Keycloak counts as none (S4 of the
// reviews of decision I, round 1).
func recordHere(x *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) *lasuitev1alpha1.IdentityRecord {
	return identity.RecordOn(x.Status.ManagedIdentity, sp)
}

// onceRealmsMax bounds the realms that a marking pass remembers: past it, every read is a fresh one. A variable for the specs only.
var onceRealmsMax = 4096

// maxSlimValue bounds a tag or a mark that a pass remembers: a longer one is no tag of a Suite (namespace/name, at most 317 bytes)
// and no UID, and is remembered as such.
const maxSlimValue = 320

// tooLong stands for a tag or a mark over maxSlimValue: it equals no tag and no UID.
const tooLong = "(over the bound of the operator)"

// realmRead is what a marking pass remembers of one read of a realm, bounded (the new MUST of lsn-main's round 2): the name, the tag,
// the mark and whether the realm showed attributes, or the error; never the realm itself, which may be 1.5 MiB.
type realmRead struct {
	name, owner, mark string
	marked, shown     bool
	err               error
}

// slimValue is v, or tooLong.
func slimValue(v string) string {
	if len(v) > maxSlimValue {
		return tooLong
	}
	return strings.Clone(v) // a string of its own: never a part of a larger answer kept alive (S3 of round 4)
}

// slimRead is what a pass remembers of got and err.
func slimRead(got *keycloak.Realm, err error) realmRead {
	if err != nil || got == nil {
		return realmRead{err: slimError(err)}
	}
	mark, marked := got.Attributes[identity.StampAttribute]
	return realmRead{name: slimValue(got.Name), owner: slimValue(got.Owner()), mark: slimValue(mark), marked: marked,
		shown: len(got.Attributes) > 0}
}

// maxSlimText bounds the texts of an error that a pass remembers (N9 of round 3: the body of an error may be 4 KiB).
const maxSlimText = 256

// slimError is err with its texts bounded: a keycloak.Error keeps every flag and its status, so that errors.Is and errors.As read it
// as before, each of its texts cut; another error keeps its text, cut, and nothing that it wrapped (S3 of round 4: a pass reads no
// more of it).
func slimError(err error) error {
	var kerr *keycloak.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &kerr):
		e := *kerr
		e.Op, e.Message, e.KeycloakError, e.LoginError = slimText(e.Op), slimText(e.Message), slimText(e.KeycloakError),
			slimText(e.LoginError)
		return &e
	}
	return &cutError{text: slimText(err.Error())}
}

// slimText is v cut to maxSlimText bytes, in a string of its own: a slice of v would keep the whole of v alive (S3 of round 4).
func slimText(v string) string {
	return strings.Clone(v[:min(len(v), maxSlimText)])
}

// cutError is an error whose text a pass cut, and that wraps nothing.
type cutError struct{ text string }

func (e *cutError) Error() string { return e.text }

// realm is the realm that a second reader gets: the name, the tag and the mark only. A realm that showed attributes keeps one, so
// that it is not read as a realm shown without them. It is never written: a mark reads the realm again, fresh (freshRealm).
func (x realmRead) realm() (*keycloak.Realm, error) {
	if x.err != nil {
		return nil, x.err
	}
	attrs := map[string]string{}
	if x.owner != "" {
		attrs[keycloak.ManagedAttribute] = x.owner
	}
	if x.marked {
		attrs[identity.StampAttribute] = x.mark
	}
	if x.shown && len(attrs) == 0 {
		attrs["lasuite.startx.fr/shown"] = ""
	}
	return &keycloak.Realm{Name: x.name, Attributes: attrs}, nil
}

// onceRealms is an Admin API client that reads each realm once per marking pass (S2 of the reviews of decision I, round 1): a realm
// that several Suites name is read once, and a write of it makes the next read a new one. It remembers at most onceRealmsMax
// realms, each as a realmRead.
type onceRealms struct {
	keycloak.Admin
	reads map[string]realmRead
}

func (o *onceRealms) GetRealm(ctx context.Context, name string) (*keycloak.Realm, error) {
	if x, ok := o.reads[name]; ok {
		return x.realm()
	}
	got, err := o.Admin.GetRealm(ctx, name)
	if len(o.reads) < onceRealmsMax {
		o.reads[name] = slimRead(got, err)
	}
	return got, err
}

func (o *onceRealms) UpdateRealm(ctx context.Context, want keycloak.Realm) error {
	delete(o.reads, want.Name)
	return o.Admin.UpdateRealm(ctx, want)
}

// freshRealm reads realm through admin, past the memory of a pass when admin is one.
func freshRealm(ctx context.Context, admin keycloak.Admin, name string) (*keycloak.Realm, error) {
	if o, ok := admin.(*onceRealms); ok {
		return o.Admin.GetRealm(ctx, name)
	}
	return admin.GetRealm(ctx, name)
}

// suitesOf lists, live and whole, the Suites of a platform: refused and deleting ones too.
func (r *SuitePlatformReconciler) suitesOf(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform) ([]lasuitev1alpha1.Suite, error) {
	var out []lasuitev1alpha1.Suite
	opts := []client.ListOption{client.Limit(500)}
	for {
		list := &lasuitev1alpha1.SuiteList{}
		if err := r.reader().List(ctx, list, opts...); err != nil {
			return nil, err
		}
		for i := range list.Items {
			if list.Items[i].Spec.PlatformRef.Name == sp.Name {
				out = append(out, list.Items[i])
			}
		}
		if list.Continue == "" {
			return out, nil
		}
		opts = []client.ListOption{client.Limit(500), client.Continue(list.Continue)}
	}
}

// stampingAdmin is an Admin API client of the Keycloak of sp, with cfg, as the client of the operator.
func (r *SuitePlatformReconciler) stampingAdmin(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform,
	cfg keycloak.Config) (keycloak.Admin, error) {
	sec := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Namespace: sp.Spec.Namespace, Name: identity.OperatorClientSecretName(sp.Name)}, sec); err != nil {
		return nil, err
	}
	return r.newAdmin()(cfg, keycloak.ClientCredentials{ClientID: string(sec.Data[keyClientID]),
		Secret: string(sec.Data[keyClientSecret])})
}
