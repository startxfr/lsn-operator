/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
	"github.com/startxfr/lsn-operator/internal/keycloak"
	"github.com/startxfr/lsn-operator/internal/release"
)

// leftResult is what the revocation found in one realm that a Suite left.
type leftResult struct {
	// done: no client of the Suite is left there but the kept ones, as a new list of the clients showed; or the realm is gone, or
	// is not the Suite's any more.
	done bool
	kept []string
	// waiting are the clients that wait for the apps that use them.
	waiting []string
	// failed: Keycloak did not revoke a client, or did not answer (hung: the pass stops there); refused: it answered 403 to a
	// delete. The operator log has the error.
	failed, hung, refused bool
	// unverified: the realm, or its clients, cannot be read with their owner (403, or a realm without its attributes).
	unverified bool
	// owned: the realm is tagged with the Suite exactly.
	owned bool
	// judged: the keep rule ruled on the clients of the realm (or did not apply), so what follows is a verdict to show.
	judged bool
	// strange: the realm is tagged with another owner, or with none.
	strange bool
	// unseen: Keycloak answered 404 for the realm and refused the list of the realms (keycloak.RealmListRefused): the realm is
	// probably gone, and that cannot be confirmed. No verdict: nothing is done for good, and the next pass asks again.
	unseen bool
	// notBegun: the realm is tagged with the Suite and carries no Suite UID, and the platform has not begun to mark the realms on
	// its Keycloak: no verdict either (decision I).
	notBegun bool
	// guessed: with strange, the realm is a guess (guessedRealm) tagged with the Suite and with no Suite UID, in the window or kept
	// before v0.12: nothing is written there; clientsLeft says that a read-only list showed clients tagged with the Suite there,
	// the identity sync client of Messages apart (ruling B of the reviews of decision I, round 2).
	guessed, clientsLeft bool
	// markedOther: with strange, the realm is tagged with the Suite and marked with another UID: a look of it is done, with no
	// report (ruling B).
	markedOther bool
}

// reconcileLeftIdentity revokes the clients that a Suite has in the realms that the operator managed for it and that it no longer
// uses (F20): every realm of its record but the one that it manages now. It runs early in the pass, and also while the guardrails
// refuse the Suite for its hosts, since it only removes (M10 of lsn-security).
//
// It acts only on what the record names, on the Keycloak that the record names (C1), and only on the clients tagged with the Suite
// exactly: never a client of another Suite, nor one of the operator v0.5, and never the realm itself. A Suite with no record that does
// not use the managed identity gets one realm from its spec, once, whose clients may be revoked and which is never deleted (M1).
//
// A client of an app waits until that app runs on the Secret that the Suite gives now (M3); the other clients (an extra client, the
// identity sync client of Messages) go at once. A client that the team reuses through the Secret that the Suite gives for that app,
// with the same secret, is kept (M2). A revocation is done only once a new list of the clients shows it (M5); then the operator calls
// Keycloak for that realm no more. The Secret of a client goes only once its client is gone (M8). IdentityReady is not changed: the
// condition IdentityLeftover says what is left (M4).
func (r *SuiteReconciler) reconcileLeftIdentity(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	if sp == nil || !sp.DeletionTimestamp.IsZero() || !controllerutil.ContainsFinalizer(s, lasuitev1alpha1.Finalizer) {
		// A Suite that never passed its guardrails has no finalizer: nothing was made for it, and nothing is asked of Keycloak.
		return 0, nil
	}
	// The identity sync client of Messages goes first, whatever the rest of the pass does (F28, M1 of lsn-security's R11): a refused
	// Suite, a realm in conflict or a step that fails before the identity does not keep it alive.
	syncRetry, err := r.revokeIdentitySync(ctx, s, sp)
	if err != nil {
		return 0, err
	}
	if identity.ClientsRefused(s, sp) {
		// spec.identity.clients on a platform that manages the realms is refused (ClientsNotAllowed), and the refusal changes
		// nothing: the Suite still manages its realm, and its apps wait as they are. Nothing is revoked (the independent review).
		return syncRetry, nil
	}
	managed := ""
	if identity.UsesManagedIdentity(s, sp) {
		managed = identity.RealmName(s)
	}
	retry, err := r.leftRealms(ctx, s, sp, managed)
	return sooner(retry, syncRetry), err
}

// leftRealms is the revocation in the realms of the record, but the one that the Suite manages (managed, or empty).
func (r *SuiteReconciler) leftRealms(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	managed string) (time.Duration, error) {
	rec := s.Status.ManagedIdentity
	if rec == nil || len(rec.Realms) == 0 {
		// A Suite that left the managed identity before v0.12 has no record (or one that holds only the identity sync flag): the
		// realm that its spec names is looked at once, and only its clients are revoked there (FromSpec).
		rec = nil
		if managed == "" {
			rec = fallbackRecord(s, sp)
		}
		if rec == nil {
			meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
			return 0, nil
		}
	} else {
		rec = rec.DeepCopy()
	}
	// A kept client is kept only while the team still reuses it (M5 and M5b of the R11): a realm that keeps clients is opened again
	// on every pass, and the keep rule of revokeIn reads the slot, the Secret, its issuer and its secret again.
	reopened := map[string][]string{}
	if recordsThisKeycloak(rec, sp) {
		reopened = recheckKept(rec, managed)
	}
	var pending []int
	for i, x := range rec.Realms {
		if x.Name != managed && !x.Revoked {
			pending = append(pending, i)
		}
	}
	if len(pending) == 0 {
		s.Status.ManagedIdentity = rec
		if managed == "" {
			// A Secret delete that failed in the pass that was done is tried again here: Kubernetes only, no Admin call (M8 of the R11).
			r.pruneLeftSecrets(ctx, s)
		}
		setLeftoverDone(s, rec, managed)
		if !recordsThisKeycloak(rec, sp) {
			keptElsewhere(s, sp)
		}
		return 0, nil
	}
	// The messages name the realms whose clients go: a realm opened again only to check its kept clients is not one of them, and
	// a pass that cannot reach Keycloak leaves it as recorded (S8 of the R11 re-check).
	names := messageNames(rec, pending, managed, reopened)
	waiting := func(reason, msg string) { setLeftoverOrKept(s, names, managed, reason, msg) }
	if !recordsThisKeycloak(rec, sp) {
		setLeftover(s, lasuitev1alpha1.ReasonRecordMismatch, fmt.Sprintf(recordMismatchText, cappedNames(names), sp.Name))
		return 0, nil
	}
	if managed != "" && !identityReconciled(s) {
		// The realm that the Suite manages now is not reconciled at this generation yet: the clients of the realm that it left stay
		// until its apps have the Secrets of the new one.
		setLeftover(s, lasuitev1alpha1.ReasonRevocationPending, fmt.Sprintf("the clients of this Suite in the realms %s are "+
			"revoked once realm %s and its clients are reconciled", cappedNames(names), managed))
		return identityRecheck, nil
	}
	gate, orphans, err := r.revocationGate(ctx, s, managed == "")
	if err != nil {
		return 0, err
	}
	if !identity.RealmsManaged(sp) {
		if len(names) == 0 {
			setLeftoverOrKept(s, names, managed, "", "")
			return 0, nil
		}
		r.leftWithoutAdmin(ctx, s, sp, rec, names, gate)
		return 0, nil
	}
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); c == nil ||
		c.Status != metav1.ConditionTrue {
		waiting(lasuitev1alpha1.ReasonPlatformIdentityNotReady, fmt.Sprintf("the clients of this Suite in the realms %s are "+
			"revoked once the Keycloak of SuitePlatform %s is ready", cappedNames(names), sp.Name))
		return 0, nil // the change of the platform reconciles its Suites
	}
	admin, why, err := r.realmAdmin(ctx, s, sp)
	switch {
	case errors.Is(err, errHoldHTTPS):
		waiting(lasuitev1alpha1.ReasonComponentNotReady, holdHTTPSMessage)
		return trustWait, nil
	case err != nil:
		return 0, err
	case why != "":
		waiting(lasuitev1alpha1.ReasonPlatformIdentityNotReady, why)
		return keycloakPoll, nil
	}
	results := r.revokePending(ctx, admin, s, sp, rec, pending, gate, managed)
	if managed == "" {
		restoreUnchecked(rec, reopened, results)
	}
	s.Status.ManagedIdentity = rec
	if unrevoked := unrevokedPending(rec, managed); len(unrevoked) == 0 && managed == "" {
		// Every client is revoked: the oidc Secrets that the Suite still controls go too (a Secret whose client went from Keycloak
		// before, in the console). A Suite that manages another realm keeps its Secrets: they are the ones of that realm now.
		r.pruneLeftSecrets(ctx, s)
	}
	setLeftoverFrom(s, rec, managed, results, orphans)
	if len(unrevokedPending(rec, managed)) > 0 {
		return identityRecheck, nil
	}
	if slices.ContainsFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return len(x.Kept) > 0 }) {
		// A kept client is checked again on a schedule, not only when something of the Suite changes (M5b).
		return identityRecheck, nil
	}
	return 0, nil
}

// revokePending runs the revocation in the pending realms of rec, records in rec what each realm gave, and returns it. The keep rule
// is for a Suite that gives its own clients: a Suite that manages another realm now gives none.
func (r *SuiteReconciler) revokePending(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord, pending []int, gate map[string]string,
	managed string) map[string]leftResult {
	results := map[string]leftResult{}
	for _, i := range pending {
		x := &rec.Realms[i]
		keepIssuer := ""
		if managed == "" {
			keepIssuer = identity.Issuer(sp, x.Name)
		}
		res := r.revokeIn(ctx, admin, s, sp, rec, x.Name, gate, keepIssuer, managed == "")
		if res.strange {
			switch {
			case res.guessed && res.clientsLeft:
				// A guess with no Suite UID, and clients of the Suite are left there: the record keeps it, IdentityLeftover says so,
				// and nothing is written, in Keycloak or on the platform (ruling B of round 2, R3-3 and R3-4 of round 3).
				res = leftResult{guessed: true, clientsLeft: true}
			case res.guessed:
				res = leftResult{done: true} // a guess that is not the Suite's, with nothing of it left there: done
			case followedRealm(*x):
				res = leftResult{unverified: true} // the record follows it, and its owner is not the Suite: CannotVerify
			default:
				res = leftResult{done: true} // only the spec named it: nothing of it was the Suite's
			}
		}
		results[x.Name] = res
		if res.owned && x.FromSpec {
			x.Verified = true // Keycloak showed it tagged with the Suite: followed from now on (C2 of the R11 re-check)
		}
		if res.done {
			x.Revoked, x.Kept = true, res.kept
		}
		if res.hung {
			break
		}
	}
	return results
}

// refusal tells whether Keycloak refused: a 403, or a list that it filters for this token (NoView: a client without its attributes,
// a list without the own client of the realm, an empty list), which does not change while the rights of the token stay. A verdict
// at deletion, which releases the Suite with a Warning (S4 of round 4; lsn-main's final ruling of round 5, which narrows N8 of round
// 3); never read as "none left" (U1). Any other error, an invalid answer included, holds until the bound.
func refusal(err error) bool {
	return errors.Is(err, keycloak.ErrForbidden)
}

// hasMark tells whether got carries the mark attribute, whatever its value: a present mark that is not the UID of the Suite is
// another mark (RealmOwnership).
func hasMark(got *keycloak.Realm) bool {
	_, ok := got.Attributes[identity.StampAttribute]
	return ok
}

// guessedLeftText is the fixed text of the clients of a Suite left in guesses (ruling B of round 2, R3-3 of round 3).
func guessedLeftText(realms []string) string {
	return "clients tagged with this Suite are left in the realms " + cappedNames(realms) + ", which carry no Suite UID: they " +
		"may be another team's, and the operator writes nothing there; ask the owner of each realm (identity.md)"
}

// messageNames are the realms of pending that the messages name: a realm opened again only to check its kept clients is not one
// whose clients go, unless the Suite manages another realm now (S8 of lsn-security's R11 re-check).
func messageNames(rec *lasuitev1alpha1.IdentityRecord, pending []int, managed string, reopened map[string][]string) []string {
	names := make([]string, 0, len(pending))
	for _, i := range pending {
		if _, kept := reopened[rec.Realms[i].Name]; managed != "" || !kept {
			names = append(names, rec.Realms[i].Name)
		}
	}
	return names
}

// setLeftoverOrKept sets IdentityLeftover to reason and msg, or, when names is empty (only kept clients to check), leaves the
// condition as the recorded state says: a pass that cannot reach Keycloak changes nothing of a kept client.
func setLeftoverOrKept(s *lasuitev1alpha1.Suite, names []string, managed, reason, msg string) {
	if len(names) == 0 && s.Status.ManagedIdentity != nil {
		setLeftoverDone(s, s.Status.ManagedIdentity, managed)
		return
	}
	setLeftover(s, reason, msg)
}

// identityReconciled tells whether the realm that a Suite manages and its clients were reconciled at its generation.
func identityReconciled(s *lasuitev1alpha1.Suite) bool {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	return c != nil && c.Status == metav1.ConditionTrue && c.ObservedGeneration == s.Generation &&
		(c.Reason == lasuitev1alpha1.ReasonReconciled || c.Reason == lasuitev1alpha1.ReasonRealmDrift)
}

// unrevokedPending are the realms of a record, but the one that the Suite manages, whose clients are not all revoked yet.
func unrevokedPending(rec *lasuitev1alpha1.IdentityRecord, managed string) []string {
	var out []string
	for _, x := range rec.Realms {
		if x.Name != managed && !x.Revoked {
			out = append(out, x.Name)
		}
	}
	return out
}

// revocationGate tells which clients of the apps wait, by client ID (the name of the app): an app that the Suite recorded in
// status.createdApps, that exists and that it controls, holds its client until it runs on the oidc Secret that the Suite gives
// now. That is the effect, not the intent (as appsHoldHTTPS): its spec names that Secret, the Secret is there, it is not one that
// the operator made when the Suite gives its own clients (team), and the app is Available, observed at its generation, with the
// version of that very Secret in its last render. A waiting app keeps the Available that it had, and the Secret of Grist, the
// fallback name of an app with no entry in spec.identity.clients and the Secrets of a new realm keep their names: the name and
// Available alone would let a client go while the pods still use it (the independent review). An app that is not there holds
// nothing; an app of that name that the Suite does not control holds nothing either, and is reported (orphans).
func (r *SuiteReconciler) revocationGate(ctx context.Context, s *lasuitev1alpha1.Suite,
	team bool) (map[string]string, []string, error) {
	gate := map[string]string{}
	var orphans []string
	for _, app := range suiteApps {
		if app.name == release.AppFileScanner {
			continue // no client
		}
		obj := app.kind.newObject()
		err := r.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: app.name}, obj)
		switch {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, nil, err
		}
		uid, recorded := s.Status.CreatedApps[app.name]
		if !recorded || obj.GetUID() != uid || !metav1.IsControlledBy(obj, s) {
			orphans = append(orphans, app.name)
			continue
		}
		want := appConnections(s, app.name, false).OIDC
		got := obj.GetAppSpec().Connections.OIDC
		if want == nil || got == nil || got.Name != want.Name {
			gate[app.name] = "the app " + app.name + " does not name the oidc Secret that the Suite gives yet"
			continue
		}
		if !obj.GetDeletionTimestamp().IsZero() {
			gate[app.name] = "the app " + app.name + " is being deleted"
			continue
		}
		named := &corev1.Secret{}
		switch err := r.reader().Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: got.Name}, named); {
		case apierrors.IsNotFound(err):
			gate[app.name] = "the oidc Secret that the app " + app.name + " names is not there"
			continue
		case err != nil:
			return nil, nil, err
		}
		st := obj.GetAppStatus()
		available := meta.FindStatusCondition(st.Conditions, lasuitev1alpha1.ConditionAvailable)
		switch {
		case team && leftoverOIDC(named):
			gate[app.name] = "the app " + app.name + " still runs on a Secret that the operator made"
		case available == nil || available.Status != metav1.ConditionTrue || available.ObservedGeneration != obj.GetGeneration() ||
			st.ObservedGeneration != obj.GetGeneration() || st.OIDCSecretVersion != named.ResourceVersion:
			gate[app.name] = "the app " + app.name + " does not run on the oidc Secret that the Suite gives yet"
		}
	}
	return gate, orphans, nil
}

// guessedRealm tells whether realm is a guess of rec for s: an entry FromSpec of its record (the realm of its spec, looked at from
// the spec only, saved or not, shown as the Suite's or not), of a Suite that does not use the managed identity of sp. A guess is
// never written unless it is marked with the UID of the Suite (ruling B of the reviews of decision I, round 2, and its amendment
// 2): a namespace given to another team keeps the realms of the former one, and a Suite of the new team that only connects never
// made it. Only an entry without FromSpec makes a realm recorded.
func guessedRealm(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord,
	realm string) bool {
	switch {
	case identity.UsesManagedIdentity(s, sp):
		return false
	case rec == nil:
		return realm == identity.RealmName(s) // no record at all: the realm of its spec is a guess too
	}
	i := slices.IndexFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == realm })
	return i >= 0 && rec.Realms[i].FromSpec
}

// leftRealm reads a realm that a Suite left and tells, by the one ownership rule, whether its clients are the Suite's to revoke: nil
// when they are (a recorded realm that carries no mark and is the Suite's is marked first), else the result to give. A guess
// (guessedRealm) is revoked only when it is marked with the UID of the Suite: in the window or kept before v0.12, its clients are
// listed, read only, and reported when some are left (ruling B).
func (r *SuiteReconciler) leftRealm(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord, realm string) *leftResult {
	log := logf.FromContext(ctx).WithValues("realm", realm)
	// A guess takes the verdict of a guess on every branch, an entry FromSpec that was shown as the Suite's or keeps clients included
	// (R3-4 of round 3): written only when it carries the UID of the Suite, reported when clients of the Suite are left there.
	guess := guessedRealm(s, sp, rec, realm)
	got, err := admin.GetRealm(ctx, realm)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		return &leftResult{done: true}
	case keycloak.RealmListRefused(err):
		log.Info("a realm that the Suite left answers 404, and the operator sees no realm to confirm it", "error", err.Error())
		return &leftResult{unseen: true}
	case guess && err != nil:
		// No verdict on a guess (it would ask for rights on a realm that may be another team's): tried again; at deletion it holds
		// the Suite until the bound, but for a refusal (403), which is the Warning of a look there and releases it (S4 of round 4).
		log.Error(err, "cannot read a realm that only the spec of the Suite names")
		return &leftResult{failed: true, guessed: true, hung: !keycloakAnswered(err), refused: refusal(err)}
	case errors.Is(err, keycloak.ErrForbidden):
		log.Error(err, "cannot read a realm that the Suite left")
		return &leftResult{unverified: true, refused: true}
	case err != nil:
		log.Error(err, "cannot read a realm that the Suite left")
		return &leftResult{failed: true, hung: !keycloakAnswered(err)}
	case guess && (len(got.Attributes) == 0 || got.Owner() == identity.Owner(s)) && !hasMark(got):
		// Its owner cannot be read, or it carries no mark: read only, its clients say whether a report is due. A mark that is
		// present and empty is not a UID: another mark, done below with no report (a nit of round 4, identity.md).
		if own, _ := realmOwnership(got, s, sp, rec); len(got.Attributes) > 0 && own == identity.MarkingNotBegun {
			return &leftResult{notBegun: true}
		}
		log.Info("a realm that only the spec of the Suite names carries no Suite UID: nothing is written there")
		return r.guessedClients(ctx, admin, s, realm)
	case len(got.Attributes) == 0:
		// Keycloak gives a realm without its attributes to a token that may not view it: its owner cannot be read (M7).
		return &leftResult{unverified: true}
	case got.Owner() != identity.Owner(s):
		// Tagged with another owner, or with none: nothing of it is the Suite's to revoke (no LegacyOwner, D2). The caller decides
		// what that says: done for a realm that only the spec named; a realm that the record follows cannot be verified (S8 of
		// lsn-main's review of a979a23f).
		log.Info("a realm that the Suite left is not tagged with the Suite: its clients are left alone", "owner", capText(got.Owner()))
		return &leftResult{strange: true, guessed: guess}
	}
	switch own, mark := realmOwnership(got, s, sp, rec); own {
	case identity.NotOwned:
		// Tagged with the Suite and marked by another Suite of this name, which this one is not (decision I), or kept before
		// v0.12 once the marking is complete: nothing of it is the Suite's, and the caller tells it as for S8. A mark that is not
		// a UID counts as another one (N7 of round 3): nothing is written, and a guess of it is done.
		log.Info("a realm that the Suite left is not the Suite's: its clients are left alone",
			"marked", got.Attributes[identity.StampAttribute] != "")
		return &leftResult{strange: true, guessed: guess, markedOther: mark != identity.StampKeptBeforeV012}
	case identity.MarkingNotBegun:
		return &leftResult{notBegun: true}
	case identity.OwnedUnmarked:
		if guess {
			return r.guessedClients(ctx, admin, s, realm) // never marked (ruling B)
		}
		if _, err := markRealm(ctx, admin, got, s); err != nil {
			log.Error(err, "cannot mark a realm that the Suite left with the UID of the Suite")
			return &leftResult{failed: true, hung: !keycloakAnswered(err) && !errors.Is(err, errMarkNotShown), owned: true}
		}
	}
	return nil
}

// guessedClients lists, read only, the clients of a guess with no Suite UID (leftRealm), and tells whether clients tagged with the
// Suite are left there, the identity sync client of Messages apart (revokeIdentitySync revokes it everywhere). Nothing is written in
// Keycloak. A list that fails, a refusal (403) or an empty list included, is no verdict: on a live Suite it is tried again on each
// pass (IdentityLeftover says that Keycloak did not answer); at deletion it holds the Suite until the bound, then the Suite is
// released with a Warning (ruling B of round 2, R3-3 and N8 of round 3), but for a refusal (refusal: a 403 or an empty list), which
// is the Warning of a look there and releases it at once (S4 of round 4, which narrows N8).
func (r *SuiteReconciler) guessedClients(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	realm string) *leftResult {
	list, err := admin.ListClients(ctx, realm)
	if err == nil && len(list) == 0 {
		err = &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusOK, NoView: true,
			Message: "an empty list of all the clients"} // never read as "none left"
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "cannot list the clients of a realm that only the spec of the Suite names", "realm", realm)
		return &leftResult{failed: true, guessed: true, hung: !keycloakAnswered(err), refused: refusal(err)}
	}
	left := slices.ContainsFunc(list, func(c keycloak.OIDCClient) bool {
		return c.Owner() == identity.Owner(s) && c.ClientID != identity.IdentitySyncClientID
	})
	return &leftResult{strange: true, guessed: true, clientsLeft: left}
}

// revokeIn revokes the clients of a Suite in one realm that it left. keepIssuer, when set, applies the keep rule with that issuer of
// the realm; secrets deletes the Secret of each client that it revokes. What Keycloak or the API server answers is in the result,
// and the error in the log; owned says that the realm is the Suite's by the one ownership rule (identity.RealmOwnership, with the
// state of the marking on sp and the record rec): a realm that carries no mark and is the Suite's is marked with its UID first.
func (r *SuiteReconciler) revokeIn(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform, rec *lasuitev1alpha1.IdentityRecord, realm string, gate map[string]string, keepIssuer string,
	secrets bool) leftResult {
	log := logf.FromContext(ctx).WithValues("realm", realm)
	owner := identity.Owner(s)
	if res := r.leftRealm(ctx, admin, s, sp, rec, realm); res != nil {
		return *res
	}
	list, err := admin.ListClients(ctx, realm)
	if err != nil {
		log.Error(err, "cannot list the clients of a realm that the Suite left")
		forbidden := errors.Is(err, keycloak.ErrForbidden)
		return leftResult{failed: !forbidden, unverified: forbidden, refused: forbidden, hung: !keycloakAnswered(err), owned: true}
	}
	kept := map[string]bool{}
	if keepIssuer != "" {
		if kept, err = r.keptClients(ctx, admin, s, realm, keepIssuer, list); err != nil {
			// A Secret or a client secret that cannot be read: nothing is revoked in this pass, rather than a client that the team
			// may reuse.
			log.Error(err, "cannot tell the clients that the team reuses: nothing is revoked in this pass")
			// Keycloak refusing to show a client secret is a lost right, which CannotVerify shows (lsn-main's review of b850bea1);
			// any other error is a check that reached no verdict.
			forbidden := errors.Is(err, keycloak.ErrForbidden)
			return leftResult{failed: !forbidden, unverified: forbidden, refused: forbidden,
				hung: !keycloakAnswered(err) && !isAPIError(err), owned: true}
		}
	}
	res := leftResult{owned: true, judged: true}
	var revoked []string
	for _, c := range list {
		if c.Owner() != owner || kept[c.ClientID] {
			continue
		}
		if gate[c.ClientID] != "" {
			res.waiting = append(res.waiting, c.ClientID)
			continue
		}
		err := admin.DeleteClient(ctx, realm, c.ID)
		switch {
		case err == nil || errors.Is(err, keycloak.ErrNotFound):
			log.Info("revoked a client of a realm that the Suite left", "client", c.ClientID)
			revoked = append(revoked, c.ClientID)
		case keycloakAnswered(err):
			log.Error(err, "cannot revoke a client of a realm that the Suite left", "client", c.ClientID)
			res.failed = true
			res.refused = res.refused || errors.Is(err, keycloak.ErrForbidden)
		default:
			log.Error(err, "cannot revoke a client of a realm that the Suite left", "client", c.ClientID)
			res.failed, res.hung = true, true
			return res
		}
	}
	if len(res.waiting) > 0 || res.failed {
		// The Secrets of the clients that did go, once a new list no longer shows them (F6 of lsn-security's review of d8d13f21);
		// a list with no answer stops the pass.
		if r.secretsOfGone(ctx, admin, s, realm, revoked, secrets) {
			// A list with no answer stops the pass: a failure, so that the realms not reached are named (S6 of the reviews).
			res.failed, res.hung = true, true
		}
		return res
	}
	// Done is what Keycloak lists now, not what it answered to each delete (M5).
	after, err := admin.ListClients(ctx, realm)
	if err != nil {
		log.Error(err, "cannot list the clients of a realm that the Suite left again")
		return leftResult{failed: true, hung: !keycloakAnswered(err), owned: true, judged: true}
	}
	listed := map[string]bool{}
	for _, c := range after {
		listed[c.ClientID] = true
	}
	if secrets {
		r.secretsOfRevoked(ctx, s, revoked, listed)
	}
	for _, c := range after {
		if c.Owner() == owner && !kept[c.ClientID] {
			log.Info("a revoked client of a realm that the Suite left is still listed", "client", c.ClientID)
			return leftResult{failed: true, owned: true, judged: true}
		}
	}
	res.done = true
	for id := range kept {
		res.kept = append(res.kept, id)
	}
	slices.Sort(res.kept)
	if len(res.kept) > maxKeptClients {
		res.kept = res.kept[:maxKeptClients]
	}
	return res
}

// secretsOfRevoked deletes the Secret of each revoked client that listed, a new list of the realm, no longer shows: an answer to a
// delete is no proof (F6 of lsn-security's review of d8d13f21). Only the Secret that the Suite controls (deleteOwnSecret); a
// failure is logged, and the prune tries again once every client is revoked.
func (r *SuiteReconciler) secretsOfRevoked(ctx context.Context, s *lasuitev1alpha1.Suite, revoked []string, listed map[string]bool) {
	if len(listed) == 0 {
		return // an empty list with no error is never read as "all gone"
	}
	for _, id := range revoked {
		if listed[id] {
			continue
		}
		name := clientSecretName(s, id)
		if err := r.deleteOwnSecret(ctx, s, name); err != nil {
			logf.FromContext(ctx).Error(err, "cannot delete the Secret of a revoked client", "secret", name)
		}
	}
}

// secretsOfGone is deleteSecretsOfGone for a revocation that stopped on a failure or on clients that wait: the Secrets of the
// clients that did go, once a new list no longer shows them, when secrets is set. It tells whether that list got no answer, which
// stops the pass.
func (r *SuiteReconciler) secretsOfGone(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite, realm string,
	revoked []string, secrets bool) bool {
	if !secrets {
		return false
	}
	_, err := r.deleteSecretsOfGone(ctx, admin, s, realm, revoked)
	return err != nil
}

// isAPIError tells an error of the API server, which keptClients returns for a Secret that it cannot read.
func isAPIError(err error) bool {
	var status apierrors.APIStatus
	return errors.As(err, &status)
}

// keptClients are the clients of a Suite in a realm that it left that the team reuses (M2 of lsn-security): for each app slot that
// connectionOnly reads (spec.identity.clients of Docs, Drive and Messages, and the Secret of Grist), the Secret that the Suite gives
// for that app, if connectionOnly would accept it (not one that the operator made, with clientId and clientSecret), whose issuer
// is the issuer of this realm on the Keycloak of the platform, exactly (M5b), whose clientId is the operator's client of that same app in this realm, tagged with the Suite, and whose
// clientSecret is, compared in constant time, the secret that Keycloak holds for that client. Never the identity sync client nor an
// extra client. A read that fails, but a Secret that is not there, is returned: nothing is revoked on a guess.
func (r *SuiteReconciler) keptClients(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite, realm, issuer string,
	list []keycloak.OIDCClient) (map[string]bool, error) {
	owner := identity.Owner(s)
	byID := map[string]keycloak.OIDCClient{}
	for _, c := range list {
		if c.Owner() == owner {
			byID[c.ClientID] = c
		}
	}
	kept := map[string]bool{}
	for _, slot := range clientSlots(s, r.EnableGrist) {
		c, ok := byID[slot.app]
		if !ok {
			continue
		}
		sec := &corev1.Secret{}
		key := client.ObjectKey{Namespace: s.Namespace, Name: slot.secret}
		err := r.Get(ctx, key, sec)
		if apierrors.IsNotFound(err) {
			// The cache may not have seen a Secret that the team made a moment ago: a miss there would revoke a client in use.
			err = r.reader().Get(ctx, key, sec)
		}
		switch {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return nil, err
		}
		if teamSecretRefusal(slot.app, sec) != "" || string(sec.Data["clientId"]) != slot.app ||
			!sameIssuer(string(sec.Data["issuer"]), issuer) {
			continue
		}
		same, err := sameClientSecret(ctx, admin, realm, c.ID, sec.Data["clientSecret"])
		if err != nil {
			return nil, err
		}
		if same {
			kept[slot.app] = true
		}
	}
	return kept, nil
}

// sameClientSecret tells whether given is the secret that Keycloak holds for the client id, compared in constant time (C4 of
// lsn-security: the comparison tells the length apart, nothing else). Neither value is kept, logged, or put in an error.
func sameClientSecret(ctx context.Context, admin keycloak.Admin, realm, id string, given []byte) (bool, error) {
	current, err := admin.ClientSecret(ctx, realm, id)
	if err != nil {
		// A 404 too: the client was in the list a moment ago, so a 404 here is no verdict (a path that something in front of
		// Keycloak refuses), never "another secret" that would revoke a client in use (S-a of lsn-security's review of 72625407).
		return false, err
	}
	return subtle.ConstantTimeCompare([]byte(current), given) == 1, nil
}

// clientSlot is an app that signs users in, with the Secret that the Suite gives for it in connection-only mode.
type clientSlot struct {
	app, secret string
}

// clientSlots are the slots that connectionOnly reads, for the enabled apps: the Secret that spec.identity.clients names for Docs,
// Drive and Messages, and the Secret of Grist, whose name is the Suite's own.
func clientSlots(s *lasuitev1alpha1.Suite, grist bool) []clientSlot {
	var out []clientSlot
	apps, clients := s.Spec.Apps, s.Spec.Identity.Clients
	add := func(app string, enabled bool, ref *corev1.LocalObjectReference) {
		if enabled && ref != nil {
			out = append(out, clientSlot{app: app, secret: ref.Name})
		}
	}
	if clients != nil {
		add(release.AppDocs, apps.Docs != nil && apps.Docs.Enabled, clients.Docs)
		add(release.AppDrive, apps.Drive != nil && apps.Drive.Enabled, clients.Drive)
		add(release.AppMessages, apps.Messages != nil && apps.Messages.Enabled, clients.Messages)
	}
	if grist && apps.Grist != nil && apps.Grist.Enabled {
		out = append(out, clientSlot{app: release.AppGrist,
			secret: infra.SecretName(s.Name, release.AppGrist, identity.ConnectionOIDC)})
	}
	return out
}

// recheckKept opens again, on every pass, each realm of the record that keeps clients (M5 and M5b of lsn-security's R11): the keep
// rule of revokeIn then reads the slot, the Secret of the team, its issuer and its secret again, the secret compared with the one that
// Keycloak holds. A team that moved its Secret to another provider, changed its secret or stopped giving it no longer keeps an
// operator client. At most maxKeptClients secrets are read per realm and per pass. A Suite that manages another realm keeps nothing. It returns the realms that it opened, with their kept clients.
func recheckKept(rec *lasuitev1alpha1.IdentityRecord, managed string) map[string][]string {
	reopened := map[string][]string{}
	for i := range rec.Realms {
		if x := &rec.Realms[i]; x.Name != managed && len(x.Kept) > 0 {
			reopened[x.Name] = x.Kept
			x.Revoked, x.Kept = false, nil
		}
	}
	return reopened
}

// restoreUnchecked puts back, as recorded, a realm opened again only to check its kept clients when the check reached no verdict:
// the pass stopped before the realm, Keycloak failed before the keep rule ruled, or the rule could not read what it needs. Its
// clients stay kept, and no message calls them to revoke (S8 of lsn-security's R11 re-check); the next pass checks them again. A
// verdict is never hidden: a client judged to go whose delete fails or is refused, a client that waits for its app, and a realm
// that the operator can no longer read with its owner (CannotVerify) stay in the results (lsn-main's review of cf8e5251).
func restoreUnchecked(rec *lasuitev1alpha1.IdentityRecord, reopened map[string][]string, results map[string]leftResult) {
	for i := range rec.Realms {
		x := &rec.Realms[i]
		res, reached := results[x.Name]
		// A guess with no verdict (failed) is put back too: nothing of it was judged (a nit of round 4).
		if kept, ok := reopened[x.Name]; ok && (!reached || !res.done && !res.judged && !res.unverified &&
			(!res.guessed || res.failed)) {
			x.Revoked, x.Kept = true, kept
			delete(results, x.Name)
		}
	}
}

// revokeIdentitySync revokes the identity sync client of Messages that an operator before v0.12 made (serviceaccount-messages,
// with manage-users), in the realm that the spec of the Suite names and in every realm of its record, a revoked one included
// (syncRealms, R3-2 of round 3): at once, with no gate, only a client tagged with the Suite exactly; then its Secret, which the Suite controls (F28,
// user decision H, M1 of lsn-security's R11). It reads no realm: the client goes whatever the mark or the tag of the realm (ruling A
// of the reviews of decision I, round 2). It is an unused credential with manage-users that an operator issued, so no owner loses
// anything, and leaving it keeps a live credential; it is the only write that a realm not the Suite's gets. Once a new strict list
// shows it gone everywhere, the record says so, and the operator asks no more. It waits, without a call, for a platform that does
// not manage the realms (the None route prunes the copy), whose Keycloak is not ready, or whose record names another Keycloak.
func (r *SuiteReconciler) revokeIdentitySync(ctx context.Context, s *lasuitev1alpha1.Suite,
	sp *lasuitev1alpha1.SuitePlatform) (time.Duration, error) {
	rec := s.Status.ManagedIdentity
	if rec != nil && (rec.IdentitySyncRevoked || !recordsThisKeycloak(rec, sp)) {
		return 0, nil
	}
	if !identity.RealmsManaged(sp) {
		return 0, nil
	}
	realms := syncRealms(s, rec)
	if len(realms) == 0 {
		// No realm to ask, so no list shows the client gone: the flag says a measure, never set on nothing (R5-1b of round 5).
		return 0, nil
	}
	if c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady); c == nil ||
		c.Status != metav1.ConditionTrue {
		return 0, nil
	}
	admin, why, err := r.realmAdmin(ctx, s, sp)
	switch {
	case errors.Is(err, errHoldHTTPS):
		return trustWait, nil
	case err != nil:
		return 0, err
	case why != "":
		return keycloakPoll, nil
	}
	log := logf.FromContext(ctx)
	out := r.revokeSyncInRealms(ctx, admin, s, realms)
	// A live Suite asks again for a refusal too: only its deletion releases on it (S4 of round 4).
	failed := append(slices.Clone(out.failed), out.refused...)
	if len(failed) == 0 && len(out.unsure) > 0 {
		return identityRecheck, nil
	}
	if len(failed) > 0 {
		r.warn(s, "IdentitySyncRevokeFailed", "the identity sync client of Messages of this Suite is not revoked yet in the "+
			"realms %s: the operator log has the error, and the next pass tries again", cappedNames(failed))
		return identityRecheck, nil
	}
	name := clientSecretName(s, identity.IdentitySyncClientID)
	if err := r.deleteOwnSecret(ctx, s, name); err != nil {
		log.Error(err, "cannot delete the Secret of the identity sync client of Messages", "secret", name)
		return identityRecheck, nil
	}
	if rec == nil {
		rec = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp)}
	} else {
		rec = rec.DeepCopy()
	}
	rec.IdentitySyncRevoked = true
	s.Status.ManagedIdentity = rec
	return 0, nil
}

// syncRealms are the realms where the identity sync client of s may be, until rec says that it is gone everywhere: the realm of its
// spec, its default realm <namespace>-<name>, and every realm of rec, a realm whose other clients are revoked included (R3-2 of
// round 3: a realm can be revoked while that client lives there), never master, each name within its bound. rec is the record on
// the Keycloak of the platform, or nil.
//
// The default realm is there too (R5-1 of round 5): spec.identity.realm only goes from unset to set, on a deleting Suite too, by
// the realm rule of SuiteSpec (R1-R6-1 of round 6: the rule of SuiteIdentity alone let it change through an object with no
// spec.identity), so a Suite had only its default name and the one of its spec, and setting the realm (to master, or to a realm
// that is not there) must not leave the client of the default realm unasked. A default name that is the realm of another Suite costs nothing to that Suite: the revoke
// deletes only serviceaccount-messages tagged with this Suite exactly (ruling A of round 2, revokeSyncIn).
func syncRealms(s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord) []string {
	var realms []string
	add := func(name string) {
		if len(name) <= maxRealmNameLength && name != keycloak.MasterRealm && !slices.Contains(realms, name) { // never master (M2)
			realms = append(realms, name)
		}
	}
	add(identity.RealmName(s))
	add(identity.DefaultRealmName(s))
	if rec != nil {
		for _, x := range rec.Realms {
			add(x.Name)
		}
	}
	return realms
}

// syncRevoke is what revokeSyncInRealms found, by realm (S1 and S4 of round 4): failed, Keycloak failed (5xx, a transport error, no
// answer, an invalid answer); refused, Keycloak refused (refusal: a 403, or a list filtered for this token); unsure, the realm answered 404 and the operator sees no
// realm to confirm it.
type syncRevoke struct {
	failed, refused, unsure []string
}

// revokeSyncInRealms revokes the identity sync client of s in each of realms, and tells the realms by verdict. A Keycloak that does
// not answer stops it at that realm, one timeout per pass: that realm and the ones after it, not reached, count as failed.
func (r *SuiteReconciler) revokeSyncInRealms(ctx context.Context, admin keycloak.Admin, s *lasuitev1alpha1.Suite,
	realms []string) syncRevoke {
	owner := identity.Owner(s)
	var out syncRevoke
	for i, realm := range realms {
		switch r.revokeSyncIn(ctx, admin, realm, owner) {
		case syncUnsure:
			out.unsure = append(out.unsure, realm)
		case syncRefused:
			out.refused = append(out.refused, realm)
		case syncFailed:
			out.failed = append(out.failed, realm)
		case syncHung:
			out.failed = append(out.failed, realms[i:]...)
			return out
		}
	}
	return out
}

// syncVerdict is what revokeSyncIn found in one realm.
type syncVerdict int

const (
	// syncGone: the identity sync client of the Suite is not in that realm (any more), as a strict list shows.
	syncGone syncVerdict = iota
	// syncUnsure: the realm answers 404 and the operator sees no realm to confirm it: no verdict, no Warning (lsn-security's
	// review of 72625407).
	syncUnsure
	// syncFailed: Keycloak answered, and the client is not shown gone.
	syncFailed
	// syncRefused: Keycloak refused (refusal: a 403, or a list that it filters for this token).
	syncRefused
	// syncHung: Keycloak did not answer: the pass stops there.
	syncHung
)

// revokeSyncIn revokes the identity sync client of the Suite owner in realm. The verdict comes from the list of all the clients,
// never from the list of one clientId: an empty list of one clientId is what a lost right to view it, or a proxy, answers too,
// and the flag that follows is for good (S2 of the reviews of f684f820); the list of all the clients is never empty (F5). After a
// delete, only a new strict list that no longer shows the client says that it is gone, not what Keycloak (or something in front of
// it) answered to the delete (MUST-2 of lsn-security's review of 72625407).
func (r *SuiteReconciler) revokeSyncIn(ctx context.Context, admin keycloak.Admin, realm, owner string) syncVerdict {
	log := logf.FromContext(ctx).WithValues("realm", realm)
	failure := func(err error) syncVerdict {
		switch {
		case !keycloakAnswered(err):
			return syncHung
		case refusal(err):
			return syncRefused
		}
		return syncFailed
	}
	list, err := admin.ListClients(ctx, realm)
	if err == nil && len(list) == 0 {
		err = &keycloak.Error{Op: "list the clients of realm " + realm, Status: http.StatusOK, NoView: true,
			Message: "an empty list of all the clients"} // never read as "all gone"
	}
	c := clientIn(list, identity.IdentitySyncClientID)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		return syncGone
	case keycloak.RealmListRefused(err):
		return syncUnsure
	case err != nil:
		log.Error(err, "cannot look for the identity sync client of Messages")
		return failure(err)
	case c == nil || c.Owner() != owner:
		return syncGone
	}
	if err := admin.DeleteClient(ctx, realm, c.ID); err != nil && !errors.Is(err, keycloak.ErrNotFound) {
		log.Error(err, "cannot revoke the identity sync client of Messages")
		return failure(err)
	}
	after, again := admin.ListClients(ctx, realm)
	switch {
	case errors.Is(again, keycloak.ErrNotFound):
	case again != nil:
		log.Error(again, "cannot list the clients again after the delete of the identity sync client of Messages")
		return failure(again)
	case len(after) == 0 || clientIn(after, identity.IdentitySyncClientID) != nil:
		log.Info("the identity sync client of Messages is still listed after its delete, or the list is empty")
		return syncFailed
	}
	log.Info("revoked the identity sync client of Messages")
	return syncGone
}

// clientIn is the client clientID of list, or nil.
func clientIn(list []keycloak.OIDCClient, clientID string) *keycloak.OIDCClient {
	for i := range list {
		if list[i].ClientID == clientID {
			return &list[i]
		}
	}
	return nil
}

// sameIssuer tells whether the issuer of a team Secret is the issuer of the realm on the Keycloak of the platform, exactly (M5b of
// lsn-security's R11): a provider of the team with a realm of the same name is another issuer. The secret decides then.
func sameIssuer(given, want string) bool {
	// Spaces around never tell two providers apart (a trailing newline of kubectl create secret --from-file).
	given = strings.TrimSpace(given)
	return given != "" && strings.TrimRight(given, "/") == strings.TrimRight(want, "/")
}

// leftWithoutAdmin is the half of the revocation that needs no Admin API, on a platform that no longer manages the realms (the None
// route, user decision A): nothing is revoked in Keycloak, and the condition and the platform say so; the copies of the client
// secrets that the Suite controls go once no app uses them. A guess of rec (guessedRealm) may be another team's realm: its act is
// to ask the owner, never a revoke by hand (R3-R5-1 of round 5, as guessedLeftText).
func (r *SuiteReconciler) leftWithoutAdmin(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	rec *lasuitev1alpha1.IdentityRecord, realms []string, gate map[string]string) {
	if len(gate) == 0 {
		r.pruneLeftSecrets(ctx, s)
	}
	var followed, guesses []string
	for _, name := range realms {
		if guessedRealm(s, sp, rec, name) {
			guesses = append(guesses, name)
		} else {
			followed = append(followed, name)
		}
	}
	text := fmt.Sprintf("SuitePlatform %s no longer manages the realms: the operator cannot revoke the clients of this Suite", sp.Name)
	if len(followed) > 0 {
		text += " in the realms " + cappedNames(followed) + "; revoke them by hand in Keycloak"
	}
	if len(guesses) == 0 {
		text += " (identity.md)" // the text before R3-R5-1, byte for byte
	} else {
		text += "; the realms " + cappedNames(guesses) + ", " + notManagedGuessText
	}
	setLeftover(s, lasuitev1alpha1.ReasonRealmsNotManaged, text)
}

// notManagedGuessText is the act of leftWithoutAdmin for a guess: a realm that only the spec names may be another team's.
const notManagedGuessText = "which only the spec of this Suite names and which carry no Suite UID, may be another team's: ask the " +
	"owner of each realm about the clients of this Suite there, if any (identity.md)"

// pruneLeftSecrets deletes the client Secrets that a Suite that no longer manages a realm still controls: the oidc Secrets
// (pruneClientSecrets with no wanted client) and the identity sync Secret of Messages. A failure is logged and reported by an event,
// and fails nothing: the next pass tries again.
func (r *SuiteReconciler) pruneLeftSecrets(ctx context.Context, s *lasuitev1alpha1.Suite) {
	err := r.pruneClientSecrets(ctx, s, nil, nil)
	// The Secret of the identity sync client of Messages goes only once the record says that its client is gone everywhere (N12 of
	// round 3): a realm can be done here while that client still lives there (R3-2); revokeIdentitySync deletes it then.
	if rec := s.Status.ManagedIdentity; rec != nil && rec.IdentitySyncRevoked {
		if syncErr := r.deleteOwnSecret(ctx, s, clientSecretName(s, identity.IdentitySyncClientID)); syncErr != nil {
			err = errors.Join(err, &pruneError{name: clientSecretName(s, identity.IdentitySyncClientID), err: syncErr})
		}
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "cannot delete the Secrets of the clients of a realm that the Suite left")
		if r.Recorder != nil {
			r.Recorder.Eventf(s, nil, corev1.EventTypeWarning, "ClientSecretPruneFailed", "Reconcile", pruneEventNote,
				pruneFailures(err))
		}
	}
}

// setLeftover sets IdentityLeftover True with a reason and a message that name objects only.
func setLeftover(s *lasuitev1alpha1.Suite, reason, msg string) {
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityLeftover,
		Status: metav1.ConditionTrue, ObservedGeneration: s.Generation, Reason: reason, Message: msg})
}

// setLeftoverDone sets IdentityLeftover once nothing is to be revoked: False with ClientsKept while kept clients are left in the
// realms that the Suite left, absent otherwise.
func setLeftoverDone(s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord, managed string) {
	var kept []string
	for _, x := range rec.Realms {
		if x.Name == managed {
			continue
		}
		for _, id := range x.Kept {
			kept = append(kept, id+" in realm "+x.Name)
		}
	}
	if len(kept) == 0 {
		meta.RemoveStatusCondition(&s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
		return
	}
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionIdentityLeftover,
		Status: metav1.ConditionFalse, ObservedGeneration: s.Generation, Reason: lasuitev1alpha1.ReasonClientsKept,
		Message: "the clients " + cappedNames(kept) + " are kept: the Secrets that the Suite gives use them; they are revoked " +
			"when the Suite is deleted"})
}

// recordMismatchText is the message of IdentityLeftover RecordMismatch: the realms recorded on another Keycloak are a residual for its
// owner, nothing through a former URL (the user's decision of 2026-12-26 on lsn-main's verdict on 85ea908a).
const recordMismatchText = "the realms %s were recorded on another Keycloak than the one of SuitePlatform %s now: the operator " +
	"touches none of them; their clients there are a residual for the owner of that Keycloak, nothing through a former URL " +
	"(identity.md, Cleaning up by hand)"

// keptElsewhere rewrites the message of ClientsKept for kept clients on a Keycloak that the platform no longer names: the operator
// no longer checks them, and the deletion of the Suite leaves them as a RecordMismatch entry, not revoked (lsn-main's review of
// 11fc4df1).
func keptElsewhere(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform) {
	c := meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionIdentityLeftover)
	if c == nil || c.Reason != lasuitev1alpha1.ReasonClientsKept {
		return
	}
	c.Message = strings.Replace(c.Message, "they are revoked when the Suite is deleted", "they are on a Keycloak that "+
		"SuitePlatform "+sp.Name+" no longer names: the operator no longer checks them, and when the Suite is deleted they are "+
		"an entry RecordMismatch of the platform, a residual for the owner of that Keycloak, nothing through a former URL; on the "+
		"Keycloak that it names now, step c when steps d and c allow (identity.md, Cleaning up by hand, and The step of v0.5 on a "+
		"former Keycloak)", 1)
}

// setLeftoverFrom sets IdentityLeftover from what the revocation found in each realm: a failure first, then a realm that cannot be
// verified, then the clients that wait for their apps.
func setLeftoverFrom(s *lasuitev1alpha1.Suite, rec *lasuitev1alpha1.IdentityRecord, managed string, results map[string]leftResult,
	orphans []string) {
	var failed, noVerdict, guessed, unverified, unseen, notBegun, waiting []string
	for _, realm := range slices.Sorted(maps.Keys(results)) {
		res := results[realm]
		switch {
		case res.failed && res.guessed:
			noVerdict = append(noVerdict, realm)
		case res.failed:
			failed = append(failed, realm)
		case res.guessed && res.clientsLeft:
			guessed = append(guessed, realm)
		case res.unverified:
			unverified = append(unverified, realm)
		case res.unseen:
			unseen = append(unseen, realm)
		case res.notBegun:
			notBegun = append(notBegun, realm)
		}
		for _, id := range res.waiting {
			waiting = append(waiting, id+" in realm "+realm)
		}
	}
	note := ""
	if len(orphans) > 0 {
		note = "; the apps " + cappedNames(orphans) + " are not the Suite's, and hold no client"
	}
	switch {
	case len(failed) > 0:
		// A Keycloak that hung stops the pass: the realms after it were not asked, and are said too (lsn-main's review of 11fc4df1).
		var unreached []string
		for _, name := range unrevokedPending(rec, managed) {
			if _, asked := results[name]; !asked {
				unreached = append(unreached, name)
			}
		}
		if len(unreached) > 0 {
			note = "; the realms " + cappedNames(unreached) + " were not reached" + note
		}
		setLeftover(s, lasuitev1alpha1.ReasonRevocationFailed, "Keycloak did not revoke the clients of this Suite in the realms "+
			cappedNames(failed)+": the operator log has the error, and the next pass tries again"+note)
	case len(noVerdict) > 0:
		// A guess on which Keycloak gave no verdict: never the text of a revocation, nor of clients left (N1 of round 4).
		setLeftover(s, lasuitev1alpha1.ReasonRevocationPending, "Keycloak gave no verdict on the realms "+cappedNames(noVerdict)+
			", which only the spec of this Suite names and which carry no Suite UID: the operator writes nothing there, and the "+
			"next pass asks again (identity.md)"+note)
	case len(guessed) > 0:
		// A guess with clients of the Suite left: said on the Suite only, never on the platform, whose bounded list a team must not
		// fill (R3-3 of round 3; the rule of the R11 that a case a team controls gives no entry).
		setLeftover(s, lasuitev1alpha1.ReasonCannotVerify, guessedLeftText(guessed)+note)
	case len(unverified) > 0:
		// Keycloak refused to show a realm with its owner, its clients, or the secret of a client (N2 of the R11 verdict on 11fc4df1).
		setLeftover(s, lasuitev1alpha1.ReasonCannotVerify, "the operator cannot read the realms "+cappedNames(unverified)+
			" with their owner, their clients or the secrets of these clients, and revokes nothing there: give its client the "+
			"rights to view the realms and their clients, or revoke the clients of this Suite there by hand (identity.md)"+note)
	case len(unseen) > 0:
		// Never "gone" on that answer, and never a right to give: the realm is probably not there (lsn-security's review of
		// 72625407). The cluster admin who checked it may mark it revoked in the record (identity.md).
		setLeftover(s, lasuitev1alpha1.ReasonRevocationPending, "the realms "+cappedNames(unseen)+" were not found, and the "+
			"operator cannot confirm it: its client sees no realm in Keycloak; it checks again (identity.md)"+note)
	case len(notBegun) > 0:
		setLeftover(s, lasuitev1alpha1.ReasonRevocationPending, "the realms "+cappedNames(notBegun)+" carry no Suite UID, and the "+
			"platform has not begun to mark the realms of its Suites on its Keycloak: the operator revokes nothing there until it "+
			"has"+note)
	case len(waiting) > 0:
		setLeftover(s, lasuitev1alpha1.ReasonRevocationPending, "the clients "+cappedNames(waiting)+" are revoked once the "+
			"apps that use them run on the Secrets that the Suite gives now"+note)
	case len(unrevokedPending(rec, managed)) > 0:
		// A realm that the pass did not reach: Keycloak stopped answering before it.
		setLeftover(s, lasuitev1alpha1.ReasonRevocationFailed, "Keycloak did not answer: the clients of this Suite in the realms "+
			cappedNames(unrevokedPending(rec, managed))+" are revoked on a later pass"+note)
	default:
		setLeftoverDone(s, rec, managed)
	}
}
