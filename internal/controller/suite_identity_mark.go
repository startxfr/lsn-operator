/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// residualMarkingNotBegun is the reason of an entry for a Suite whose namespace went away while its platform had not begun to mark
// the realms of its Suites on its Keycloak: the operator could not tell whether an unmarked realm was the Suite's (decision I).
const residualMarkingNotBegun = "MarkingNotBegun"

// suiteUID is the form of a UID that the API server gives.
var suiteUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// errMarkNotShown is the error of a mark that Keycloak accepted and does not show on the realm read again.
var errMarkNotShown = errors.New("the realm read again does not show the mark of the Suite")

// realmOwnership is the one ownership rule of the operator (identity.RealmOwnership) with the state of the marking on sp.
func realmOwnership(got *keycloak.Realm, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	rec *lasuitev1alpha1.IdentityRecord) (identity.Ownership, string) {
	return identity.RealmOwnership(got, s, identity.Stamping(sp), identity.RecordOn(rec, sp))
}

// markRealm writes on got the tag and the UID of s, with every other attribute as read and the settings as read (a whole map: D4),
// then reads the realm again: the mark is there, or the pass stops. The drift repair, if any, comes after it and carries the mark
// as read (P2 of lsn-security's design review).
func markRealm(ctx context.Context, admin keycloak.Admin, got *keycloak.Realm, s *lasuitev1alpha1.Suite) (*keycloak.Realm, error) {
	want := *got
	want.Attributes = identity.Marked(got.Attributes, string(s.UID))
	want.Attributes[keycloak.ManagedAttribute] = identity.Owner(s)
	if err := admin.UpdateRealm(ctx, want); err != nil {
		return nil, err
	}
	again, err := admin.GetRealm(ctx, got.Name)
	if err != nil {
		return nil, err
	}
	// Owned by the one ownership rule, which needs no state of the marking for a realm marked with the UID of the Suite (C1).
	if own, _ := identity.RealmOwnership(again, s, identity.StampState{}, nil); own != identity.Owned || again.Name != got.Name {
		return nil, fmt.Errorf("mark realm %s: %w", got.Name, errMarkNotShown)
	}
	return again, nil
}

// takesReleased tells whether the cluster admin gave s a realm that another Suite marked, with the exact entry: only a mark that is
// a UID, or a realm kept before v0.12, can be given.
func takesReleased(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, realm, mark string) bool {
	return (mark == identity.StampKeptBeforeV012 || suiteUID.MatchString(mark)) &&
		identity.AdoptsReleasedRealm(sp, identity.Owner(s), realm, mark)
}

// releasedMessage is the message of RealmReleased: the realm, the Suite, the UID that the realm carries (or kept-before-v0.12) and
// the exact entry to add, with the annotation and the platform; no other value of the realm. A mark that is not a UID is never
// printed.
func releasedMessage(s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform, realm, mark string) string {
	owner := identity.Owner(s)
	// M6 of the reviews of decision I, round 1, and A5 of round 2: the entry hands the realm over, users included, and the Suite
	// that kept it may be an earlier one of that name, deleted with Retain, or one live on another cluster on this Keycloak. The
	// entry is built only where it is printed (C7 of round 2).
	take := func() string {
		return fmt.Sprintf("the operator takes it for this Suite only when the cluster admin adds the entry %s to the annotation "+
			"%s of SuitePlatform %s; add it only for your own restore, your own re-creation by GitOps or the same owner, after "+
			"asking the owner of the Suite that kept it, and remove it once the realm is taken (identity.md)",
			identity.ReleasedEntry(owner, realm, mark), identity.AnnotationAdoptReleasedRealms, sp.Name)
	}
	// N3 of round 3: Retain is not the only way that an earlier Suite keeps a realm.
	const earlier = "an earlier Suite of that name that kept it (deleted with Retain, or with Delete while another Suite kept the " +
		"realm or Keycloak refused its delete, or one that only named it), or a Suite of that name live on another cluster that " +
		"uses this Keycloak"
	switch {
	case mark == identity.StampKeptBeforeV012:
		// S5 of round 1 and A5 of round 2: the realm may be this Suite's own.
		return fmt.Sprintf("realm %s is tagged with %s and carries no Suite UID: it was made before v0.12, by this Suite if it was "+
			"made less than 2 minutes before its platform began to mark the realms, did not use the managed identity or had a "+
			"record that named other realms when the marking ran, else by %s; %s", realm, owner, earlier, take())
	case suiteUID.MatchString(mark):
		return fmt.Sprintf("realm %s is tagged with %s and marked with the UID %s of %s; %s", realm, owner, mark, earlier, take())
	default:
		return fmt.Sprintf("realm %s is tagged with %s and its attribute %s is not a Suite UID: the operator never takes it; an "+
			"admin of Keycloak who knows whose realm it is sets that attribute to the UID of that Suite (identity.md)", realm, owner,
			identity.StampAttribute)
	}
}

// markingPendingMessage is the message of RealmMarkingPending.
func markingPendingMessage(sp *lasuitev1alpha1.SuitePlatform, realm string) string {
	return fmt.Sprintf("realm %s carries no Suite UID, and SuitePlatform %s has not begun to mark the realms of its Suites on its "+
		"Keycloak: the Suite waits for it", realm, sp.Name)
}
