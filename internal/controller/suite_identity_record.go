/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// maxRecordedRealms is the MaxItems of status.managedIdentity.realms, and maxKeptClients the one of the kept clients of a realm.
const (
	maxRecordedRealms = 8
	maxKeptClients    = 8
)

// recordsThisKeycloak tells whether the record of a Suite names the Keycloak of sp: the same SuitePlatform (its UID: one made again
// under the same name may point at another Keycloak) and the same Keycloak (KeycloakKey: the same URL may be a Keycloak that was
// built again, and a managed one is not an external one). A record that names another one is never acted on (C1 of lsn-security).
func recordsThisKeycloak(rec *lasuitev1alpha1.IdentityRecord, sp *lasuitev1alpha1.SuitePlatform) bool {
	return identity.RecordOn(rec, sp) != nil
}

// recordRealm records that the operator manages the realm of a Suite on the Keycloak of its platform. It is called once the pass
// found the realm to be the Suite's own: created now, or tagged with the Suite exactly (a realm of the operator v0.5 is tagged with
// the Suite before). A realm that the record has already is opened again: the Suite manages it, nothing of it is revoked or kept.
//
// A record of another Keycloak is replaced: the operator touches none of the realms that it named. The ones that still hold clients
// of the Suite are first written in status.identityResiduals of the platform (RecordMismatch), and the record is replaced only once
// that write holds, so that they are never forgotten (M3 of lsn-security's R11); a Warning event says so. A record that is full
// keeps its realms, and the new one is not recorded: it is said too, and the operator then never deletes that realm nor revokes
// its clients.
func (r *SuiteReconciler) recordRealm(ctx context.Context, s *lasuitev1alpha1.Suite, sp *lasuitev1alpha1.SuitePlatform,
	realm string, present bool) error {
	rec := s.Status.ManagedIdentity
	if rec != nil && !recordsThisKeycloak(rec, sp) {
		// On the same Keycloak under a SuitePlatform made again (only its UID changed), the realm recorded now is in use: it is no
		// residual, or an admin may revoke live clients by hand (S3 of lsn-security's R11 re-check).
		inUse := ""
		if rec.Endpoint == identity.KeycloakKey(sp) {
			inUse = realm
		}
		logf.FromContext(ctx).Info("the record of the Suite names another Keycloak than its platform now: it is replaced",
			"formerKey", rec.Endpoint, "formerPlatformUID", rec.PlatformUID)
		if left := unrevokedRealms(rec, inUse); len(left) > 0 {
			// The realm recorded now, under another key, is still in use: the same Keycloak under another URL, or another Keycloak
			// that still holds its clients. It gets an entry of its own, EndpointChanged; the other realms are RecordMismatch. Both
			// name the residual of the other Keycloak for its owner, nothing through a former URL (the user's decision of 2026-12-26).
			entries := allBecause(left, residualRecordMismatch)
			mismatched := make([]string, 0, len(left))
			changed := false
			for i := range entries {
				if entries[i].realm == realm && present {
					entries[i].reason, changed = residualEndpointChanged, true
				} else {
					mismatched = append(mismatched, entries[i].realm)
				}
			}
			if err := r.recordResiduals(ctx, s, sp, entries); err != nil {
				return err
			}
			if len(mismatched) > 0 {
				r.warn(s, "IdentityRecordReplaced", recordReplacedWarning, cappedNames(mismatched), sp.Name)
			}
			if changed {
				r.warn(s, "IdentityEndpointChanged", endpointChangedWarning, realm, sp.Name)
			}
		}
		rec = nil
	}
	if rec == nil {
		rec = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp)}
	} else {
		rec = rec.DeepCopy()
	}
	i := slices.IndexFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Name == realm })
	if i >= 0 {
		rec.Realms[i] = lasuitev1alpha1.RecordedRealm{Name: realm}
		s.Status.ManagedIdentity = rec
		return nil
	}
	if len(rec.Realms) >= maxRecordedRealms {
		// Only a realm whose clients are all revoked, and none kept, makes room: the record of the others is what lets the
		// operator revoke them later. While the identity sync client of Messages is not shown gone everywhere, no realm makes room:
		// it may live in a revoked realm, and syncRealms asks only the realms of the record (M3 of round 4). The realm waits,
		// with the Warning, for the pass that sets the flag.
		j := slices.IndexFunc(rec.Realms, func(x lasuitev1alpha1.RecordedRealm) bool { return x.Revoked && len(x.Kept) == 0 })
		if j >= 0 && !rec.IdentitySyncRevoked {
			r.warn(s, "IdentityRecordFull", "the record of the realms of this Suite is full, and the identity sync client of "+
				"Messages may still be in one of its revoked realms: realm %s is recorded once the operator has deleted that "+
				"client everywhere (identity.md)", realm)
			s.Status.ManagedIdentity = rec
			return nil
		}
		if j < 0 {
			r.warn(s, "IdentityRecordFull", "the record of the realms of this Suite is full: realm %s is not recorded, and the "+
				"operator will neither revoke its clients nor delete it (identity.md)", realm)
			s.Status.ManagedIdentity = rec
			return nil
		}
		rec.Realms = slices.Delete(rec.Realms, j, j+1)
	}
	rec.Realms = append(rec.Realms, lasuitev1alpha1.RecordedRealm{Name: realm})
	s.Status.ManagedIdentity = rec
	return nil
}

// unrevokedRealms are the names of the recorded realms of a record (no entry FromSpec) whose clients are not all revoked, or that
// keep clients, but the realm except. An entry FromSpec is a guess whatever its Verified or Kept bits: it never gets an entry of the
// platform (M1 of round 4, design (a); R3-3 of round 3).
func unrevokedRealms(rec *lasuitev1alpha1.IdentityRecord, except string) []string {
	if rec == nil {
		return nil
	}
	var out []string
	for _, x := range rec.Realms {
		if x.Name != except && !x.FromSpec && (!x.Revoked || len(x.Kept) > 0) {
			out = append(out, x.Name)
		}
	}
	return out
}

// followedRealm tells whether the operator follows a realm of the record: recorded while the Suite managed it, or shown by
// Keycloak tagged with the Suite exactly (Verified, or with kept clients, which the keep rule finds only after that check). A realm
// that only the spec names and that Keycloak never showed so is a look (C2 of lsn-security's R11 re-check): it gives no entry in
// status.identityResiduals and never holds the Suite.
func followedRealm(x lasuitev1alpha1.RecordedRealm) bool {
	return !x.FromSpec || x.Verified || len(x.Kept) > 0
}

// maxNamesBytes bounds the names that cappedNames joins: a realm name may be 255 bytes, and the note of an event 1024 at most.
const maxNamesBytes = 512

// cappedNames joins names for a message or an event: the first maxNamedSuites that fit in maxNamesBytes (the first one always),
// then how many more (M9 of lsn-security: events and conditions name objects, a bounded number of them, and never carry an error
// text; lsn-main's review of 11fc4df1: bounded in bytes too).
func cappedNames(names []string) string {
	var b strings.Builder
	shown := 0
	for _, name := range names {
		sep := ""
		if shown > 0 {
			sep = ", "
		}
		if shown == maxNamedSuites || shown > 0 && b.Len()+len(sep)+len(name) > maxNamesBytes {
			break
		}
		b.WriteString(sep + name)
		shown++
	}
	if shown < len(names) {
		fmt.Fprintf(&b, " and %d more", len(names)-shown)
	}
	return b.String()
}

// recordReplacedWarning is the Warning IdentityRecordReplaced: the clients on the other Keycloak are a residual for its owner, nothing
// through a former URL (the user's decision of 2026-12-26); with the longest names it fits capNote.
const recordReplacedWarning = "realms %s were recorded on another Keycloak than that of SuitePlatform %s now, and are in its " +
	"status.identityResiduals: their clients there are a residual for the owner of that Keycloak, nothing through a former URL " +
	"(identity.md, Cleaning up by hand)"

// endpointChangedWarning is the Warning IdentityEndpointChanged: the clients of the Suite on the former Keycloak are a residual for its
// owner, and nothing goes through a former URL; on this Keycloak, the new secret of step c (the user's decision of 2026-12-26 on
// lsn-main's verdict on 85ea908a). Short enough that capNote never cuts it, with a realm (255 bytes) and a platform (253) of the
// longest names.
const endpointChangedWarning = "realm %s, SuitePlatform %s: the Keycloak URL or key differs from the Suite record. The clients of " +
	"this Suite in this realm of the former Keycloak are a residual for its owner: nothing through a former URL. On this Keycloak, " +
	"give lsn-operator-<platform> a new secret when steps d and c of identity.md, The step of v0.5 on a former Keycloak, allow; then " +
	"drop EndpointChanged in status.identityResiduals"
