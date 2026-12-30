/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of round 4 of the reviews of decision I (head df5b2558), the merged round-5 list of lsn-main and lsn-security: M1
// (every entry FromSpec is a look at deletion), M2 (the identity sync client holds the deletion while no Admin API client is
// there), S1 and S3.
//
// Adopted from lsn-main's merged list on df5b2558 and its replayed probe TestR4ProbeSyncAtDeletionWithoutAdmin, and from
// lsn-security's R4-1. Adapted anchors: the fixtures of this package (syncWorldOf, deleting, residualOf, warned).

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// fromSpecEntries are the three kinds of an entry FromSpec: plain, shown as the Suite's on an earlier pass, and keeping clients.
var fromSpecEntries = map[string]lasuitev1alpha1.RecordedRealm{
	"plain":    {FromSpec: true},
	"verified": {FromSpec: true, Verified: true},
	"kept":     {FromSpec: true, Revoked: true, Kept: []string{"docs"}},
}

// pastTheBound is a time when the namespace of a Suite began to go away, past the bound of the cleanup.
func pastTheBound() *time.Time {
	at := time.Now().Add(-time.Hour)
	return &at
}

// TestR4AnEntryFromSpecIsALookAtDeletion holds M1 of round 4 (lsn-security's R4-1): at deletion, every entry FromSpec is a look,
// whatever its Verified or Kept bits, on the five branches that wrote entries for it: the marking not begun, the wait for an Admin
// API client, a record of another Keycloak, a platform that no longer manages the realms, and a realm that is probably gone. No
// branch writes an entry for it. The identity sync client is gone (the flag is set), so that M2 does not hold the Suite.
func TestR4AnEntryFromSpecIsALookAtDeletion(t *testing.T) {
	ctx := context.Background()
	for kind, entry := range fromSpecEntries {
		for _, branch := range []string{"not begun", "no admin", "record mismatch", "not managed", "unseen"} {
			st := complete()
			if branch == "not begun" {
				st = nil
			}
			r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), st, map[string]string{keycloak.ManagedAttribute: "ns/acme"},
				deleting)
			realm := identity.RealmName(s)
			entry.Name = realm
			endpoint := identity.KeycloakKey(sp)
			switch branch {
			case "no admin":
				r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
					return nil, errors.New("unreachable")
				}
			case "record mismatch":
				endpoint = "https://other.example.org"
			case "not managed":
				sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
					URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
				endpoint = identity.KeycloakKey(sp)
			case "unseen":
				failOnOp(f.Fake, "read realm "+realm, &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
					ProbeForbidden: true})
			}
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: endpoint,
				IdentitySyncRevoked: true, Realms: []lasuitev1alpha1.RecordedRealm{entry}}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			err := r.cleanUpIdentityOf(ctx, s, sp, pastTheBound())
			if err != nil {
				t.Errorf("%s, %s: %v", kind, branch, err)
			}
			if e := residualOf(t, r.Client, sp, identity.Owner(s), realm); e != nil {
				t.Errorf("%s, %s: an entry for an entry FromSpec: %+v", kind, branch, e)
			}
			if f.ClientByClientID(realm, "docs") == nil || len(f.updates) != 0 {
				t.Errorf("%s, %s: a write: %v", kind, branch, f.Calls)
			}
		}
	}
}

// TestR4TheSyncClientHoldsTheDeletionWithNoAdmin holds M2 of round 4 (lsn-main's replayed probe
// TestR4ProbeSyncAtDeletionWithoutAdmin): while the flag of the identity sync client is unset, a deletion with no Admin API client
// (Keycloak cannot be reached, no Secret of the client of the operator, the hold of HTTPS) is held until the bound, with only looks,
// and with no realm left to work on. Past the bound: an entry for a recorded realm, the Warning and no entry for a look.
func TestR4TheSyncClientHoldsTheDeletionWithNoAdmin(t *testing.T) {
	ctx := context.Background()
	for _, why := range []string{"unreachable", "no Secret", "HTTPS"} {
		for _, work := range []string{"looks only", "no realm left"} {
			for _, bounded := range []bool{false, true} {
				name := why + ", " + work
				r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
					func(s *lasuitev1alpha1.Suite) {
						deleting(s)
						if why == "HTTPS" {
							s.Status.IdentityTransport = identity.TransportHTTPS
						}
					})
				switch why {
				case "unreachable":
					r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
						return nil, errors.New("unreachable")
					}
				case "no Secret":
					sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "plat", Name: identity.OperatorClientSecretName(sp.Name)}}
					if err := r.Delete(ctx, sec); err != nil {
						t.Fatal(err)
					}
				}
				recorded := ""
				if work == "no realm left" {
					recorded = "recorded"
					s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
						Realms: []lasuitev1alpha1.RecordedRealm{{Name: recorded, Revoked: true}}}
				}
				if err := r.Status().Update(ctx, s); err != nil {
					t.Fatal(err)
				}
				var since *time.Time
				if bounded {
					since = pastTheBound()
				}
				err := r.cleanUpIdentityOf(ctx, s, sp, since)
				if !bounded {
					if err == nil {
						t.Errorf("%s: released inside the bound with the identity sync client live", name)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s, past the bound: %v", name, err)
				}
				if e := residualOf(t, r.Client, sp, identity.Owner(s), identity.RealmName(s)); e != nil {
					t.Errorf("%s: an entry for the realm of the spec: %+v", name, e)
				}
				// warned drains the recorder: the events are read once, for both checks.
				var got []string
				for fr := r.Recorder.(*events.FakeRecorder); len(fr.Events) > 0; {
					got = append(got, <-fr.Events)
				}
				hasWarning := func(reason string) bool {
					return slices.ContainsFunc(got, func(e string) bool { return strings.Contains(e, reason) })
				}
				if !hasWarning("IdentitySyncNotRevoked") {
					t.Errorf("%s: no Warning for the realm of the spec", name)
				}
				// The way out 2 of identity.md (ruling (a) on M2, round 5): the realm of the spec of a Suite with no record also
				// gets the Warning IdentityNotChecked past the bound.
				if work == "looks only" && !hasWarning("IdentityNotChecked") {
					t.Errorf("%s: no Warning IdentityNotChecked for the realm of the spec: %q", name, got)
				}
				if recorded != "" {
					if e := residualOf(t, r.Client, sp, identity.Owner(s), recorded); e == nil || e.Reason != residualUnreachable {
						t.Errorf("%s: the recorded realm %+v, want an entry Unreachable", name, e)
					}
				}
			}
		}
	}
}

// TestR4AnUnsureRealmIsNeverDroppedPastTheBound holds S1 of round 4: past the bound, a realm where the list of the clients gave no
// verdict (a 404 that the operator cannot confirm) gets an entry or the Warning, never nothing.
func TestR4AnUnsureRealmIsNeverDroppedPastTheBound(t *testing.T) {
	ctx := context.Background()
	r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		deleting)
	realm := identity.RealmName(s)
	failOnOp(f.Fake, "list the clients of realm "+realm, &keycloak.Error{Status: http.StatusNotFound, Unconfirmed: true,
		ProbeForbidden: true})
	if err := r.cleanUpIdentityOf(ctx, s, sp, pastTheBound()); err != nil {
		t.Fatal(err)
	}
	if !warned(r.Recorder.(*events.FakeRecorder), "IdentitySyncNotRevoked") {
		t.Error("an unsure realm past the bound gives no Warning")
	}
}

// TestR4AnErrorIsRememberedWithNothingBig holds S3 of round 4: what a pass remembers of an error keeps no text over its bound, the
// error of a login included, and an error that is not of Keycloak keeps nothing that it wrapped.
func TestR4AnErrorIsRememberedWithNothingBig(t *testing.T) {
	long := strings.Repeat("x", 4<<10)
	kerr, ok := slimError(&keycloak.Error{Op: long, Message: long, KeycloakError: long, LoginError: long,
		Status: http.StatusUnauthorized}).(*keycloak.Error)
	if !ok || len(kerr.Op) > maxSlimText || len(kerr.Message) > maxSlimText || len(kerr.KeycloakError) > maxSlimText ||
		len(kerr.LoginError) > maxSlimText || !errors.Is(kerr, keycloak.ErrUnauthorized) {
		t.Errorf("a keycloak error remembered: %+v", kerr)
	}
	other := slimError(errors.Join(errors.New(long), context.DeadlineExceeded))
	if len(other.Error()) > maxSlimText || errors.Unwrap(other) != nil || errors.Is(other, context.DeadlineExceeded) {
		t.Errorf("another error remembered: %d bytes, wraps %v", len(other.Error()), errors.Unwrap(other))
	}
}

// TestR4TheGuessTextsAskTheOwnerFirst holds S2 of round 4 (convergence criterion 1): the docs offer to delete the clients left in a
// guess, or to give the realm by the entry, only after asking the owner of the realm: they may be another team's.
func TestR4TheGuessTextsAskTheOwnerFirst(t *testing.T) {
	for file, want := range map[string]string{
		"../../docs/user-guide/identity.md": "Ask the owner of the realm first, as for any entry (above); then delete them by hand " +
			"after the checks of **Cleaning up by hand**, the check of the Suite UID included, or give the realm to the Suite by the entry.",
		"../../docs/user-guide/upgrading.md": "Ask the owner of the realm first; then delete those clients by hand after the checks " +
			"of [cleaning up by hand](identity.md#cleaning-up-by-hand), or give the realm by the entry.",
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(string(b)), " ")
		if !strings.Contains(text, want) {
			t.Errorf("%s does not ask the owner first: %q", file, want)
		}
		for _, old := range []string{"Delete them by hand after the checks of **Cleaning up by hand**, the check of the Suite UID " +
			"included, or, after asking", "Delete those clients by hand after the checks of"} {
			if strings.Contains(text, old) {
				t.Errorf("%s still offers the delete before the owner: %q", file, old)
			}
		}
	}
}
