/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// The specs of A3 and A4 of lsn-security's triage on round 6 of decision I (relayed by lsn-main).
//
// TestRev5CAFlagSetWithNoAdminReleasesALookAtOnce and TestRev5CANoAdminPastTheBoundHoldsWhenItsEntryCannotBeWritten are adopted
// from lsn-security's reviewer C on 8ef07dc4 (sent as sources to lsn-operator). Adapted anchors: none (the helpers of this package:
// syncWorldOf, connectsOnly, deleting, complete, markT0, residualOf, rev4bNoAdmin, r5Events, pastTheBound).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRev5CAFlagSetWithNoAdminReleasesALookAtOnce: once the record says that the identity sync client is gone everywhere, a deletion
// with no Admin API client and only a look is released at once, with the Warning IdentityNotChecked, and no entry.
func TestRev5CAFlagSetWithNoAdminReleasesALookAtOnce(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
		func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) })
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		IdentitySyncRevoked: true}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	rev4bNoAdmin(r)
	if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
		t.Fatalf("held, with the flag set and only a look: %v", err)
	}
	if !slices.ContainsFunc(r5Events(r), func(e string) bool { return strings.HasPrefix(e, "Warning IdentityNotChecked ") }) {
		t.Error("released with no Warning IdentityNotChecked")
	}
	if e := residualOf(t, r.Client, sp, identity.Owner(s), identity.RealmName(s)); e != nil {
		t.Errorf("an entry for a look: %+v", e)
	}
}

// TestRev5CANoAdminPastTheBoundHoldsWhenItsEntryCannotBeWritten: with no Admin API client, past the bound, a recorded realm where
// the identity sync client of Messages may be left gets an entry Unreachable, the only trace that lasts (D2): a write of it that
// fails holds the Suite.
func TestRev5CANoAdminPastTheBoundHoldsWhenItsEntryCannotBeWritten(t *testing.T) {
	ctx := context.Background()
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, deleting)
	s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
		Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded", Revoked: true}}}
	if err := r.Status().Update(ctx, s); err != nil {
		t.Fatal(err)
	}
	rev4bNoAdmin(r)
	r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{SubResourcePatch: func(ctx context.Context,
		c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
		if _, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok {
			return errors.New("the API server is busy")
		}
		return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
	}})
	if err := r.cleanUpIdentityOf(ctx, s, sp, pastTheBound()); err == nil {
		t.Error("released past the bound while the entry of a recorded realm, where the identity sync client may be left, was not " +
			"written")
	}
}

// TestR6AEveryHeldPassGivesTheFixedWarning holds R2-N1 of round 5 with A4 of round 6: each pass that a deletion holds gives the
// fixed IdentityCleanupWaiting with its class, at the 3 sites that hold: no Admin API client (waitForAdmin), a failed sync revoke
// with an Admin API client (revokeSyncAtDeletion), and a guess on which Keycloak gave no verdict (guessedAtDeletion).
func TestR6AEveryHeldPassGivesTheFixedWarning(t *testing.T) {
	ctx := context.Background()
	for _, site := range []string{"no admin", "a failed sync revoke", "a guess with no verdict"} {
		edit := deleting
		if site == "a guess with no verdict" {
			edit = func(s *lasuitev1alpha1.Suite) { connectsOnly(s); deleting(s) }
		}
		r, s, sp, f := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			edit)
		realm := identity.RealmName(s)
		var want string
		switch site {
		case "no admin":
			r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
				return nil, errors.New("dial tcp 192.0.2.1:443: connection refused")
			}
			want = "Warning IdentityCleanupWaiting " + fmt.Sprintf(syncWaitText, realm, keycloakUnreachable)
		case "a failed sync revoke":
			failOnOp(f.Fake, "list the clients of realm "+realm, &keycloak.Error{Status: http.StatusInternalServerError})
			want = "Warning IdentityCleanupWaiting " + fmt.Sprintf(syncWaitText, realm, keycloakFailedClass+" there")
		default:
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				IdentitySyncRevoked: true}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
			failOnOp(f.Fake, "read realm "+realm, &keycloak.Error{Status: http.StatusServiceUnavailable})
			want = "Warning IdentityCleanupWaiting the deletion of this Suite waits: Keycloak gave no verdict on realm " + realm +
				", which only its spec names (" + keycloakFailedClass + ")"
		}
		for pass := 1; pass <= 2; pass++ {
			if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err == nil {
				t.Errorf("%s, pass %d: released before the bound", site, pass)
			}
			got := r5Events(r)
			if !slices.ContainsFunc(got, func(e string) bool { return strings.HasPrefix(e, want) }) {
				t.Errorf("%s, pass %d: events %q, want %q", site, pass, got, want)
			}
			if slices.ContainsFunc(got, func(e string) bool { return strings.Contains(e, "192.0.2.1") }) {
				t.Errorf("%s, pass %d: an error text in the events: %q", site, pass, got)
			}
		}
	}
}

// TestR6ATheLogLineNamesEveryRealmLeftWithNoEntry holds A3 of round 6: past the bound, the log line that names the realms where
// the identity sync client of Messages may be left with no entry (the only trace that lasts, D2) names all of them, not the first
// ones of cappedNames: 8 realms here (the realm of the spec, the default realm and 6 fromSpec entries), read from a log sink.
func TestR6ATheLogLineNamesEveryRealmLeftWithNoEntry(t *testing.T) {
	r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), nil, func(s *lasuitev1alpha1.Suite) {
		s.Spec.Identity.Realm = "own"
		deleting(s)
	})
	names := []string{"own", identity.DefaultRealmName(s)}
	rec := &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp)}
	for i := 1; i <= 6; i++ {
		name := "guess-" + strconv.Itoa(i)
		names = append(names, name)
		rec.Realms = append(rec.Realms, lasuitev1alpha1.RecordedRealm{Name: name, FromSpec: true})
	}
	s.Status.ManagedIdentity = rec
	if err := r.Status().Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	rev4bNoAdmin(r)
	var mu sync.Mutex
	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(lockedWriter{mu: &mu, w: &logs}), zap.UseDevMode(true)))
	if err := r.cleanUpIdentityOf(ctx, s, sp, pastTheBound()); err != nil {
		t.Fatalf("past the bound: %v", err)
	}
	mu.Lock()
	logged := logs.String()
	mu.Unlock()
	var line string
	for _, l := range strings.Split(logged, "\n") {
		if strings.Contains(l, "may be left in realms that its record does not name") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no log line for the realms left with no entry: %q", logged)
	}
	for _, name := range names {
		if !strings.Contains(line, strconv.Quote(name)) {
			t.Errorf("the log line does not name %s: %q", name, line)
		}
	}
	if strings.Contains(line, "more") {
		t.Errorf("the log line is capped: %q", line)
	}
}
