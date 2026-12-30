/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/tools/events"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestV012ItemPinnedReleaseWhenRealmsNotManagedLeavesNoTraceOfTheSpecRealm pins, as it is, the D4 finding of round 5 of decision I
// (lsn-main's final ruling (a), with lsn-security): a deleted Suite on a platform that no longer manages the realms is released
// at once, and nothing names the realm of its spec, where the identity sync client of Messages may be left. Pre-existing on
// c48cee0d; the design is on the v0.12 list (owner lsn-operator, review lsn-security). A fix of that item flips this spec: change
// it then, with the fix. Rows: (1) no record: released, no entry on the SuitePlatform, no Warning; (2) a record: an entry
// RealmsNotManaged for its recorded open realm, the Warning IdentityLeftInKeycloak, and no entry for the realm of its spec; (3) a
// record that names the realm of its spec as a fromSpec entry too (F1 of round 6): the same, and the Warning IdentityNotChecked
// that names the realm of its spec, with no entry for it. Made from the probe of round 5 (identity.md, The identity sync client of
// Messages).
func TestV012ItemPinnedReleaseWhenRealmsNotManagedLeavesNoTraceOfTheSpecRealm(t *testing.T) {
	ctx := context.Background()
	for _, row := range []string{"no record", "a record", "a record with the realm of its spec"} {
		name, withRecord, spec := row, row != "no record", row == "a record with the realm of its spec"
		r, s, sp, _ := syncWorldOf(t, markT0.Add(-time.Hour), complete(), map[string]string{keycloak.ManagedAttribute: "ns/acme"},
			deleting)
		r.NewKeycloakAdmin = func(keycloak.Config, keycloak.Credentials) (keycloak.Admin, error) {
			return nil, errors.New("unreachable")
		}
		// The switch that the CRD allows on the same Keycloak: an external Keycloak whose realmManagement goes from Managed to None
		// (managed: false needs external, which is another Keycloak for the record). The record is on that Keycloak.
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{External: &lasuitev1alpha1.ExternalKeycloak{
			URL: "https://sso.example.org", RealmManagement: lasuitev1alpha1.RealmManagementNone}}
		if withRecord {
			s.Status.ManagedIdentity = &lasuitev1alpha1.IdentityRecord{PlatformUID: sp.UID, Endpoint: identity.KeycloakKey(sp),
				Realms: []lasuitev1alpha1.RecordedRealm{{Name: "recorded"}}}
			if spec {
				s.Status.ManagedIdentity.Realms = append(s.Status.ManagedIdentity.Realms,
					lasuitev1alpha1.RecordedRealm{Name: identity.RealmName(s), FromSpec: true})
			}
			if err := r.Status().Update(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		if identity.RealmsManaged(sp) {
			t.Fatalf("%s: the platform still manages the realms", name)
		}
		if err := r.cleanUpIdentityOf(ctx, s, sp, nil); err != nil {
			t.Errorf("%s: not released: %v", name, err)
		}
		var got []string
		for fr := r.Recorder.(*events.FakeRecorder); len(fr.Events) > 0; {
			got = append(got, <-fr.Events)
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), identity.RealmName(s)); e != nil {
			t.Errorf("%s: an entry for the realm of the spec: %+v", name, e)
		}
		if !withRecord {
			if len(got) != 0 {
				t.Errorf("%s: Warnings %q, want none", name, got)
			}
			if e := residualOf(t, r.Client, sp, identity.Owner(s), "recorded"); e != nil {
				t.Errorf("%s: an entry %+v", name, e)
			}
			continue
		}
		if e := residualOf(t, r.Client, sp, identity.Owner(s), "recorded"); e == nil || e.Reason != residualNotManaged {
			t.Errorf("%s: the recorded realm %+v, want an entry RealmsNotManaged", name, e)
		}
		want := []string{"Warning IdentityLeftInKeycloak "}
		if spec {
			want = append(want, "Warning IdentityNotChecked ")
		}
		if len(got) != len(want) {
			t.Errorf("%s: Warnings %q, want %q", name, got, want)
		}
		for _, w := range want {
			if !slices.ContainsFunc(got, func(e string) bool { return strings.HasPrefix(e, w) }) {
				t.Errorf("%s: no %q in %q", name, w, got)
			}
		}
		if spec && !slices.ContainsFunc(got, func(e string) bool {
			return strings.HasPrefix(e, "Warning IdentityNotChecked ") && strings.Contains(e, identity.RealmName(s))
		}) {
			t.Errorf("%s: IdentityNotChecked does not name the realm of the spec: %q", name, got)
		}
	}
}
