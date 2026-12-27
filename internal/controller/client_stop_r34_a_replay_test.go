/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer A of lsn-security (round 34), file zz_reva34_replay_test.go. Adapted anchors: none.
// Reviewer A of lsn-security, round 34 (the fold 6270e979): case (ii) of refusedPassWhy (neither recorded nor refused, an external
// Keycloak with this target's mark) when the why of bootstrapWith carries an act that unblocks the bootstrap (an untagged client of the
// same name: "otherwise remove it"; the check realm that exists: "then deletes it"). The admin of adminSecretRef works; a tagged
// lsn-operator that another cluster's platform logs in with is there. Fake data only (example.org, fake-* names).

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestRevA34CaseTwoActBeforeTheLever (QA2, case (ii)): pass 1 renders the text; the reader acts on the clauses in their order: the
// act of the why first (remove the untagged client, or delete the check realm), then the clause of the mark, which says "once the new
// bootstrap works, follow ... by hand" before its lever. Pass 2 (within keycloakPoll): does the step run on lsn-operator before the
// lever is reached? The control reader applies the lever first (deletes this platform's Secret of adminSecretRef): no step.
func TestRevA34CaseTwoActBeforeTheLever(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	name, ns, ref := "fake-dev", "lasuite-fake-dev", "fake-admin-ref"
	own := identity.OperatorClientID(name)
	for _, blocker := range []string{"untagged client", "check realm"} {
		for _, leverFirst := range []bool{false, true} {
			at := blocker + map[bool]string{false: ", act first", true: ", lever first (control)"}[leverFirst]
			sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: name, UID: "u"},
				Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: ns}}
			target := externalTarget(keycloak.Config{URL: "https://kc.example.org"}, ref)
			// Neither recorded nor refused: no bootstrapped-in, no client-refused (a person removed it); this target's mark.
			objs := []client.Object{sp, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns,
				Name: identity.OperatorClientSecretName(name), Annotations: map[string]string{annotationLegacyPending: target.marker}},
				Data: map[string][]byte{keyClientID: []byte(own), keyClientSecret: []byte("fake")}},
				&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: ref},
					Data: map[string][]byte{"username": []byte("fake-admin"), "password": []byte("fake")}}}
			ctx := context.Background()
			f := keycloak.NewFake()
			var untaggedID string
			if blocker == "untagged client" {
				id, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: own, Enabled: true,
					Secret: "fake-other", ServiceAccountsEnabled: true})
				if err != nil {
					t.Fatal(err)
				}
				untaggedID = id
			} else if err := f.CreateRealm(ctx, keycloak.Realm{Name: checkRealm, Enabled: true}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: identity.LegacyOperatorClientID,
				Enabled: true, Secret: "fake", ServiceAccountsEnabled: true,
				Attributes: map[string]string{keycloak.ManagedAttribute: keycloak.LegacyOwner}}); err != nil {
				t.Fatal(err)
			}
			grantRoles(f, identity.LegacyOperatorClientID, "fake-other-cluster-realm") // a realm of another cluster's platform
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
			r := &SuitePlatformReconciler{Client: c, Scheme: scheme}
			r.NewKeycloakAdmin = func(_ keycloak.Config, _ keycloak.Credentials) (keycloak.Admin, error) { return f, nil }
			why, _, err := r.bootstrapOperatorClient(ctx, sp, target)
			if err != nil {
				t.Fatal(err)
			}
			act := "otherwise remove it"
			if blocker == "check realm" {
				act = "then deletes it"
			}
			iAct, iLever := strings.Index(why, act), strings.Index(why, revb33Lever)
			iWait := strings.Index(why, "once the new bootstrap works")
			if iAct < 0 || iLever < 0 || iWait < 0 {
				t.Fatalf("%s: setup: not case (ii) with its act, its wait and the lever: %q", at, why)
			}
			if !leverFirst {
				t.Logf("%s: pass 1 (%d bytes): the act at %d, \"once the new bootstrap works\" at %d, the lever at %d:\n%s", at,
					len(why), iAct, iWait, iLever, why)
			}
			if leverFirst {
				if err := c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: ref}}); err != nil {
					t.Fatal(err)
				}
			}
			if blocker == "untagged client" {
				if err := f.DeleteClient(ctx, keycloak.MasterRealm, untaggedID); err != nil {
					t.Fatal(err)
				}
			} else {
				f.RemoveRealm(checkRealm)
			}
			why, note, err := r.bootstrapOperatorClient(ctx, sp, target)
			if err != nil {
				t.Fatal(err)
			}
			ran := f.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
			t.Logf("%s: pass 2: lsn-operator deleted by the step: %v; why %.200q; note %.200q", at, ran, why, note)
			switch {
			case leverFirst && ran:
				t.Errorf("%s: control: the step ran without the admin of adminSecretRef", at)
			case !leverFirst && iAct < iLever && ran:
				t.Errorf("%s: REACHED (class 1, by order): the act of the why comes before F1's lever (%d < %d) and the clause of the "+
					"mark waits for \"the new bootstrap\"; the pass after the act ran the step on lsn-operator, which another cluster's "+
					"platform logs in with", at, iAct, iLever)
			}
		}
	}
}

// TestRevA34TheNotesAtTheLongestNames (QA3, the claim "the worst note about 165 bytes under the cap"): the failure notes and the note
// of a newcomer, composed as TestTheFailureNotesKeepAMarginAsWritten composes them (platform 253, namespace 63, the longest answers,
// an external URL of 2048 bytes written raw, where the reconciler caps it at 256), with the margin under the cap logged per note, and
// the R3-3 clause of externalNextPass whole in each.
func TestRevA34TheNotesAtTheLongestNames(t *testing.T) {
	ctx := context.Background()
	name := dnsName253()
	own := identity.OperatorClientID(name)
	given := identity.BootstrapAdminSecretName(name)
	skipped := "the admin of the Secret " + capText(given) + " is refused by Keycloak: " + adminFix(bootstrapTarget{givenSecret: given})
	url := "https://kc.example.org/" + strings.Repeat("a", 2048-len("https://kc.example.org/"))
	long := &keycloak.Error{Op: strings.Repeat("o", 1024), Status: 500, Message: strings.Repeat("m", 256)}
	least, leastAt := 1<<30, ""
	for ename, e := range map[string]struct {
		ran bool
		err error
	}{
		"a 404 then a failed check":        {false, &legacyGoneUnchecked{err: long}},
		"a failed check":                   {true, fmt.Errorf("fake: listed after its delete: %w", long)},
		"the same id":                      {false, &legacyStillListed{}},
		"no verdict":                       {false, &legacyNoVerdict{err: fmt.Errorf("fake: delete: %w", long)}},
		"legacyNote, too many own roles":   {false, &ownTooManyRoles{own: own, count: 1 << 30}},
		"legacyNote, too many to copy":     {false, fmt.Errorf("give %s the roles of lsn-operator: %w", own, keycloak.ErrTooManyRoles)},
		"legacyNote, an answer":            {false, fmt.Errorf("give %s the roles of lsn-operator: %w", own, long)},
		"newcomer after a delete":          {true, &legacyNewcomer{outside: 1 << 30}},
		"newcomer, another writer deleted": {false, &legacyNewcomer{outside: 1 << 30}},
	} {
		note := legacyStepErrNote(ctx, own, e.ran, e.err)
		for where, msg := range map[string]string{
			"managed": "Keycloak " + identity.KeycloakName(name) + " is ready; the lsn-operator client works" +
				withNote(joinNotes(skipped, note)),
			"managed, a move": "Keycloak " + identity.KeycloakName(name) + " is ready; the lsn-operator client works" +
				withNote(joinNotes(goneLegacyClauses, joinNotes(skipped, note))),
			"external": "external Keycloak " + url + ": the lsn-operator client works" + withNote(note),
		} {
			m := maxConditionMessage - len(msg)
			whole := strings.Contains(capCondition(msg), externalNextPass)
			t.Logf("%-34s %-16s %5d bytes, margin under the cap %5d, externalNextPass whole: %v", ename, where, len(msg), m, whole)
			if !whole {
				t.Errorf("%s, %s: externalNextPass (R3-3) is cut", ename, where)
			}
			if m < least {
				least, leastAt = m, ename+", "+where
			}
		}
	}
	t.Logf("least margin under the cap: %d at %s (reserve %d)", least, leastAt, tag30Margin)
}
