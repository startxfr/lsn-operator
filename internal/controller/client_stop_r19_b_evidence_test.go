/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Adopted from reviewer B of lsn-security's R11 on 6d5953e3 (revb_tag19_evidence_test.go), renamed and adapted.

// Reviewer B on 6d5953e3: evidence specs of findings. They FAIL on 6d5953e3 by design. Fake data only.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// TestR19BAForeignMarkWrittenDuringTheMoveIsKept: a person (or another writer of the Secret) writes a mark of another Keycloak
// after the pass read the Secret and before the move records it. The record carries the resourceVersion of the pass (N4 of lsn-main's
// addendum 1 on 6d5953e3): a conflict, and the next pass keeps the mark and says so (adapted from reviewer B, who pinned 6d5953e3).
func TestR19BAForeignMarkWrittenDuringTheMoveIsKept(t *testing.T) {
	const foreign = "url:https://old.example.org"
	d := newD3(t)
	withKeycloak26(d)
	sp := d.sp.DeepCopy()
	sp.ResourceVersion = ""
	raced := false
	cl := fake.NewClientBuilder().WithScheme(d.r.Scheme).WithObjects(sp, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.InitialAdminSecretName("dev")},
		Data:       map[string][]byte{"username": []byte("temp-admin"), "password": []byte("initial")}}).
		WithInterceptorFuncs(interceptor.Funcs{Patch: func(ctx context.Context, c client.WithWatch, obj client.Object,
			p client.Patch, opts ...client.PatchOption) error {
			if s, ok := obj.(*corev1.Secret); ok && !raced && s.Name == identity.OperatorClientSecretName("dev") &&
				string(s.Data[keyClientID]) == "lsn-operator-dev" {
				raced = true
				cur := &corev1.Secret{}
				if err := c.Get(ctx, client.ObjectKeyFromObject(s), cur); err != nil {
					return err
				}
				cur.Annotations = map[string]string{annotationLegacyPending: foreign}
				if err := c.Update(ctx, cur); err != nil {
					return err
				}
			}
			return c.Patch(ctx, obj, p, opts...)
		}}).Build()
	d.c, d.r.Client = cl, cl
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	v05Secret(t, d, "shared")
	if _, _, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget()); !apierrors.IsConflict(err) || !raced {
		t.Fatalf("the record of the move over a mark written since the read: %v (raced %v), want a conflict", err, raced)
	}
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget())
	if err != nil || why != "" {
		t.Fatalf("the next pass: why %q err %v", why, err)
	}
	mark := mustCreds(t, d).Annotations[annotationLegacyPending]
	t.Logf("mark after the move %q, lsn-operator there %v, note %q", mark,
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) != nil, note)
	if mark != foreign || !strings.Contains(note, "the move keeps the mark of another Keycloak") ||
		d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil {
		t.Errorf("a mark of another Keycloak written during the move is gone (now %q), with no note: %q", mark, note)
	}
}

// TestR19BAThirdLookupThatDisagreesDeletesLsnOperator: the commit holds that two lookups of one pass that disagree wait. On an
// external Keycloak, lsn-operator is there and disabled (a stop: invalid_client); the lookups of legacyGone and of giveLegacyRoles miss
// it (a stale replica, an empty list with master-realm listed), so the move marks the step, and the step of finishBootstrap in the
// same pass finds it, copies its roles and deletes it.
func TestR19BAThirdLookupThatDisagreesDeletesLsnOperator(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "acme-realm")
	c := *mustClient(t, d.fake, identity.LegacyOperatorClientID)
	c.Enabled = false
	if err := d.fake.UpdateClient(context.Background(), keycloak.MasterRealm, c); err != nil {
		t.Fatal(err)
	}
	operatorSecret(t, d, identity.LegacyOperatorClientID, "shared")
	counts := revB19Faults(d, func(id string, n int) error {
		return revB19When(id == identity.LegacyOperatorClientID && n <= 2, revB19Err(http.StatusNotFound))
	})
	why, note, err := d.r.bootstrapOperatorClient(context.Background(), d.sp, testTarget())
	e := revB19Measure(t, d, err, why, note)
	t.Logf("lookups %v: %+v", counts, e)
	if e.clientID != identity.LegacyOperatorClientID && !e.oldThere {
		t.Errorf("lookups of one pass disagreed (2 x not found, then found) and lsn-operator, disabled, was deleted (its roles copied %v)",
			e.copied)
	}
}

// TestR19BAMarkOfThisTargetOnAnotherClientIsNotCleared: MUST 10 says that a Secret that names another client moves with no copy, no
// mark and no delete. A Secret restored from another platform of the same external Keycloak (its client lsn-operator-old logs in)
// may carry that platform's mark, which is the marker of this target: the move keeps it (markBootstrapped with legacyPending false
// leaves it), and the step of finishBootstrap in the same pass copies the roles of lsn-operator into lsn-operator-dev and deletes it,
// though no pass logged in with lsn-operator. The residual of identity.md names a writer who sets the mark; the restore is one.
func TestR19BAMarkOfThisTargetOnAnotherClientIsNotCleared(t *testing.T) {
	d := newD3(t)
	withKeycloak26(d)
	ctx := context.Background()
	legacyClientOfV05(t, d)
	grantRoles(d.fake, identity.LegacyOperatorClientID, "other-realm")
	if _, err := d.fake.CreateClient(ctx, keycloak.MasterRealm, keycloak.OIDCClient{ClientID: "lsn-operator-old", Enabled: true,
		Secret: "fake-old", ServiceAccountsEnabled: true, Attributes: map[string]string{keycloak.ManagedAttribute: "old"}}); err != nil {
		t.Fatal(err)
	}
	tg := testTarget()
	if err := d.c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev",
		Name: identity.OperatorClientSecretName("dev"), Labels: identity.Labels("dev"),
		Annotations: map[string]string{annotationLegacyPending: tg.marker}},
		Data: map[string][]byte{keyClientID: []byte("lsn-operator-old"), keyClientSecret: []byte("fake-old")}}); err != nil {
		t.Fatal(err)
	}
	why, note, err := d.r.bootstrapOperatorClient(ctx, d.sp, tg)
	if err != nil || why != "" {
		t.Fatalf("setup: %q %v", why, err)
	}
	gone := d.fake.ClientByClientID(keycloak.MasterRealm, identity.LegacyOperatorClientID) == nil
	copied := holdsRealm(heldRoles(t, d), "other-realm")
	t.Logf("lsn-operator deleted %v, its roles copied %v, note %q", gone, copied, note)
	if gone || copied {
		t.Errorf("a Secret that names lsn-operator-old with a mark of this target: lsn-operator deleted %v, its roles copied %v", gone, copied)
	}
}
