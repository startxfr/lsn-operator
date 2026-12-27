/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Round 4 of the v0.11.4 package, lsn-security's verdict: A4-SHOULD-1 (the NamespaceConflict texts pinned whole) and A4-NIT-4.
// TestRevA4FreshTransportSwapFailsTheDelete (with its helpers revA4CountPlatformReads and revA4SetTransport) and
// TestRevA4UnreadableHoldsEvenWhileThePlatformGoes are adopted from lsn-security's reviewer A of round 4 (read-only tree of reviewer A,
// files zz_reva4_test.go and zz_reva4b_test.go); adapted anchor: the comment of the second one names the hold of platformSideOfDelete,
// not a line number. Fake data only (example.org, fake-*).

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// p1bR4ConflictWhy is the whole why of platformNamespaceStopKind for a platform that reports a NamespaceConflict (A3' of lsn-main's
// round-3 fix list, its wording).
const p1bR4ConflictWhy = "SuitePlatform fake-taker reports a NamespaceConflict on namespace " + p1bTaken + ": the operator reads and " +
	"writes nothing there for this Suite; the cluster admin decides: delete SuitePlatform fake-taker to end it (upgrade guide); " +
	"never label " + p1bTaken + " for fake-taker"

// TestRevA4TheConflictTextsAreWhole (A4-SHOULD-1 of lsn-security's round 4): the why of a NamespaceConflict and the Warning of the
// delete in that case, by exact match: a clause added to either (mutant M4-9: "; or set lasuite.startx.fr/platform=<B> on <ns>")
// fails here.
func TestRevA4TheConflictTextsAreWhole(t *testing.T) {
	ctx := context.Background()
	w := newP1bWorld(t, p1bStops[8], true) // its own label, NamespaceConflict on the platform
	kind, reason, why := platformNamespaceStopKind(ctx, w.reader, w.sp)
	if kind != nsOtherLabel || reason != lasuitev1alpha1.ReasonNamespaceConflict || why != p1bR4ConflictWhy {
		t.Errorf("the why of a NamespaceConflict:\n got %v %s %q\nwant %v %s %q", kind, reason, why, nsOtherLabel,
			lasuitev1alpha1.ReasonNamespaceConflict, p1bR4ConflictWhy)
	}
	rec := events.NewFakeRecorder(64)
	var sent []string
	evs, _ := p1bR3Texts(t, w, w.suiteReconciler(&sent, rec), rec)
	want := corev1.EventTypeWarning + " PlatformCleanupSkipped " + p1bR4ConflictWhy + "; the operator releases this Suite and " +
		"cleans up only in its own namespace (deletionPolicy Delete honoured): nothing on the platform side; left for the owner of " +
		"namespace " + p1bTaken + " and the admin of SuitePlatform fake-taker: the realm and the clients of this Suite in Keycloak, " +
		"whose secrets stay valid until someone removes them, and its OpenSearch user"
	if len(evs) != 1 || evs[0] != want {
		t.Errorf("the Warning of the delete in a NamespaceConflict:\n got %q\nwant %q", evs, want)
	}
}

// revA4CountPlatformReads wraps inner and counts every Get of the SuitePlatform fake-taker; mutate, when set, changes what the
// n-th read (from 1) returns.
func revA4CountPlatformReads(inner client.WithWatch, reads *int,
	mutate func(n int, sp *lasuitev1alpha1.SuitePlatform)) client.WithWatch {
	return interceptor.NewClient(inner, interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			err := cl.Get(ctx, key, obj, opts...)
			if sp, ok := obj.(*lasuitev1alpha1.SuitePlatform); ok && key.Name == "fake-taker" && err == nil {
				*reads++
				if mutate != nil {
					mutate(*reads, sp)
				}
			}
			return err
		},
	})
}

// revA4SetTransport records the transport of the stored platform fake-taker (HTTPS recorded or not).
func revA4SetTransport(t *testing.T, w *p1bWorld, https bool) {
	t.Helper()
	ctx := context.Background()
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	sp.Status.IdentityTransport = ""
	if https {
		sp.Status.IdentityTransport = identity.TransportHTTPS
	}
	if err := w.cl.Status().Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	w.touches = nil
}

// TestRevA4FreshTransportSwapFailsTheDelete (A3' freshTransport UID check, end to end): the delete checked platform fake-taker
// (UID u, its own label); the live re-read of freshTransport meets another object of that name (UID u-new, deleted and made again)
// whose status says HTTPS is recorded. The delete must fail and retry: no login to Keycloak with the operator client, nothing
// deleted on the platform side, the finalizer kept. Once the re-read meets the same object again, the next pass releases the Suite.
func TestRevA4FreshTransportSwapFailsTheDelete(t *testing.T) {
	ctx := context.Background()
	w := newP1bWorld(t, p1bOwn, true)
	revA3Enrich(t, w)
	revA4SetTransport(t, w, false)
	swap := true
	readerReads := 0
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	r.APIReader = revA4CountPlatformReads(w.reader, &readerReads, func(_ int, sp *lasuitev1alpha1.SuitePlatform) {
		if swap {
			sp.UID = types.UID("u-new")
			sp.Status.IdentityTransport = identity.TransportHTTPS
		}
	})
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)}
	_, err := r.Reconcile(ctx, req)
	got := &lasuitev1alpha1.Suite{}
	if gerr := w.cl.Get(ctx, req.NamespacedName, got); gerr != nil || !controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
		t.Fatalf("the delete released the Suite on a re-read of another object: %v %v", gerr, got.Finalizers)
	}
	if err == nil || !strings.Contains(err.Error(), "another object of that name") {
		t.Errorf("the delete did not fail on the UID mismatch: %v", err)
	}
	if len(sent) > 0 {
		t.Errorf("the delete logged in with the status of another object: sent %v", sent)
	}
	if oerr := w.cl.Get(ctx, client.ObjectKey{Namespace: p1bTaken, Name: infra.OpenSearchUserSecretName("fake-team", w.suite.Name)},
		&corev1.Secret{}); oerr != nil {
		t.Errorf("the OpenSearch user Secret went in a failed delete: %v", oerr)
	}
	swap = false
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatalf("the retry: %v", err)
	}
	if gerr := w.cl.Get(ctx, req.NamespacedName, got); gerr == nil && controllerutil.ContainsFinalizer(got, lasuitev1alpha1.Finalizer) {
		t.Errorf("once the re-read meets the same object, the retry does not release the Suite: %v", got.Finalizers)
	}
	t.Logf("API reader reads of the SuitePlatform over the two passes: %d", readerReads)
}

// TestRevA4UnreadableHoldsEvenWhileThePlatformGoes (the troubleshooting row of PlatformCleanupHeld: "Or delete the platform, which
// releases the Suite"): a read of the platform namespace that is forbidden holds the delete of the Suite also while its platform is
// being deleted (fail closed, the nsUnreadable hold of platformSideOfDelete): deleting the platform releases the Suite only in the
// no-label case.
func TestRevA4UnreadableHoldsEvenWhileThePlatformGoes(t *testing.T) {
	ctx := context.Background()
	w := newP1bWorld(t, p1bStops[6], true) // the read of the namespace is forbidden
	sp := &lasuitev1alpha1.SuitePlatform{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-taker"}, sp); err != nil {
		t.Fatal(err)
	}
	sp.Finalizers = []string{lasuitev1alpha1.Finalizer}
	if err := w.cl.Update(ctx, sp); err != nil {
		t.Fatal(err)
	}
	if err := w.cl.Delete(ctx, sp); err != nil {
		t.Fatal(err)
	}
	var sent []string
	r := w.suiteReconciler(&sent, events.NewFakeRecorder(64))
	_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
	got := &lasuitev1alpha1.Suite{}
	if err := w.cl.Get(ctx, client.ObjectKeyFromObject(w.suite), got); err != nil {
		t.Fatal(err)
	}
	if len(got.Finalizers) == 0 {
		t.Errorf("the forbidden read released the Suite while its platform goes")
	}
}
