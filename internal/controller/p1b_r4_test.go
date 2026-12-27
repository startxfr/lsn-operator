/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

// Round 4 of the v0.11.4 package (lsn-main's round-4 SHOULDs). TestRA4OneWarningWhenNotEnrolledWithThePlatformSide and its helper
// ra4Mode are adopted from lsn-main's reviewer RA4 (review copy, its files zz_ra4_warn_test.go and zz_ra4_test.go; adapted anchor: the
// "going" mode of ra4Mode, which this spec does not use, is left out); TestRevC4GonePlatformNotEnrolledSaysWhatIsLeft is adopted from
// lsn-security's reviewer C of round 4 (its file zz_revc4_test.go; adapted anchor: it also asserts the text of the Warning). Fake data
// only (example.org, fake-*).

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/startxfr/lsn-operator/internal/access"
)

// ra4Mode puts the namespace of the Suite of w out of its enrolment: no label of the platform ("not enrolled"), or the right of the
// operator gone with the label kept ("right only").
func ra4Mode(t *testing.T, w *p1bWorld, r *SuiteReconciler, mode string) {
	t.Helper()
	ctx := context.Background()
	team := &corev1.Namespace{}
	if err := w.cl.Get(ctx, client.ObjectKey{Name: "fake-team"}, team); err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "not enrolled":
		delete(team.Labels, access.LabelTenantOf)
		if err := w.cl.Update(ctx, team); err != nil {
			t.Fatal(err)
		}
	case "right only":
		r.Access.Review = func(context.Context, string) (bool, error) { return false, nil }
	}
}

// TestRA4OneWarningWhenNotEnrolledWithThePlatformSide (RA4 SHOULD-1, A3-N7): with its own label (platform side on) and a namespace that
// is not enrolled any more, one delete pass writes one Warning; when the clients are not revoked, it names their valid secrets (RA4
// SHOULD-2).
func TestRA4OneWarningWhenNotEnrolledWithThePlatformSide(t *testing.T) {
	for _, mode := range []string{"not enrolled", "right only"} {
		t.Run(mode, func(t *testing.T) {
			w := newP1bWorld(t, p1bOwn, true)
			rec := events.NewFakeRecorder(64)
			var sent []string
			r := w.suiteReconciler(&sent, rec)
			ra4Mode(t, w, r, mode)
			evs, _ := p1bR3Texts(t, w, r, rec)
			warnings := 0
			for _, e := range evs {
				if strings.HasPrefix(e, corev1.EventTypeWarning+" ") {
					warnings++
				}
			}
			if warnings != 1 {
				t.Errorf("%s: %d Warnings in one delete pass, want 1: %q", mode, warnings, evs)
			}
			valid := strings.Contains(strings.Join(evs, "\n"), "clients in Keycloak, whose secrets stay valid until someone removes them")
			if mode == "not enrolled" && !valid {
				t.Errorf("%s: the Warning does not name the valid secrets of the clients: %q", mode, evs)
			}
		})
	}
}

// TestRevC4GonePlatformNotEnrolledSaysWhatIsLeft (C4-F1 of lsn-security's round 4): the SuitePlatform of a Suite being deleted is gone,
// and the namespace of the Suite is no longer enrolled for it: one Warning PlatformCleanupSkipped names what is left, the valid secrets
// of the clients included, and nothing goes out.
func TestRevC4GonePlatformNotEnrolledSaysWhatIsLeft(t *testing.T) {
	for _, enrolled := range []bool{false, true} {
		ctx := context.Background()
		w := newP1bWorld(t, p1bOwn, true)
		if err := w.cl.Delete(ctx, w.sp.DeepCopy()); err != nil {
			t.Fatal(err)
		}
		rec := events.NewFakeRecorder(64)
		var sent []string
		r := w.suiteReconciler(&sent, rec)
		if !enrolled {
			ra4Mode(t, w, r, "not enrolled")
		}
		w.touches = nil
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.suite)})
		var evs []string
		for len(rec.Events) > 0 {
			evs = append(evs, <-rec.Events)
		}
		all := strings.Join(evs, "\n")
		if err != nil || len(evs) != 1 || !strings.Contains(all, "PlatformCleanupSkipped") ||
			!strings.Contains(all, "SuitePlatform fake-taker does not exist any more: the operator releases this Suite with no cleanup "+
				"on the platform side; left for the cluster admin: the realm and the clients of this Suite in Keycloak, whose secrets "+
				"stay valid until someone removes them, and its OpenSearch user") {
			t.Errorf("enrolled %v: err %v, events %q", enrolled, err, evs)
		}
		if len(w.touches) > 0 || len(sent) > 0 {
			t.Errorf("enrolled %v: touched %v, sent %v", enrolled, w.touches, sent)
		}
	}
}
