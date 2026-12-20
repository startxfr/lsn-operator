/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"strings"
	"testing"

	"k8s.io/client-go/tools/events"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
	"github.com/startxfr/lsn-operator/internal/render"
)

func TestUnsupportedSpecReportsTheValuesThatAreNotAllowed(t *testing.T) {
	reason, unsupported := unsupportedSpec(&lasuitev1alpha1.AppSpec{},
		&render.Result{NotAllowed: []string{"clamav.extraConf.ScanArchive", "backend.hostNetwork"}}, nil)
	if reason != lasuitev1alpha1.ReasonValueNotAllowed || len(unsupported) != 1 ||
		!strings.Contains(unsupported[0], "clamav.extraConf.ScanArchive, backend.hostNetwork") {
		t.Errorf("reason %q, unsupported %v", reason, unsupported)
	}
	if reason, unsupported := unsupportedSpec(&lasuitev1alpha1.AppSpec{}, &render.Result{}, nil); reason !=
		lasuitev1alpha1.ReasonSupported || len(unsupported) != 0 {
		t.Errorf("nothing to report: reason %q, unsupported %v", reason, unsupported)
	}
}

// TestValuesRestrictedCondition checks what the app says about the limit of the user values (ADR-0029): nothing while the
// user sets none, a False condition when the release carries no list, a True one when it does.
func TestValuesRestrictedCondition(t *testing.T) {
	values := map[string]any{"backend": map[string]any{"replicas": 2}}
	for _, tc := range []struct {
		name         string
		app          release.App
		suite, user  map[string]any
		wantStatus   metav1.ConditionStatus
		wantReason   string
		wantNoReport bool
	}{
		{"no user value, no list", release.App{}, nil, nil, "", "", true},
		{"no user value, a list", release.App{AllowedValues: []string{}}, nil, nil, "", "", true},
		{"an empty map is a value", release.App{AllowedValues: []string{}}, nil, map[string]any{"worker": map[string]any{}},
			metav1.ConditionTrue, lasuitev1alpha1.ReasonValueAllowlist, false},
		{"user values, no list", release.App{}, values, nil, metav1.ConditionFalse, lasuitev1alpha1.ReasonNoValueAllowlist, false},
		{"values of the app, no list", release.App{}, nil, values, metav1.ConditionFalse, lasuitev1alpha1.ReasonNoValueAllowlist, false},
		{"user values, a list", release.App{AllowedValues: []string{"backend.replicas"}}, values, nil, metav1.ConditionTrue,
			lasuitev1alpha1.ReasonValueAllowlist, false},
	} {
		d := &lasuitev1alpha1.Docs{}
		setCond := func(typ string, ok bool, reason, message string) {
			status := metav1.ConditionFalse
			if ok {
				status = metav1.ConditionTrue
			}
			meta.SetStatusCondition(&d.Status.Conditions, metav1.Condition{Type: typ, Status: status, Reason: reason, Message: message})
		}
		// A condition left from an earlier reconcile is removed when the user takes the values away.
		setCond(lasuitev1alpha1.ConditionValuesRestricted, false, lasuitev1alpha1.ReasonNoValueAllowlist, "old")
		(&appReconciler{}).valuesRestricted(d, tc.app, false, tc.suite, tc.user, setCond)
		c := meta.FindStatusCondition(d.Status.Conditions, lasuitev1alpha1.ConditionValuesRestricted)
		switch {
		case tc.wantNoReport && c != nil:
			t.Errorf("%s: condition %+v, want none", tc.name, c)
		case !tc.wantNoReport && (c == nil || c.Status != tc.wantStatus || c.Reason != tc.wantReason):
			t.Errorf("%s: condition %+v, want %s/%s", tc.name, c, tc.wantStatus, tc.wantReason)
		}
	}
}

// TestNotAllowedValuesAreAnnouncedWhenTheSetChanges checks the Warning event on the paths that a suite release does not
// allow (lsn-main B1 F4): one when they first appear and one when the set grows, none while it is the one that the Supported
// condition already reports. A user who only adds a forbidden key changes no Secret and must still be told.
func TestNotAllowedValuesAreAnnouncedWhenTheSetChanges(t *testing.T) {
	recorder := events.NewFakeRecorder(10)
	r := &appReconciler{recorder: recorder}
	d := &lasuitev1alpha1.Docs{}
	supported := func(paths ...string) {
		reason, unsupported := unsupportedSpec(&lasuitev1alpha1.AppSpec{}, &render.Result{NotAllowed: paths}, nil)
		meta.SetStatusCondition(&d.Status.Conditions, metav1.Condition{Type: lasuitev1alpha1.ConditionSupported,
			Status: metav1.ConditionFalse, Reason: reason, Message: strings.Join(unsupported, "; ")})
	}
	count := func() int { return len(recorder.Events) }
	r.announceNotAllowed(d, &render.Result{NotAllowed: []string{"a.image"}})
	if count() != 1 {
		t.Fatalf("the first appearance was not announced: %d events", count())
	}
	supported("a.image")
	r.announceNotAllowed(d, &render.Result{NotAllowed: []string{"a.image"}})
	if count() != 1 {
		t.Errorf("the same set was announced again: %d events", count())
	}
	r.announceNotAllowed(d, &render.Result{NotAllowed: []string{"a.image", "b.env"}})
	if count() != 2 {
		t.Errorf("a key that was added was not announced: %d events", count())
	}
	r.announceNotAllowed(d, &render.Result{})
	if count() != 2 {
		t.Errorf("nothing to announce: %d events", count())
	}
	// The list is compared as a whole: a path that is a prefix of a path that was already reported is another path.
	supported("a.imageTag")
	r.announceNotAllowed(d, &render.Result{NotAllowed: []string{"a.image"}})
	if count() != 3 {
		t.Errorf("a.image was taken for a.imageTag, which was reported: %d events", count())
	}
}
