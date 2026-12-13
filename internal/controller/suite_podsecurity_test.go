/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestReconcilePodSecurity checks the Pod Security labels of the namespace of a Suite (lsn-security
// B1-psa and R1, ADR-0023 amended): baseline enforced, restricted warned and audited, written once
// the platform is detected and is not OpenShift, marked by an annotation, and never over the choice
// of an admin.
func TestReconcilePodSecurity(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	ours := map[string]string{annotationPodSecuritySetBy: podSecuritySetByValue}
	want := map[string]string{labelPodSecurityEnforce: "baseline", labelPodSecurityWarn: "restricted",
		labelPodSecurityAudit: "restricted"}
	with := func(base map[string]string, extra map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	for _, tc := range []struct {
		name        string
		platform    lasuitev1alpha1.PlatformType
		labels      map[string]string
		annotations map[string]string
		wantLabels  map[string]string
		wantMarked  bool
		wantWait    bool
	}{
		{name: "Kubernetes, nothing set", platform: lasuitev1alpha1.PlatformKubernetes,
			wantLabels: want, wantMarked: true},
		{name: "Kubernetes, other labels kept", platform: lasuitev1alpha1.PlatformKubernetes,
			labels: map[string]string{"team": "a"}, wantLabels: with(want, map[string]string{"team": "a"}), wantMarked: true},
		{name: "Kubernetes, the admin chose an enforce level: never touched", platform: lasuitev1alpha1.PlatformKubernetes,
			labels:     map[string]string{labelPodSecurityEnforce: "privileged"},
			wantLabels: map[string]string{labelPodSecurityEnforce: "privileged"}},
		{name: "Kubernetes, the admin set warn only: the operator owns all three once it sets enforce",
			platform: lasuitev1alpha1.PlatformKubernetes, labels: map[string]string{labelPodSecurityWarn: "baseline"},
			wantLabels: want, wantMarked: true},
		{name: "ours, a later release raises the labels", platform: lasuitev1alpha1.PlatformKubernetes,
			labels:      map[string]string{labelPodSecurityEnforce: "old", labelPodSecurityWarn: "old", labelPodSecurityAudit: "old"},
			annotations: ours, wantLabels: want, wantMarked: true},
		{name: "ours, a label that was removed comes back", platform: lasuitev1alpha1.PlatformKubernetes,
			labels:      map[string]string{labelPodSecurityEnforce: "baseline"},
			annotations: ours, wantLabels: want, wantMarked: true},
		{name: "OpenShift, the SCCs do the job", platform: lasuitev1alpha1.PlatformOpenShift},
		{name: "platform not detected yet: waits, sets nothing", platform: "", wantWait: true},
		{name: "platform of an unknown type: fails closed", platform: "other", wantLabels: want, wantMarked: true},
	} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "acme", Labels: tc.labels, Annotations: tc.annotations}}
		r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns).Build()}
		s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme"}}
		sp := &lasuitev1alpha1.SuitePlatform{Status: lasuitev1alpha1.SuitePlatformStatus{DetectedPlatform: tc.platform}}
		wait, err := r.reconcilePodSecurity(context.Background(), s, sp)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (wait != 0) != tc.wantWait {
			t.Errorf("%s: waits %v, want a wait only before the detection", tc.name, wait)
		}
		got := &corev1.Namespace{}
		if err := r.Get(context.Background(), client.ObjectKey{Name: "acme"}, got); err != nil {
			t.Fatal(err)
		}
		expected := tc.wantLabels
		if tc.wantLabels == nil {
			expected = tc.labels
		}
		if len(expected) == 0 && len(got.Labels) == 0 {
			// nothing expected, nothing set
		} else if !reflect.DeepEqual(got.Labels, expected) {
			t.Errorf("%s: labels %v, want %v", tc.name, got.Labels, expected)
		}
		if _, marked := got.Annotations[annotationPodSecuritySetBy]; marked != tc.wantMarked {
			t.Errorf("%s: marked %v, want %v", tc.name, marked, tc.wantMarked)
		}
	}
}

// TestPodSecurityWaitSaysSoAfterFiveMinutes checks that a platform whose detection stays empty is said, once
// the Suite is older than five minutes, and that a young Suite waits in silence.
func TestPodSecurityWaitSaysSoAfterFiveMinutes(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		age  time.Duration
		want int
	}{"a Suite that was just made": {time.Minute, 0}, "a Suite that has waited": {6 * time.Minute, 1}} {
		rec := &fakeRecorder{}
		r := &SuiteReconciler{Recorder: rec, now: func() time.Time { return now }}
		s := &lasuitev1alpha1.Suite{}
		s.CreationTimestamp = metav1.NewTime(now.Add(-tc.age))
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "prod"}}
		wait, err := r.reconcilePodSecurity(context.Background(), s, sp)
		if err != nil || wait != podSecurityWait {
			t.Fatalf("%s: wait %v, err %v", name, wait, err)
		}
		if len(rec.events) != tc.want || (tc.want == 1 && !strings.Contains(rec.events[0], "PodSecurityPending")) {
			t.Errorf("%s: events %v, want %d", name, rec.events, tc.want)
		}
	}
}
