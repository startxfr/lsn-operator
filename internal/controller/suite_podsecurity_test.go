/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestReconcilePodSecurity checks the Pod Security label of the namespace of a Suite
// (lsn-security B1-psa and R1): set once the platform is detected and is not OpenShift, so also for an
// unknown type, never replaced, not set on OpenShift, and not set before the detection, where it waits.
func TestReconcilePodSecurity(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := lasuitev1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		platform lasuitev1alpha1.PlatformType
		labels   map[string]string
		want     string
	}{
		{"Kubernetes, no label", lasuitev1alpha1.PlatformKubernetes, nil, "restricted"},
		{"Kubernetes, other labels", lasuitev1alpha1.PlatformKubernetes, map[string]string{"team": "a"}, "restricted"},
		{"Kubernetes, the admin chose baseline", lasuitev1alpha1.PlatformKubernetes,
			map[string]string{labelPodSecurityEnforce: "baseline"}, "baseline"},
		{"OpenShift, the SCCs do the job", lasuitev1alpha1.PlatformOpenShift, nil, ""},
		{"platform not detected yet: waits, sets nothing", "", nil, ""},
		{"platform of an unknown type: fails closed", "other", nil, "restricted"},
	} {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "acme", Labels: tc.labels}}
		r := &SuiteReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns).Build()}
		s := &lasuitev1alpha1.Suite{ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "acme"}}
		sp := &lasuitev1alpha1.SuitePlatform{Status: lasuitev1alpha1.SuitePlatformStatus{DetectedPlatform: tc.platform}}
		wait, err := r.reconcilePodSecurity(context.Background(), s, sp)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if (wait != 0) != (tc.platform == "") {
			t.Errorf("%s: waits %v, want a wait only before the detection", tc.name, wait)
		}
		got := &corev1.Namespace{}
		if err := r.Get(context.Background(), client.ObjectKey{Name: "acme"}, got); err != nil {
			t.Fatal(err)
		}
		if got.Labels[labelPodSecurityEnforce] != tc.want {
			t.Errorf("%s: label %q, want %q", tc.name, got.Labels[labelPodSecurityEnforce], tc.want)
		}
		if tc.labels["team"] != "" && got.Labels["team"] != "a" {
			t.Errorf("%s: the other labels were lost: %v", tc.name, got.Labels)
		}
	}
}
