/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package access

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func namespace(name string, labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
}

func checker(t *testing.T, allowed func(string) bool, objs ...*corev1.Namespace) (*Checker, *int) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	b := fake.NewClientBuilder().WithScheme(scheme)
	for _, o := range objs {
		b = b.WithObjects(o)
	}
	asked := 0
	return &Checker{Reader: b.Build(), OperatorNamespace: "lsn-operator-system", ServiceAccount: "lsn-operator-controller-manager",
		TTL: time.Minute, Review: func(_ context.Context, ns string) (bool, error) { asked++; return allowed(ns), nil }}, &asked
}

func TestTenant(t *testing.T) {
	yes := func(string) bool { return true }
	for name, tc := range map[string]struct {
		ns      string
		labels  map[string]string
		allowed func(string) bool
		reason  string
		message string
	}{
		"enrolled and bound": {"acme", map[string]string{LabelTenantOf: "prod"}, yes, "", ""},
		"no label":           {"acme", nil, yes, lasuitev1alpha1.ReasonNamespaceNotEnrolled, "kubectl label namespace acme lasuite.startx.fr/tenant-of=prod"},
		"the label of another platform": {"acme", map[string]string{LabelTenantOf: "dev"}, yes,
			lasuitev1alpha1.ReasonNamespaceNotEnrolled, "lasuite.startx.fr/tenant-of=dev"},
		"labelled and not bound": {"acme", map[string]string{LabelTenantOf: "prod"}, func(string) bool { return false },
			lasuitev1alpha1.ReasonNamespaceNotManaged, "kubectl -n acme create rolebinding lsn-operator-tenant --clusterrole=lsn-operator-tenant " +
				"--serviceaccount=lsn-operator-system:lsn-operator-controller-manager"},
		"a system namespace, whatever its label": {"kube-system", map[string]string{LabelTenantOf: "prod"}, yes,
			lasuitev1alpha1.ReasonNamespaceRefused, "never writes there"},
		"openshift-monitoring": {"openshift-monitoring", map[string]string{LabelTenantOf: "prod"}, yes,
			lasuitev1alpha1.ReasonNamespaceRefused, ""},
		"default": {"default", map[string]string{LabelTenantOf: "prod"}, yes, lasuitev1alpha1.ReasonNamespaceRefused, ""},
	} {
		c, _ := checker(t, tc.allowed, namespace(tc.ns, tc.labels))
		got, err := c.Tenant(context.Background(), tc.ns, "prod")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		switch {
		case tc.reason == "" && got != nil:
			t.Errorf("%s: refused: %+v", name, got)
		case tc.reason != "" && (got == nil || got.Reason != tc.reason || !strings.Contains(got.Message, tc.message)):
			t.Errorf("%s: %+v, want reason %s with %q", name, got, tc.reason, tc.message)
		}
	}
}

func TestManagedKeepsAPositiveAnswerForTheTTL(t *testing.T) {
	now := time.Now()
	allowed := true
	c, asked := checker(t, func(string) bool { return allowed })
	c.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if r, err := c.Managed(context.Background(), "acme"); r != nil || err != nil {
			t.Fatalf("pass %d: %+v %v", i, r, err)
		}
	}
	if *asked != 1 {
		t.Errorf("asked %d times, want once for the TTL", *asked)
	}
	now = now.Add(2 * time.Minute)
	allowed = false
	if r, _ := c.Managed(context.Background(), "acme"); r == nil || r.Reason != lasuitev1alpha1.ReasonNamespaceNotManaged {
		t.Errorf("after the TTL the right is asked again: %+v", r)
	}
	// A refusal is never kept: the admin enrols, and the next pass sees it.
	allowed = true
	if r, _ := c.Managed(context.Background(), "acme"); r != nil {
		t.Errorf("a namespace that was refused and is bound now is still refused: %+v", r)
	}
}

func TestPlatform(t *testing.T) {
	yes := func(string) bool { return true }
	c, _ := checker(t, yes, namespace("lasuite-prod", nil))
	if ns, r, err := c.Platform(context.Background(), "lasuite-prod"); err != nil || r != nil || ns == nil {
		t.Errorf("existing and bound: %v %+v %v", ns, r, err)
	}
	r, err := mustPlatform(c, "lasuite-gone")
	if err != nil || r == nil || r.Reason != lasuitev1alpha1.ReasonNamespaceNotManaged ||
		!strings.Contains(r.Message, "does not create it") || !strings.Contains(r.Message, "kubectl create namespace lasuite-gone") {
		t.Errorf("a namespace that does not exist: %+v %v", r, err)
	}
	if r, _ := mustPlatform(c, "kube-system"); r == nil || r.Reason != lasuitev1alpha1.ReasonNamespaceRefused {
		t.Errorf("a system namespace for a platform: %+v", r)
	}
	// An error of the API is an error, not a refusal.
	bad := &Checker{Reader: c.Reader, Review: func(context.Context, string) (bool, error) { return false, errors.New("api down") }}
	if _, r, err := bad.Platform(context.Background(), "lasuite-prod"); err == nil || r != nil {
		t.Errorf("an error of the review: %+v %v", r, err)
	}
}

func mustPlatform(c *Checker, ns string) (*Refusal, error) {
	_, r, err := c.Platform(context.Background(), ns)
	return r, err
}

func TestSystem(t *testing.T) {
	for name, want := range map[string]bool{"default": true, "kube-system": true, "kube-public": true, "kube-node-lease": true,
		"openshift-operators": true, "openshift": true, "kubernetes": false, "acme": false, "my-kube-ns": false, "lasuite-prod": false} {
		if got := System(name); got != want {
			t.Errorf("System(%q) = %v, want %v", name, got, want)
		}
	}
}
