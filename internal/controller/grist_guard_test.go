/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/access"
	"github.com/startxfr/lsn-operator/internal/release"
)

// TestGristHostsFollowTheDomainsOfTheirPlatform (review M5 of lsn-security): the guardrails of the platform (allowedDomains) read every name that a Grist serves: its hostname, the host of the
// untrusted content, the domain of the doc workers and the host of each worker, as they do the mail domains of Messages. Before, only the hostname was read.
func TestGristHostsFollowTheDomainsOfTheirPlatform(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{AllowedDomains: []string{"*.example.com", "*.example.net"}}}
	for _, tc := range []struct {
		name                         string
		hostname, untrusted, workers string
		refused                      bool
	}{
		{"every name is allowed", "grist.example.com", "content.example.net", "acme.example.com", false},
		{"the hostname is outside", "grist.evil.org", "content.example.net", "acme.example.com", true},
		{"the untrusted host is outside", "grist.example.com", "content.evil.org", "acme.example.com", true},
		{"the domain of the workers is outside", "grist.example.com", "content.example.net", "evil.org", true},
	} {
		g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "alone"}}
		g.Spec.Hostname, g.Spec.Version = tc.hostname, a9
		g.Spec.UntrustedHostname, g.Spec.WorkersDomain = tc.untrusted, tc.workers
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "alone", Labels: map[string]string{access.LabelTenantOf: "p"}}}
		c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(sp, ns).Build()
		r := &appReconciler{Client: c, app: gristApp{enabled: true}, releases: &sync.Map{},
			access: &access.Checker{Reader: c, OperatorNamespace: "ops", ServiceAccount: "sa", TTL: time.Minute,
				Review: func(context.Context, string) (bool, error) { return true, nil }},
			fetch: func(context.Context, release.Source, string) (*release.Resolved, error) {
				return nil, errors.New("stop here")
			}}
		got := r.run(context.Background(), g)
		if refused := got.reason == lasuitev1alpha1.ReasonDomainNotAllowed; refused != tc.refused {
			t.Errorf("%s: reason %q (%s), want refused = %v", tc.name, got.reason, got.message, tc.refused)
		}
		if tc.refused && strings.Contains(got.message, "stop here") {
			t.Errorf("%s: the app went on to read the release", tc.name)
		}
	}
}

// TestAGristOfATeamMakesItsNamespaceANamespaceOfTeams (review S2 of lsn-security): the operator never writes the role Secret of the platform database where the admins of a team read
// Secrets. A namespace that holds a Grist made by a team is one, as one with a Docs, a Drive, a Messages or a FileScanner is.
func TestAGristOfATeamMakesItsNamespaceANamespaceOfTeams(t *testing.T) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{lasuitev1alpha1.AddToScheme, corev1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}}
	empty := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns).Build()}
	if why, err := empty.holdsSuites(context.Background(), "team"); err != nil || why != "" {
		t.Fatalf("an empty namespace: %q, %v", why, err)
	}
	g := &lasuitev1alpha1.Grist{ObjectMeta: metav1.ObjectMeta{Name: "grist", Namespace: "team"}}
	with := &SuitePlatformReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(ns, g).Build()}
	why, err := with.holdsSuites(context.Background(), "team")
	if err != nil || !strings.Contains(why, "Grist") {
		t.Errorf("a namespace with a Grist: %q, %v", why, err)
	}
}
