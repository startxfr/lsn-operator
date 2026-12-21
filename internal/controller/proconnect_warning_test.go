/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestProConnectWarning checks the warning of v0.11.0 (user decision of 2026-12-21): a Suite in public-sector mode says that this
// version does not configure ProConnect, with the message of its case; a private Suite has no such condition, and loses one that
// an earlier pass set.
func TestProConnectWarning(t *testing.T) {
	warning := func(s *lasuitev1alpha1.Suite) *metav1.Condition {
		proConnectWarning(s)
		return meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionProConnectNotConfigured)
	}
	s := &lasuitev1alpha1.Suite{}
	s.Generation = 3
	s.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPublicSector,
		ProConnect: &lasuitev1alpha1.ProConnectSpec{ClientSecretRef: corev1.LocalObjectReference{Name: "pc"}}}
	c := warning(s)
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != lasuitev1alpha1.ReasonProConnectNotConfigured ||
		c.ObservedGeneration != 3 || !strings.Contains(c.Message, "client Secret is not read") {
		t.Fatalf("public-sector with proconnect: %+v", c)
	}
	s.Spec.Identity.ProConnect = nil
	s.Spec.Identity.Clients = &lasuitev1alpha1.SuiteClients{}
	if c := warning(s); c == nil || c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, "your realm or provider") {
		t.Errorf("public-sector with clients: %+v", c)
	}
	s.Spec.Identity = lasuitev1alpha1.SuiteIdentity{Mode: lasuitev1alpha1.IdentityPrivate}
	if c := warning(s); c != nil {
		t.Errorf("private: %+v", c)
	}
	if c := warning(&lasuitev1alpha1.Suite{}); c != nil {
		t.Errorf("no mode (private by default): %+v", c)
	}
}

// TestGristWarning checks F1 of the B9 lab gate of v0.11.0 (lsn-main): a Suite that enables Grist says that this operator does not run
// it; one that does not, or no longer does, has no such condition.
func TestGristWarning(t *testing.T) {
	warning := func(s *lasuitev1alpha1.Suite) *metav1.Condition {
		gristWarning(s)
		return meta.FindStatusCondition(s.Status.Conditions, lasuitev1alpha1.ConditionGristNotAvailable)
	}
	s := &lasuitev1alpha1.Suite{}
	s.Generation = 2
	if c := warning(s); c != nil {
		t.Fatalf("no Grist: %+v", c)
	}
	s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
	c := warning(s)
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != lasuitev1alpha1.ReasonFeatureDisabled || c.ObservedGeneration != 2 ||
		!strings.Contains(c.Message, "--enable-grist") {
		t.Fatalf("Grist enabled: %+v", c)
	}
	s.Spec.Apps.Grist.Enabled = false
	if c := warning(s); c != nil {
		t.Errorf("Grist disabled: %+v", c)
	}
	s.Spec.Apps.Grist = &lasuitev1alpha1.SuiteGristApp{SuiteApp: lasuitev1alpha1.SuiteApp{Enabled: true}}
	warning(s)
	s.Spec.Apps.Grist = nil
	if c := warning(s); c != nil {
		t.Errorf("Grist removed: %+v", c)
	}
}
