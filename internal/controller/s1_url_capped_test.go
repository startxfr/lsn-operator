/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// TestTheURLOfAConnectionOnlyKeycloakIsCapped (S1 of lsn-main's verdict on 55ee97a5): a URL of 2048 characters, multi-byte ones,
// is written capped in IdentityReady of a Keycloak used for connection only, and the features that it does not give stay in the
// message whole.
func TestTheURLOfAConnectionOnlyKeycloakIsCapped(t *testing.T) {
	url := "https://kc.example.org/" + strings.Repeat("é", 2048-len("https://kc.example.org/"))
	sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "fake-dev", UID: "u"},
		Spec: lasuitev1alpha1.SuitePlatformSpec{Namespace: "lasuite-fake-dev"}}
	sp.Spec.Identity.Keycloak.External = &lasuitev1alpha1.ExternalKeycloak{URL: url, RealmManagement: lasuitev1alpha1.RealmManagementNone}
	r := &SuitePlatformReconciler{}
	if _, err := r.reconcileExternalKeycloak(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	c := meta.FindStatusCondition(sp.Status.Conditions, lasuitev1alpha1.ConditionIdentityReady)
	if c == nil || c.Reason != lasuitev1alpha1.ReasonConnectionOnly {
		t.Fatalf("setup: %+v", c)
	}
	if strings.Contains(c.Message, url) || !strings.Contains(c.Message, capText(url)) ||
		!strings.HasSuffix(c.Message, connectionOnlyFeatures) {
		t.Errorf("the URL is not capped, or the features are cut (%d bytes): %.200q", len(c.Message), c.Message)
	}
}
