/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
)

// TestTheOperatorTrustsOnlyTheServiceCAOfAManagedKeycloakOverHTTPS checks the Admin API configuration of a managed Keycloak: over
// HTTPS (recorded as https, or as httpsOnly) it is the Service of the certificate and the CA of the service certificates alone, so
// that no public CA is a reason to trust another certificate for it; and it waits, and never falls back to HTTP, when that CA is not
// there. Before HTTPS is recorded it is plain HTTP, and trusts nothing in addition.
func TestTheOperatorTrustsOnlyTheServiceCAOfAManagedKeycloakOverHTTPS(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	platform := func(transport string) *lasuitev1alpha1.SuitePlatform {
		sp := &lasuitev1alpha1.SuitePlatform{ObjectMeta: metav1.ObjectMeta{Name: "dev"}}
		sp.Spec.Namespace = "lasuite-dev"
		sp.Spec.Identity.Keycloak = lasuitev1alpha1.KeycloakSpec{Managed: true, Hostname: "auth.example.com"}
		sp.Status.IdentityTransport = transport
		return sp
	}
	serviceCA := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "lasuite-dev", Name: identity.ServiceCAConfigMap},
		Data: map[string]string{identity.ServiceCAKey: "SERVICE CA"}}
	withCA := fake.NewClientBuilder().WithScheme(scheme).WithObjects(serviceCA).Build()
	without := fake.NewClientBuilder().WithScheme(scheme).Build()

	for _, transport := range []string{identity.TransportHTTPS, identity.TransportHTTPSOnly} {
		cfg, why, err := externalAdminConfig(context.Background(), withCA, platform(transport))
		if err != nil || why != "" {
			t.Fatalf("%s: why %q, err %v", transport, why, err)
		}
		if !cfg.OnlyCA || string(cfg.CA) != "SERVICE CA" || cfg.URL != "https://dev-keycloak-serving.lasuite-dev.svc:8443" {
			t.Errorf("%s: %+v, want the Service of the certificate over HTTPS, trusting the service CA alone", transport, cfg)
		}
		cfg, why, err = externalAdminConfig(context.Background(), without, platform(transport))
		if err != nil || !strings.Contains(why, "waiting for the CA of the service certificates") {
			t.Errorf("%s with no CA: why %q, err %v", transport, why, err)
		}
		if strings.HasPrefix(cfg.URL, "http://") {
			t.Errorf("%s with no CA falls back to %s", transport, cfg.URL)
		}
	}
	cfg, why, err := externalAdminConfig(context.Background(), withCA, platform(""))
	if err != nil || why != "" || cfg.OnlyCA || len(cfg.CA) != 0 || cfg.URL != "http://dev-keycloak-service.lasuite-dev.svc:8080" {
		t.Errorf("nothing recorded: %+v, why %q, err %v: the plain HTTP of the Service, with nothing in addition", cfg, why, err)
	}
}
