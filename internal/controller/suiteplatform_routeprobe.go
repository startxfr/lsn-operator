/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/identity"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// RouteProbe asks the public URL of the Keycloak of a platform, through the router, and says why it did not answer as Keycloak does.
type RouteProbe func(ctx context.Context, url, issuer string, roots []byte) error

// routeAnswers probes https://<hostname>/realms/master/.well-known/openid-configuration through the router, trusting the system
// roots and the CA of the router (the bundle of ingressTrust), and expects the issuer of Keycloak in the answer. It returns why it
// did not answer, or nothing.
func (r *SuitePlatformReconciler) routeAnswers(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, serviceCA string, routerCA []byte) string {
	if why := r.routeIsOurs(ctx, sp, serviceCA); why != "" {
		return why
	}
	probe := r.RouteProbe
	if probe == nil {
		probe = probeRoute
	}
	host := sp.Spec.Identity.Keycloak.Hostname
	if err := probe(ctx, "https://"+host+"/realms/master/.well-known/openid-configuration", "https://"+host+"/realms/master",
		routerCA); err != nil {
		logf.FromContext(ctx).Info("the Route of Keycloak does not answer through the router yet", "host", host, "error", err.Error())
		return "https://" + host + " does not answer yet (" + routeFailure(err) + ")"
	}
	return ""
}

// routeIsOurs reads the Route of the platform back, without the cache, before the probe is believed: the probe proves that an issuer answers at the
// host, not that the answer comes from this Route (a Route of another namespace may have claimed the host). The Route must re-encrypt to the
// Service of the certificate with the CA that the operator applied, and the router must have admitted it for this host.
func (r *SuitePlatformReconciler) routeIsOurs(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, serviceCA string) string {
	want := identity.Route(sp, serviceCA)
	route := &unstructured.Unstructured{}
	route.SetGroupVersionKind(want.GroupVersionKind())
	host := sp.Spec.Identity.Keycloak.Hostname
	if err := r.reader().Get(ctx, client.ObjectKeyFromObject(want), route); err != nil {
		return "the Route of Keycloak cannot be read yet (" + routeFailure(err) + ")"
	}
	termination, _, _ := unstructured.NestedString(route.Object, "spec", "tls", "termination")
	destination, _, _ := unstructured.NestedString(route.Object, "spec", "tls", "destinationCACertificate")
	if termination != "reencrypt" || destination != serviceCA {
		return "the Route of Keycloak does not re-encrypt to the Service of the certificate with its CA yet"
	}
	ingresses, _, _ := unstructured.NestedSlice(route.Object, "status", "ingress")
	for _, i := range ingresses {
		entry, _ := i.(map[string]any)
		if entry["host"] != host {
			continue
		}
		conds, _ := entry["conditions"].([]any)
		for _, c := range conds {
			cond, _ := c.(map[string]any)
			if cond["type"] == "Admitted" && cond["status"] == "True" {
				return ""
			}
		}
	}
	return "the router has not admitted the Route of Keycloak for " + host + " (another Route may have claimed the host)"
}

// routeFailure is a short and fixed text for the condition: the detail is in the log of the operator.
func routeFailure(err error) string {
	switch infra.S3FailureClass(err) {
	case infra.S3FailureTimeout:
		return "it does not answer in time"
	case infra.S3FailureTLS:
		return "its certificate is not trusted: add the CA of the router to network.tls.trustedCASecretRef"
	}
	return "it cannot be reached, or does not answer as Keycloak does"
}

// probeRoute is the RouteProbe of the operator: a GET with a short timeout that follows no redirect.
func probeRoute(ctx context.Context, url, issuer string, roots []byte) error {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(roots)
	ctx, cancel := context.WithTimeout(ctx, routeProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		// One transport per probe: with no keep-alive, no connection is left open, nor the goroutines that serve it, each time that it runs.
		// Its headers are bounded as the ones of the Admin API (lsn-main's review of 2cfb85af).
		DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxProbeBody)).Decode(&doc); err != nil || doc.Issuer != issuer {
		return fmt.Errorf("the answer is not the discovery document of %s", issuer)
	}
	return nil
}

// routeProbeTimeout and maxProbeBody bound the probe.
const (
	routeProbeTimeout = 10 * time.Second
	maxProbeBody      = 1 << 16
)
