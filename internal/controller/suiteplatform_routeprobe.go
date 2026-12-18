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

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// RouteProbe asks the public URL of the Keycloak of a platform, through the router, and says why it did not answer as Keycloak does.
type RouteProbe func(ctx context.Context, url, issuer string, roots []byte) error

// routeAnswers probes https://<hostname>/realms/master/.well-known/openid-configuration through the router, trusting the system
// roots and the CA of the router (the bundle of ingressTrust), and expects the issuer of Keycloak in the answer. It returns why it
// did not answer, or nothing.
func (r *SuitePlatformReconciler) routeAnswers(ctx context.Context, sp *lasuitev1alpha1.SuitePlatform, routerCA []byte) string {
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
		DisableKeepAlives: true},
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
