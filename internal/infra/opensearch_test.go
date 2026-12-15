/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenSearchPing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "messages" || p != "right" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"version":{"number":"2.19.2"}}`))
	}))
	defer srv.Close()
	ctx := context.Background()
	if err := OpenSearchPing(ctx, srv.URL, "messages", "right"); err != nil {
		t.Fatal(err)
	}
	err := OpenSearchPing(ctx, srv.URL, "messages", "wrong-secret")
	if err == nil || !strings.Contains(err.Error(), "refuses the user messages (HTTP 401)") ||
		strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("refused: %v", err)
	}
	if err := OpenSearchPing(ctx, "https://127.0.0.1:1", "messages", "s3cret"); err == nil ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestOpenSearchURL(t *testing.T) {
	got, err := OpenSearchURL(OpenSearchServiceURL("lasuite-prod", "prod-opensearch"), "acme.docs", "p@ss/w")
	if err != nil || got != "https://acme.docs:p%40ss%2Fw@prod-opensearch.lasuite-prod.svc:9200" {
		t.Errorf("%q, %v", got, err)
	}
	if OpenSearchIndexPrefix("acme", "a-b") == OpenSearchIndexPrefix("acme-a", "b") {
		t.Error("prefixes of two Suites collide")
	}
}

// A server that speaks HTTP/2 behind TLS (an ingress, a router, a load balancer) is asked over HTTP/1.1: the check offers no h2 that it
// has no handler for, and a healthy OpenSearch is not read as failed (lsn-security M3).
func TestOpenSearchPingOverATLSServerThatSpeaksHTTP2(t *testing.T) {
	var proto int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.ProtoMajor
		_, _ = w.Write([]byte(`{"version":{"number":"2.19.2"}}`))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	previousPool, previousLocal := openSearchRootCAs, allowLocalDial
	openSearchRootCAs, allowLocalDial = pool, true
	defer func() { openSearchRootCAs, allowLocalDial = previousPool, previousLocal }()
	if err := OpenSearchPing(context.Background(), srv.URL, "messages", "right"); err != nil {
		t.Fatalf("a TLS server that speaks h2: %v", err)
	}
	if proto != 1 {
		t.Errorf("the request came over HTTP/%d, want HTTP/1.1", proto)
	}
}
