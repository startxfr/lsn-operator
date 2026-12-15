/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

// The certificate of the server is checked: one that the pool does not hold is refused, over HTTP/1.1 and over h2 (a check that did not
// verify it would send the password of the user to whoever answers; round 13 mutation os-insecure).
func TestOpenSearchPingRefusesACertificateThatIsNotTrusted(t *testing.T) {
	foreign := x509.NewCertPool() // holds a certificate of its own, which is not the one of the server (httptest gives every server the same)
	foreign.AddCert(selfSigned(t))
	previousPool, previousLocal := openSearchRootCAs, allowLocalDial
	defer func() { openSearchRootCAs, allowLocalDial = previousPool, previousLocal }()
	allowLocalDial = true
	for _, h2 := range []bool{false, true} {
		var reached bool
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			_, _ = w.Write([]byte(`{}`))
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		for name, pool := range map[string]*x509.CertPool{"the system pool": nil, "the pool of another server": foreign} {
			openSearchRootCAs = pool
			err := OpenSearchPing(context.Background(), srv.URL, "messages", "secret-password")
			if err == nil || !strings.Contains(err.Error(), "x509") || strings.Contains(err.Error(), "secret-password") {
				t.Errorf("h2=%v, %s: %v, want a certificate that is not trusted", h2, name, err)
			}
		}
		srv.Close()
		if reached {
			t.Errorf("h2=%v: the request reached a server whose certificate is not trusted", h2)
		}
	}
}

// selfSigned is a certificate that no server of the tests uses.
func selfSigned(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "elsewhere.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// A server that speaks nothing newer than TLS 1.1 is refused. (Go's own default is TLS 1.2: the line that sets it is a guard against a
// change of the default, and a test cannot tell it from the default.)
func TestOpenSearchPingRefusesTLS11(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	previousPool, previousLocal := openSearchRootCAs, allowLocalDial
	openSearchRootCAs, allowLocalDial = pool, true
	defer func() { openSearchRootCAs, allowLocalDial = previousPool, previousLocal }()
	if err := OpenSearchPing(context.Background(), srv.URL, "messages", "right"); err == nil {
		t.Error("a server that speaks TLS 1.1 at most was read")
	}
}
