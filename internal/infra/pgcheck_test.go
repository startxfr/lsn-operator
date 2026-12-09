/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// testPKI returns a CA in PEM and a server certificate it signed for name.
func testPKI(t *testing.T, name string) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake connects a client with cfg to a server with cert, over loopback TCP, and
// returns the client error.
func handshake(t *testing.T, cfg *tls.Config, cert tls.Certificate) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_ = conn.(*tls.Conn).Handshake()
		_ = conn.Close()
	}()
	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(raw, cfg).Handshake()
}

func TestPostgreSQLTLSConfig(t *testing.T) {
	caPEM, cert := testPKI(t, "db.internal")
	otherCA, _ := testPKI(t, "db.internal")
	cases := []struct {
		host, mode string
		ca         []byte
		ok         bool
	}{
		{"db.internal", "verify-full", caPEM, true},
		{"db.example.com", "verify-full", caPEM, false}, // the name does not match
		{"db.example.com", "verify-ca", caPEM, true},    // verify-ca ignores the name
		{"db.internal", "verify-ca", otherCA, false},    // another CA
		{"db.internal", "verify-full", otherCA, false},
		{"db.example.com", "require", nil, true},
	}
	for _, c := range cases {
		cfg, err := PostgreSQLTLSConfig(c.host, DatabaseTLS{Mode: c.mode, CA: c.ca})
		if err != nil {
			t.Fatalf("%s %s: %v", c.mode, c.host, err)
		}
		if err := handshake(t, cfg, cert); (err == nil) != c.ok {
			t.Errorf("%s to %s: handshake error %v, want ok=%v", c.mode, c.host, err, c.ok)
		}
	}
	if cfg, err := PostgreSQLTLSConfig("db", DatabaseTLS{Mode: "disable"}); cfg != nil || err != nil {
		t.Errorf("disable: %v, %v", cfg, err)
	}
	if _, err := PostgreSQLTLSConfig("db", DatabaseTLS{Mode: "verify-full", CA: []byte("junk")}); err == nil {
		t.Error("verify-full with a junk CA: no error")
	}
}
