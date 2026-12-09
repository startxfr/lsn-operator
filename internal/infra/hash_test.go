/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestKeyedHash(t *testing.T) {
	key, other := NewHashKey(), NewHashKey()
	a := KeyedHash(key, []byte("url"), []byte("user"), []byte("password"))
	if a != KeyedHash(key, []byte("url"), []byte("user"), []byte("password")) {
		t.Error("the same inputs and key give the same hash")
	}
	if a == KeyedHash(other, []byte("url"), []byte("user"), []byte("password")) {
		t.Error("another key gives another hash")
	}
	if a == KeyedHash(key, []byte("url"), []byte("user"), []byte("passwore")) {
		t.Error("another password gives another hash")
	}
	// The parts are length-prefixed: moving a byte from one part to the next changes it.
	if KeyedHash(key, []byte("ab"), []byte("c")) == KeyedHash(key, []byte("a"), []byte("bc")) {
		t.Error("the parts must be delimited")
	}
	if len(a) != 32 {
		t.Errorf("length %d", len(a))
	}
}

func TestCertificatesOnly(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	got, err := CertificatesOnly(append(append([]byte("\n"), cert...), cert...))
	if err != nil || !bytes.Equal(got, append(append([]byte{}, cert...), cert...)) {
		t.Errorf("two certificates: %v", err)
	}
	for name, bundle := range map[string][]byte{
		"a key":      append(append([]byte{}, cert...), keyPEM...),
		"nothing":    []byte("  \n"),
		"not PEM":    append(append([]byte{}, cert...), []byte("garbage")...),
		"a bad cert": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")}),
	} {
		if _, err := CertificatesOnly(bundle); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "PRIVATE KEY-----") {
			t.Errorf("%s: the error holds the key", name)
		}
	}
}
