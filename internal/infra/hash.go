/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// HashKeySize is the size of the keys of KeyedHash.
const HashKeySize = 32

// NewHashKey returns a random key for KeyedHash.
func NewHashKey() []byte {
	k := make([]byte, HashKeySize)
	if _, err := rand.Read(k); err != nil {
		panic(err) // crypto/rand does not fail on the supported platforms
	}
	return k
}

// KeyedHash is an HMAC-SHA256 of parts, each prefixed with its length, under a key that
// only the operator holds. The operator publishes such hashes in annotations and pod
// templates to roll pods when a Secret changes: without the key, a published hash would
// let anyone who reads it test guesses of a weak password offline.
func KeyedHash(key []byte, parts ...[]byte) string {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		_, _ = m.Write(n[:])
		_, _ = m.Write(p)
	}
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// CertificatesOnly returns the PEM certificates of a bundle, re-encoded, and refuses a
// bundle that holds anything else, such as a private key, or no certificate: a CA bundle
// copied for a truststore must carry nothing secret.
func CertificatesOnly(bundle []byte) ([]byte, error) {
	var out []byte
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the bundle holds a %s, not only certificates", block.Type)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("the bundle holds an invalid certificate: %w", err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("the bundle holds data that is not PEM")
	}
	if len(out) == 0 {
		return nil, errors.New("the bundle holds no certificate")
	}
	return out, nil
}
