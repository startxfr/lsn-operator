/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
