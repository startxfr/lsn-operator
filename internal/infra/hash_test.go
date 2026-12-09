/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import "testing"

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
