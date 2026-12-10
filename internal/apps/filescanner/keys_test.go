/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package filescanner

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

// TestKeys checks that a seed and its public half are in the form that the scanner and
// django-lasuite decode, and that the public key signs what the seed verifies.
func TestKeys(t *testing.T) {
	seed, err := NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.URLEncoding.DecodeString(seed + strings.Repeat("=", (4-len(seed)%4)%4))
	if err != nil || len(raw) != ed25519.SeedSize {
		t.Fatalf("seed %q does not decode to %d bytes: %v", seed, ed25519.SeedSize, err)
	}
	pub, err := PublicKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("verdict")
	if !ed25519.Verify(pubRaw, msg, ed25519.Sign(ed25519.NewKeyFromSeed(raw), msg)) {
		t.Error("the public key does not verify a signature of the seed")
	}
	if _, err := PublicKey("not a key"); err == nil {
		t.Error("PublicKey accepted a bad seed")
	}

	other, _ := NewSeed()
	keys, err := IssuerKeys(map[string]string{"drive": other, "docs": seed})
	if err != nil {
		t.Fatal(err)
	}
	if want := "docs:" + pub + ",drive:"; !strings.HasPrefix(keys, want) {
		t.Errorf("IssuerKeys = %q, want it to start with %q", keys, want)
	}
	kid, err := NewKID()
	if err != nil || !strings.HasPrefix(kid, "lsn-") {
		t.Errorf("NewKID = %q, %v", kid, err)
	}
}
