/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package filescanner

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
)

// Keys of the keys Secret of a Suite, <suite>-filescanner-keys (ADR-0018): the private
// seeds of the apps that call the scanner and of the scanner itself, generated once and
// never rotated silently. The public halves are derived from them when needed.
const (
	// KeysSigningKey is the seed that signs the verdicts of the scanner.
	KeysSigningKey = "signingKey"
	// KeysSigningKID is the key ID published with its public half.
	KeysSigningKID = "signingKid"
	keysAppSuffix  = ".privateKey"
)

// KeysSecretName is the keys Secret of a Suite.
func KeysSecretName(suite string) string { return suite + "-filescanner-keys" }

// AppKey is the key of the private seed of an app in the keys Secret.
func AppKey(app string) string { return app + keysAppSuffix }

// NewSeed returns a new Ed25519 private seed, base64url without padding: the form that
// the scanner (JWT_SIGNING_KEY) and django-lasuite (jwt_private_key) read.
func NewSeed() (string, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(seed), nil
}

// NewKID returns a new key ID for the signing key.
func NewKID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "lsn-" + base64.RawURLEncoding.EncodeToString(b), nil
}

// PublicKey returns the public half of a seed, base64url without padding: the form of
// JWT_ISSUER_KEYS.
func PublicKey(seed string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seed, "="))
	if err != nil || len(raw) != ed25519.SeedSize {
		return "", fmt.Errorf("not a base64url Ed25519 seed of %d bytes", ed25519.SeedSize)
	}
	pub := ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(pub), nil
}

// IssuerKeys is the JWT_ISSUER_KEYS of the scanner: "<app>:<public key>" for each app, in
// the order of their names.
func IssuerKeys(seeds map[string]string) (string, error) {
	apps := make([]string, 0, len(seeds))
	for app := range seeds {
		apps = append(apps, app)
	}
	slices.Sort(apps)
	entries := make([]string, 0, len(apps))
	for _, app := range apps {
		pub, err := PublicKey(seeds[app])
		if err != nil {
			return "", fmt.Errorf("key of %s: %w", app, err)
		}
		entries = append(entries, app+":"+pub)
	}
	return strings.Join(entries, ","), nil
}
