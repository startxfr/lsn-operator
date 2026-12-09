/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Images that the operator runs itself, pinned by digest (ADR-0015). The manager
// Deployment sets the RELATED_IMAGE_* variables, which OLM lists in the CSV relatedImages
// and a disconnected install rewrites to its mirror; the constants are the fallback.
const (
	PostgreSQLImage = "ghcr.io/cloudnative-pg/postgresql:16.16-standard-trixie" +
		"@sha256:2826260e4d4183ea9040b75a81d8771fe0609c4d24011a3c2702c9727aa50446"
	// EnvPostgreSQLImage overrides PostgreSQLImage.
	EnvPostgreSQLImage = "RELATED_IMAGE_POSTGRESQL"
	ValkeyImage        = "docker.io/valkey/valkey:8.1.12-alpine" +
		"@sha256:c3b7a10e8080c9de0c61791a78c791b293fa440e791d7b67bcd2be968f3446a7"
	// EnvValkeyImage overrides ValkeyImage.
	EnvValkeyImage = "RELATED_IMAGE_VALKEY"
)

// Image returns the image in the environment variable env, or def.
func Image(env, def string) string {
	if v := os.Getenv(env); v != "" {
		return v
	}
	return def
}

// ShortName joins base and suffix with a dash, and shortens base with a hash when the
// result would be longer than max, so that names derived from a long Suite name stay
// within the limits of the kinds that other operators create from them.
func ShortName(base, suffix string, maxLen int) string {
	name := base + "-" + suffix
	if len(name) <= maxLen {
		return name
	}
	sum := sha256.Sum256([]byte(base))
	hash := hex.EncodeToString(sum[:])[:8]
	keep := max(maxLen-len(suffix)-len(hash)-2, 1)
	return base[:keep] + "-" + hash + "-" + suffix
}

// Password returns a random password: 26 characters, 128 bits of entropy.
func Password() string {
	return rand.Text()
}

func metaType(apiVersion, kind string) metav1.TypeMeta {
	return metav1.TypeMeta{APIVersion: apiVersion, Kind: kind}
}

func objectMeta(namespace, name string, labels map[string]string) metav1.ObjectMeta {
	return metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels}
}
