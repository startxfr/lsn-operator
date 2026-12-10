/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package connection holds what the values of every app share: the keys of the
// connection Secrets that a Suite writes (docs/user-guide/connections.md) and the
// environment entries that read them.
package connection

// Keys of the connection Secrets.
const (
	KeyHost         = "host"
	KeyPort         = "port"
	KeyDBName       = "dbname"
	KeyUsername     = "username"
	KeyPassword     = "password"
	KeyURL          = "url"
	KeyEndpoint     = "endpoint"
	KeyRegion       = "region"
	KeyBucket       = "bucket"
	KeyAccessKey    = "AWS_ACCESS_KEY_ID"
	KeySecretKey    = "AWS_SECRET_ACCESS_KEY"
	KeySignature    = "signatureVersion"
	KeyIssuer       = "issuer"
	KeyIntIssuer    = "internalIssuer"
	KeyClientID     = "clientId"
	KeyClientSecret = "clientSecret"
	// KeySSLMode and KeyCACert are the optional TLS keys of a database Secret; KeyCACert
	// is also the CA of the search Secret.
	KeySSLMode = "sslmode"
	KeyCACert  = "ca.crt"
	// KeyIndexPrefix is the prefix of the indices of a search Secret.
	KeyIndexPrefix = "indexPrefix"
	// KeyDriveURL is the public URL of the Drive of the Suite, in the apps Secret of
	// Messages.
	KeyDriveURL = "driveURL"
)

// AnnotationConnectionsHash is the pod annotation with the hash of the connection
// Secrets: the components that read them at start carry it, so that a changed Secret
// rolls their pods.
const AnnotationConnectionsHash = "lasuite.startx.fr/connections-hash"

// Keys of the values that the helpers below write.
const (
	valueName = "name"
	valueKey  = "key"
)

// SecretRef is an environment entry read from a key of a Secret.
func SecretRef(name, key string) map[string]any {
	return map[string]any{"secretKeyRef": map[string]any{valueName: name, valueKey: key}}
}

// OptionalSecretRef is an environment entry read from a key of a Secret, empty when the
// key is missing.
func OptionalSecretRef(name, key string) map[string]any {
	return map[string]any{"secretKeyRef": map[string]any{valueName: name, valueKey: key, "optional": true}}
}

// SecretVolume mounts one key of a Secret as a file named after the key, under the name
// of the volume, as the extraVolumes and extraVolumeMounts of a chart component.
func SecretVolume(component map[string]any, volume, secret, key, dir string) {
	component["extraVolumes"] = []any{map[string]any{
		valueName: volume,
		"secret":  map[string]any{"secretName": secret, "items": []any{map[string]any{valueKey: key, "path": key}}},
	}}
	component["extraVolumeMounts"] = []any{map[string]any{
		valueName: volume, "mountPath": dir, "readOnly": true,
	}}
}
