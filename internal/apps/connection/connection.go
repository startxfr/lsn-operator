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

// AnnotationPreviousRevision is set by the operator, on its in-memory copy of a Pod that it reads, when the Pod belongs to a revision of its workload that is not the current one (a rollout under way). It is
// never written to the cluster, and the operator clears it from every Pod that it reads before it sets it, so that a Pod that carries it is not believed.
const AnnotationPreviousRevision = "lasuite.startx.fr/previous-revision"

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
// of the volume, as the extraVolumes and extraVolumeMounts of a chart component. It adds to the volumes that the component
// has already, such as the CA of a database.
func SecretVolume(component map[string]any, volume, secret, key, dir string) {
	AddVolume(component, map[string]any{
		valueName: volume,
		"secret":  map[string]any{"secretName": secret, "items": []any{map[string]any{valueKey: key, "path": key}}},
	}, map[string]any{valueName: volume, "mountPath": dir, "readOnly": true})
}

// AddVolume adds a volume and its mount to a chart component, after those that it has.
func AddVolume(component map[string]any, volume, mount map[string]any) {
	volumes, _ := component["extraVolumes"].([]any)
	mounts, _ := component["extraVolumeMounts"].([]any)
	component["extraVolumes"] = append(volumes, volume)
	component["extraVolumeMounts"] = append(mounts, mount)
}

// OIDCCADir is where the CA bundle for Keycloak is mounted in the pods of an app. The files of the volume are under the name of
// the key of the Secret.
const OIDCCADir = "/etc/lsn/oidc-ca"

// TrustOIDC makes the pods of a component trust the CA bundle of the oidc connection Secret: it mounts it and sets the two variables
// that the TLS libraries of Python read, SSL_CERT_FILE and REQUESTS_CA_BUNDLE, in env, the environment of those pods (the pods that
// carry the mount, and only they, so that no pod points at a file that is not there). The bundle has the system roots too, so that
// S3 and every other HTTPS endpoint still verify. These entries are the operator's own: they are in the values of the operator,
// never in the values that a user may set, so that the list of allowed values cannot drop them.
func TrustOIDC(component, env map[string]any, secret string) {
	SecretVolume(component, "oidc-ca", secret, KeyCACert, OIDCCADir)
	env["SSL_CERT_FILE"] = OIDCCADir + "/" + KeyCACert
	env["REQUESTS_CA_BUNDLE"] = OIDCCADir + "/" + KeyCACert
}
