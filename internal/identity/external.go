/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// AnnotationDatabaseHash, on the Keycloak resource, is a hash of its database connection:
// URL, credentials and CA. A change is tested before it is applied (external mode), and
// restarts Keycloak, which reads the credentials at start.
const AnnotationDatabaseHash = "lasuite.startx.fr/database-hash"

// ExternalSSLMode is the sslmode of the external database: verify-full unless set.
func ExternalSSLMode(e *lasuitev1alpha1.ExternalPostgreSQL) string {
	if e.SSLMode == "" {
		return infra.SSLModeVerifyFull
	}
	return string(e.SSLMode)
}

// ExternalVerifies tells whether the external database connection checks the server
// against a CA (verify-ca or verify-full).
func ExternalVerifies(e *lasuitev1alpha1.ExternalPostgreSQL) bool {
	m := ExternalSSLMode(e)
	return (m == "verify-ca" || m == infra.SSLModeVerifyFull) && e.CASecretRef != nil
}

// ExternalPort is the port of the external database: 5432 unless set.
func ExternalPort(e *lasuitev1alpha1.ExternalPostgreSQL) int32 {
	if e.Port == 0 {
		return 5432
	}
	return e.Port
}

// ExternalConnection is the connection to an external PostgreSQL (ADR-0014 mode 3): its
// host, which must be a name of the server certificate for verify-full, its credentials
// Secret in the platform namespace, and, when it verifies the server, the operator's copy
// of the ca.crt of caSecretRef.
func ExternalConnection(sp *lasuitev1alpha1.SuitePlatform) DBConnection {
	e := sp.Spec.Identity.Keycloak.Database.External
	c := DBConnection{
		URL:               JDBCURL(e.Host, ExternalPort(e), e.Database, ExternalSSLMode(e), ExternalVerifies(e)),
		CredentialsSecret: e.CredentialsSecretRef.Name,
	}
	if ExternalVerifies(e) {
		c.TrustSecret = DatabaseTrustSecretName(sp.Name)
	}
	return c
}

// DatabaseHash is a keyed hash of what a Keycloak connection depends on. The key, in
// HashKeySecretName, keeps a weak password from being guessed offline from the hash that
// the Keycloak resource publishes.
func DatabaseHash(key []byte, url, username, password string, ca []byte) string {
	return infra.KeyedHash(key, []byte(url), []byte(username), []byte(password), ca)
}

// HashKeySecretName is the Secret, in the platform namespace, with the key of the
// database hash of Keycloak, generated once.
func HashKeySecretName(platform string) string { return KeycloakName(platform) + "-hash-key" }

// HashKeySecret is the Secret with the key of the database hash.
func HashKeySecret(sp *lasuitev1alpha1.SuitePlatform, key []byte) *corev1.Secret {
	return &corev1.Secret{
		TypeMeta:   secretType,
		ObjectMeta: metav1.ObjectMeta{Namespace: sp.Spec.Namespace, Name: HashKeySecretName(sp.Name), Labels: Labels(sp.Name)},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{HashKeyKey: key},
	}
}

// HashKeyKey is the key of HashKeySecret.
const HashKeyKey = "key"
