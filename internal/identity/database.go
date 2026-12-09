/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"encoding/base64"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// DatabaseOwner is the role that owns the Keycloak database.
const DatabaseOwner = "keycloak"

// truststoreName names the database CA in the truststores of the Keycloak resource.
const truststoreName = "database"

// DatabaseAppSecretName is the Secret that CloudNativePG writes for the owner of the
// Keycloak database, with its username and password.
func DatabaseAppSecretName(platform string) string { return DatabaseClusterName(platform) + "-app" }

// DatabaseCASecretName is the Secret where CloudNativePG keeps the CA of the Keycloak
// database cluster, with its key. Only its ca.crt is copied.
func DatabaseCASecretName(platform string) string { return DatabaseClusterName(platform) + "-ca" }

// DatabaseTrustSecretName is the operator's Secret with only the ca.crt of the database
// cluster: the Keycloak operator mounts the whole Secret named by a truststore, so it
// must never be a Secret that holds a private key.
func DatabaseTrustSecretName(platform string) string { return KeycloakName(platform) + "-db-trust" }

// ManagedDatabase tells whether the Keycloak database is the managed mode, the default.
func ManagedDatabase(kc lasuitev1alpha1.KeycloakSpec) bool {
	return kc.Database == nil || kc.Database.Managed
}

// DatabaseCluster is the CloudNativePG cluster of the managed Keycloak database, in the
// platform namespace: one database, keycloak, owned by the role keycloak, whose password
// CloudNativePG writes in DatabaseAppSecretName. It uses the PostgreSQL image of the Suite
// clusters and the platform placement.
func DatabaseCluster(sp *lasuitev1alpha1.SuitePlatform, image string) *unstructured.Unstructured {
	instances := int64(1)
	storage := map[string]any{"size": infra.DefaultPostgreSQLStorage}
	if db := sp.Spec.Identity.Keycloak.Database; db != nil {
		if db.Instances != nil {
			instances = int64(*db.Instances)
		}
		if db.Storage != nil {
			if db.Storage.Size != nil {
				storage["size"] = db.Storage.Size.String()
			}
			if db.Storage.StorageClassName != "" {
				storage["storageClass"] = db.Storage.StorageClassName
			}
		}
	}
	spec := map[string]any{
		"instances": instances,
		"imageName": image,
		"storage":   storage,
		"bootstrap": map[string]any{"initdb": map[string]any{"database": DatabaseName, "owner": DatabaseOwner}},
	}
	infra.ClusterPlacement(spec, sp.Spec.Placement)
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: spec}}
	u.SetGroupVersionKind(infra.CNPGCluster)
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(DatabaseClusterName(sp.Name))
	u.SetLabels(Labels(sp.Name))
	return u
}

// DatabaseTrustSecret is the operator's Secret with the CA certificate of the database
// cluster, and nothing else.
func DatabaseTrustSecret(sp *lasuitev1alpha1.SuitePlatform, caCert []byte) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"type": "Opaque",
		"data": map[string]any{infra.KeyCACert: base64.StdEncoding.EncodeToString(caCert)},
	}}
	u.SetAPIVersion("v1")
	u.SetKind("Secret")
	u.SetNamespace(sp.Spec.Namespace)
	u.SetName(DatabaseTrustSecretName(sp.Name))
	u.SetLabels(Labels(sp.Name))
	return u
}

// databaseURL is the JDBC URL of the managed database: verify-full, with the CA of the
// truststores. pgjdbc does not use the JVM truststore by default, hence the SSL factory;
// the host is the read-write Service, a name of the server certificate.
func databaseURL(sp *lasuitev1alpha1.SuitePlatform) string {
	return fmt.Sprintf("jdbc:postgresql://%s-rw:5432/%s?sslmode=%s&sslfactory=org.postgresql.ssl.DefaultJavaSSLFactory",
		DatabaseClusterName(sp.Name), DatabaseName, infra.SSLModeVerifyFull)
}
