/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// The Keycloak database in an existing CloudNativePG cluster (ADR-0014 mode 2,
// cnpgClusterRef): a role and a database of the operator in the customer's cluster,
// without a superuser.

// secretType is the type of the Secrets that the identity objects build.
var secretType = metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"}

// RefCluster returns the namespace and the name of the referenced cluster.
func RefCluster(sp *lasuitev1alpha1.SuitePlatform) (namespace, name string) {
	ref := sp.Spec.Identity.Keycloak.Database.CNPGClusterRef
	namespace = ref.Namespace
	if namespace == "" {
		namespace = sp.Spec.Namespace
	}
	return namespace, ref.Name
}

// RefRoleName is the role, and the database, of the Keycloak of a platform in the
// referenced cluster: <platform>_keycloak, a plain PostgreSQL identifier.
func RefRoleName(sp *lasuitev1alpha1.SuitePlatform) string {
	return strings.ReplaceAll(sp.Name, "-", "_") + "_keycloak"
}

// RefPasswordSecretName is the Secret, in the cluster namespace, that CloudNativePG reads
// for the password of the role.
func RefPasswordSecretName(sp *lasuitev1alpha1.SuitePlatform) string {
	return KeycloakName(sp.Name) + "-db-role"
}

// RefCredentialsSecretName is the copy of the role credentials in the platform namespace,
// which the Keycloak resource reads.
func RefCredentialsSecretName(sp *lasuitev1alpha1.SuitePlatform) string {
	return KeycloakName(sp.Name) + "-db-credentials"
}

// RefDatabaseObjectName is the CloudNativePG Database object, in the cluster namespace.
func RefDatabaseObjectName(sp *lasuitev1alpha1.SuitePlatform) string {
	return KeycloakName(sp.Name)
}

// RoleEntry is the entry of spec.managed.roles of the cluster for the Keycloak role.
func RoleEntry(sp *lasuitev1alpha1.SuitePlatform) map[string]any {
	return map[string]any{
		"name": RefRoleName(sp), "ensure": "present", "login": true,
		"passwordSecret": map[string]any{"name": RefPasswordSecretName(sp)},
	}
}

// RefPasswordSecret is the role password Secret in the cluster namespace, labelled so that
// CloudNativePG applies a changed password.
func RefPasswordSecret(sp *lasuitev1alpha1.SuitePlatform, password string) *corev1.Secret {
	ns, _ := RefCluster(sp)
	labels := Labels(sp.Name)
	labels[infra.LabelCNPGReload] = "true"
	return credentialsSecret(ns, RefPasswordSecretName(sp), labels, RefRoleName(sp), password)
}

// RefCredentialsSecret is the copy of the role credentials in the platform namespace.
func RefCredentialsSecret(sp *lasuitev1alpha1.SuitePlatform, password string) *corev1.Secret {
	return credentialsSecret(sp.Spec.Namespace, RefCredentialsSecretName(sp), Labels(sp.Name), RefRoleName(sp), password)
}

func credentialsSecret(namespace, name string, labels map[string]string, username, password string) *corev1.Secret {
	return &corev1.Secret{
		TypeMeta:   secretType,
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: labels},
		Type:       corev1.SecretTypeBasicAuth,
		Data:       map[string][]byte{"username": []byte(username), "password": []byte(password)},
	}
}

// RefDatabase is the CloudNativePG Database of Keycloak in the referenced cluster, owned by
// its role. It is retained: deleting the object never drops the customer's database.
func RefDatabase(sp *lasuitev1alpha1.SuitePlatform) *unstructured.Unstructured {
	ns, cluster := RefCluster(sp)
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		keyName:                 RefRoleName(sp),
		"owner":                 RefRoleName(sp),
		"cluster":               map[string]any{keyName: cluster},
		"databaseReclaimPolicy": "retain",
	}}}
	u.SetGroupVersionKind(infra.CNPGDatabase)
	u.SetNamespace(ns)
	u.SetName(RefDatabaseObjectName(sp))
	u.SetLabels(Labels(sp.Name))
	return u
}

// RefConnection is the connection to the referenced cluster: verify-full through its
// read-write Service, a name of its server certificate, with the CA of the cluster.
func RefConnection(sp *lasuitev1alpha1.SuitePlatform) DBConnection {
	ns, cluster := RefCluster(sp)
	return DBConnection{
		URL:               JDBCURL(cluster+"-rw."+ns+".svc", 5432, RefRoleName(sp), infra.SSLModeVerifyFull, true),
		CredentialsSecret: RefCredentialsSecretName(sp),
		TrustSecret:       DatabaseTrustSecretName(sp.Name),
	}
}
