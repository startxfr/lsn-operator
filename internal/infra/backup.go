/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// BarmanObjectStore is the object store of the Barman Cloud plugin of CloudNativePG,
// used as an unstructured object: the API is absent until the plugin is installed.
var BarmanObjectStore = schema.GroupVersionKind{Group: "barmancloud.cnpg.io", Version: "v1", Kind: "ObjectStore"}

// CNPGBackup is a CloudNativePG backup of a cluster.
var CNPGBackup = schema.GroupVersionKind{Group: CNPGGroup, Version: "v1", Kind: "Backup"}

// Backups of a managed PostgreSQL (ADR-0021).
const (
	// ProviderBarmanCloud is the Barman Cloud plugin of CloudNativePG. It is not in OLM, runs in
	// the namespace of the CloudNativePG operator and needs cert-manager.
	ProviderBarmanCloud = "barman-cloud"
	// BarmanPlugin is the name of the plugin, in a Cluster and in a Backup.
	BarmanPlugin = "barman-cloud.cloudnative-pg.io"
	// keySecretKey is the key of a secret reference.
	keySecretKey = "key"
	// DefaultBackupRetention is how long backups are kept when the settings give no policy.
	DefaultBackupRetention = "30d"
)

// BackupStoreName is the object store of a cluster.
func BackupStoreName(cluster string) string { return cluster + "-backup" }

// BackupDestination is the destination of an object store: the one of the settings, with path appended when it is not empty.
func BackupDestination(b lasuitev1alpha1.DatabaseBackup, path string) string {
	destination := strings.TrimRight(b.DestinationPath, "/")
	if path != "" {
		destination += "/" + path
	}
	return destination
}

// BackupObjectStore is the object store of the backups of a cluster. The destination path
// of the settings gets path appended, such as the namespace and the name of the Suite, so
// that several Suites share a bucket; the plugin adds the name of the cluster after it. The credentials are
// read from the Secret that the settings name, which is in namespace.
func BackupObjectStore(namespace, cluster string, labels map[string]string, b lasuitev1alpha1.DatabaseBackup,
	path string) *unstructured.Unstructured {
	destination := BackupDestination(b, path)
	configuration := map[string]any{
		"destinationPath": destination,
		"s3Credentials": map[string]any{
			"accessKeyId":     map[string]any{keyName: b.CredentialsSecretRef.Name, keySecretKey: KeyAccessKeyID},
			"secretAccessKey": map[string]any{keyName: b.CredentialsSecretRef.Name, keySecretKey: KeySecretAccessKey},
		},
	}
	if b.EndpointURL != "" {
		configuration["endpointURL"] = b.EndpointURL
	}
	retention := b.RetentionPolicy
	if retention == "" {
		retention = DefaultBackupRetention
	}
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		"configuration":   configuration,
		"retentionPolicy": retention,
	}}}
	u.SetGroupVersionKind(BarmanObjectStore)
	u.SetNamespace(namespace)
	u.SetName(BackupStoreName(cluster))
	u.SetLabels(labels)
	return u
}

// ClusterBackupPlugin makes a cluster archive its WAL and take its backups through the
// plugin, with the object store of storeName.
func ClusterBackupPlugin(spec map[string]any, storeName string) {
	spec["plugins"] = []any{map[string]any{
		keyName:         BarmanPlugin,
		"isWALArchiver": true,
		"parameters":    map[string]any{"barmanObjectName": storeName},
	}}
}

// PreUpgradeBackup is a CloudNativePG Backup of a cluster, taken through the plugin.
func PreUpgradeBackup(namespace, name, cluster string, labels map[string]string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: map[string]any{
		"cluster":             map[string]any{keyName: cluster},
		"method":              "plugin",
		"pluginConfiguration": map[string]any{keyName: BarmanPlugin},
	}}}
	u.SetGroupVersionKind(CNPGBackup)
	u.SetNamespace(namespace)
	u.SetName(name)
	u.SetLabels(labels)
	return u
}
