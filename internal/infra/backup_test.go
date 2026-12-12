/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

func TestBackupObjectStore(t *testing.T) {
	b := lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://bucket/lab//", CredentialsSecretRef: corev1.LocalObjectReference{Name: "creds"}}
	u := BackupObjectStore("ns", "acme-postgresql", Labels("acme"), b, "acme")
	if u.GetName() != "acme-postgresql-backup" || u.GetNamespace() != "ns" || u.GroupVersionKind() != BarmanObjectStore {
		t.Errorf("object store %s/%s %v", u.GetNamespace(), u.GetName(), u.GroupVersionKind())
	}
	dest, _, _ := unstructured.NestedString(u.Object, "spec", "configuration", "destinationPath")
	if dest != "s3://bucket/lab/acme" {
		t.Errorf("destinationPath = %q: the Suite goes after the path, once", dest)
	}
	if _, found, _ := unstructured.NestedString(u.Object, "spec", "configuration", "endpointURL"); found {
		t.Error("an endpoint without settings")
	}
	if r, _, _ := unstructured.NestedString(u.Object, "spec", "retentionPolicy"); r != DefaultBackupRetention {
		t.Errorf("retentionPolicy = %q, want the default", r)
	}
	access, _, _ := unstructured.NestedStringMap(u.Object, "spec", "configuration", "s3Credentials", "accessKeyId")
	if access["name"] != "creds" || access["key"] != KeyAccessKeyID || len(access) != 2 {
		t.Errorf("accessKeyId = %v: a reference to the Secret, never a value", access)
	}

	b.EndpointURL, b.RetentionPolicy = "https://s3.example.com", "7d"
	u = BackupObjectStore("ns", "acme-postgresql", nil, b, "")
	if e, _, _ := unstructured.NestedString(u.Object, "spec", "configuration", "endpointURL"); e != b.EndpointURL {
		t.Errorf("endpointURL = %q", e)
	}
	if r, _, _ := unstructured.NestedString(u.Object, "spec", "retentionPolicy"); r != "7d" {
		t.Errorf("retentionPolicy = %q", r)
	}
	if d, _, _ := unstructured.NestedString(u.Object, "spec", "configuration", "destinationPath"); d != "s3://bucket/lab" {
		t.Errorf("destinationPath = %q without a path to add", d)
	}
}

func TestPreUpgradeBackup(t *testing.T) {
	u := PreUpgradeBackup("ns", "acme-pre-2027.1.0", "acme-postgresql", Labels("acme"))
	if u.GroupVersionKind() != CNPGBackup || u.GetName() != "acme-pre-2027.1.0" {
		t.Errorf("backup %s %v", u.GetName(), u.GroupVersionKind())
	}
	method, _, _ := unstructured.NestedString(u.Object, "spec", "method")
	plugin, _, _ := unstructured.NestedString(u.Object, "spec", "pluginConfiguration", "name")
	cluster, _, _ := unstructured.NestedString(u.Object, "spec", "cluster", "name")
	if method != "plugin" || plugin != BarmanPlugin || cluster != "acme-postgresql" {
		t.Errorf("method %q, plugin %q, cluster %q", method, plugin, cluster)
	}
}
