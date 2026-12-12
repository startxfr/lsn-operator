/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package identity

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/infra"
)

func TestDatabaseCluster(t *testing.T) {
	sp := platform()
	u := DatabaseCluster(sp, "ghcr.io/cloudnative-pg/postgresql:16@sha256:x")
	if u.GetName() != "dev-keycloak-db" || u.GetNamespace() != "lasuite-dev" || u.GetKind() != "Cluster" {
		t.Fatalf("object %s %s/%s", u.GetKind(), u.GetNamespace(), u.GetName())
	}
	for path, want := range map[string]any{
		"instances":                 int64(1),
		"imageName":                 "ghcr.io/cloudnative-pg/postgresql:16@sha256:x",
		"storage.size":              "10Gi",
		"bootstrap.initdb.database": "keycloak",
		"bootstrap.initdb.owner":    "keycloak",
	} {
		got, _, _ := unstructured.NestedFieldNoCopy(u.Object, append([]string{"spec"}, strings.Split(path, ".")...)...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("spec.%s = %v, want %v", path, got, want)
		}
	}
	if _, found, _ := unstructured.NestedFieldNoCopy(u.Object, "spec", "affinity"); found {
		t.Error("no placement, no affinity")
	}

	size := resource.MustParse("2Gi")
	sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: true, Instances: new(int32(3)),
		Storage: &lasuitev1alpha1.DatabaseStorage{Size: &size, StorageClassName: "gp3"}}
	sp.Spec.Placement = &lasuitev1alpha1.Placement{
		Tolerations: []corev1.Toleration{{Key: "lasuite", Operator: corev1.TolerationOpExists}}}
	u = DatabaseCluster(sp, "img")
	for path, want := range map[string]any{
		"instances": int64(3), "storage.size": "2Gi", "storage.storageClass": "gp3",
	} {
		got, _, _ := unstructured.NestedFieldNoCopy(u.Object, append([]string{"spec"}, strings.Split(path, ".")...)...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("spec.%s = %v, want %v", path, got, want)
		}
	}
	if tol, _, _ := unstructured.NestedSlice(u.Object, "spec", "affinity", "tolerations"); len(tol) != 1 {
		t.Errorf("the platform placement goes to the CloudNativePG affinity: %v", tol)
	}
}

func TestDatabaseClusterBackup(t *testing.T) {
	sp := platform()
	if _, found, _ := unstructured.NestedSlice(DatabaseCluster(sp, "img").Object, "spec", "plugins"); found {
		t.Error("a plugin without backup settings")
	}
	sp.Spec.Identity.Keycloak.Database = &lasuitev1alpha1.KeycloakDatabase{Managed: true,
		Backup: &lasuitev1alpha1.DatabaseBackup{DestinationPath: "s3://b/p"}}
	plugins, _, _ := unstructured.NestedSlice(DatabaseCluster(sp, "img").Object, "spec", "plugins")
	if len(plugins) != 1 {
		t.Fatalf("plugins = %v", plugins)
	}
	p := plugins[0].(map[string]any)
	if p["name"] != infra.BarmanPlugin || p["isWALArchiver"] != true ||
		p["parameters"].(map[string]any)["barmanObjectName"] != "dev-keycloak-db-backup" {
		t.Errorf("plugin = %v", p)
	}
}

func TestDatabaseTrustSecret(t *testing.T) {
	u := DatabaseTrustSecret(platform(), []byte("-----BEGIN CERTIFICATE-----\n"))
	data, _, _ := unstructured.NestedStringMap(u.Object, "data")
	if len(data) != 1 || u.GetName() != "dev-keycloak-db-trust" {
		t.Fatalf("the trust Secret holds only ca.crt: %v", data)
	}
	got, err := base64.StdEncoding.DecodeString(data["ca.crt"])
	if err != nil || string(got) != "-----BEGIN CERTIFICATE-----\n" {
		t.Errorf("ca.crt %q, %v", got, err)
	}
}

func TestManagedDatabase(t *testing.T) {
	for _, c := range []struct {
		db   *lasuitev1alpha1.KeycloakDatabase
		want bool
	}{
		{nil, true},
		{&lasuitev1alpha1.KeycloakDatabase{Managed: true}, true},
		{&lasuitev1alpha1.KeycloakDatabase{External: &lasuitev1alpha1.ExternalPostgreSQL{}}, false},
	} {
		if got := ManagedDatabase(lasuitev1alpha1.KeycloakSpec{Database: c.db}); got != c.want {
			t.Errorf("%+v: %v", c.db, got)
		}
	}
}

func TestDatabaseHashIsKeyed(t *testing.T) {
	key, other := infra.NewHashKey(), infra.NewHashKey()
	a := DatabaseHash(key, "jdbc:postgresql://pg:5432/keycloak", "keycloak", "weak", nil)
	if a != DatabaseHash(key, "jdbc:postgresql://pg:5432/keycloak", "keycloak", "weak", nil) {
		t.Error("the same inputs and key give the same hash")
	}
	if a == DatabaseHash(other, "jdbc:postgresql://pg:5432/keycloak", "keycloak", "weak", nil) {
		t.Error("another key gives another hash")
	}
}
