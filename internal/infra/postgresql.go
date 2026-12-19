/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/release"
)

// CloudNativePG kinds, used as unstructured objects: the operator does not depend on the
// CloudNativePG Go module, and the API may be absent.
var (
	CNPGCluster  = schema.GroupVersionKind{Group: CNPGGroup, Version: "v1", Kind: "Cluster"}
	CNPGDatabase = schema.GroupVersionKind{Group: CNPGGroup, Version: "v1", Kind: "Database"}
)

// Defaults of a managed PostgreSQL (ADR-0015).
const (
	// CNPGGroup is the API group of CloudNativePG.
	CNPGGroup                = "postgresql.cnpg.io"
	DefaultPostgreSQLStorage = "10Gi"
	PostgreSQLPort           = 5432
	// LabelSuite marks the infrastructure objects of a Suite with its name.
	LabelSuite = "lasuite.startx.fr/suite"
	// LabelCNPGReload makes CloudNativePG reload a role password when its Secret changes.
	LabelCNPGReload = "cnpg.io/reload"
)

// Connection names of the databases (connection Secret layout).
const (
	ConnectionDatabase              = "database"
	ConnectionCollaborationDatabase = "collaborationDatabase"
)

// keyName is the name field of the objects of other operators.
const keyName = "name"

// AppDatabase is a database that an app uses, and the connection that names it.
type AppDatabase struct {
	App string
	// Connection is the connection name: database or collaborationDatabase.
	Connection string
	// Role is the PostgreSQL role, the app name for a managed cluster.
	Role string
	// Database is the database name.
	Database string
}

// Databases lists the databases of the enabled apps: one per app, and the collaboration
// database of Docs, owned by the docs role. names overrides a database name per key
// ("docs", "drive", "messages", "grist", "docs-collaboration"), for external PostgreSQL.
func Databases(apps lasuitev1alpha1.SuiteApps, names map[string]string) []AppDatabase {
	name := func(key, def string) string {
		if n := names["database."+key]; n != "" {
			return n
		}
		return def
	}
	var out []AppDatabase
	if enabled(apps.Docs) {
		docs := name(release.AppDocs, release.AppDocs)
		out = append(out,
			AppDatabase{App: release.AppDocs, Connection: ConnectionDatabase, Role: release.AppDocs, Database: docs},
			AppDatabase{App: release.AppDocs, Connection: ConnectionCollaborationDatabase, Role: release.AppDocs,
				Database: name("docs-collaboration", docs+"_yhub")})
	}
	if enabled(apps.Drive) {
		out = append(out, AppDatabase{App: release.AppDrive, Connection: ConnectionDatabase, Role: release.AppDrive,
			Database: name(release.AppDrive, release.AppDrive)})
	}
	if apps.Messages != nil && apps.Messages.Enabled {
		out = append(out, AppDatabase{App: release.AppMessages, Connection: ConnectionDatabase,
			Role: release.AppMessages, Database: name(release.AppMessages, release.AppMessages)})
	}
	if GristEnabled(apps) {
		out = append(out, AppDatabase{App: release.AppGrist, Connection: ConnectionDatabase, Role: release.AppGrist,
			Database: name(release.AppGrist, release.AppGrist)})
	}
	return out
}

// Roles returns the distinct roles of dbs, in order.
func Roles(dbs []AppDatabase) []string {
	var roles []string
	for _, db := range dbs {
		if len(roles) == 0 || roles[len(roles)-1] != db.Role {
			roles = append(roles, db.Role)
		}
	}
	return roles
}

// ClusterName is the CloudNativePG cluster of a Suite. CloudNativePG derives Services and
// pods from it, so it stays short enough for a DNS label with their suffixes.
func ClusterName(suite string) string {
	return ShortName(suite, "postgresql", 50)
}

// SecretName is the connection Secret of an app: <suite>-<app>-<connection>, with the
// connection in kebab case, such as acme-docs-collaboration-database.
func SecretName(suite, app, connection string) string {
	var b strings.Builder
	for _, r := range connection {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('-')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return suite + "-" + app + "-" + b.String()
}

// DatabaseObjectName is the CloudNativePG Database object of a database.
func DatabaseObjectName(suite, database string) string {
	return suite + "-" + strings.ReplaceAll(database, "_", "-")
}

// Labels are the labels of the infrastructure objects of a Suite.
func Labels(suite string) map[string]string {
	return map[string]string{
		LabelSuite:                     suite,
		lasuitev1alpha1.LabelManagedBy: lasuitev1alpha1.ManagedByValue,
	}
}

// PostgreSQLCluster is the CloudNativePG Cluster of a Suite, with one login role per
// app whose password is in the app's database connection Secret.
func PostgreSQLCluster(namespace, suite, image string, c lasuitev1alpha1.Component, dbs []AppDatabase,
	placement *lasuitev1alpha1.Placement) (*unstructured.Unstructured, error) {
	instances := int64(1)
	if c.Instances != nil {
		instances = int64(*c.Instances)
	}
	storage := map[string]any{"size": DefaultPostgreSQLStorage}
	if c.Storage != nil {
		if c.Storage.Size != nil {
			storage["size"] = c.Storage.Size.String()
		}
		if c.Storage.StorageClassName != "" {
			storage["storageClass"] = c.Storage.StorageClassName
		}
	}
	roles := make([]any, 0, len(dbs))
	for _, role := range Roles(dbs) {
		roles = append(roles, map[string]any{
			keyName: role, "ensure": "present", "login": true,
			"passwordSecret": map[string]any{keyName: SecretName(suite, role, ConnectionDatabase)},
		})
	}
	spec := map[string]any{
		"instances": instances,
		"imageName": image,
		"storage":   storage,
		"managed":   map[string]any{keyRoles: roles},
	}
	if c.Resources != nil {
		res, err := runtime.DefaultUnstructuredConverter.ToUnstructured(c.Resources)
		if err != nil {
			return nil, err
		}
		spec["resources"] = res
	}
	if c.Backup != nil {
		ClusterBackupPlugin(spec, BackupStoreName(ClusterName(suite)))
	}
	ClusterPlacement(spec, placement)
	u := &unstructured.Unstructured{Object: map[string]any{keySpec: spec}}
	u.SetGroupVersionKind(CNPGCluster)
	u.SetNamespace(namespace)
	u.SetName(ClusterName(suite))
	u.SetLabels(Labels(suite))
	return u, nil
}

// ClusterPlacement writes a placement in the terms of a CloudNativePG Cluster: its
// affinity section holds the node selector, the tolerations, the node affinity and the
// pod (anti-)affinity terms, which CloudNativePG adds to its own.
func ClusterPlacement(spec map[string]any, p *lasuitev1alpha1.Placement) {
	if p == nil {
		return
	}
	affinity := map[string]any{}
	if len(p.NodeSelector) > 0 {
		affinity["nodeSelector"] = plain(p.NodeSelector)
	}
	if len(p.Tolerations) > 0 {
		affinity["tolerations"] = plain(p.Tolerations)
	}
	if a := p.Affinity; a != nil {
		if a.NodeAffinity != nil {
			affinity["nodeAffinity"] = plain(a.NodeAffinity)
		}
		if a.PodAffinity != nil {
			affinity["additionalPodAffinity"] = plain(a.PodAffinity)
		}
		if a.PodAntiAffinity != nil {
			affinity["additionalPodAntiAffinity"] = plain(a.PodAntiAffinity)
		}
	}
	if len(affinity) > 0 {
		spec["affinity"] = affinity
	}
	if len(p.TopologySpreadConstraints) > 0 {
		spec["topologySpreadConstraints"] = plain(p.TopologySpreadConstraints)
	}
	if p.PriorityClassName != "" {
		spec["priorityClassName"] = p.PriorityClassName
	}
}

// plain turns a Kubernetes API value into the maps and slices of an unstructured object.
// These types always marshal to JSON.
func plain(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// PostgreSQLDatabase is the CloudNativePG Database of one app database. The database is
// kept when the object is deleted.
func PostgreSQLDatabase(namespace, suite string, db AppDatabase) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
		"cluster":               map[string]any{keyName: ClusterName(suite)},
		keyName:                 db.Database,
		"owner":                 db.Role,
		"ensure":                "present",
		"databaseReclaimPolicy": "retain",
	}}}
	u.SetGroupVersionKind(CNPGDatabase)
	u.SetNamespace(namespace)
	u.SetName(DatabaseObjectName(suite, db.Database))
	u.SetLabels(Labels(suite))
	return u
}

// ClusterReady tells whether a CloudNativePG Cluster is ready with every role applied,
// and otherwise why not. A Ready condition that names an observedGeneration older than the
// generation of the Cluster is the one of the spec before: not ready. When CloudNativePG
// names no generation, the condition cannot be tied to one and is taken as it is.
func ClusterReady(u *unstructured.Unstructured, roles []string) (bool, string) {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	ready := false
	for _, c := range conds {
		m, _ := c.(map[string]any)
		if m["type"] != "Ready" || m["status"] != "True" {
			continue
		}
		if observed, named := conditionGeneration(m); named && observed < u.GetGeneration() {
			return false, fmt.Sprintf("PostgreSQL cluster %s: CloudNativePG has not reported on its generation %d yet",
				u.GetName(), u.GetGeneration())
		}
		ready = true
	}
	if !ready {
		phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
		if phase == "" {
			phase = "starting"
		}
		return false, fmt.Sprintf("PostgreSQL cluster %s: %s", u.GetName(), phase)
	}
	if cannot, _, _ := unstructured.NestedMap(u.Object, "status", "managedRolesStatus", "cannotReconcile"); len(cannot) > 0 {
		var parts []string
		for role, msgs := range cannot {
			parts = append(parts, fmt.Sprintf("%s: %v", role, msgs))
		}
		return false, fmt.Sprintf("PostgreSQL cluster %s cannot apply roles: %s", u.GetName(), strings.Join(parts, "; "))
	}
	done, _, _ := unstructured.NestedStringSlice(u.Object, "status", "managedRolesStatus", "byStatus", "reconciled")
	for _, r := range roles {
		if !contains(done, r) {
			return false, fmt.Sprintf("PostgreSQL cluster %s: role %s not applied yet", u.GetName(), r)
		}
	}
	return true, ""
}

// DatabaseReady tells whether a CloudNativePG Database is applied, and otherwise why not.
func DatabaseReady(u *unstructured.Unstructured) (bool, string) {
	applied, _, _ := unstructured.NestedBool(u.Object, "status", "applied")
	if applied {
		return true, ""
	}
	msg, _, _ := unstructured.NestedString(u.Object, "status", "message")
	name, _, _ := unstructured.NestedString(u.Object, "spec", keyName)
	if msg == "" {
		msg = "not applied yet"
	}
	return false, fmt.Sprintf("database %s: %s", name, msg)
}

// Optional keys of a database connection Secret: the TLS of the connection.
const (
	KeySSLMode = "sslmode"
	KeyCACert  = "ca.crt"
)

// SSLModeVerifyFull checks the chain and the host name of the server certificate: the
// default for managed and external PostgreSQL.
const SSLModeVerifyFull = "verify-full"

// DatabaseTLS is how an app connects to its database: a libpq sslmode, and the CA of the
// server certificate for verify-ca and verify-full. An empty Mode writes neither key.
type DatabaseTLS struct {
	Mode string
	CA   []byte
}

// DatabaseConnection is what a database connection Secret holds.
type DatabaseConnection struct {
	Host     string
	Port     int
	Database AppDatabase
	Username string
	Password string
	TLS      DatabaseTLS
}

// ConnectionSecret is a database connection Secret (connection Secret layout). It has
// the kubernetes.io/basic-auth type, so that CloudNativePG can read the role password
// from it; reload makes CloudNativePG apply a new password.
func ConnectionSecret(namespace, name, suite string, c DatabaseConnection, reload bool) *corev1.Secret {
	labels := Labels(suite)
	if reload {
		labels[LabelCNPGReload] = "true"
	}
	data := map[string][]byte{
		"host":     []byte(c.Host),
		"port":     []byte(strconv.Itoa(c.Port)),
		"dbname":   []byte(c.Database.Database),
		"username": []byte(c.Username),
		"password": []byte(c.Password),
	}
	if c.TLS.Mode != "" {
		data[KeySSLMode] = []byte(c.TLS.Mode)
	}
	if len(c.TLS.CA) > 0 {
		data[KeyCACert] = c.TLS.CA
	}
	return &corev1.Secret{
		TypeMeta:   metaType("v1", "Secret"),
		ObjectMeta: objectMeta(namespace, name, labels),
		Type:       corev1.SecretTypeBasicAuth,
		Data:       data,
	}
}

// ClusterCASecretName is the Secret where CloudNativePG keeps the CA of a cluster. Only
// its ca.crt is copied; its ca.key never leaves it.
func ClusterCASecretName(suite string) string {
	return ClusterName(suite) + "-ca"
}

// SSLMode is the sslmode of an external PostgreSQL: verify-full unless set.
func SSLMode(e *lasuitev1alpha1.ExternalComponent) string {
	if e == nil || e.SSLMode == "" {
		return SSLModeVerifyFull
	}
	return string(e.SSLMode)
}

// ClusterHost is the read-write Service of a CloudNativePG cluster.
func ClusterHost(namespace, suite string) string {
	return ClusterName(suite) + "-rw." + namespace + ".svc"
}

// External is an external component as the operator uses it.
type External struct {
	Host string
	Port int
}

// ParseEndpoint splits a host:port endpoint, with a default port.
// The endpoint is written by a team and can hold credentials ("user:password@host"): an error never echoes it.
func ParseEndpoint(endpoint string, defaultPort int) (External, error) {
	errBad := errors.New("the endpoint must be a host name or an address, with an optional :port")
	if strings.ContainsAny(endpoint, "@/?#\\ ") {
		return External{}, errBad
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		if strings.Contains(err.Error(), "missing port") && endpoint != "" && !strings.Contains(endpoint, ":") {
			return External{Host: endpoint, Port: defaultPort}, nil
		}
		return External{}, errBad
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 || host == "" {
		return External{}, errBad
	}
	return External{Host: host, Port: p}, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// conditionGeneration reads the observedGeneration of a condition of an unstructured object, and whether it names one.
func conditionGeneration(c map[string]any) (int64, bool) {
	switch g := c["observedGeneration"].(type) {
	case int64:
		return g, true
	case float64:
		return int64(g), true
	}
	return 0, false
}
