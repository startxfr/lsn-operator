/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package messages turns a Messages resource into the values that the operator owns in
// the Messages chart: host, platform, connections and generated secrets (ADR-0006), as
// the STARTX charts values contract describes them. Unlike Docs and Drive, the chart
// takes each connection as a structured block with an existingSecret.
package messages

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
)

// Keys of the Secret that the operator generates once for each Messages resource. The
// salt key must never change: Messages derives stored values from it.
const (
	KeyDjangoSecretKey = "django-secret-key"
	KeyMDAAPISecret    = "mda-api-secret"
	KeySaltKey         = "salt-key"
	// KeyConnectionsHashKey is the key of the connections hash: only the operator reads it.
	KeyConnectionsHashKey = "connections-hash-key"
	generatedSecretSuffix = "-generated"
)

// GeneratedSecretName is the Secret, in the Messages namespace, with the keys the
// operator generates once: never rotated, deleted with the Messages resource.
func GeneratedSecretName(messagesName string) string {
	return messagesName + generatedSecretSuffix
}

// Keys of the chart values that come back in several blocks.
const (
	valueEnabled        = "enabled"
	valueExistingSecret = "existingSecret"
	valueURLKey         = "urlKey"
)

// databaseCADir is where the CA of the database is mounted in the pods of the backend
// image. The chart mounts the backend volumes in its workers and Jobs too.
const databaseCADir = "/etc/lasuite/postgresql"

// Database holds the values read from the database connection Secret: the chart takes
// the host, port and name as values, and the user and password from the Secret.
type Database struct {
	Host   string
	Port   string
	DBName string
	// SSLMode and CA say whether the Secret has the TLS keys: with a CA, it is mounted
	// from that Secret.
	SSLMode string
	CA      bool
}

// ObjectStorage holds the values read from the objectStorage connection Secret.
type ObjectStorage struct {
	Endpoint         string
	Region           string
	Bucket           string
	SignatureVersion string
}

// OIDC holds the values read from the oidc connection Secret.
type OIDC struct {
	Issuer         string
	InternalIssuer string
}

// Params is what the Messages values depend on.
type Params struct {
	// Name of the Messages resource, also the chart full name.
	Name     string
	Hostname string
	// OpenShift renders a Route instead of an Ingress.
	OpenShift     bool
	Connections   lasuitev1alpha1.AppConnections
	Database      Database
	ObjectStorage ObjectStorage
	OIDC          OIDC
	// IndexPrefix is read from the search connection Secret, when there is one: the
	// chart takes it as a value, and the OpenSearch user of the Suite may only touch the
	// indices that start with it.
	IndexPrefix string
	// ConnectionsHash is a hash of the data of the connection Secrets, carried by the
	// backend and worker pods, which read them at start.
	ConnectionsHash string
}

// MissingConnections lists the connections that Messages needs and that the spec leaves
// out. Search is optional: without it, Messages runs without search.
func MissingConnections(conn lasuitev1alpha1.AppConnections) []string {
	var missing []string
	if conn.Database == nil {
		missing = append(missing, "database")
	}
	if conn.Cache == nil {
		missing = append(missing, "cache")
	}
	if conn.ObjectStorage == nil {
		missing = append(missing, "objectStorage")
	}
	if conn.OIDC == nil {
		missing = append(missing, "oidc")
	}
	return missing
}

// SessionEngine is the Django session engine of Messages: sessions in the database,
// behind the cache, so that the back-channel logout of OpenID Connect can find them.
const SessionEngine = "django.contrib.sessions.backends.cached_db"

// Defaults returns the values that the operator sets for Messages as defaults, below the
// values of the suite release and the user values: the silent login and the session
// engine of the back-channel logout (oidc.silentLogin and oidc.sessionEngine).
func Defaults() map[string]any {
	return map[string]any{"oidc": map[string]any{"silentLogin": true, "sessionEngine": SessionEngine}}
}

// Values returns the operator-owned values of the Messages chart.
//
// Each connection is a block of the chart with an existingSecret: the passwords and keys
// never leave their Secrets. The database TLS variables go in the top-level envVars,
// which reach every pod of the backend image (backend, workers, Jobs). Inbound mail
// (pymta and its spam filter) comes with the platform LoadBalancer in v0.8: it is off.
func Values(p Params) (map[string]any, error) {
	if missing := MissingConnections(p.Connections); len(missing) > 0 {
		return nil, fmt.Errorf("missing connections: %s", strings.Join(missing, ", "))
	}
	if p.Hostname == "" {
		return nil, errors.New("hostname is required")
	}
	if p.Database.Host == "" || p.Database.DBName == "" {
		return nil, errors.New("database host or dbname is empty")
	}
	port, err := strconv.Atoi(p.Database.Port)
	if err != nil {
		return nil, fmt.Errorf("database port %q is not a number", p.Database.Port)
	}
	s3, err := url.Parse(p.ObjectStorage.Endpoint)
	if err != nil || (s3.Scheme != "http" && s3.Scheme != "https") || s3.Hostname() == "" {
		return nil, fmt.Errorf("objectStorage endpoint %q is not an http or https URL", p.ObjectStorage.Endpoint)
	}
	if p.ObjectStorage.Bucket == "" {
		return nil, errors.New("objectStorage bucket is empty")
	}
	if p.OIDC.Issuer == "" {
		return nil, errors.New("oidc issuer is empty")
	}

	conn := p.Connections
	db := conn.Database.Name
	broker := conn.Cache.Name
	if conn.DurableCache != nil {
		broker = conn.DurableCache.Name
	}

	env := map[string]any{}
	backend := map[string]any{}
	workers := map[string]any{}
	if p.ConnectionsHash != "" {
		annotations := map[string]any{c.AnnotationConnectionsHash: p.ConnectionsHash}
		backend["podAnnotations"] = annotations
		workers["podAnnotations"] = annotations
	}
	if p.Database.SSLMode != "" {
		env["PGSSLMODE"] = p.Database.SSLMode
	}
	// The Drive of the Suite, for attachments: its public URL, which the browser and the
	// backend call.
	if conn.Apps != nil {
		env["DRIVE_BASE_URL"] = c.SecretRef(conn.Apps.Name, c.KeyDriveURL)
	}
	if p.Database.CA {
		env["PGSSLROOTCERT"] = databaseCADir + "/" + c.KeyCACert
		c.SecretVolume(backend, "database-ca", db, c.KeyCACert, databaseCADir)
	}

	search := map[string]any{valueEnabled: false}
	if conn.Search != nil {
		search = map[string]any{
			valueEnabled:        true,
			valueExistingSecret: conn.Search.Name,
			valueURLKey:         c.KeyURL,
			"caSecret":          conn.Search.Name,
			"caKey":             c.KeyCACert,
			"indexPrefix":       p.IndexPrefix,
		}
	}
	storage := map[string]any{
		"endpoint":          p.ObjectStorage.Endpoint,
		"region":            p.ObjectStorage.Region,
		"bucket":            p.ObjectStorage.Bucket,
		valueExistingSecret: conn.ObjectStorage.Name,
		"accessKeyKey":      c.KeyAccessKey,
		"secretKeyKey":      c.KeySecretKey,
	}
	if p.ObjectStorage.SignatureVersion != "" {
		storage["signatureVersion"] = p.ObjectStorage.SignatureVersion
	}

	values := map[string]any{
		"fullnameOverride": p.Name,
		"openshift":        p.OpenShift,
		"host":             p.Hostname,
		"ingress":          map[string]any{valueEnabled: true},
		"secrets": map[string]any{
			valueExistingSecret: GeneratedSecretName(p.Name),
			"keys": map[string]any{
				"djangoSecretKey": KeyDjangoSecretKey,
				"mdaApiSecret":    KeyMDAAPISecret,
				"saltKey":         KeySaltKey,
			},
		},
		"database": map[string]any{
			"host":              p.Database.Host,
			"port":              port,
			"name":              p.Database.DBName,
			valueExistingSecret: db,
			"userKey":           c.KeyUsername,
			"passwordKey":       c.KeyPassword,
		},
		"redis":      map[string]any{valueExistingSecret: conn.Cache.Name, valueURLKey: c.KeyURL},
		"celery":     map[string]any{"broker": map[string]any{valueExistingSecret: broker, valueURLKey: c.KeyURL}},
		"opensearch": search,
		"s3":         storage,
		"oidc": map[string]any{
			"preset":            "keycloak",
			"issuer":            p.OIDC.Issuer,
			"internalIssuer":    p.OIDC.InternalIssuer,
			valueExistingSecret: conn.OIDC.Name,
			"secretKeys":        map[string]any{"clientId": c.KeyClientID, "clientSecret": c.KeyClientSecret},
		},
		"pymta": map[string]any{valueEnabled: false},
		"mpa":   map[string]any{valueEnabled: false},
	}
	if len(env) > 0 {
		values["envVars"] = env
	}
	if len(backend) > 0 {
		values["backend"] = backend
	}
	if len(workers) > 0 {
		values["workers"] = workers
	}
	return values, nil
}
