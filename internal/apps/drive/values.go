/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package drive turns a Drive resource into the values that the operator owns in the
// Drive chart: hostnames, platform, connections and generated secrets (ADR-0006), as
// the STARTX charts values contract describes them.
package drive

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
)

// Keys of the Secret that the operator generates once for each Drive resource.
const (
	KeyDjangoSecretKey = "django-secret-key"
	// KeyConnectionsHashKey is the key of the connections hash: only the operator reads it.
	KeyConnectionsHashKey = "connections-hash-key"
	generatedSecretSuffix = "-generated"
)

// GeneratedSecretName is the Secret, in the Drive namespace, with the keys the operator
// generates once: never rotated, deleted with the Drive resource.
func GeneratedSecretName(driveName string) string {
	return driveName + generatedSecretSuffix
}

// databaseCADir is where the CA of the database is mounted in the pods of the backend
// image. The chart mounts the backend volumes in its workers, Jobs and CronJobs too.
const databaseCADir = "/etc/lasuite/postgresql"

// valueHost is the chart value key of a host, not the database Secret key.
const valueHost = "host"

// ObjectStorage holds the values read from the objectStorage connection Secret.
type ObjectStorage struct {
	Endpoint string
	Bucket   string
}

// OIDC holds the values read from the oidc connection Secret.
type OIDC struct {
	Issuer         string
	InternalIssuer string
	// CA is true when the Secret has a CA bundle for Keycloak (the key ca.crt): the pods that call it trust it.
	CA bool
}

// Params is what the Drive values depend on.
type Params struct {
	// Name of the Drive resource, also the chart full name.
	Name string
	// Namespace of the Drive resource: the in-cluster names of its backend.
	Namespace string
	Hostname  string
	// OpenShift renders Routes instead of Ingresses.
	OpenShift     bool
	Connections   lasuitev1alpha1.AppConnections
	ObjectStorage ObjectStorage
	OIDC          OIDC
	// DatabaseSSLMode and DatabaseCA say whether the database Secret has the TLS keys:
	// with a CA, it is mounted from that Secret.
	DatabaseSSLMode string
	DatabaseCA      bool
	// ConnectionsHash is a hash of the data of the connection Secrets, carried by the
	// backend pods, which read them at start.
	ConnectionsHash string
	// FileScanner is true when the apps Secret points to a file scanner (ADR-0018):
	// the uploads are scanned by it instead of the Dummy backend.
	FileScanner bool
}

// MissingConnections lists the connections that Drive needs and that the spec leaves out.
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

// SessionEngine is the Django session engine of Drive: sessions in the database, behind
// the cache, so that the back-channel logout of OpenID Connect can find and end them.
const SessionEngine = "django.contrib.sessions.backends.cached_db"

// Defaults returns the values that the operator sets for Drive as defaults, below the
// values of the suite release and the user values: the silent login and the session
// engine of the back-channel logout (oidc.silentLogin and oidc.sessionEngine).
func Defaults() map[string]any {
	return map[string]any{"oidc": map[string]any{"silentLogin": true, "sessionEngine": SessionEngine}}
}

// Values returns the operator-owned values of the Drive chart.
//
// Passwords and keys reach the containers as secretKeyRef to the connection Secrets and
// to the generated Secret, through backend.envVars, which the chart gives the backend,
// its Celery workers and beat, and its Jobs. The Celery broker is the durable cache when
// the Suite gives one (ADR-0015).
func Values(p Params) (map[string]any, error) {
	if missing := MissingConnections(p.Connections); len(missing) > 0 {
		return nil, fmt.Errorf("missing connections: %s", strings.Join(missing, ", "))
	}
	if p.Hostname == "" {
		return nil, errors.New("hostname is required")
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
	if p.FileScanner && (p.Connections.Apps == nil || p.Namespace == "") {
		return nil, errors.New("the file scanner needs the apps connection and the namespace")
	}
	s3Port := s3.Port()
	if s3Port == "" {
		s3Port = map[string]string{"http": "80", "https": "443"}[s3.Scheme]
	}

	conn := p.Connections
	public := "https://" + p.Hostname
	gen := GeneratedSecretName(p.Name)
	db := conn.Database.Name
	cache := conn.Cache.Name
	broker := cache
	if conn.DurableCache != nil {
		broker = conn.DurableCache.Name
	}
	storage := conn.ObjectStorage.Name

	hosts := []string{p.Hostname}
	if p.FileScanner {
		// The scanner posts its verdicts to the internal Service of the backend.
		hosts = append(hosts, c.BackendHosts(p.Name, p.Namespace)...)
	}
	env := map[string]any{
		"DJANGO_ALLOWED_HOSTS":        strings.Join(hosts, ","),
		"DJANGO_CSRF_TRUSTED_ORIGINS": public,
		"DJANGO_SECRET_KEY":           c.SecretRef(gen, KeyDjangoSecretKey),
		"DB_HOST":                     c.SecretRef(db, c.KeyHost),
		"DB_PORT":                     c.SecretRef(db, c.KeyPort),
		"DB_NAME":                     c.SecretRef(db, c.KeyDBName),
		"DB_USER":                     c.SecretRef(db, c.KeyUsername),
		"DB_PASSWORD":                 c.SecretRef(db, c.KeyPassword),
		"REDIS_URL":                   c.SecretRef(cache, c.KeyURL),
		"DJANGO_CELERY_BROKER_URL":    c.SecretRef(broker, c.KeyURL),
		"AWS_S3_ENDPOINT_URL":         c.SecretRef(storage, c.KeyEndpoint),
		"AWS_S3_REGION_NAME":          c.OptionalSecretRef(storage, c.KeyRegion),
		"AWS_S3_SIGNATURE_VERSION":    c.OptionalSecretRef(storage, c.KeySignature),
		"AWS_STORAGE_BUCKET_NAME":     c.SecretRef(storage, c.KeyBucket),
		"AWS_S3_ACCESS_KEY_ID":        c.SecretRef(storage, c.KeyAccessKey),
		"AWS_S3_SECRET_ACCESS_KEY":    c.SecretRef(storage, c.KeySecretKey),
		"MEDIA_BASE_URL":              public,
		"LOGIN_REDIRECT_URL":          public,
		"LOGIN_REDIRECT_URL_FAILURE":  public,
		"LOGOUT_REDIRECT_URL":         public,
		"CACHES_DEFAULT_KEY_PREFIX":   p.Name,
	}
	backend := map[string]any{"envVars": env}
	if p.ConnectionsHash != "" {
		backend["podAnnotations"] = map[string]any{c.AnnotationConnectionsHash: p.ConnectionsHash}
	}
	// TLS to the database: libpq reads PGSSLMODE and PGSSLROOTCERT in every pod of the
	// backend image. The chart mounts a secret volume in the Jobs too, so the CA is read
	// from the database Secret itself.
	if p.DatabaseSSLMode != "" {
		env["PGSSLMODE"] = p.DatabaseSSLMode
	}
	if p.DatabaseCA {
		env["PGSSLROOTCERT"] = databaseCADir + "/" + c.KeyCACert
		c.SecretVolume(backend, "database-ca", db, c.KeyCACert, databaseCADir)
	}

	if p.OIDC.CA {
		// Keycloak over HTTPS inside the cluster: the backend (with its workers and Jobs) calls it.
		c.TrustOIDC(backend, env, conn.OIDC.Name)
	}

	route := func() map[string]any { return map[string]any{"enabled": true, valueHost: p.Hostname} }
	values := map[string]any{
		"fullnameOverride":    p.Name,
		"openshift":           p.OpenShift,
		"ingress":             route(),
		"ingressAdmin":        route(),
		"ingressMedia":        route(),
		"ingressMediaPreview": route(),
		"oidc": map[string]any{
			"preset":         "keycloak",
			"issuer":         p.OIDC.Issuer,
			"internalIssuer": p.OIDC.InternalIssuer,
			"existingSecret": conn.OIDC.Name,
			"secretKeys":     map[string]any{"clientId": c.KeyClientID, "clientSecret": c.KeyClientSecret},
		},
		"backend": backend,
		"serviceMedia": map[string]any{
			valueHost: s3.Hostname(),
			"port":    s3Port,
		},
		// The media proxy of the chart authorizes media requests with the backend and
		// reads the objects from S3, path-style.
		"mediaProxy": map[string]any{
			"enabled": true,
			"s3": map[string]any{
				"scheme":  s3.Scheme,
				valueHost: s3.Hostname(),
				"port":    s3Port,
				"bucket":  p.ObjectStorage.Bucket,
			},
		},
	}
	if p.FileScanner {
		values["malwareDetection"] = c.FileScannerValues(conn.Apps.Name)
	}
	return values, nil
}
