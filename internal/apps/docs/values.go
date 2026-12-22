/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package docs turns a Docs resource into the values that the operator owns in the Docs
// chart: hostnames, platform, connections and generated secrets (ADR-0006).
package docs

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	"github.com/startxfr/lsn-operator/internal/apps/connection"
)

// Keys of the connection Secrets (docs/user-guide/connections.md): aliases of the
// constants of the connection package, which every app shares.
const (
	KeyHost       = connection.KeyHost
	KeyPort       = connection.KeyPort
	KeyDBName     = connection.KeyDBName
	KeyUsername   = connection.KeyUsername
	KeyPassword   = connection.KeyPassword
	KeyURL        = connection.KeyURL
	KeyEndpoint   = connection.KeyEndpoint
	KeyRegion     = connection.KeyRegion
	KeyBucket     = connection.KeyBucket
	KeyAccessKey  = connection.KeyAccessKey
	KeySecretKey  = connection.KeySecretKey
	KeySignature  = connection.KeySignature
	KeyIssuer     = connection.KeyIssuer
	KeyIntIssuer  = connection.KeyIntIssuer
	KeyClientID   = connection.KeyClientID
	KeyClientSecr = connection.KeyClientSecret
	// KeySSLMode and KeyCACert are the optional TLS keys of a database Secret.
	KeySSLMode = connection.KeySSLMode
	KeyCACert  = connection.KeyCACert
)

// databaseCADir is where the CA of a database is mounted in the containers.
const databaseCADir = "/etc/lasuite/postgresql"

// Keys of the ConfigMap that holds the CAs of the databases. The CAs are copied from the
// connection Secrets into a ConfigMap because some Jobs of the Docs chart mount only
// ConfigMaps among their extra volumes; a CA certificate is public.
const (
	KeyDatabaseCA      = "database.crt"
	KeyCollaborationCA = "collaboration.crt"
	caConfigMapSuffix  = "-database-ca"
)

// CAConfigMapName is the ConfigMap of the database CAs of a Docs resource.
func CAConfigMapName(docsName string) string {
	return docsName + caConfigMapSuffix
}

// Keys of the Secret that the operator generates once for each Docs resource.
const (
	KeyDjangoSecretKey = "django-secret-key"
	KeyServerToServer  = "server-to-server-token"
	KeyYProviderAPIKey = "y-provider-api-key"
	// KeyConnectionsHashKey is the key of the connections hash: only the operator reads it.
	KeyConnectionsHashKey = "connections-hash-key"
	generatedSecretSufix  = "-generated"

	envVars = "envVars"
	enabled = "enabled"
	// valueHost is the chart value key, not the database Secret key KeyHost.
	valueHost = "host"
	keyName   = "name"
	keyKey    = "key"
)

// GeneratedSecretName is the Secret, in the Docs namespace, with the keys the operator
// generates once: never rotated, deleted with the Docs resource.
func GeneratedSecretName(docsName string) string {
	return docsName + generatedSecretSufix
}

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

// DatabaseTLS holds the TLS keys read from a database connection Secret: its sslmode,
// and its CA.
type DatabaseTLS struct {
	Mode string
	CA   []byte
}

// Params is what the Docs values depend on.
type Params struct {
	// Name of the Docs resource, also the chart full name.
	Name string
	// Namespace of the Docs resource: the in-cluster names of its backend.
	Namespace string
	Hostname  string
	// OpenShift renders Routes instead of Ingresses.
	OpenShift     bool
	Connections   lasuitev1alpha1.AppConnections
	ObjectStorage ObjectStorage
	OIDC          OIDC
	// DatabaseTLS and CollaborationTLS come from the database Secret and from the Secret
	// that yhub uses (collaborationDatabase, or database).
	DatabaseTLS      DatabaseTLS
	CollaborationTLS DatabaseTLS
	// ConnectionsHash is a hash of the data of the connection Secrets. The components
	// that read them at start carry it as a pod annotation, so that a changed Secret,
	// such as a new client secret, rolls their pods.
	ConnectionsHash string
	// FileScanner is true when the apps Secret points to a file scanner (ADR-0018):
	// the uploads are scanned by it instead of the Dummy backend.
	FileScanner bool
}

// AnnotationConnectionsHash is the pod annotation with Params.ConnectionsHash.
const AnnotationConnectionsHash = connection.AnnotationConnectionsHash

// MissingConnections lists the connections that Docs needs and that the spec leaves out.
func MissingConnections(c lasuitev1alpha1.AppConnections) []string {
	var missing []string
	if c.Database == nil {
		missing = append(missing, "database")
	}
	if c.Cache == nil {
		missing = append(missing, "cache")
	}
	if c.ObjectStorage == nil {
		missing = append(missing, "objectStorage")
	}
	if c.OIDC == nil {
		missing = append(missing, "oidc")
	}
	return missing
}

// SessionEngine is the Django session engine of Docs: sessions in the database, behind the
// cache, so that the back-channel logout of OpenID Connect can find and end them
// (ADR-0022 of lsn-startx-context).
const SessionEngine = "django.contrib.sessions.backends.cached_db"

// Defaults returns the values that the operator sets for Docs as defaults, below the
// values of the suite release and the user values: the silent login, which signs a user in
// without a click when the realm already has their session, and the session engine of the
// back-channel logout. The Docs chart reads them from oidc.silentLogin and
// oidc.sessionEngine.
func Defaults() map[string]any {
	return map[string]any{"oidc": map[string]any{"silentLogin": true, "sessionEngine": SessionEngine}}
}

// Values returns the operator-owned values of the Docs chart.
//
// Passwords and keys reach the containers as secretKeyRef to the connection Secrets and
// to the generated Secret. Server-to-server calls never use the public hostname: yhub and
// y-provider go through the in-cluster door of the media proxy, and the backend calls
// the collaboration servers by their Services.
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

	c := p.Connections
	public := "https://" + p.Hostname
	gen := GeneratedSecretName(p.Name)
	db := c.Database.Name
	cache := c.Cache.Name
	durable := cache
	if c.DurableCache != nil {
		durable = c.DurableCache.Name
	}
	storage := c.ObjectStorage.Name

	hosts := []string{p.Hostname}
	if p.FileScanner {
		// The scanner posts its verdicts to the internal Service of the backend.
		hosts = append(hosts, connection.BackendHosts(p.Name, p.Namespace)...)
	}
	backendEnv := map[string]any{
		"DJANGO_ALLOWED_HOSTS":               strings.Join(hosts, ","),
		"DJANGO_CSRF_TRUSTED_ORIGINS":        public,
		"DJANGO_SECRET_KEY":                  connection.SecretRef(gen, KeyDjangoSecretKey),
		"DJANGO_SERVER_TO_SERVER_API_TOKENS": connection.SecretRef(gen, KeyServerToServer),
		"DB_HOST":                            connection.SecretRef(db, KeyHost),
		"DB_PORT":                            connection.SecretRef(db, KeyPort),
		"DB_NAME":                            connection.SecretRef(db, KeyDBName),
		"DB_USER":                            connection.SecretRef(db, KeyUsername),
		"DB_PASSWORD":                        connection.SecretRef(db, KeyPassword),
		"REDIS_URL":                          connection.SecretRef(cache, KeyURL),
		"DJANGO_CELERY_BROKER_URL":           connection.SecretRef(durable, KeyURL),
		"AWS_S3_ENDPOINT_URL":                connection.SecretRef(storage, KeyEndpoint),
		"AWS_S3_REGION_NAME":                 connection.OptionalSecretRef(storage, KeyRegion),
		"AWS_S3_SIGNATURE_VERSION":           connection.OptionalSecretRef(storage, KeySignature),
		"AWS_STORAGE_BUCKET_NAME":            connection.SecretRef(storage, KeyBucket),
		"AWS_S3_ACCESS_KEY_ID":               connection.SecretRef(storage, KeyAccessKey),
		"AWS_S3_SECRET_ACCESS_KEY":           connection.SecretRef(storage, KeySecretKey),
		"LOGIN_REDIRECT_URL":                 public,
		"LOGIN_REDIRECT_URL_FAILURE":         public,
		"LOGOUT_REDIRECT_URL":                public,
		"USER_RECONCILIATION_FORM_URL":       public,
		"DJANGO_EMAIL_URL_APP":               public,
		"YHUB_API_BASE_URL":                  fmt.Sprintf("http://%s-yhub:443", p.Name),
		"Y_PROVIDER_API_BASE_URL":            fmt.Sprintf("http://%s-y-provider:443/api/", p.Name),
		"Y_PROVIDER_API_KEY":                 connection.SecretRef(gen, KeyYProviderAPIKey),
		"CACHES_KEY_PREFIX":                  p.Name,
	}

	// yhub builds its PostgreSQL URL from DB_* variables of its own container, defined
	// before POSTGRES in the alphabetical order the chart renders them in.
	yhubDB, yhubDBName := db, "$(DB_NAME)_yhub"
	if c.CollaborationDatabase != nil {
		yhubDB, yhubDBName = c.CollaborationDatabase.Name, "$(DB_NAME)"
	}
	yhubEnv := map[string]any{
		"DB_HOST":                     connection.SecretRef(yhubDB, KeyHost),
		"DB_PORT":                     connection.SecretRef(yhubDB, KeyPort),
		"DB_NAME":                     connection.SecretRef(yhubDB, KeyDBName),
		"DB_USER":                     connection.SecretRef(yhubDB, KeyUsername),
		"DB_PASSWORD":                 connection.SecretRef(yhubDB, KeyPassword),
		"POSTGRES":                    "postgres://$(DB_USER):$(DB_PASSWORD)@$(DB_HOST):$(DB_PORT)/" + yhubDBName,
		"REDIS":                       connection.SecretRef(durable, KeyURL),
		"REDIS_PREFIX":                "yhub",
		"COLLABORATION_SERVER_ORIGIN": public,
	}
	if c.CollaborationDatabase != nil {
		// The database of yhub is given, so it exists (in a Suite, a CloudNativePG Database that the role of Docs owns). The
		// init-db Job of yhub (bin/init-db.js of @y/hub, 0.10.1 in the image v6.1.1, the same in 0.11.0) checks and
		// creates the database named in the path of POSTGRES through the maintenance database "postgres", and CloudNativePG
		// 1.31 no longer gives CONNECT on it to PUBLIC on a cluster that it bootstraps: the Job failed with "User does not
		// have CONNECT privilege" (the lab, 2026-12-22). The URL names no database: init-db then skips that step, and
		// postgres.js (3.4.9) takes the database from PGDATABASE when the path is empty, in the Job, the server and the
		// worker alike (the worker takes the env of yhub). No privilege is granted: the role connects only to the database
		// that it owns.
		yhubEnv["POSTGRES"] = "postgres://$(DB_USER):$(DB_PASSWORD)@$(DB_HOST):$(DB_PORT)"
		yhubEnv["PGDATABASE"] = yhubDBName
	}

	// TLS to the database: libpq reads PGSSLMODE and PGSSLROOTCERT in the backend pods
	// (backend, Celery workers and Jobs share these values), and yhub reads the sslmode
	// in its URL and trusts NODE_EXTRA_CA_CERTS.
	backend := map[string]any{envVars: backendEnv}
	if p.ConnectionsHash != "" {
		// The backend (with its Celery workers and Jobs) and yhub read the connection
		// Secrets as environment variables.
		backend["podAnnotations"] = map[string]any{AnnotationConnectionsHash: p.ConnectionsHash}
	}
	if m := p.DatabaseTLS.Mode; m != "" {
		backendEnv["PGSSLMODE"] = m
	}
	if len(p.DatabaseTLS.CA) > 0 {
		backendEnv["PGSSLROOTCERT"] = databaseCADir + "/" + KeyCACert
		mountCA(backend, CAConfigMapName(p.Name), KeyDatabaseCA)
	}
	if p.OIDC.CA {
		// Keycloak over HTTPS inside the cluster: the backend (with its Celery workers and Jobs) calls it.
		connection.TrustOIDC(backend, backendEnv, c.OIDC.Name)
	}
	yhub := map[string]any{envVars: yhubEnv}
	if p.ConnectionsHash != "" {
		yhub["podAnnotations"] = map[string]any{AnnotationConnectionsHash: p.ConnectionsHash}
	}
	if m := p.CollaborationTLS.Mode; m != "" {
		yhubEnv["POSTGRES"] = yhubEnv["POSTGRES"].(string) + "?sslmode=" + m
	}
	if len(p.CollaborationTLS.CA) > 0 {
		yhubEnv["NODE_EXTRA_CA_CERTS"] = databaseCADir + "/" + KeyCACert
		mountCA(yhub, CAConfigMapName(p.Name), KeyCollaborationCA)
	}

	route := func() map[string]any { return map[string]any{enabled: true, valueHost: p.Hostname} }
	media := route()
	// The media proxy of the chart authorizes and signs media requests itself: the
	// ingress-nginx annotations of the chart defaults must not run their own.
	media["annotations"] = map[string]any{
		"nginx.ingress.kubernetes.io/auth-url":              nil,
		"nginx.ingress.kubernetes.io/auth-response-headers": nil,
		"nginx.ingress.kubernetes.io/upstream-vhost":        nil,
		"nginx.ingress.kubernetes.io/configuration-snippet": nil,
	}

	values := map[string]any{
		"fullnameOverride":        p.Name,
		"openshift":               p.OpenShift,
		"ingress":                 route(),
		"ingressCollaborationWS":  route(),
		"ingressCollaborationApi": route(),
		"ingressMedia":            media,
		"oidc": map[string]any{
			"preset":         "keycloak",
			"issuer":         p.OIDC.Issuer,
			"internalIssuer": p.OIDC.InternalIssuer,
			"existingSecret": c.OIDC.Name,
			"secretKeys":     map[string]any{"clientId": KeyClientID, "clientSecret": KeyClientSecr},
		},
		"backend":   backend,
		"yhub":      yhub,
		"yProvider": map[string]any{envVars: map[string]any{"COLLABORATION_SERVER_ORIGIN": public, "Y_PROVIDER_API_KEY": connection.SecretRef(gen, KeyYProviderAPIKey)}},
		"serviceMedia": map[string]any{
			valueHost: s3.Hostname(),
			"port":    s3Port,
		},
		"mediaProxy": map[string]any{
			enabled:    true,
			"internal": map[string]any{enabled: true},
			"s3": map[string]any{
				"scheme":  s3.Scheme,
				valueHost: s3.Hostname(),
				"port":    s3Port,
				"bucket":  p.ObjectStorage.Bucket,
			},
		},
	}
	if p.FileScanner {
		values["malwareDetection"] = connection.FileScannerValues(c.Apps.Name)
	}
	return values, nil
}

// mountCA mounts one CA of the ConfigMap as databaseCADir/ca.crt, with the extra volumes
// of a chart component.
func mountCA(component map[string]any, configMap, key string) {
	connection.AddVolume(component, map[string]any{
		keyName: "database-ca",
		"configMap": map[string]any{keyName: configMap,
			"items": []any{map[string]any{keyKey: key, "path": KeyCACert}}},
	}, map[string]any{keyName: "database-ca", "mountPath": databaseCADir, "readOnly": true})
}

// CAConfigMap holds the database CAs of p, or is nil when no database has one.
func CAConfigMap(namespace string, p Params) *corev1.ConfigMap {
	data := map[string]string{}
	if len(p.DatabaseTLS.CA) > 0 {
		data[KeyDatabaseCA] = string(p.DatabaseTLS.CA)
	}
	if len(p.CollaborationTLS.CA) > 0 {
		data[KeyCollaborationCA] = string(p.CollaborationTLS.CA)
	}
	if len(data) == 0 {
		return nil
	}
	return &corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: CAConfigMapName(p.Name)},
		Data:       data,
	}
}
