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
	valueEnabled = "enabled"
	// valueSpamFilter is the spam filter (rspamd) in the values of the chart.
	valueSpamFilter     = "mpa"
	valueExistingSecret = "existingSecret"
	valueURLKey         = "urlKey"
	valueHost           = "host"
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
	// CA is true when the Secret has a CA bundle for Keycloak (the key ca.crt): the pods that call it trust it.
	CA bool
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
	// Inbound turns inbound mail on: pymta behind a LoadBalancer Service, and rspamd.
	Inbound bool
	// LoadBalancerAnnotations go to the inbound SMTP Service, and nowhere else.
	LoadBalancerAnnotations map[string]string
	// PymtaTLSHash is a hash of the certificate (tls.crt) of pymta.tls.existingSecret:
	// pymta reads it at start, so a renewal must roll it.
	PymtaTLSHash string
	// Relay is the outbound relay; nil keeps the outbound mode of the chart.
	Relay *Relay
	// TechnicalDomain is the technical mail domain (config.technicalDomain), from the spec of the resource; empty keeps the
	// default of the chart.
	TechnicalDomain string
}

// Relay is the outbound SMTP relay.
type Relay struct {
	Host string
	// Port, 587 when zero.
	Port int32
	// Secret with the keys username and password; empty for a relay without credentials.
	Secret string
}

// Inbound SMTP and relay settings of the chart.
const (
	// AnnotationPymtaTLS carries the hash of the pymta certificate on its pods. The chart
	// sets its own annotation from a lookup, which is empty when the operator renders.
	AnnotationPymtaTLS = "lasuite.startx.fr/pymta-tls-hash"
	// DefaultRelayPort is the submission port, with STARTTLS.
	DefaultRelayPort = 587
	// KeyRelayUsername and KeyRelayPassword are the keys of the relay Secret.
	KeyRelayUsername = "username"
	KeyRelayPassword = "password"
)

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
// engine of the back-channel logout (oidc.silentLogin and oidc.sessionEngine), the user of
// the spam filter, and the TLS level of a relay with credentials.
//
// The spam filter (mpa: rspamd, its Valkey and its resolver) runs its three containers with
// one security context. The chart drops runAsUser on OpenShift, which gives a random user;
// on Kubernetes it sets none, and the Valkey and unbound images then run as root, which
// runAsNonRoot refuses. A fixed non-root user, which the chart supports as it supports the
// random one of OpenShift, makes them start; OpenShift ignores it.
//
// A relay with credentials gets smtp.tlsSecurityLevel secure: the chart default, may, sends
// the password over an unverified TLS, or in clear when the relay offers no STARTTLS. From
// v0.11 the values of Messages may not change it (the list of the operator): a relay with a
// self-signed certificate cannot be used with credentials (WP-0013 H-messages-mail-fields).
func Defaults(relay *Relay) map[string]any {
	d := map[string]any{
		"oidc": map[string]any{"silentLogin": true, "sessionEngine": SessionEngine},
		valueSpamFilter: map[string]any{"securityContext": map[string]any{
			"runAsUser": int64(MPAUser), "runAsGroup": int64(MPAUser)}},
	}
	if relay != nil && relay.Secret != "" {
		d["smtp"] = map[string]any{"tlsSecurityLevel": TLSSecure}
	}
	return d
}

// TLSSecure is the outbound TLS level that makes STARTTLS mandatory and checks the chain
// and the host name of the relay.
const TLSSecure = "secure"

// MPAUser is the user of the spam filter containers on Kubernetes.
const MPAUser = 10001

// Values returns the operator-owned values of the Messages chart.
//
// Each connection is a block of the chart with an existingSecret: the passwords and keys
// never leave their Secrets. The database TLS variables go in the top-level envVars,
// which reach every pod of the backend image (backend, workers, Jobs). Inbound mail
// (pymta and its spam filter) is on only with Inbound: a LoadBalancer Service with
// externalTrafficPolicy Local, so that the spam filter sees the address of the client.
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

	if p.OIDC.CA {
		// Keycloak over HTTPS inside the cluster: every pod of the backend image calls it, and the variables are in the
		// environment of all of them, as the volume is.
		c.TrustOIDC(backend, env, conn.OIDC.Name)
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
		valueHost:          p.Hostname,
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
			valueHost:           p.Database.Host,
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
		"pymta":         pymtaValues(p),
		valueSpamFilter: map[string]any{valueEnabled: p.Inbound},
	}
	if p.TechnicalDomain != "" {
		values["config"] = map[string]any{"technicalDomain": p.TechnicalDomain}
	}
	if p.Relay != nil {
		if p.Relay.Host == "" {
			return nil, errors.New("relay host is empty")
		}
		port := p.Relay.Port
		if port == 0 {
			port = DefaultRelayPort
		}
		relay := map[string]any{valueHost: fmt.Sprintf("%s:%d", p.Relay.Host, port)}
		if p.Relay.Secret != "" {
			relay[valueExistingSecret] = p.Relay.Secret
			relay["usernameKey"] = KeyRelayUsername
			relay["passwordKey"] = KeyRelayPassword
		}
		values["smtp"] = map[string]any{"mode": "relay", "relay": relay}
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

// pymtaValues turns pymta on with inbound mail: its Service is a LoadBalancer with
// externalTrafficPolicy Local and the annotations of the platform, and its pods carry the
// hash of the certificate.
func pymtaValues(p Params) map[string]any {
	pymta := map[string]any{valueEnabled: p.Inbound}
	if !p.Inbound {
		return pymta
	}
	service := map[string]any{"type": "LoadBalancer", "externalTrafficPolicy": "Local"}
	if len(p.LoadBalancerAnnotations) > 0 {
		annotations := map[string]any{}
		for k, v := range p.LoadBalancerAnnotations {
			annotations[k] = v
		}
		service["annotations"] = annotations
	}
	pymta["service"] = service
	if p.PymtaTLSHash != "" {
		pymta["podAnnotations"] = map[string]any{AnnotationPymtaTLS: p.PymtaTLSHash}
	}
	return pymta
}

// PymtaService is the inbound SMTP Service of a Messages resource: the chart names it
// <fullname>-pymta, and the operator sets the full name to the name of the resource.
func PymtaService(name string) string { return name + "-pymta" }
