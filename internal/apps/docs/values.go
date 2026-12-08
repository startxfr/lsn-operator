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

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// Keys of the connection Secrets (docs/user-guide/connections.md).
const (
	KeyHost       = "host"
	KeyPort       = "port"
	KeyDBName     = "dbname"
	KeyUsername   = "username"
	KeyPassword   = "password"
	KeyURL        = "url"
	KeyEndpoint   = "endpoint"
	KeyRegion     = "region"
	KeyBucket     = "bucket"
	KeyAccessKey  = "AWS_ACCESS_KEY_ID"
	KeySecretKey  = "AWS_SECRET_ACCESS_KEY"
	KeySignature  = "signatureVersion"
	KeyIssuer     = "issuer"
	KeyIntIssuer  = "internalIssuer"
	KeyClientID   = "clientId"
	KeyClientSecr = "clientSecret"
)

// Keys of the Secret that the operator generates once for each Docs resource.
const (
	KeyDjangoSecretKey   = "django-secret-key"
	KeyServerToServer    = "server-to-server-token"
	KeyYProviderAPIKey   = "y-provider-api-key"
	generatedSecretSufix = "-generated"

	envVars = "envVars"
	enabled = "enabled"
	// valueHost is the chart value key, not the database Secret key KeyHost.
	valueHost = "host"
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
}

// Params is what the Docs values depend on.
type Params struct {
	// Name of the Docs resource, also the chart full name.
	Name     string
	Hostname string
	// OpenShift renders Routes instead of Ingresses.
	OpenShift     bool
	Connections   lasuitev1alpha1.AppConnections
	ObjectStorage ObjectStorage
	OIDC          OIDC
}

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

	backendEnv := map[string]any{
		"DJANGO_ALLOWED_HOSTS":               p.Hostname,
		"DJANGO_CSRF_TRUSTED_ORIGINS":        public,
		"DJANGO_SECRET_KEY":                  secretRef(gen, KeyDjangoSecretKey),
		"DJANGO_SERVER_TO_SERVER_API_TOKENS": secretRef(gen, KeyServerToServer),
		"DB_HOST":                            secretRef(db, KeyHost),
		"DB_PORT":                            secretRef(db, KeyPort),
		"DB_NAME":                            secretRef(db, KeyDBName),
		"DB_USER":                            secretRef(db, KeyUsername),
		"DB_PASSWORD":                        secretRef(db, KeyPassword),
		"REDIS_URL":                          secretRef(cache, KeyURL),
		"DJANGO_CELERY_BROKER_URL":           secretRef(cache, KeyURL),
		"AWS_S3_ENDPOINT_URL":                secretRef(storage, KeyEndpoint),
		"AWS_S3_REGION_NAME":                 optionalSecretRef(storage, KeyRegion),
		"AWS_S3_SIGNATURE_VERSION":           optionalSecretRef(storage, KeySignature),
		"AWS_STORAGE_BUCKET_NAME":            secretRef(storage, KeyBucket),
		"AWS_S3_ACCESS_KEY_ID":               secretRef(storage, KeyAccessKey),
		"AWS_S3_SECRET_ACCESS_KEY":           secretRef(storage, KeySecretKey),
		"LOGIN_REDIRECT_URL":                 public,
		"LOGIN_REDIRECT_URL_FAILURE":         public,
		"LOGOUT_REDIRECT_URL":                public,
		"USER_RECONCILIATION_FORM_URL":       public,
		"DJANGO_EMAIL_URL_APP":               public,
		"YHUB_API_BASE_URL":                  fmt.Sprintf("http://%s-yhub:443", p.Name),
		"Y_PROVIDER_API_BASE_URL":            fmt.Sprintf("http://%s-y-provider:443/api/", p.Name),
		"Y_PROVIDER_API_KEY":                 secretRef(gen, KeyYProviderAPIKey),
		"CACHES_KEY_PREFIX":                  p.Name,
	}

	// yhub builds its PostgreSQL URL from DB_* variables of its own container, defined
	// before POSTGRES in the alphabetical order the chart renders them in.
	yhubDB, yhubDBName := db, "$(DB_NAME)_yhub"
	if c.CollaborationDatabase != nil {
		yhubDB, yhubDBName = c.CollaborationDatabase.Name, "$(DB_NAME)"
	}
	yhubEnv := map[string]any{
		"DB_HOST":                     secretRef(yhubDB, KeyHost),
		"DB_PORT":                     secretRef(yhubDB, KeyPort),
		"DB_NAME":                     secretRef(yhubDB, KeyDBName),
		"DB_USER":                     secretRef(yhubDB, KeyUsername),
		"DB_PASSWORD":                 secretRef(yhubDB, KeyPassword),
		"POSTGRES":                    "postgres://$(DB_USER):$(DB_PASSWORD)@$(DB_HOST):$(DB_PORT)/" + yhubDBName,
		"REDIS":                       secretRef(durable, KeyURL),
		"REDIS_PREFIX":                "yhub",
		"COLLABORATION_SERVER_ORIGIN": public,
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

	return map[string]any{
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
		"backend":   map[string]any{envVars: backendEnv},
		"yhub":      map[string]any{envVars: yhubEnv},
		"yProvider": map[string]any{envVars: map[string]any{"COLLABORATION_SERVER_ORIGIN": public, "Y_PROVIDER_API_KEY": secretRef(gen, KeyYProviderAPIKey)}},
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
	}, nil
}

func secretRef(name, key string) map[string]any {
	return map[string]any{"secretKeyRef": map[string]any{"name": name, "key": key}}
}

func optionalSecretRef(name, key string) map[string]any {
	return map[string]any{"secretKeyRef": map[string]any{"name": name, "key": key, "optional": true}}
}
