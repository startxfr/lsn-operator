/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

// Package filescanner turns a FileScanner resource into the values that the operator
// owns in the file-scanner chart of the STARTX fork (lsn-operator ADR-0018): the broker
// on a Valkey of the Suite, the key that signs the verdicts, the public keys of the apps
// that may call it, and the hosts that it may fetch from and call back.
package filescanner

import (
	"errors"
	"fmt"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
)

// Keys of the apps Secret of a FileScanner. A Suite writes it from its keys Secret and
// from the apps it runs; a FileScanner created on its own needs it written by hand.
const (
	// KeySigningKey is the Ed25519 private seed, base64url, that signs the verdicts.
	KeySigningKey = "signingKey"
	// KeySigningKID is the key ID published with its public half.
	KeySigningKID = "signingKid"
	// KeyIssuerKeys lists the apps that may call the scanner with their public keys:
	// "docs:<base64url>,drive:<base64url>".
	KeyIssuerKeys = "issuerKeys"
	// KeyAllowedURLHosts lists the hosts of the files that the scanner may fetch, comma
	// separated: the S3 host of the presigned URLs. Optional.
	KeyAllowedURLHosts = "allowedURLHosts"
	// KeySSRFAllowedHosts lists the hosts that may resolve to a private address, comma
	// separated: the backends that receive the verdicts, and an in-cluster S3. Optional.
	KeySSRFAllowedHosts = "ssrfAllowedHosts"
)

// Keys of the Secret that the operator generates once for each FileScanner resource.
const (
	// KeyConnectionsHashKey is the key of the connections hash: only the operator reads it.
	KeyConnectionsHashKey = "connections-hash-key"
	generatedSecretSuffix = "-generated"
)

// keyEnabled switches a part of the chart on or off.
const keyEnabled = "enabled"

// GeneratedSecretName is the Secret, in the FileScanner namespace, with the keys the
// operator generates once: never rotated, deleted with the FileScanner resource.
func GeneratedSecretName(name string) string {
	return name + generatedSecretSuffix
}

// ServiceURL is the URL of the scanner inside the cluster: its chart names the Service
// after the full name, on port 80.
func ServiceURL(name, namespace string) string {
	return "http://" + name + "." + namespace + ".svc"
}

// Settings holds the non-secret values read from the apps Secret.
type Settings struct {
	IssuerKeys       string
	SigningKID       string
	AllowedURLHosts  string
	SSRFAllowedHosts string
}

// Params is what the FileScanner values depend on.
type Params struct {
	// Name of the FileScanner resource, also the chart full name and its Service.
	Name string
	// OpenShift drops the fixed user and group IDs of the chart, which restricted-v2
	// refuses.
	OpenShift   bool
	Connections lasuitev1alpha1.AppConnections
	Settings    Settings
	// ConnectionsHash is a hash of the data of the connection Secrets, carried by the
	// app and worker pods, which read them at start.
	ConnectionsHash string
}

// MissingConnections lists the connections that the file scanner needs and that the
// spec leaves out: a Valkey for its queue, and the apps Secret.
func MissingConnections(conn lasuitev1alpha1.AppConnections) []string {
	var missing []string
	if conn.DurableCache == nil && conn.Cache == nil {
		missing = append(missing, "durableCache (or cache)")
	}
	if conn.Apps == nil {
		missing = append(missing, "apps")
	}
	return missing
}

// Defaults returns the values that the operator sets as defaults of the file-scanner chart
// (ADR-0020); the values of the suite release and the user values win over them. A file
// is not lost when one scanner pod stops: two workers, so that a roll or a drained node
// leaves one consuming the queue, and ClamAV on an emptyDir, so that its Deployment rolls
// (the old clamd answers until the new one does) instead of being recreated. The ClamAV
// replicas are a size setting, clamav.replicaCount, 1 by default: each one requests about
// 2 GiB. With disruptionBudgets, the API and the worker get a PodDisruptionBudget each, so
// that a drain never stops both pods at once; on a single node, where a drain stops every
// pod anyway, they would only block it.
func Defaults(disruptionBudgets bool) map[string]any {
	pdb := func() map[string]any {
		return map[string]any{keyEnabled: disruptionBudgets, "minAvailable": int64(1)}
	}
	return map[string]any{
		"app":    map[string]any{"podDisruptionBudget": pdb()},
		"worker": map[string]any{"replicaCount": int64(2), "podDisruptionBudget": pdb()},
		"clamav": map[string]any{"replicaCount": int64(1), "persistence": map[string]any{keyEnabled: false}},
	}
}

// Values returns the operator-owned values of the file-scanner chart.
//
// The chart's bundled Redis is off: the worker's broker is the durable Valkey of the
// Suite, or its cache without one, read from the url key of the connection Secret. The
// signing key reaches the pods as a secretKeyRef to the apps Secret; the public keys and
// the host lists go to the ConfigMap of the chart.
func Values(p Params) (map[string]any, error) {
	if missing := MissingConnections(p.Connections); len(missing) > 0 {
		return nil, fmt.Errorf("missing connections: %s", strings.Join(missing, ", "))
	}
	if p.Settings.IssuerKeys == "" {
		return nil, errors.New("the apps Secret lists no issuer keys: every request would be refused")
	}
	if p.Settings.SigningKID == "" {
		return nil, errors.New("the apps Secret has an empty signing key ID")
	}
	conn := p.Connections
	broker := conn.Cache
	if conn.DurableCache != nil {
		broker = conn.DurableCache
	}
	config := map[string]any{
		"JWT_ISSUER_KEYS": p.Settings.IssuerKeys,
		"JWT_SIGNING_KID": p.Settings.SigningKID,
	}
	if p.Settings.AllowedURLHosts != "" {
		config["ALLOWED_URL_HOSTS"] = p.Settings.AllowedURLHosts
	}
	if p.Settings.SSRFAllowedHosts != "" {
		config["SSRF_ALLOWED_HOSTS"] = p.Settings.SSRFAllowedHosts
	}
	app, worker := map[string]any{}, map[string]any{}
	if p.ConnectionsHash != "" {
		app["podAnnotations"] = map[string]any{c.AnnotationConnectionsHash: p.ConnectionsHash}
		worker["podAnnotations"] = map[string]any{c.AnnotationConnectionsHash: p.ConnectionsHash}
	}
	return map[string]any{
		"fullnameOverride": p.Name,
		"openshift":        fmt.Sprint(p.OpenShift),
		"redis":            map[string]any{keyEnabled: false},
		"broker":           map[string]any{"existingSecret": broker.Name, "urlKey": c.KeyURL},
		"signingKey":       map[string]any{"existingSecret": conn.Apps.Name, "key": KeySigningKey},
		"config":           config,
		"ingress":          map[string]any{keyEnabled: false},
		"app":              app,
		"worker":           worker,
	}, nil
}
