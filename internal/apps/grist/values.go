/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
	c "github.com/startxfr/lsn-operator/internal/apps/connection"
	"github.com/startxfr/lsn-operator/internal/infra"
)

// Keys of the Secret that the operator generates once for each Grist resource.
const (
	keyHostname = "hostname"
	valSecret   = "secret"
	valKey      = "key"
	valKeys     = "keys"
	schemeHTTPS = "https"

	KeySession = "session-secret"
	KeyBootKey = "boot-key"
	// KeyConnectionsHashKey is the key of the connections hash: only the operator reads it.
	KeyConnectionsHashKey = "connections-hash-key"
	generatedSecretSuffix = "-generated"

	// MaxDocWorkers is the most doc workers that a Grist has: the limit of the API. PublicHosts and Values do not go beyond it, whatever resource they are given.
	MaxDocWorkers = 20

	// KubernetesUser is the numeric user of the pods on Kubernetes (the image starts as root and drops to the user grist; group 0 can write
	// the data folder). On OpenShift the SCC gives the user and the chart sets none.
	KubernetesUser = 12345
)

// GeneratedSecretName is the Secret, in the Grist namespace, with the keys the operator generates once: never rotated by the operator
// unless asked, deleted with the Grist resource.
func GeneratedSecretName(gristName string) string { return gristName + generatedSecretSuffix }

// Storage is the S3 service, in the pieces that Grist reads.
type Storage struct {
	Endpoint string
}

// OIDC holds the values read from the oidc connection Secret.
type OIDC struct {
	Issuer string
	// CA is true when the Secret has a CA bundle for Keycloak (the key ca.crt).
	CA bool
}

// Params is what the Grist values depend on.
type Params struct {
	// Name of the Grist resource, also the chart full name.
	Name      string
	Namespace string
	// Image is the image that runs Grist, by digest: the community image of the suite release, or the full-edition image that the platform allows.
	Image string
	// Hostname serves the application; UntrustedHostname the content of widgets and attachments, on another site; WorkersDomain is the
	// domain under which each doc worker has a host of its own.
	Hostname          string
	UntrustedHostname string
	WorkersDomain     string
	// AdminEmail is the first administrator: one address, or empty for none (the pods then carry a reserved address). The status never shows it.
	AdminEmail string
	// SingleOrg is the one team site that the instance serves.
	SingleOrg   string
	OpenShift   bool
	Connections lasuitev1alpha1.AppConnections
	Storage     Storage
	OIDC        OIDC
	// DocWorkers is the number of doc workers; zero means one.
	DocWorkers int32
	// ConnectionsHash is carried by the pods, which read the connection Secrets at start.
	ConnectionsHash string
	// DatabaseSSLMode is the TLS of the connection to PostgreSQL that the operator decided (DatabaseTLS): verify-full or disable. DatabaseCA says that the CA of the connection
	// Secret is mounted (true exactly with verify-full).
	DatabaseSSLMode string
	DatabaseCA      bool
	// DatabaseHost and DatabasePort are the server of the database connection Secret, as literals of the pods (like the S3 endpoint): the mode above was decided for that server, so a pod that restarts
	// never meets the mode of one server with the host of another. Letters, digits, dots, hyphens and colons (an IPv6 address) only; the port is a number.
	DatabaseHost string
	DatabasePort string
}

// MissingConnections lists the connections that Grist needs and that the spec leaves out.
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

var (
	digestImage = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:[0-9]{1,5})?(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$`)
	hostName    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	// dbHost is a host name or an address of the database: letters, digits, dots, hyphens and colons, never a space, a quote or an expansion.
	dbHost = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`)
	// s3Host is a DNS name of one or more labels (a Service of the cluster has some): a rendered host is never anything else than letters, digits, dots and hyphens.
	s3Host = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// expansion is how Kubernetes expands a variable inside the value of an env entry or in a command: $(NAME), with the variables defined before it. A literal that the operator renders
// must not carry one: through the host of the S3 endpoint, say, $(GRIST_BOOT_KEY) would put the boot key in a variable that the logs and the settings page print (review N1).
const expansion = "$("

// noExpansion refuses every value that the operator renders in a literal and that holds an expansion, whatever the field.
func noExpansion(p Params) error {
	for name, v := range map[string]string{keyName: p.Name, "namespace": p.Namespace, keyImage: p.Image, keyHostname: p.Hostname, "untrusted hostname": p.UntrustedHostname,
		"workers domain": p.WorkersDomain, "admin address": p.AdminEmail, "team site": p.SingleOrg, "oidc issuer": p.OIDC.Issuer,
		"object storage endpoint": p.Storage.Endpoint, "connections hash": p.ConnectionsHash} {
		if strings.Contains(v, expansion) {
			return fmt.Errorf("the %s holds a variable expansion, which Kubernetes would resolve in the pod", name)
		}
	}
	return nil
}

// SameSite reports whether two host names are on the same site. It compares the last two labels: the public suffix list is not applied, so
// a host under a suffix such as co.uk is taken for the same site as every other host of that suffix. That errs on the side of refusing.
func SameSite(a, b string) bool {
	last2 := func(h string) string {
		parts := strings.Split(strings.ToLower(strings.TrimSuffix(h, ".")), ".")
		if len(parts) > 2 {
			parts = parts[len(parts)-2:]
		}
		return strings.Join(parts, ".")
	}
	return last2(a) == last2(b)
}

// Values returns the operator-owned values of the Grist chart. The chart holds the rules that nobody chooses (sandbox, login, telemetry, the
// anonymous playground): they are in its templates, and the effect assertion reads them on the objects. Credentials reach the pods as
// secretKeyRef to the connection Secrets and to the generated Secret; no value here is a secret.
func Values(p Params) (map[string]any, error) {
	if missing := MissingConnections(p.Connections); len(missing) > 0 {
		return nil, fmt.Errorf("missing connections: %s", strings.Join(missing, ", "))
	}
	if err := noExpansion(p); err != nil {
		return nil, err
	}
	if !digestImage.MatchString(p.Image) {
		return nil, errors.New("the image must be given by digest: host/path@sha256 and 64 hexadecimal characters")
	}
	for name, h := range map[string]string{keyHostname: p.Hostname, "untrusted hostname": p.UntrustedHostname, "workers domain": p.WorkersDomain} {
		if !hostName.MatchString(h) {
			return nil, fmt.Errorf("the %s is not a host name with a domain", name)
		}
	}
	if SameSite(p.Hostname, p.UntrustedHostname) {
		return nil, errors.New("the untrusted hostname must be on a different site than the hostname: a subdomain would share cookies with the application")
	}
	if err := checkAdminEmail(p.AdminEmail); err != nil {
		return nil, err
	}
	if p.SingleOrg == "" {
		return nil, errors.New("the team site name is empty")
	}
	if err := CheckSiteName(p.SingleOrg); err != nil {
		return nil, err
	}
	if p.OIDC.Issuer == "" {
		return nil, errors.New("oidc issuer is empty")
	}
	s3host, port, useSSL, err := storageParts(p.Storage.Endpoint)
	if err != nil {
		return nil, err
	}
	if p.DocWorkers > MaxDocWorkers {
		return nil, errors.New("docWorkers is more than the doc workers that the API allows")
	}
	workers := p.DocWorkers
	if workers <= 0 {
		workers = 1
	}

	conn := p.Connections
	gen := GeneratedSecretName(p.Name)
	pods := map[string]any{}
	if p.ConnectionsHash != "" {
		pods = map[string]any{"podAnnotations": map[string]any{c.AnnotationConnectionsHash: p.ConnectionsHash}}
	}
	home := map[string]any{}
	doc := map[string]any{"replicas": workers}
	for k, v := range pods {
		home[k], doc[k] = v, v
	}
	// The whole ca map is the operator's, with a CA or without: a user value for oidc.ca would mount a Secret of the tenant as the CA of Node (review M2).
	ca := map[string]any{valSecret: "", valKey: c.KeyCACert}
	if p.OIDC.CA {
		ca[valSecret] = conn.OIDC.Name
	}
	// The whole database ca map is the operator's too: the mode and the CA go together, or the values are refused.
	if p.DatabaseSSLMode != SSLVerifyFull && p.DatabaseSSLMode != SSLDisable {
		return nil, fmt.Errorf("the TLS of the database is not decided (%q): verify-full or disable", p.DatabaseSSLMode)
	}
	if p.DatabaseCA != (p.DatabaseSSLMode == SSLVerifyFull) {
		return nil, fmt.Errorf("the CA of the database goes with verify-full and only with it (mode %q)", p.DatabaseSSLMode)
	}
	if !dbHost.MatchString(p.DatabaseHost) {
		return nil, errors.New("the host of the database connection Secret is not a host name or an address")
	}
	if port, err := strconv.Atoi(p.DatabasePort); err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != p.DatabasePort {
		return nil, errors.New("the port of the database connection Secret is not a port number")
	}
	dbCA := map[string]any{valSecret: "", valKey: c.KeyCACert}
	if p.DatabaseCA {
		dbCA[valSecret] = conn.Database.Name
	}
	oidc := map[string]any{
		"issuer":  p.OIDC.Issuer,
		valSecret: conn.OIDC.Name,
		valKeys:   map[string]any{"clientId": c.KeyClientID, "clientSecret": c.KeyClientSecret},
		"ca":      ca,
	}
	values := map[string]any{
		"fullnameOverride":  p.Name,
		"openshift":         p.OpenShift,
		keyImage:            p.Image,
		keyHostname:         p.Hostname,
		"untrustedHostname": p.UntrustedHostname,
		"workersDomain":     p.WorkersDomain,
		"singleOrg":         p.SingleOrg,
		"adminEmail":        p.AdminEmail,
		"database": map[string]any{
			valSecret: conn.Database.Name,
			valKeys:   map[string]any{"name": c.KeyDBName, "user": c.KeyUsername, "password": c.KeyPassword},
			keyHost:   p.DatabaseHost,
			keyPort:   p.DatabasePort,
			"sslmode": p.DatabaseSSLMode,
			"ca":      dbCA,
		},
		"cache": map[string]any{valSecret: conn.Cache.Name, valKey: c.KeyURL},
		"storage": map[string]any{
			keyHost: s3host, keyPort: port, "useSSL": useSSL, valSecret: conn.ObjectStorage.Name,
			valKeys: map[string]any{"bucket": c.KeyBucket, "region": c.KeyRegion, "accessKey": c.KeyAccessKey, "secretKey": c.KeySecretKey},
		},
		"oidc":       oidc,
		"generated":  map[string]any{valSecret: gen, valKeys: map[string]any{"session": KeySession, "bootKey": KeyBootKey}},
		"home":       home,
		"docWorkers": doc,
	}
	// The pod user is the operator's completely: on OpenShift the SCC gives it and the chart sets none (all three zero), on Kubernetes the numeric user and group 0. A user value
	// for any of the three is overridden, not merged.
	sc := map[string]any{keyRunAsUser: 0, keyRunAsGroup: 0, keyFSGroup: 0}
	if !p.OpenShift {
		sc[keyRunAsUser] = KubernetesUser
	}
	values["securityContext"] = sc
	return values, nil
}

var adminEmail = regexp.MustCompile(`^[a-z0-9._%+-]+@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// checkAdminEmail repeats the rule of the schema, for a Grist resource that did not go through it (the fields of a Suite are copied). It never prints the address.
func checkAdminEmail(a string) error {
	if a == "" {
		return nil
	}
	if len(a) > 254 || !adminEmail.MatchString(a) || strings.HasSuffix(a, ".invalid") || a == "support@getgrist.com" {
		return errors.New("adminEmail is not one address in lower case, or it is on the reserved .invalid domain, or it is the default address of Grist")
	}
	return nil
}

// storageParts reads the S3 endpoint in the pieces that Grist takes: a host, a port and whether TLS is used. For a Grist of a team the endpoint is written in a Secret by the team, and Grist calls it from the
// cluster: an address that is the node, the metadata service or a name that a resolver reads as an address is refused, and so is anything in the URL that is not the scheme, the host and the port (review R2).
func storageParts(endpoint string) (host, port string, useSSL bool, err error) {
	bad := errors.New("the object storage endpoint is not an http or https URL with a host name or an address, and an optional port")
	s3, err := url.Parse(endpoint)
	if err != nil || (s3.Scheme != "http" && s3.Scheme != schemeHTTPS) || s3.Hostname() == "" {
		return "", "", false, bad
	}
	if s3.User != nil || (s3.Path != "" && s3.Path != "/") || s3.RawQuery != "" || s3.Fragment != "" || s3.Opaque != "" || strings.HasSuffix(endpoint, "?") || strings.Contains(endpoint, "#") {
		return "", "", false, bad
	}
	host = strings.ToLower(s3.Hostname())
	if addr, perr := netip.ParseAddr(host); perr == nil {
		// A zone would be rendered in the host, and the dial guard of the operator reads an address without it: refused. Every address that the operator never dials is refused too (the metadata
		// services of the clouds, the NAT64, 6to4 and IPv4-compatible forms of them, review C4 of lsn-security).
		if addr.Zone() != "" {
			return "", "", false, errors.New("the object storage endpoint is an address with a zone")
		}
		if addr = addr.Unmap(); infra.Forbidden(addr) || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
			return "", "", false, errors.New("the object storage endpoint is the node, a metadata service, a link-local, an unspecified or a multicast address")
		}
	} else if !s3Host.MatchString(host) || !hostLengthOK(host) || host == "localhost" || strings.HasSuffix(host, ".localhost") || looksNumeric(host) {
		return "", "", false, errors.New("the object storage endpoint is not a host name that a resolver reads as a name")
	}
	port = s3.Port()
	if port == "" {
		port = map[string]string{"http": "80", schemeHTTPS: "443"}[s3.Scheme]
	}
	n, perr := strconv.Atoi(port)
	if perr != nil || n < 1 || n > 65535 {
		return "", "", false, bad
	}
	// The port is rendered as the number reads, never as it was typed (":0000080" is 80, review C7).
	return host, strconv.Itoa(n), s3.Scheme == schemeHTTPS, nil
}

// hostLengthOK: a DNS name of 253 characters at most, and labels of 63 at most (review C7).
func hostLengthOK(host string) bool {
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) > 63 {
			return false
		}
	}
	return true
}

// looksNumeric: a name whose last label is all digits or starts with 0x is read by some resolvers as an address (2852039166, 0x7f.1, 0177.0.0.1), whatever the notation.
func looksNumeric(host string) bool {
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if strings.HasPrefix(last, "0x") {
		return true
	}
	return strings.Trim(last, "0123456789") == ""
}

// PublicHosts are the names that a Grist app serves besides its own host, which the guardrails of the platform (allowedDomains) must check too: the host of the untrusted content, the
// domain of the doc workers and the host of each worker, as the chart makes it (<name>-doc-<index>.<workersDomain>).
func PublicHosts(name, untrusted, workersDomain string, workers int32) []string {
	workers = min(workers, MaxDocWorkers)
	hosts := []string{untrusted, workersDomain}
	for i := int32(0); i < workers; i++ {
		hosts = append(hosts, fmt.Sprintf("%s-doc-%d.%s", name, i, workersDomain))
	}
	return hosts
}

// Defaults are the values that the operator sets below those of the suite release and the user: none for Grist.
func Defaults() map[string]any { return map[string]any{} }

// Effect returns what the pods of this Grist app must look like: the one image, the Secret of the boot key, and no envFrom.
func Effect(p Params) EffectParams {
	return EffectParams{Images: []string{p.Image}, BootKeySecret: GeneratedSecretName(p.Name), HomeURL: "https://" + p.Hostname, AdminEmail: p.AdminEmail, DatabaseSSLMode: p.DatabaseSSLMode,
		Expect: ExpectedFor(p)}
}
