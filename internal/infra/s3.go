/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	corev1 "k8s.io/api/core/v1"

	"github.com/startxfr/lsn-operator/internal/release"
)

// Keys of an objectStorage connection Secret, which are also the keys of the S3
// credentials Secret (connection Secret layout).
const (
	ConnectionObjectStorage = "objectStorage"
	KeyAccessKeyID          = "AWS_ACCESS_KEY_ID"
	KeySecretAccessKey      = "AWS_SECRET_ACCESS_KEY"
	keyEndpoint             = "endpoint"
	keyRegion               = "region"
	keyBucket               = "bucket"
	keySignatureVersion     = "signatureVersion"
)

// BrowserUploadApps upload from the browser with presigned PUT requests, so their bucket
// needs a CORS rule for the app origin. Docs uploads through its backend.
var BrowserUploadApps = []string{release.AppDrive, release.AppMessages}

// S3Target is an S3 service and the credentials of the apps.
type S3Target struct {
	// Endpoint is a URL, such as https://s3.eu-west-3.amazonaws.com.
	Endpoint         string
	Region           string
	AccessKeyID      string
	SecretAccessKey  string
	SignatureVersion string
	// AllowLocal lets the check dial loopback and link-local addresses. Only the tests set it: a team writes the endpoint, and the
	// operator must not call the metadata service, the API server on the loopback or a port of its own host for it.
	AllowLocal bool
	// OneTry makes the probe one request for each question, where the library tries up to ten times. A team writes the endpoint, and a
	// probe of a host that it named must not be ten requests; what the admin wrote keeps the retries of the library.
	OneTry bool
	// RequireS3 refuses an answer that is not the answer of an S3 service: one with neither x-amz-request-id nor x-amz-bucket-region. With no
	// list of services, the endpoint of a team can be any HTTP host of the network, and a 200 or a 404 of a web server is no bucket.
	RequireS3 bool
	// CheckVersioning also reads the versioning of the bucket. It is asked of the documents bucket of Grist only (ADR-0031): the
	// snapshots of a document are the versions of its object. The operator reads it with the keys of the app; it never sets it.
	CheckVersioning bool
}

// Versioning is what a bucket says of its versioning.
type Versioning uint8

const (
	// VersioningNotAsked: the check did not read it.
	VersioningNotAsked Versioning = iota
	// VersioningEnabled: the bucket keeps the versions of its objects.
	VersioningEnabled
	// VersioningOff: the bucket never had versioning, or it is suspended.
	VersioningOff
	// VersioningUnreadable: the keys cannot read it.
	VersioningUnreadable
)

// S3Bucket is what the operator checks on a bucket.
type S3Bucket struct {
	Exists bool
	// Versioning is read when the target asks for it, and the bucket exists.
	Versioning Versioning
	// CORS lists the CORS rules, nil when the bucket has none.
	CORS []CORSRule
	// CORSError is why the CORS rules could not be read, such as a missing
	// s3:GetBucketCORS permission, while the bucket exists.
	CORSError error
}

// CORSRule is one CORS rule of a bucket.
type CORSRule struct {
	AllowedOrigins []string `json:"AllowedOrigins"`
	AllowedMethods []string `json:"AllowedMethods"`
	AllowedHeaders []string `json:"AllowedHeaders,omitempty"`
	ExposeHeaders  []string `json:"ExposeHeaders,omitempty"`
}

// S3InspectFunc reads a bucket, and its CORS rules when cors is true. The error never
// contains the secret key.
type S3InspectFunc func(ctx context.Context, t S3Target, bucket string, cors bool) (S3Bucket, error)

// S3Inspect reads a bucket as the apps address it: path-style, on the endpoint.
func S3Inspect(ctx context.Context, t S3Target, bucket string, cors bool) (S3Bucket, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	u, err := url.Parse(t.Endpoint)
	// The endpoint is written by a team and can hold credentials: nothing of it is echoed.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return S3Bucket{}, errors.New("the endpoint is not an http or https URL without a user name")
	}
	// A host that a team wrote is a name that it may use, and is resolved as it is written (ForTeam); any other is as it is.
	name, err := resolveName(ctx, u.Hostname())
	if err != nil {
		return S3Bucket{}, err
	}
	if err := CheckHost(ctx, name, t.AllowLocal); err != nil {
		return S3Bucket{}, err
	}
	creds := credentials.NewStaticV4(t.AccessKeyID, t.SecretAccessKey, "")
	if t.SignatureVersion == "s3v2" {
		creds = credentials.NewStaticV2(t.AccessKeyID, t.SecretAccessKey, "")
	}
	transport, err := minio.DefaultTransport(u.Scheme == schemeHTTPS)
	if err != nil {
		return S3Bucket{}, err
	}
	// A server that does not answer holds the worker of the reconcile: each step is short, and the whole probe is bounded by
	// checkTimeout. Nothing is kept open after it.
	transport.TLSHandshakeTimeout, transport.ResponseHeaderTimeout = probeStepTimeout, probeStepTimeout
	transport.MaxResponseHeaderBytes = maxResponseHeaders
	defer transport.CloseIdleConnections()
	// The address is checked when it is dialled, after the name is resolved (ADR-0024, review of lsn-security). The proxy of the
	// environment of the operator, if the request goes through one, is the only address that the dial lets through unchecked.
	transport.Proxy = proxyFromEnvironment
	proxy := proxyAddress(transport, u)
	transport.DialContext = teamDial(ctx, guardedDialContext(t.AllowLocal, proxy), proxy)
	shape := &s3Shape{RoundTripper: boundedBodies{transport}}
	options := &minio.Options{
		Creds: creds, Secure: u.Scheme == schemeHTTPS, Region: t.Region, BucketLookup: minio.BucketLookupPath, Transport: shape,
	}
	if t.OneTry { // the library retries a network error or a 5xx up to ten times
		options.MaxRetries = 1
	}
	client, err := minio.New(u.Host, options)
	if err != nil {
		return S3Bucket{}, err
	}
	var b S3Bucket
	exists, err := client.BucketExists(ctx, bucket)
	if t.RequireS3 && err == nil && !shape.s3() {
		return S3Bucket{}, errNotS3
	}
	if b.Exists = exists; err != nil || !b.Exists {
		return b, err
	}
	if cors {
		readCORS(ctx, client, bucket, &b)
	}
	if t.CheckVersioning {
		// What the keys cannot read is its own answer, not a failure of the check, as for the CORS rules.
		switch cfg, err := client.GetBucketVersioning(ctx, bucket); {
		case err != nil:
			b.Versioning = VersioningUnreadable
		case cfg.Enabled():
			b.Versioning = VersioningEnabled
		default:
			b.Versioning = VersioningOff
		}
	}
	return b, nil
}

// readCORS reads the CORS rules of a bucket into b.
func readCORS(ctx context.Context, client *minio.Client, bucket string, b *S3Bucket) {
	cfg, err := client.GetBucketCors(ctx, bucket)
	if err != nil {
		b.CORSError = err
		return
	}
	if cfg == nil {
		return
	}
	for _, r := range cfg.CORSRules {
		b.CORS = append(b.CORS, CORSRule{AllowedOrigins: r.AllowedOrigin, AllowedMethods: r.AllowedMethod,
			AllowedHeaders: r.AllowedHeader, ExposeHeaders: r.ExposeHeader})
	}
}

// maxResponseBody is the most that a check reads of the answer of a service that a team writes (the answers that a check needs are a
// few lines of XML: the library reads the whole of what is sent, a server can send a gigabyte), and maxResponseHeaders of its headers.
const (
	maxResponseBody    = 256 << 10
	maxResponseHeaders = 64 << 10
)

// errNotS3 is what a check says of an answer that no S3 service gave.
var errNotS3 = errors.New("the answer is not the answer of an S3 service")

// s3Shape sees whether any answer carried a header that a server of S3 sets (x-amz-request-id, or x-amz-bucket-region): what a web
// server of the network answers does not.
type s3Shape struct {
	http.RoundTripper
	amz atomic.Bool
}

func (s *s3Shape) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.RoundTripper.RoundTrip(req)
	if resp != nil && (resp.Header.Get("X-Amz-Request-Id") != "" || resp.Header.Get("X-Amz-Bucket-Region") != "") {
		s.amz.Store(true)
	}
	return resp, err
}

func (s *s3Shape) s3() bool { return s.amz.Load() }

// boundedBodies gives the answers of a transport no more than maxResponseBody bytes.
type boundedBodies struct{ http.RoundTripper }

func (b boundedBodies) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := b.RoundTripper.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, maxResponseBody), resp.Body}
	}
	return resp, err
}

// probeStepTimeout bounds the connection, the TLS handshake and the wait for the headers of a probe of an S3 service.
const probeStepTimeout = 2 * time.Second

// proxyFromEnvironment finds the proxy of the environment of the operator (HTTPS_PROXY, which OLM sets from the cluster Proxy). It is a
// variable so that a test can give one.
var proxyFromEnvironment = http.ProxyFromEnvironment

// Shorten cuts a text that a service sent, at n bytes, for a log: what a team's server answers has no limit.
func Shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// proxyAddress is the host:port of the HTTP proxy that the transport uses for a request to u, empty when it uses none.
func proxyAddress(transport *http.Transport, u *url.URL) string {
	if transport.Proxy == nil {
		return ""
	}
	p, err := transport.Proxy(&http.Request{URL: u})
	if err != nil || p == nil {
		return ""
	}
	if p.Port() != "" {
		return p.Host
	}
	port := "80"
	switch p.Scheme {
	case schemeHTTPS:
		port = "443"
	case "socks5", "socks5h":
		port = "1080"
	}
	return net.JoinHostPort(p.Hostname(), port)
}

// The fixed texts that say why a call to an S3 service failed. Whatever the error, the answer to a team is one of these four: what the
// network said (a host, an address, a port, a refused connection) stays in the log of the operator, so that an endpoint that a team
// names cannot be used to map the network of the cluster.
const (
	S3FailureTimeout     = "the service did not answer in time"
	S3FailureTLS         = "the certificate of the service is not accepted"
	S3FailureRefused     = "the service refused the credentials or the request"
	S3FailureUnreachable = "the service cannot be reached"
	// S3FailureOpen is the one text that a team reads when the platform lists no S3 service and the endpoint is one that a team wrote:
	// what the network or the service answered, down to the status of the HTTP answer, would map what the operator can reach.
	S3FailureOpen = "the service cannot be reached, or the bucket is not there"
)

// FailureClass is why a call to an S3 service failed, as one of a few fixed values: it is what a cache keeps and what a team is told,
// never the error, which can hold a megabyte of what a server of a team wrote.
type FailureClass uint8

// The classes of failure.
const (
	FailureNone FailureClass = iota
	FailureTimeout
	FailureTLS
	FailureRefused
	FailureUnreachable
)

// String is the text that a team reads for a class.
func (c FailureClass) String() string {
	switch c {
	case FailureTimeout:
		return S3FailureTimeout
	case FailureTLS:
		return S3FailureTLS
	case FailureRefused:
		return S3FailureRefused
	case FailureNone:
		return ""
	}
	return S3FailureUnreachable
}

// ClassifyS3 says which class a failure of a call to an S3 service is of.
func ClassifyS3(err error) FailureClass {
	var (
		timeout  net.Error
		x509Host x509.HostnameError
		x509CA   x509.UnknownAuthorityError
		x509Inv  x509.CertificateInvalidError
		tlsVerif *tls.CertificateVerificationError
		tlsHdr   tls.RecordHeaderError
	)
	switch {
	case err == nil:
		return FailureNone
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return FailureTimeout
	case errors.As(err, &x509Host) || errors.As(err, &x509CA) || errors.As(err, &x509Inv) || errors.As(err, &tlsVerif) ||
		errors.As(err, &tlsHdr):
		return FailureTLS
	case minio.ToErrorResponse(err).Code != "":
		return FailureRefused
	}
	return FailureUnreachable
}

// S3FailureClass says in a fixed text why a call to an S3 service failed.
func S3FailureClass(err error) string { return ClassifyS3(err).String() }

// CORSAllows tells whether one rule allows method from origin. An allowed origin may hold
// one "*" wildcard, as in S3.
func CORSAllows(rules []CORSRule, origin, method string) bool {
	for _, r := range rules {
		if containsFold(r.AllowedMethods, method) && originMatches(r.AllowedOrigins, origin) {
			return true
		}
	}
	return false
}

func originMatches(allowed []string, origin string) bool {
	for _, a := range allowed {
		prefix, suffix, wild := strings.Cut(a, "*")
		if !wild {
			if strings.EqualFold(a, origin) {
				return true
			}
			continue
		}
		o := strings.ToLower(origin)
		if len(o) >= len(prefix)+len(suffix) &&
			strings.HasPrefix(o, strings.ToLower(prefix)) && strings.HasSuffix(o, strings.ToLower(suffix)) {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// ExpectedCORS is the rule that a browser-upload bucket needs, as JSON for the status.
func ExpectedCORS(origin string) string {
	b, _ := json.Marshal([]CORSRule{{AllowedOrigins: []string{origin}, AllowedMethods: []string{"PUT"},
		AllowedHeaders: []string{"*"}, ExposeHeaders: []string{"ETag"}}})
	return string(b)
}

// ObjectStorageSecret is an objectStorage connection Secret (connection Secret layout).
func ObjectStorageSecret(namespace, name, suite, bucket string, t S3Target) *corev1.Secret {
	data := map[string][]byte{
		keyEndpoint:        []byte(t.Endpoint),
		keyBucket:          []byte(bucket),
		KeyAccessKeyID:     []byte(t.AccessKeyID),
		KeySecretAccessKey: []byte(t.SecretAccessKey),
	}
	if t.Region != "" {
		data[keyRegion] = []byte(t.Region)
	}
	if t.SignatureVersion != "" {
		data[keySignatureVersion] = []byte(t.SignatureVersion)
	}
	return &corev1.Secret{
		TypeMeta:   metaType("v1", "Secret"),
		ObjectMeta: objectMeta(namespace, name, Labels(suite)),
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
}
