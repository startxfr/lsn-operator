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
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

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
}

// S3Bucket is what the operator checks on a bucket.
type S3Bucket struct {
	Exists bool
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
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return S3Bucket{}, fmt.Errorf("endpoint %q is not an http or https URL", t.Endpoint)
	}
	if err := CheckHost(ctx, u.Hostname(), t.AllowLocal); err != nil {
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
	// The address is checked when it is dialled, after the name is resolved (ADR-0024, review of lsn-security). The proxy of the
	// environment, if the request goes through one, is the only address that the dial lets through unchecked.
	transport.DialContext = guardedDialContext(t.AllowLocal, proxyAddress(transport, u))
	client, err := minio.New(u.Host, &minio.Options{
		Creds: creds, Secure: u.Scheme == schemeHTTPS, Region: t.Region, BucketLookup: minio.BucketLookupPath, Transport: transport,
	})
	if err != nil {
		return S3Bucket{}, err
	}
	var b S3Bucket
	if b.Exists, err = client.BucketExists(ctx, bucket); err != nil || !b.Exists || !cors {
		return b, err
	}
	cfg, err := client.GetBucketCors(ctx, bucket)
	if err != nil {
		b.CORSError = err
		return b, nil
	}
	if cfg == nil {
		return b, nil
	}
	for _, r := range cfg.CORSRules {
		b.CORS = append(b.CORS, CORSRule{AllowedOrigins: r.AllowedOrigin, AllowedMethods: r.AllowedMethod,
			AllowedHeaders: r.AllowedHeader, ExposeHeaders: r.ExposeHeader})
	}
	return b, nil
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
)

// S3FailureClass says in a fixed text why a call to an S3 service failed.
func S3FailureClass(err error) string {
	var (
		timeout  net.Error
		x509Host x509.HostnameError
		x509CA   x509.UnknownAuthorityError
		x509Inv  x509.CertificateInvalidError
		tlsVerif *tls.CertificateVerificationError
		tlsHdr   tls.RecordHeaderError
	)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return S3FailureTimeout
	case errors.As(err, &x509Host) || errors.As(err, &x509CA) || errors.As(err, &x509Inv) || errors.As(err, &tlsVerif) ||
		errors.As(err, &tlsHdr):
		return S3FailureTLS
	case minio.ToErrorResponse(err).Code != "":
		return S3FailureRefused
	}
	return S3FailureUnreachable
}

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
