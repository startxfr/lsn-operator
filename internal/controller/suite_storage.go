/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"net/url"
	"strconv"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/startxfr/lsn-operator/internal/infra"
)

// corsState is what the CORS rules of a bucket of a browser upload say about the origin of its app.
type corsState uint8

const (
	// corsNotAsked: the app does not upload from the browser.
	corsNotAsked corsState = iota
	// corsOK: a rule allows PUT from the origin.
	corsOK
	// corsUnreadable: the credentials cannot read the rules.
	corsUnreadable
	// corsMissing: no rule allows PUT from the origin.
	corsMissing
)

// storedBucket is what a service said about a bucket of the external object storage, as a verdict of a fixed size: whether the bucket
// is there, why the call failed, and what its CORS rules say about the origin of the app. It never holds an error, a body or the
// rules, which a server that a team writes can make as long as it likes.
type storedBucket struct {
	exists  bool
	failure infra.FailureClass
	cors    corsState
}

// checkedStorage is what the services of the external object storage said, at most once in a while for a bucket and a Secret, and
// at most bucketCheckPerNamespace of them for a namespace. A probe that panics is a failure of the service.
var checkedStorage = newAnswers(storedBucket{failure: infra.FailureUnreachable})

// storageProbe is what the operator asks of a bucket of the external object storage.
type storageProbe struct {
	inspect infra.S3InspectFunc
	target  infra.S3Target
	bucket  string
	// browser is true when the app uploads from the browser, and origin is then what its CORS rule must allow.
	browser bool
	origin  string
}

// verdict asks the service, or says why it did not: the answer is cut down to a storedBucket before it is kept, and what the network or
// the service said goes to the log of the operator, cut short, with the endpoint as the platform lists it, never its credentials.
func (p storageProbe) verdict(ctx context.Context) (storedBucket, probeStatus) {
	if !budgetLeft(ctx) {
		return storedBucket{}, probeDeferred
	}
	b, err := p.inspect(ctx, p.target, p.bucket, p.browser)
	if err != nil {
		logf.FromContext(ctx).Info("cannot read a bucket of the external object storage", "bucket", infra.Shorten(p.bucket, 64),
			"endpoint", infra.EndpointLabel(p.target.Endpoint), "error", infra.Shorten(err.Error(), logTextMax))
		return storedBucket{failure: infra.ClassifyS3(err)}, probeDone
	}
	v := storedBucket{exists: b.Exists, cors: corsNotAsked}
	if !b.Exists || !p.browser {
		return v, probeDone
	}
	switch {
	case b.CORSError != nil:
		logf.FromContext(ctx).Info("cannot read the CORS rules of a bucket", "bucket", infra.Shorten(p.bucket, 64),
			"error", infra.Shorten(b.CORSError.Error(), logTextMax))
		v.cors = corsUnreadable
	case !infra.CORSAllows(b.CORS, p.origin, "PUT"):
		v.cors = corsMissing
	default:
		v.cors = corsOK
	}
	return v, probeDone
}

// storageKey is the key of the answer for a bucket: everything that changes what the service says, so that the answer for one is never
// served for another, and the namespace, the Secret and the endpoint as it is written, which a team cannot vary without it counting
// against its own entries.
func storageKey(namespace, secret string, p storageProbe) string {
	return bucketKey(namespace, secret, infra.EndpointKey(p.target.Endpoint), p.bucket, strconv.FormatBool(p.browser), p.origin,
		p.target.Region, p.target.SignatureVersion)
}

// externalEndpointRefusal says why the endpoint of an external object storage is not read, or nothing: too long, or with a user name
// and a password. It never echoes the endpoint, which a team writes.
func externalEndpointRefusal(endpoint string) string {
	if len(endpoint) > 2048 {
		return "the endpoint of the external object storage is too long"
	}
	u, err := url.Parse(endpoint)
	switch {
	case err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https":
		// "KEY:SECRET@host" is read as a scheme and an opaque part, with no host and no user: it is refused here, whatever it holds.
		return "the endpoint of the external object storage is not an http or https URL"
	case u.User != nil:
		return "the endpoint of the external object storage must not hold a user name or a password"
	}
	return ""
}
