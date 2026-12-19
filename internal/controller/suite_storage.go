/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package controller

import (
	"context"
	"net/url"
	"strconv"
	"time"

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
	exists     bool
	failure    infra.FailureClass
	cors       corsState
	versioning infra.Versioning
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
	// team is true when a team wrote the endpoint and the credentials in its Suite (and not the platform): its turns at the service
	// are under the backoff of its namespace, keyed on the endpoint, the access key ID and the bucket, whatever the region or the Secret
	// that it gives. waited, when it is not nil, gets how long the turn must wait when it was not given.
	team      bool
	namespace string
	waited    *time.Duration
	// own, when it is not nil, gets whether the wait is for the failures of this bucket itself (and not for the budget of the namespace).
	own *bool
	// names is true when the platform lists no S3 service and a team wrote the endpoint: the host is then a name that a team may use
	// (infra.TeamHost), and is resolved as it is written.
	names bool
	// parent is the context of the reconcile, which holds no deadline of the pass: a call of a team that callRoom let start runs under its
	// own timeout, so that the deadline of the pass never cuts it (a cut is free, and a team could use it to make a target cost nothing).
	parent context.Context
}

// verdict asks the service, or says why it did not: the answer is cut down to a storedBucket before it is kept, and what the network or
// the service said goes to the log of the operator, cut short, with the endpoint as the platform lists it, never its credentials.
func (p storageProbe) verdict(ctx context.Context) (storedBucket, probeStatus) {
	if !budgetLeft(ctx) || p.team && !callRoom(ctx) {
		return storedBucket{}, probeDeferred
	}
	if p.team {
		p.target.OneTry = true
		p.target.RequireS3 = p.names
		if p.parent == nil {
			p.parent = ctx
		}
		turn, wait, state := beginS3(p.namespace, p.target.Endpoint, p.target.AccessKeyID, p.bucket)
		switch state {
		case beginBusy:
			return storedBucket{}, probeDeferred
		case beginWait, beginSpent:
			// Not asked: no answer, none kept, and the wait is shown as a wait. This bucket waits for its own failures or for the budget of
			// the namespace; the others that the same key opens are not put off by it.
			if p.waited != nil {
				*p.waited = wait
			}
			if p.own != nil {
				*p.own = turn.own
			}
			return storedBucket{}, probeDeferred
		}
		ended := false
		defer func() {
			if !ended {
				turn.panicked() // released, and charged as a failure of the service
			}
		}()
		callCtx, cancel := context.WithTimeout(p.parent, teamCallTimeout)
		defer cancel()
		if p.names {
			callCtx = infra.ForTeam(callCtx, p.namespace)
		}
		turn.chargeNotThere = true // a bucket that is not there is a failure of the team that guessed it: a 404 is never free (a name oracle)
		b, err := p.inspect(callCtx, p.target, p.bucket, p.browser)
		ended = true
		turn.end(p.parent, err, b.Exists)
		return p.settle(ctx, b, err)
	}
	b, err := p.inspect(ctx, p.target, p.bucket, p.browser)
	return p.settle(ctx, b, err)
}

// settle cuts what the service said down to a verdict.
func (p storageProbe) settle(ctx context.Context, b infra.S3Bucket, err error) (storedBucket, probeStatus) {
	if err != nil {
		logf.FromContext(ctx).Info("cannot read a bucket of the external object storage", "bucket", infra.Shorten(p.bucket, 64),
			"endpoint", infra.EndpointLabel(p.target.Endpoint), "error", infra.Shorten(err.Error(), logTextMax))
		return storedBucket{failure: infra.ClassifyS3(err)}, probeDone
	}
	v := storedBucket{exists: b.Exists, cors: corsNotAsked}
	if b.Exists && p.target.CheckVersioning {
		v.versioning = b.Versioning
	}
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
		p.target.Region, p.target.SignatureVersion, strconv.FormatBool(p.target.CheckVersioning))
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
