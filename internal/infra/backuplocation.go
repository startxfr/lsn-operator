/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	lasuitev1alpha1 "github.com/startxfr/lsn-operator/api/v1alpha1"
)

// The schemes of an S3 endpoint, whose default port is left out when two endpoints are compared.
const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// awsHost matches the endpoints of the AWS S3 of the commercial partition, in the forms that AWS documents: the global one, the
// regional ones (with a dot or a dash) and the dual-stack ones. It matches nothing else under amazonaws.com: not the load balancers
// that a tenant names, not the virtual hosts of a bucket, not the China partition (amazonaws.com.cn) nor the GovCloud regions, which
// are other services where a bucket name is not the same one.
var awsHost = regexp.MustCompile(`^s3((\.dualstack)?\.|-)(` + awsRegion + `)\.amazonaws\.com$|^s3\.amazonaws\.com$`)

// awsRegion is the name of a region of the commercial partition, such as eu-west-3.
const awsRegion = `(af|ap|ca|eu|il|me|mx|sa|us)(-[a-z]+)+-[0-9]`

// IsAWS tells whether a host is the S3 of AWS.
func IsAWS(host string) bool {
	host = strings.ToLower(host)
	return awsHost.MatchString(host) && !strings.Contains(host, "-gov-")
}

// The longest destination and endpoint that are read: the API limits them to the same sizes, and nothing longer is remembered.
const (
	maxDestinationLength = 1024
	maxEndpointLength    = 2048
	// maxAppliedExtra is what the destination of an object store of v0.10 holds more than the settings of a team: the namespace and the
	// name that it added.
	maxAppliedExtra = 512
	// shownDestination is how much of a destination goes back to a team in a message.
	shownDestination = 128
)

// bucketName is the name of a bucket of S3 (3 to 63 characters: lower-case letters, digits, dots and dashes, starting and ending
// with a letter or a digit). A name that is not one is refused before any request, so that the answer for a name that no service
// accepts is never asked, nor remembered.
var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// BackupLocation is where a backup destination writes: an S3 service, a bucket, and a path in it. The endpoint and the bucket
// are normalised, so that two destinations that name the same bucket compare equal: upper or lower case, a trailing slash, the
// default port of the scheme. An empty endpoint is AWS.
type BackupLocation struct {
	Endpoint, Bucket, Path string
}

// SameBucket tells whether two locations are in one bucket of one service, whatever their paths.
func (l BackupLocation) SameBucket(o BackupLocation) bool {
	return l.Bucket == o.Bucket && l.Endpoint == o.Endpoint
}

// ValidBucketName tells whether a name is one that S3 accepts for a new bucket (3 to 63 characters, lower-case letters, digits, dots
// and dashes, starting and ending with a letter or a digit).
func ValidBucketName(name string) bool { return bucketName.MatchString(name) }

// MaxBucketName is the longest name of a bucket that any S3 service has accepted (255 characters, in the old us-east-1 and in Ceph).
const MaxBucketName = 255

// ParseBackupLocation reads the destination and the endpoint of the backup settings that a team writes now: the bucket must be a name
// that S3 accepts, so that a name that no service accepts is never asked, nor remembered. What is already applied is read with
// ParseAppliedLocation.
func ParseBackupLocation(destinationPath, endpointURL string) (BackupLocation, error) {
	return parseLocation(destinationPath, endpointURL, true)
}

// ParseAppliedLocation reads a destination that is already applied (the record of the operator, the object store that it made, or the
// one of v0.10) with the bounds on its length but without the rule on the name of the bucket: a database that backs up to a bucket
// that an older service accepted (an underscore, more than 63 characters) is never refused, nor is its object store lost, for a rule
// that came later.
func ParseAppliedLocation(destinationPath, endpointURL string) (BackupLocation, error) {
	return parseLocation(destinationPath, endpointURL, false)
}

func parseLocation(destinationPath, endpointURL string, strict bool) (BackupLocation, error) {
	limit := maxDestinationLength
	if !strict {
		limit += maxAppliedExtra
	}
	if len(destinationPath) > limit || len(endpointURL) > maxEndpointLength {
		return BackupLocation{}, errors.New("the destination or the endpoint of the backups is too long")
	}
	rest, ok := strings.CutPrefix(strings.TrimSpace(destinationPath), "s3://")
	if !ok {
		return BackupLocation{}, fmt.Errorf("the destination %q does not start with s3://", Shorten(destinationPath, shownDestination))
	}
	bucket, path, _ := strings.Cut(rest, "/")
	bucket = strings.TrimSpace(bucket)
	if strict && bucket != strings.ToLower(bucket) {
		// The service asks for the lower-case name and the plugin of the backups for the one that is written: two names for one bucket.
		return BackupLocation{}, errors.New("the bucket of the backups must be written in lower case: S3 names have no upper-case letter")
	}
	bucket = strings.ToLower(bucket)
	switch {
	case bucket == "":
		return BackupLocation{}, fmt.Errorf("the destination %q names no bucket", Shorten(destinationPath, shownDestination))
	case strict && !bucketName.MatchString(bucket):
		return BackupLocation{}, fmt.Errorf("the destination %q does not name a bucket of S3: a name has 3 to 63 characters, "+
			"lower-case letters, digits, dots and dashes", Shorten(destinationPath, shownDestination))
	}
	endpoint := ""
	if e := strings.TrimSpace(endpointURL); e != "" {
		u, err := url.Parse(e)
		switch {
		case err != nil || u.Host == "":
			// Nothing of the endpoint is echoed: it can hold credentials.
			return BackupLocation{}, errors.New("the endpoint of the backups is not a URL")
		case u.User != nil:
			return BackupLocation{}, errors.New("the endpoint of the backups must not hold a user name or a password")
		}
		host := canonicalHost(u)
		if u.Scheme == schemeHTTPS && IsAWS(u.Hostname()) && strings.TrimRight(u.Path, "/") == "" && u.Port() == "" {
			// A bucket of AWS has one name in all the regions: every endpoint of AWS is the same place as none.
			return BackupLocation{Bucket: bucket, Path: strings.Trim(path, "/")}, nil
		}
		endpoint = strings.ToLower(u.Scheme) + "://" + host + strings.TrimRight(u.Path, "/")
	}
	return BackupLocation{Endpoint: endpoint, Bucket: bucket, Path: strings.Trim(path, "/")}, nil
}

// canonicalHost is the host of a URL in lower case, with its port unless it is the default of the scheme.
func canonicalHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 address
	}
	if p := u.Port(); p != "" && !isDefaultPort(u.Scheme, p) {
		host += ":" + p
	}
	return host
}

// EndpointKey is an endpoint written in one way, whatever its case, a trailing slash or its default port, that keeps every AWS region
// apart: the answer of a service for one endpoint is never taken for the answer for another. A user name and a password are never
// in it. What does not parse, or names no host, is never returned as it is (it can be "KEY:SECRET@host"): it becomes a hash, which
// keeps two such texts apart and says nothing of either.
func EndpointKey(endpoint string) string {
	e := strings.TrimSpace(endpoint)
	u, err := url.Parse(e)
	if err != nil || u.Host == "" {
		sum := sha256.Sum256([]byte(e))
		return "unreadable:" + hex.EncodeToString(sum[:8])
	}
	return strings.ToLower(u.Scheme) + "://" + canonicalHost(u) + strings.TrimRight(u.Path, "/")
}

// EndpointLabel is an endpoint as the log of the operator says it: the scheme and the host, never a path, a query or a user name that a
// team wrote (a path can be a key), and the hash of EndpointKey for what does not parse.
func EndpointLabel(endpoint string) string {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Host == "" {
		return EndpointKey(endpoint)
	}
	return strings.ToLower(u.Scheme) + "://" + canonicalHost(u)
}

// BackupSettingsLocation is the location of the settings of a Suite or a platform.
func BackupSettingsLocation(b lasuitev1alpha1.DatabaseBackup) (BackupLocation, error) {
	return ParseBackupLocation(b.DestinationPath, b.EndpointURL)
}

// isDefaultPort tells whether port is the one that scheme uses when the URL names none.
func isDefaultPort(scheme, port string) bool {
	return scheme == schemeHTTPS && port == "443" || scheme == schemeHTTP && port == "80"
}

// BackupEndpointAllowed tells whether the platform lets a database write its backups to a service. With no list, only AWS is allowed.
// With a list, only what it names is: AWS too, which the list names with https://s3.amazonaws.com (that covers its regional hosts).
func BackupEndpointAllowed(want BackupLocation, allowed []string) bool {
	if len(allowed) == 0 {
		return want.Endpoint == ""
	}
	return EndpointListed(want.Endpoint, allowed)
}

// anyBucket is a destination that names no bucket of a team: only the endpoint of an address is read with it.
const anyBucket = "s3://endpoint-only"

// EndpointListed tells whether an endpoint, as a URL, is one of the list, whatever the case, a trailing slash or the default port.
// Scheme, host and port must be the same: a plain-HTTP host is not the HTTPS one that is listed.
func EndpointListed(endpoint string, list []string) bool {
	want, err := ParseBackupLocation(anyBucket, endpoint)
	if err != nil {
		return false
	}
	for _, a := range list {
		if loc, err := ParseBackupLocation(anyBucket, a); err == nil && loc.Endpoint == want.Endpoint {
			return true
		}
	}
	return false
}
