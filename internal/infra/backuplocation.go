/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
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

// ParseBackupLocation reads the destination and the endpoint of backup settings.
func ParseBackupLocation(destinationPath, endpointURL string) (BackupLocation, error) {
	if len(destinationPath) > maxDestinationLength || len(endpointURL) > maxEndpointLength {
		return BackupLocation{}, errors.New("the destination or the endpoint of the backups is too long")
	}
	rest, ok := strings.CutPrefix(strings.TrimSpace(destinationPath), "s3://")
	if !ok {
		return BackupLocation{}, fmt.Errorf("the destination %q does not start with s3://", destinationPath)
	}
	bucket, path, _ := strings.Cut(rest, "/")
	bucket = strings.ToLower(strings.TrimSpace(bucket))
	if bucket == "" {
		return BackupLocation{}, fmt.Errorf("the destination %q names no bucket", destinationPath)
	}
	if !bucketName.MatchString(bucket) {
		return BackupLocation{}, fmt.Errorf("the destination %q does not name a bucket of S3: a name has 3 to 63 characters, "+
			"lower-case letters, digits, dots and dashes", destinationPath)
	}
	endpoint := ""
	if e := strings.TrimSpace(endpointURL); e != "" {
		u, err := url.Parse(e)
		if err != nil || u.Host == "" {
			return BackupLocation{}, fmt.Errorf("the endpoint %q is not a URL", endpointURL)
		}
		host := strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]" // an IPv6 address
		}
		if p := u.Port(); p != "" && !isDefaultPort(u.Scheme, p) {
			host += ":" + p
		}
		if u.Scheme == schemeHTTPS && IsAWS(host) && strings.TrimRight(u.Path, "/") == "" && u.Port() == "" {
			// A bucket of AWS has one name in all the regions: every endpoint of AWS is the same place as none.
			return BackupLocation{Bucket: bucket, Path: strings.Trim(path, "/")}, nil
		}
		endpoint = strings.ToLower(u.Scheme) + "://" + host + strings.TrimRight(u.Path, "/")
	}
	return BackupLocation{Endpoint: endpoint, Bucket: bucket, Path: strings.Trim(path, "/")}, nil
}

// BackupSettingsLocation is the location of the settings of a Suite or a platform.
func BackupSettingsLocation(b lasuitev1alpha1.DatabaseBackup) (BackupLocation, error) {
	return ParseBackupLocation(b.DestinationPath, b.EndpointURL)
}

// isDefaultPort tells whether port is the one that scheme uses when the URL names none.
func isDefaultPort(scheme, port string) bool {
	return scheme == schemeHTTPS && port == "443" || scheme == schemeHTTP && port == "80"
}

// BackupEndpointAllowed tells whether the endpoint of a backup is AWS, which is always allowed, or one that the platform lists.
func BackupEndpointAllowed(want BackupLocation, allowed []string) bool {
	return want.Endpoint == "" || EndpointListed(want.Endpoint, allowed)
}

// IsAWSEndpoint tells whether an endpoint, as a URL, is the S3 of AWS (HTTPS, the commercial partition).
func IsAWSEndpoint(endpoint string) bool {
	loc, err := ParseBackupLocation(anyBucket, endpoint)
	return err == nil && strings.TrimSpace(endpoint) != "" && loc.Endpoint == ""
}

// NormalizedEndpoint is an endpoint written in one way, whatever its case, a trailing slash or its default port, and empty for AWS;
// what does not parse is returned as it is.
func NormalizedEndpoint(endpoint string) string {
	if loc, err := ParseBackupLocation(anyBucket, endpoint); err == nil {
		return loc.Endpoint
	}
	return endpoint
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
