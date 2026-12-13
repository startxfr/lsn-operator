/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"strings"
	"testing"
)

func TestParseBackupLocation(t *testing.T) {
	for _, tc := range []struct {
		name, dest, endpoint string
		want                 BackupLocation
		fails                bool
	}{
		{name: "a bucket", dest: "s3://backups", want: BackupLocation{Bucket: "backups"}},
		{name: "a bucket with a trailing slash", dest: "s3://backups/", want: BackupLocation{Bucket: "backups"}},
		{name: "the case of the bucket", dest: "s3://Backups", want: BackupLocation{Bucket: "backups"}},
		{name: "a path", dest: "s3://backups/lab/suite/", want: BackupLocation{Bucket: "backups", Path: "lab/suite"}},
		{name: "spaces around", dest: " s3://backups ", want: BackupLocation{Bucket: "backups"}},
		{name: "an endpoint", dest: "s3://bkt", endpoint: "https://S3.Example.com/",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.example.com"}},
		{name: "the default port of https", dest: "s3://bkt", endpoint: "https://s3.example.com:443",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.example.com"}},
		{name: "the default port of http", dest: "s3://bkt", endpoint: "http://minio:80/",
			want: BackupLocation{Bucket: "bkt", Endpoint: "http://minio"}},
		{name: "another port", dest: "s3://bkt", endpoint: "http://minio:9000",
			want: BackupLocation{Bucket: "bkt", Endpoint: "http://minio:9000"}},
		{name: "a path of the endpoint", dest: "s3://bkt", endpoint: "https://host/s3/",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://host/s3"}},
		{name: "an IPv6 endpoint", dest: "s3://bkt", endpoint: "https://[2001:DB8::1]:9000",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://[2001:db8::1]:9000"}},
		{name: "the global AWS endpoint is AWS", dest: "s3://bkt", endpoint: "https://s3.amazonaws.com",
			want: BackupLocation{Bucket: "bkt"}},
		{name: "a regional AWS endpoint is AWS", dest: "s3://bkt", endpoint: "https://s3.eu-west-3.amazonaws.com/",
			want: BackupLocation{Bucket: "bkt"}},
		{name: "the dual-stack AWS endpoint is AWS", dest: "s3://bkt", endpoint: "https://s3.dualstack.eu-west-3.amazonaws.com",
			want: BackupLocation{Bucket: "bkt"}},
		{name: "the old dashed AWS endpoint is AWS", dest: "s3://bkt", endpoint: "https://s3-eu-west-1.amazonaws.com",
			want: BackupLocation{Bucket: "bkt"}},
		{name: "plain HTTP to AWS is not AWS: it goes through the list like any endpoint", dest: "s3://bkt", endpoint: "http://s3.amazonaws.com",
			want: BackupLocation{Bucket: "bkt", Endpoint: "http://s3.amazonaws.com"}},
		{name: "plain HTTP to a regional AWS endpoint is not AWS either", dest: "s3://bkt", endpoint: "http://s3.eu-west-3.amazonaws.com",
			want: BackupLocation{Bucket: "bkt", Endpoint: "http://s3.eu-west-3.amazonaws.com"}},
		{name: "a tenant-named load balancer of AWS is not AWS", dest: "s3://bkt", endpoint: "https://evil-123.eu-west-3.elb.amazonaws.com",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://evil-123.eu-west-3.elb.amazonaws.com"}},
		{name: "a virtual host of a bucket is not the endpoint", dest: "s3://bkt", endpoint: "https://b.s3.eu-west-3.amazonaws.com",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://b.s3.eu-west-3.amazonaws.com"}},
		{name: "the China partition is not AWS", dest: "s3://bkt", endpoint: "https://s3.cn-north-1.amazonaws.com.cn",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.cn-north-1.amazonaws.com.cn"}},
		{name: "GovCloud is not AWS", dest: "s3://bkt", endpoint: "https://s3.us-gov-west-1.amazonaws.com",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.us-gov-west-1.amazonaws.com"}},
		{name: "a region that is not one is not AWS", dest: "s3://bkt", endpoint: "https://s3.my-thing.amazonaws.com",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.my-thing.amazonaws.com"}},
		{name: "AWS on another port is not the AWS of the default", dest: "s3://bkt", endpoint: "https://s3.eu-west-3.amazonaws.com:8443",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.eu-west-3.amazonaws.com:8443"}},
		{name: "a service that only looks like AWS is not", dest: "s3://bkt", endpoint: "https://s3.amazonaws.com.evil.example",
			want: BackupLocation{Bucket: "bkt", Endpoint: "https://s3.amazonaws.com.evil.example"}},
		{name: "no scheme", dest: "backups", fails: true},
		{name: "no bucket", dest: "s3:///path", fails: true},
		{name: "a bad endpoint", dest: "s3://bkt", endpoint: "not a url", fails: true},
		{name: "a name that is too short", dest: "s3://ab", fails: true},
		{name: "the shortest name", dest: "s3://abc", want: BackupLocation{Bucket: "abc"}},
		{name: "the longest name", dest: "s3://" + strings.Repeat("a", 63), want: BackupLocation{Bucket: strings.Repeat("a", 63)}},
		{name: "a name that is too long", dest: "s3://" + strings.Repeat("a", 64), fails: true},
		{name: "a name of a megabyte", dest: "s3://" + strings.Repeat("a", 1<<20), fails: true},
		{name: "a character that no bucket has", dest: "s3://my_bucket", fails: true},
		{name: "a name that starts with a dash", dest: "s3://-bucket", fails: true},
		{name: "a name that ends with a dot", dest: "s3://bucket.", fails: true},
		{name: "a path that makes the destination longer than 1024 characters", dest: "s3://bkt/" + strings.Repeat("p", 1100), fails: true},
		{name: "an endpoint of more than 2048 characters", dest: "s3://bkt", endpoint: "https://" + strings.Repeat("a", 2048), fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseBackupLocation(tc.dest, tc.endpoint)
			if (err != nil) != tc.fails {
				t.Fatalf("error %v, want failure %v", err, tc.fails)
			}
			if err == nil && got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSameBucket(t *testing.T) {
	a, _ := ParseBackupLocation("s3://Backups/one", "https://S3.example.com/")
	b, _ := ParseBackupLocation("s3://backups", "https://s3.example.com:443")
	c, _ := ParseBackupLocation("s3://backups", "https://other.example.com")
	d, _ := ParseBackupLocation("s3://backups2", "https://s3.example.com")
	if !a.SameBucket(b) {
		t.Error("the same bucket, written two ways, is not the same")
	}
	if a.SameBucket(c) || a.SameBucket(d) {
		t.Error("another service or another bucket is the same")
	}
}

// TestTheAWSHostIsReadOnce checks that the case of a host does not decide whether it is AWS, nor the region that it holds.
func TestTheAWSHostIsReadOnce(t *testing.T) {
	for host, want := range map[string]bool{
		"s3.amazonaws.com": true, "S3.AmazonAWS.com": true, "s3.eu-west-3.amazonaws.com": true, "S3.EU-West-3.amazonaws.com": true,
		"s3.US-GOV-west-1.amazonaws.com": false, "s3.us-gov-west-1.amazonaws.com": false, "s3.example.com": false,
	} {
		if got := IsAWS(host); got != want {
			t.Errorf("IsAWS(%s) = %v, want %v", host, got, want)
		}
	}
}

// TestEndpointListed checks that a service is the listed one only when the scheme, the host and the port are the same: not a longer
// host, another port, a path, another scheme, and not a port that is no port.
func TestEndpointListed(t *testing.T) {
	list := []string{"https://s3.example.com", "http://minio.storage.svc:9000/"}
	for endpoint, want := range map[string]bool{
		"https://s3.example.com": true, "https://S3.Example.com/": true, "https://s3.example.com:443": true,
		"http://minio.storage.svc:9000":   true,
		"https://s3.example.com.evil.com": false, "https://evil.s3.example.com": false, "https://s3.example.com:8443": false,
		"https://s3.example.com/x": false, "http://s3.example.com": false, "https://minio.storage.svc:9000": false,
		"http://minio.storage.svc:90001": false, "http://minio.storage.svc": false, "http://minio.storage.svc:900": false,
		"https://s3.example.co": false, "https://s3.example.com@evil.com": false, "": false, "not a url": false,
	} {
		if got := EndpointListed(endpoint, list); got != want {
			t.Errorf("EndpointListed(%q) = %v, want %v", endpoint, got, want)
		}
	}
	if EndpointListed("https://s3.example.com", nil) {
		t.Error("an empty list lists nothing")
	}
}

func TestIsAWSEndpoint(t *testing.T) {
	for endpoint, want := range map[string]bool{
		"https://s3.amazonaws.com": true, "https://s3.eu-west-3.amazonaws.com/": true, "": false, "  ": false,
		"http://s3.eu-west-3.amazonaws.com": false, "https://s3.eu-west-3.amazonaws.com.evil.example": false,
		"https://s3.example.com": false, "minio:9000": false, "https://s3.us-gov-west-1.amazonaws.com": false,
	} {
		if got := IsAWSEndpoint(endpoint); got != want {
			t.Errorf("IsAWSEndpoint(%q) = %v, want %v", endpoint, got, want)
		}
	}
}

// TestTheEndpointIsWrittenOneWay checks that the spellings of one endpoint are one key of the answers.
func TestTheEndpointIsWrittenOneWay(t *testing.T) {
	for _, same := range []string{"https://S3.Example.com/", "https://s3.example.com:443", "HTTPS://s3.example.com"} {
		if NormalizedEndpoint(same) != NormalizedEndpoint("https://s3.example.com") {
			t.Errorf("%q is not the same endpoint as https://s3.example.com", same)
		}
	}
	if NormalizedEndpoint("https://s3.example.com") == NormalizedEndpoint("http://s3.example.com") {
		t.Error("another scheme is the same endpoint")
	}
	if NormalizedEndpoint("not a url") != "not a url" {
		t.Error("what does not parse is returned as it is")
	}
}
