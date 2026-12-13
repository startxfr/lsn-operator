/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import "testing"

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
		{name: "an endpoint", dest: "s3://b", endpoint: "https://S3.Example.com/",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.example.com"}},
		{name: "the default port of https", dest: "s3://b", endpoint: "https://s3.example.com:443",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.example.com"}},
		{name: "the default port of http", dest: "s3://b", endpoint: "http://minio:80/",
			want: BackupLocation{Bucket: "b", Endpoint: "http://minio"}},
		{name: "another port", dest: "s3://b", endpoint: "http://minio:9000",
			want: BackupLocation{Bucket: "b", Endpoint: "http://minio:9000"}},
		{name: "a path of the endpoint", dest: "s3://b", endpoint: "https://host/s3/",
			want: BackupLocation{Bucket: "b", Endpoint: "https://host/s3"}},
		{name: "an IPv6 endpoint", dest: "s3://b", endpoint: "https://[2001:DB8::1]:9000",
			want: BackupLocation{Bucket: "b", Endpoint: "https://[2001:db8::1]:9000"}},
		{name: "the global AWS endpoint is AWS", dest: "s3://b", endpoint: "https://s3.amazonaws.com",
			want: BackupLocation{Bucket: "b"}},
		{name: "a regional AWS endpoint is AWS", dest: "s3://b", endpoint: "https://s3.eu-west-3.amazonaws.com/",
			want: BackupLocation{Bucket: "b"}},
		{name: "the dual-stack AWS endpoint is AWS", dest: "s3://b", endpoint: "https://s3.dualstack.eu-west-3.amazonaws.com",
			want: BackupLocation{Bucket: "b"}},
		{name: "the old dashed AWS endpoint is AWS", dest: "s3://b", endpoint: "https://s3-eu-west-1.amazonaws.com",
			want: BackupLocation{Bucket: "b"}},
		{name: "plain HTTP to AWS is not AWS: it goes through the list like any endpoint", dest: "s3://b", endpoint: "http://s3.amazonaws.com",
			want: BackupLocation{Bucket: "b", Endpoint: "http://s3.amazonaws.com"}},
		{name: "plain HTTP to a regional AWS endpoint is not AWS either", dest: "s3://b", endpoint: "http://s3.eu-west-3.amazonaws.com",
			want: BackupLocation{Bucket: "b", Endpoint: "http://s3.eu-west-3.amazonaws.com"}},
		{name: "a tenant-named load balancer of AWS is not AWS", dest: "s3://b", endpoint: "https://evil-123.eu-west-3.elb.amazonaws.com",
			want: BackupLocation{Bucket: "b", Endpoint: "https://evil-123.eu-west-3.elb.amazonaws.com"}},
		{name: "a virtual host of a bucket is not the endpoint", dest: "s3://b", endpoint: "https://b.s3.eu-west-3.amazonaws.com",
			want: BackupLocation{Bucket: "b", Endpoint: "https://b.s3.eu-west-3.amazonaws.com"}},
		{name: "the China partition is not AWS", dest: "s3://b", endpoint: "https://s3.cn-north-1.amazonaws.com.cn",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.cn-north-1.amazonaws.com.cn"}},
		{name: "GovCloud is not AWS", dest: "s3://b", endpoint: "https://s3.us-gov-west-1.amazonaws.com",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.us-gov-west-1.amazonaws.com"}},
		{name: "a region that is not one is not AWS", dest: "s3://b", endpoint: "https://s3.my-thing.amazonaws.com",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.my-thing.amazonaws.com"}},
		{name: "AWS on another port is not the AWS of the default", dest: "s3://b", endpoint: "https://s3.eu-west-3.amazonaws.com:8443",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.eu-west-3.amazonaws.com:8443"}},
		{name: "a service that only looks like AWS is not", dest: "s3://b", endpoint: "https://s3.amazonaws.com.evil.example",
			want: BackupLocation{Bucket: "b", Endpoint: "https://s3.amazonaws.com.evil.example"}},
		{name: "no scheme", dest: "backups", fails: true},
		{name: "no bucket", dest: "s3:///path", fails: true},
		{name: "a bad endpoint", dest: "s3://b", endpoint: "not a url", fails: true},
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
