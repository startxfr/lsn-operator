/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package grist

import (
	"strings"
	"testing"
)

// TestGristStorageEndpointIsAHostThatTheClusterMayCall (review R2 of lsn-security): for a Grist of a team the endpoint comes from a Secret that the team writes, and Grist calls it from the cluster. The node, the
// metadata service, a link-local, unspecified or multicast address (also in the IPv6 form of an IPv4 address), localhost, a name that a resolver reads as an address, anything but the scheme, the host and the
// port in the URL, and a port out of range are refused. A name, a Service of the cluster and a private address are accepted.
func TestGristStorageEndpointIsAHostThatTheClusterMayCall(t *testing.T) {
	refused := []string{
		"http://169.254.169.254", "https://169.254.169.254/latest", "http://[::ffff:169.254.169.254]", "http://127.0.0.1:9000", "http://[::1]:9000", "http://0.0.0.0", "http://[fe80::1]",
		"http://224.0.0.1", "http://localhost:9000", "http://s3.localhost", "http://2852039166", "http://0x7f.1", "http://0177.0.0.1", "http://10.0.0.5.1", "http://s3.example.com.123",
		"https://user:pass@s3.example.com", "https://s3.example.com/bucket", "https://s3.example.com/?x=1", "https://s3.example.com/#x", "https://s3.example.com?", "https://s3.example.com:0",
		"https://s3.example.com:65536", "https://s3.example.com:99999", "ftp://s3.example.com", "s3://s3.example.com", "s3.example.com", "", "https://", "https://s3_x.example.com",
		// the metadata services that the dial guard refuses, and their IPv6 forms (review C4)
		"http://[fd00:ec2::254]", "http://[fd20:ce::254]", "http://100.100.100.200", "http://192.0.0.192", "http://168.63.129.16", "http://[64:ff9b::a9fe:a9fe]", "http://[2002:a9fe:a9fe::1]", // lsn-allow-ip: the metadata addresses of Alibaba, Oracle and Azure, which must be refused (as in internal/infra/dialguard.go)
		"http://[::127.0.0.1]", "http://[::169.254.169.254]", "http://[ff02::1]",
		// a zone, which would be rendered in the host (the zone %25 in a URL)
		"http://[fe80::1%25eth0]:9000", "http://[2001:db8::1%25eth0]:9000",
		// a name over the DNS limits (review C7)
		"https://" + strings.Repeat("a", 64) + ".example.com", "https://" + strings.Repeat("abcdefgh.", 30) + "example.com",
	}
	for _, e := range refused {
		if _, _, _, err := storageParts(e); err == nil {
			t.Errorf("%q is accepted", e)
		}
	}
	for _, e := range []string{"https://s3.eu-west-3.amazonaws.com", "https://s3.example.com/", "http://minio.storage.svc:9000", "http://minio:9000", "http://192.0.2.5:9000", "http://10.96.0.5", "https://[2001:db8::1]:443",
		"https://S3.Example.COM", "https://s3.example.com:1", "https://s3.example.com:65535"} {
		if _, _, _, err := storageParts(e); err != nil {
			t.Errorf("%q is refused: %v", e, err)
		}
	}
	// the port is rendered as the number reads (review C7)
	if _, port, _, err := storageParts("http://minio:0000080"); err != nil || port != "80" {
		t.Errorf("a port with leading zeros: %q, %v", port, err)
	}
}
