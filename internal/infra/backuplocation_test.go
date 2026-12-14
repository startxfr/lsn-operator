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
		{name: "the case of the bucket", dest: "s3://Backups", fails: true},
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
	a, _ := ParseBackupLocation("s3://backups/one", "https://S3.example.com/")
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
		"http://minio.storage.svc:9000":           true,
		"https://s3.example.com.evil.example.net": false, "https://evil.s3.example.com": false, "https://s3.example.com:8443": false,
		"https://s3.example.com/x": false, "http://s3.example.com": false, "https://minio.storage.svc:9000": false,
		"http://minio.storage.svc:90001": false, "http://minio.storage.svc": false, "http://minio.storage.svc:900": false,
		"https://s3.example.co": false, "https://s3.example.com@evil.example.net": false, "": false, "not a url": false,
	} {
		if got := EndpointListed(endpoint, list); got != want {
			t.Errorf("EndpointListed(%q) = %v, want %v", endpoint, got, want)
		}
	}
	if EndpointListed("https://s3.example.com", nil) {
		t.Error("an empty list lists nothing")
	}
}

// TestAnAppliedDestinationIsReadLeniently checks SF1: what is already applied keeps working whatever its bucket was called, and only
// what a team writes now is held to the rules of the name of a bucket; both refuse what is too long and a destination that is not
// S3, and neither echoes an endpoint.
func TestAnAppliedDestinationIsReadLeniently(t *testing.T) {
	for _, dest := range []string{"s3://acme_backups/acme-ns/acme", "s3://Acme.Backups.", "s3://ab", "s3://" + strings.Repeat("a", 255)} {
		if _, err := ParseBackupLocation(dest, ""); err == nil {
			t.Errorf("a team may not write %q now", dest)
		}
		if _, err := ParseAppliedLocation(dest, ""); err != nil {
			t.Errorf("%q is applied and must be kept: %v", dest, err)
		}
	}
	for _, dest := range []string{"gs://bucket", "s3://", "s3:///path", "s3://" + strings.Repeat("a", 2000)} {
		if _, err := ParseAppliedLocation(dest, ""); err == nil {
			t.Errorf("%q is read", dest)
		}
	}
	got, err := ParseAppliedLocation("s3://Acme_Backups/x", "https://S3.example.com/")
	if err != nil || got != (BackupLocation{Bucket: "acme_backups", Path: "x", Endpoint: "https://s3.example.com"}) {
		t.Errorf("%+v %v", got, err)
	}
}

// TestAnEndpointNeverHoldsCredentials checks that a user name and a password in an endpoint are refused, and that no error and no key
// echoes them.
func TestAnEndpointNeverHoldsCredentials(t *testing.T) {
	for _, endpoint := range []string{"https://KEY:SECRETPASS@s3.example.com", "https://user@s3.example.com", "http://u:p@minio:9000"} {
		for name, parse := range map[string]func(string, string) (BackupLocation, error){"strict": ParseBackupLocation, "applied": ParseAppliedLocation} {
			_, err := parse("s3://bucket", endpoint)
			if err == nil {
				t.Errorf("%s: %q is accepted", name, endpoint)
			} else if strings.Contains(err.Error(), "SECRETPASS") || strings.Contains(err.Error(), "KEY") {
				t.Errorf("%s: the error echoes the credentials: %v", name, err)
			}
		}
		if EndpointListed(endpoint, []string{"https://s3.example.com"}) {
			t.Errorf("%q is listed", endpoint)
		}
	}
	if _, err := ParseBackupLocation("s3://bucket", "not a url"); err == nil || strings.Contains(err.Error(), "not a url") {
		t.Errorf("the error echoes the endpoint: %v", err)
	}
}

// TestTheEndpointIsOneKey checks EndpointKey: the spellings of one endpoint are one key, and two AWS regions are two.
func TestTheEndpointIsOneKey(t *testing.T) {
	same := EndpointKey("https://s3.example.com")
	for _, e := range []string{"https://S3.Example.com/", "https://s3.example.com:443", "HTTPS://s3.example.com", " https://s3.example.com "} {
		if EndpointKey(e) != same {
			t.Errorf("%q is not %q", e, same)
		}
	}
	for _, e := range []string{"http://s3.example.com", "https://s3.example.com:8443", "https://s3.example.com/x", "https://s3.example.org"} {
		if EndpointKey(e) == same {
			t.Errorf("%q is the same key", e)
		}
	}
	if EndpointKey("https://s3.eu-west-3.amazonaws.com") == EndpointKey("https://s3.us-west-2.amazonaws.com") {
		t.Error("two regions of AWS are one key: the answer for one would serve the other")
	}
	if got := EndpointKey("https://KEY:SECRETPASS@s3.example.com"); strings.Contains(got, "SECRETPASS") {
		t.Errorf("a key with credentials: %q", got)
	}
}

// TestWhatTheListAllows checks the decision of the user, 2026-12-13: with no list only AWS is allowed for the backups, with a list
// only what it names, AWS included (https://s3.amazonaws.com covers the regional hosts).
func TestWhatTheListAllows(t *testing.T) {
	aws, _ := ParseBackupLocation("s3://bkt", "")
	regional, _ := ParseBackupLocation("s3://bkt", "https://s3.eu-west-3.amazonaws.com")
	other, _ := ParseBackupLocation("s3://bkt", "https://s3.example.com")
	for name, tc := range map[string]struct {
		loc  BackupLocation
		list []string
		want bool
	}{
		"AWS, no list":                      {aws, nil, true},
		"another service, no list":          {other, nil, false},
		"AWS, a list without it":            {aws, []string{"https://s3.example.com"}, false},
		"AWS regional, a list without it":   {regional, []string{"https://s3.example.com"}, false},
		"AWS, a list with it":               {aws, []string{"https://s3.amazonaws.com"}, true},
		"AWS regional, the global listed":   {regional, []string{"https://s3.amazonaws.com"}, true},
		"AWS global, a regional is listed":  {aws, []string{"https://s3.eu-west-3.amazonaws.com"}, true},
		"another service, listed":           {other, []string{"https://s3.example.com/"}, true},
		"another service, not listed":       {other, []string{"https://s3.amazonaws.com"}, false},
		"AWS over plain HTTP is not listed": {aws, []string{"http://s3.amazonaws.com"}, false},
	} {
		if got := BackupEndpointAllowed(tc.loc, tc.list); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// What does not parse, or names no host, is never in the key of an endpoint, nor in an error: "KEY:SECRET@host" is read as a scheme and
// has no host and no user, and "https://u:pa%zz@h" does not parse.
func TestAnEndpointThatDoesNotParseIsNeverEchoed(t *testing.T) {
	for _, raw := range []string{"KEY:SECRET@s3.example.test", "https://u:pa%zz@h.example.test", "SECRET", "://SECRET"} {
		key := EndpointKey(raw)
		if strings.Contains(key, "SECRET") || strings.Contains(key, "pa%zz") || strings.Contains(key, "example") {
			t.Errorf("EndpointKey(%q) = %q holds what was written", raw, key)
		}
		if again := EndpointKey(raw); again != key || !strings.HasPrefix(key, "unreadable:") {
			t.Errorf("EndpointKey(%q) = %q then %q: want a stable placeholder", raw, key, again)
		}
		if _, err := ParseBackupLocation("s3://bucket-one", raw); err == nil || strings.Contains(err.Error(), "SECRET") ||
			strings.Contains(err.Error(), "pa%zz") {
			t.Errorf("ParseBackupLocation(%q): %v", raw, err)
		}
	}
	if EndpointKey("KEY:ONE@h") == EndpointKey("KEY:TWO@h") {
		t.Error("two texts that do not parse must stay two keys")
	}
}

// An endpoint of PostgreSQL, Valkey or OpenSearch is read without being echoed, and holds no user name or password.
func TestTheEndpointOfAnExternalServiceIsNeverEchoed(t *testing.T) {
	for _, raw := range []string{"user:SECRET@db.example.test:5432", "db.example.test:5432/SECRET", "db.example.test:SECRET", "[::1", "a b:5432"} {
		if _, err := ParseEndpoint(raw, 5432); err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "example") {
			t.Errorf("ParseEndpoint(%q): %v", raw, err)
		}
	}
	for _, ok := range []string{"db.example.test", "db.example.test:5433", "10.1.2.3:5432", "[2001:db8::1]:5432"} {
		if _, err := ParseEndpoint(ok, 5432); err != nil {
			t.Errorf("ParseEndpoint(%q): %v", ok, err)
		}
	}
	for _, raw := range []string{"https://admin:SECRET@search.example.test", "search.example.test", "https://%zz:SECRET@h"} {
		if _, err := OpenSearchURL(raw, "u", "p"); err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "example") {
			t.Errorf("OpenSearchURL(%q): %v", raw, err)
		}
	}
}

// What a team writes comes back to it cut short, a bucket is written in lower case, and what is applied is read with the bound of its
// own size (the namespace and the name that v0.10 added).
func TestWhatTheDestinationSaysAndTheBounds(t *testing.T) {
	long := "s3://" + strings.Repeat("a", 900)
	for _, d := range []string{"gs://" + strings.Repeat("a", 900), "s3://", long + "!"} {
		if _, err := ParseBackupLocation(d, ""); err != nil && len(err.Error()) > 400 {
			t.Errorf("an error of %d characters for a destination of %d", len(err.Error()), len(d))
		}
	}
	if _, err := ParseBackupLocation("s3://Acme-Backups", ""); err == nil {
		t.Error("a bucket with an upper-case letter is refused for new settings")
	}
	if _, err := ParseAppliedLocation("s3://Acme_Backups", ""); err != nil {
		t.Errorf("what is applied is read as it is: %v", err)
	}
	prefixed := "s3://" + strings.Repeat("b", 900) + "/" + strings.Repeat("n", 253) + "/" + strings.Repeat("s", 253)
	if _, err := ParseAppliedLocation(prefixed, ""); err != nil {
		t.Errorf("a destination of v0.10 with its namespace and name is refused: %v", err)
	}
	if _, err := ParseBackupLocation(prefixed, ""); err == nil {
		t.Error("settings of that length are refused")
	}
}

// The log says the scheme and the host of an endpoint, and nothing that a team wrote after them (a path can be a key).
func TestTheLogSaysTheHostOfAnEndpointAndNothingMore(t *testing.T) {
	for raw, want := range map[string]string{
		"https://S3.Example.test:9000/SECRET/path?x=SECRET": "https://s3.example.test:9000",
		"https://u:SECRET@s3.example.test/":                 "https://s3.example.test",
		"http://s3.example.test:80":                         "http://s3.example.test",
	} {
		if got := EndpointLabel(raw); got != want {
			t.Errorf("EndpointLabel(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := EndpointLabel("KEY:SECRET@s3.example.test"); strings.Contains(got, "SECRET") || !strings.HasPrefix(got, "unreadable:") {
		t.Errorf("an endpoint that does not parse: %q", got)
	}
}

// TeamHost keeps a team off the names that the search domains of the pod of the operator would send to another namespace.
func TestTeamHost(t *testing.T) {
	for _, tc := range []struct {
		host, namespace, want string
		refused               bool
	}{
		{"db.example.com", "acme", "db.example.com.", false},
		{"DB.Example.com.", "acme", "db.example.com.", false},
		{"10.1.2.3", "acme", "10.1.2.3", false},
		{"[2001:db8::1]", "acme", "[2001:db8::1]", false},
		{"pg.acme.svc", "acme", "pg.acme.svc", false},
		{"pg.acme.svc.cluster.local", "acme", "pg.acme.svc.cluster.local.", false},
		{"pg.acme", "acme", "pg.acme", false},
		{"pg.other.svc", "acme", "", true},
		{"pg.other.svc.cluster.local.", "acme", "", true},
		{"pg-0.pg.other.pod.cluster.local", "acme", "", true},
		{"a.acme.svc.other.svc", "acme", "", true},
		{"a.other.svc.acme.svc", "acme", "a.other.svc.acme.svc", false},
		{"acme.svc.foo.victim", "acme", "acme.svc.foo.victim.", false},
		{"x.acme.pod.cluster.local", "acme", "x.acme.pod.cluster.local.", false},
		{"postgres", "acme", "", true},
		{"pg.other", "acme", "pg.other.", false},
	} {
		got, err := TeamHost(tc.host, tc.namespace)
		if (err != nil) != tc.refused || err == nil && got != tc.want {
			t.Errorf("TeamHost(%q, %q) = %q, %v; want %q, refused %v", tc.host, tc.namespace, got, err, tc.want, tc.refused)
		}
	}
}
