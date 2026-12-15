/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCORSAllows(t *testing.T) {
	rules := []CORSRule{
		{AllowedOrigins: []string{"https://drive.acme.example.com"}, AllowedMethods: []string{"GET"}},
		{AllowedOrigins: []string{"https://*.acme.example.com"}, AllowedMethods: []string{"put"}},
	}
	for origin, want := range map[string]bool{
		"https://drive.acme.example.com":    true, // second rule, wildcard and lower-case method
		"https://messages.acme.example.com": true,
		"https://drive.other.example.com":   false,
		"http://drive.acme.example.com":     false,
	} {
		if got := CORSAllows(rules, origin, "PUT"); got != want {
			t.Errorf("%s: %v, want %v", origin, got, want)
		}
	}
	if CORSAllows(rules[:1], "https://drive.acme.example.com", "PUT") {
		t.Error("a GET rule allows PUT")
	}
	if !CORSAllows([]CORSRule{{AllowedOrigins: []string{"*"}, AllowedMethods: []string{"PUT"}}}, "https://x", "PUT") {
		t.Error("* allows every origin")
	}
	if got := ExpectedCORS("https://d"); got != `[{"AllowedOrigins":["https://d"],"AllowedMethods":["PUT"],"AllowedHeaders":["*"],"ExposeHeaders":["ETag"]}]` {
		t.Errorf("ExpectedCORS = %s", got)
	}
}

// TestS3Inspect runs the real client against a fake S3 service.
func TestS3Inspect(t *testing.T) {
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		switch {
		case r.URL.Path == "/missing" || r.URL.Path == "/missing/":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case r.URL.Query().Has("cors") && strings.HasPrefix(r.URL.Path, "/denied"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
		case r.URL.Query().Has("cors") && strings.HasPrefix(r.URL.Path, "/nocors"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchCORSConfiguration</Code><Message>none</Message></Error>`))
		case r.URL.Query().Has("cors"):
			_, _ = w.Write([]byte(`<CORSConfiguration><CORSRule><AllowedOrigin>https://drive.acme.example.com</AllowedOrigin>` +
				`<AllowedMethod>PUT</AllowedMethod><AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader></CORSRule></CORSConfiguration>`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	target := S3Target{Endpoint: srv.URL, Region: "eu-west-3", AccessKeyID: "AKIA", SecretAccessKey: "the-secret-key", AllowLocal: true}

	b, err := S3Inspect(ctx, target, "drive", true)
	if err != nil || !b.Exists || !CORSAllows(b.CORS, "https://drive.acme.example.com", "PUT") {
		t.Fatalf("drive: %+v, %v", b, err)
	}
	if b, err := S3Inspect(ctx, target, "nocors", true); err != nil || !b.Exists || b.CORS != nil {
		t.Errorf("nocors: %+v, %v", b, err)
	}
	if b, err := S3Inspect(ctx, target, "denied", true); err != nil || !b.Exists || b.CORSError == nil ||
		!strings.Contains(b.CORSError.Error(), "Access Denied") {
		t.Errorf("denied: %+v, %v", b, err)
	}
	if b, err := S3Inspect(ctx, target, "missing", false); err != nil || b.Exists {
		t.Errorf("missing: %+v, %v", b, err)
	}
	for _, a := range auth {
		if !strings.HasPrefix(a, "AWS4-HMAC-SHA256 Credential=AKIA/") || strings.Contains(a, "the-secret-key") {
			t.Errorf("Authorization = %q", a)
		}
	}
	if _, err := S3Inspect(ctx, S3Target{Endpoint: "s3.example.com"}, "b", false); err == nil {
		t.Error("an endpoint without a scheme is accepted")
	}
}

// A host that a team wrote is a name that it may use: under ForTeam, a service of another namespace and a name with no domain are refused
// before any request, and the check of the platform defaults (no ForTeam) reads the name as it is written. The resolveName call of
// S3Inspect is redundant with the dial (teamDial refuses the same names), so a mutation that removes it survives: defence in depth, as for
// the OpenSearch check (accepted by lsn-main, 2026-12-14).
func TestS3InspectRefusesTheNamesATeamMayNotUse(t *testing.T) {
	for _, endpoint := range []string{"http://minio.other-team.svc:9000", "http://minio:9000"} {
		target := S3Target{Endpoint: endpoint, AccessKeyID: "AKIA", SecretAccessKey: "x", AllowLocal: true}
		_, err := S3Inspect(ForTeam(context.Background(), "my-team"), target, "bucket", false)
		if !errors.Is(err, errTeamHost) {
			t.Errorf("%s under ForTeam: err %v, want errTeamHost", endpoint, err)
		}
		_, err = S3Inspect(context.Background(), target, "bucket", false)
		if errors.Is(err, errTeamHost) {
			t.Errorf("%s with no ForTeam was refused as a name of a team", endpoint)
		}
	}
}

// The library does not retry the request of a probe: a server that answers 503 gets one request, not the ten that the library sends by
// default (lsn-security MF2: the probe of a host that a team names is not amplified).
func TestS3InspectAsksOnceOfAServerThatFails(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	target := S3Target{Endpoint: srv.URL, Region: "eu-west-3", AccessKeyID: "AKIA", SecretAccessKey: "x", AllowLocal: true, OneTry: true}
	if _, err := S3Inspect(context.Background(), target, "bucket", false); err == nil {
		t.Error("a 503 was no failure")
	}
	if n := requests.Load(); n != 1 {
		t.Errorf("a server that answers 503 got %d requests from one probe, want 1", n)
	}
}

// With no list of services, the endpoint of a team can be any HTTP host of the network: an answer that no S3 service gave (no
// x-amz-request-id and no x-amz-bucket-region) is a failure, whatever its status, so that a web server is no oracle (lsn-security MF1).
func TestS3InspectRequiresTheAnswerOfAnS3ServiceWhenAsked(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/healthz") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer plain.Close()
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amz-Request-Id", "ABC")
		if strings.HasPrefix(r.URL.Path, "/there") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3.Close()
	ask := func(url, bucket string, require bool) (S3Bucket, error) {
		return S3Inspect(context.Background(), S3Target{Endpoint: url, Region: "eu-west-3", AccessKeyID: "AKIA", SecretAccessKey: "x",
			AllowLocal: true, RequireS3: require}, bucket, false)
	}
	for _, bucket := range []string{"healthz", "nothere"} { // a 200 and a 404 of a web server
		if b, err := ask(plain.URL, bucket, true); err == nil || b.Exists {
			t.Errorf("a web server, bucket %s, when an S3 answer is required: exists %v, err %v, want a failure", bucket, b.Exists, err)
		}
	}
	if b, err := ask(plain.URL, "healthz", false); err != nil || !b.Exists {
		t.Errorf("a web server when no S3 answer is required (the admin's list): exists %v, err %v, want the answer as it is", b.Exists, err)
	}
	if b, err := ask(s3.URL, "there", true); err != nil || !b.Exists {
		t.Errorf("an S3 service, a bucket that is there: exists %v, err %v", b.Exists, err)
	}
	if b, err := ask(s3.URL, "nothere", true); err != nil || b.Exists {
		t.Errorf("an S3 service, a bucket that is not there: exists %v, err %v, want no failure", b.Exists, err)
	}
}
