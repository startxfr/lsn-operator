/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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
