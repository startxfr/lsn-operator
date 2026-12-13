/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// TestTheProxyOfTheEnvironmentIsReallyUsed checks the wiring of the transport of a probe (the mutants "proxy ignored" and "no proxy"
// survived without it): when the environment of the operator names a proxy, the request goes to it, on the loopback if that is where
// it is, and to nothing else; the endpoint of the team is not dialled.
func TestTheProxyOfTheEnvironmentIsReallyUsed(t *testing.T) {
	var asked atomic.Int32
	var path atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		path.Store(r.URL.String())
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	u, _ := url.Parse(proxy.URL)
	previous := proxyFromEnvironment
	proxyFromEnvironment = func(*http.Request) (*url.URL, error) { return u, nil }
	defer func() { proxyFromEnvironment = previous }()

	// 192.0.2.1 is a documentation address: nothing answers there, so only the proxy can have received the request.
	got, err := S3Inspect(context.Background(), S3Target{Endpoint: "http://192.0.2.1:9000", Region: "us-east-1", AccessKeyID: "a", SecretAccessKey: "b"},
		"bucket", false)
	if err != nil || !got.Exists {
		t.Fatalf("through the proxy of the environment: %+v %v", got, err)
	}
	if asked.Load() == 0 || !strings.HasPrefix(path.Load().(string), "http://192.0.2.1:9000/bucket") {
		t.Errorf("the proxy received %d requests, the last for %v", asked.Load(), path.Load())
	}

	// Another proxy that the environment names is let through as well, and nothing else on the loopback: here the proxy is the only
	// address that is dialled.
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer other.Close()
	before := asked.Load()
	proxyFromEnvironment = func(*http.Request) (*url.URL, error) { return url.Parse(other.URL) }
	_, _ = S3Inspect(context.Background(), S3Target{Endpoint: "http://192.0.2.1:9000", Region: "us-east-1", AccessKeyID: "a", SecretAccessKey: "b"},
		"bucket", false)
	if asked.Load() == before {
		t.Error("the second proxy of the environment received nothing")
	}
}

// TestAServerThatDoesNotAnswerIsGivenUp checks that a probe is bounded by the steps of the connection, not by the whole timeout alone,
// and that it leaves no connection open: a server that never answers holds the single worker of the reconcile otherwise.
func TestAServerThatDoesNotAnswerIsGivenUp(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }() // held open, never answered, until the test ends
		}
	}()
	start := time.Now()
	_, err = S3Inspect(context.Background(), S3Target{Endpoint: "http://" + l.Addr().String(), AllowLocal: true,
		AccessKeyID: "a", SecretAccessKey: "b"}, "bucket", false)
	if err == nil {
		t.Fatal("a server that never answers answered")
	}
	if took := time.Since(start); took > 3500*time.Millisecond {
		t.Errorf("the probe took %v: the wait for the headers is bounded at %v", took, probeStepTimeout)
	}
	if got := S3FailureClass(err); got != S3FailureTimeout {
		t.Errorf("the class is %q, want a timeout", got)
	}
}

// TestAProbeLeavesNoConnectionOpen checks that the idle connection that a probe leaves is closed with it.
func TestAProbeLeavesNoConnectionOpen(t *testing.T) {
	var closed atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	if _, err := S3Inspect(context.Background(), S3Target{Endpoint: srv.URL, AllowLocal: true, Region: "us-east-1", AccessKeyID: "a", SecretAccessKey: "b"},
		"bucket", false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closed.Load() == 0 {
		t.Error("the connection of the probe was left open")
	}
}

// TestAnEndpointWithCredentialsIsNotCalledNorEchoed checks that the error of a probe never holds the endpoint.
func TestAnEndpointWithCredentialsIsNotCalledNorEchoed(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer srv.Close()
	endpoint := strings.Replace(srv.URL, "http://", "http://KEY:SECRETPASS@", 1)
	_, err := S3Inspect(context.Background(), S3Target{Endpoint: endpoint, AllowLocal: true, AccessKeyID: "a", SecretAccessKey: "b"},
		"bucket", false)
	if err == nil || strings.Contains(err.Error(), "SECRETPASS") || strings.Contains(err.Error(), srv.URL[7:]) {
		t.Errorf("error %v", err)
	}
	if asked.Load() != 0 {
		t.Error("an endpoint with credentials was called")
	}
	_, err = S3Inspect(context.Background(), S3Target{Endpoint: "ftp://s3.example.com", AccessKeyID: "a", SecretAccessKey: "b"}, "bucket", false)
	if err == nil || strings.Contains(err.Error(), "ftp") {
		t.Errorf("the error echoes the endpoint: %v", err)
	}
}

func TestShorten(t *testing.T) {
	if got := Shorten("short", 10); got != "short" {
		t.Errorf("%q", got)
	}
	long := strings.Repeat("é", 400)
	got := Shorten(long, 100)
	if len(got) > 104 || !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Errorf("%d bytes, valid %v", len(got), utf8.ValidString(got))
	}
	if len(Shorten(strings.Repeat("x", 2<<20), 512)) > 520 {
		t.Error("a text of 2 MiB is not cut")
	}
}
