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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// withTheGuardOn turns the guard on for a test: the checks of the tests dial the loopback otherwise.
func withTheGuardOn(t *testing.T) {
	t.Helper()
	allowLocalDial = false
	t.Cleanup(func() { allowLocalDial = true })
}

// listening is a TCP server that counts the connections it receives.
func listening(t *testing.T) (host string, port int, accepted *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted = &atomic.Int32{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port, accepted
}

// The three checks of the external services of a team never dial an address that the operator does not call, and say the same
// thing whatever is there.
func TestTheChecksOfTheExternalServicesDialThroughTheGuard(t *testing.T) {
	withTheGuardOn(t)
	host, port, accepted := listening(t)
	ctx := context.Background()
	for name, err := range map[string]error{
		"postgresql": PostgreSQLLogin(ctx, PostgreSQLTarget{Host: host, Port: port, Database: "d", User: "u", Password: "p",
			TLS: DatabaseTLS{Mode: "disable"}}),
		"valkey":     ValkeyPing(ctx, ValkeyTarget{Host: host, Port: port}),
		"opensearch": OpenSearchPing(ctx, "http://"+net.JoinHostPort(host, strconv.Itoa(port)), "u", "p"),
	} {
		if err == nil || !strings.Contains(err.Error(), errForbiddenAddress.Error()) {
			t.Errorf("%s: want the refusal of the guard, got %v", name, err)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the server received %d connections: the guard dials nothing", n)
	}
}

// A redirect to an address that the operator does not call is not followed, and the proxy of the environment is the only address that
// the dial lets through unchecked.
func TestAnOpenSearchCannotSendTheCheckToAForbiddenAddress(t *testing.T) {
	withTheGuardOn(t)
	var seen atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer proxy.Close()
	previous := proxyFromEnvironment
	proxyFromEnvironment = func(*http.Request) (*url.URL, error) { return url.Parse(proxy.URL) }
	defer func() { proxyFromEnvironment = previous }()
	// 198.51.100.7 is in the range of documentation: it is not forbidden, and the proxy answers for it.
	err := OpenSearchPing(context.Background(), "http://198.51.100.7:9200", "u", "p")
	if err == nil || !strings.Contains(err.Error(), errForbiddenAddress.Error()) {
		t.Fatalf("the redirect must be refused by the guard, got %v", err)
	}
	if seen.Load() != 1 {
		t.Errorf("the proxy received %d requests, want 1: the redirect is not followed", seen.Load())
	}
}

// What a team wrote in the endpoint as a user name never reaches the text of an error.
func TestTheEndpointOfAnOpenSearchIsNotEchoedWithItsCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	u.User = url.UserPassword("team", "in-the-endpoint")
	err := OpenSearchPing(context.Background(), u.String(), "messages", "p")
	if err == nil || strings.Contains(err.Error(), "in-the-endpoint") || strings.Contains(err.Error(), "team:") {
		t.Errorf("an error that holds the credentials of the endpoint: %v", err)
	}
}

// Behind a proxy the dial sees only the proxy: the host that a team named is refused before the request.
func TestAnOpenSearchHostIsCheckedBehindAProxy(t *testing.T) {
	withTheGuardOn(t)
	var seen atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { seen.Add(1) }))
	defer proxy.Close()
	previous := proxyFromEnvironment
	proxyFromEnvironment = func(*http.Request) (*url.URL, error) { return url.Parse(proxy.URL) }
	defer func() { proxyFromEnvironment = previous }()
	err := OpenSearchPing(context.Background(), "http://169.254.169.254:9200", "u", "p")
	if err == nil || !strings.Contains(err.Error(), errForbiddenAddress.Error()) || seen.Load() != 0 {
		t.Errorf("the proxy must not be asked for a forbidden host: %v, %d requests", err, seen.Load())
	}
}
