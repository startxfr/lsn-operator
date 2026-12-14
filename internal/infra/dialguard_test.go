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
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestForbidden(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "127.1.2.3": true, "::1": true, "0.0.0.0": true, "::": true,
		"169.254.169.254": true, "169.254.0.1": true, "fe80::1": true, "fd00:ec2::254": true, "fd20:ce::254": true,
		"::ffff:169.254.169.254": true, "::ffff:127.0.0.1": true, "100.100.100.200": true, "192.0.0.192": true,
		"224.0.0.1": true, "ff02::1": true,
		// An IPv4 address carried by an IPv6 one that is routed to it.
		"64:ff9b::a9fe:a9fe": true, "64:ff9b::7f00:1": true, "::169.254.169.254": true, "::127.0.0.1": true,
		"::ffff:0:a9fe:a9fe": true, "::ffff:0:7f00:1": true,
		// 6to4 carries the address in bits 16 to 47, the NAT64 prefix of local use (RFC 8215) is refused whole, the WireServer of
		// Azure is a metadata service, and a zone does not hide an address from the prefixes.
		"2002:a9fe:a9fe::1": true, "2002:7f00:1::": true, "2002:c000:201::1": false, "64:ff9b:1::1": true, "64:ff9b:1:ffff::1": true,
		"168.63.129.16": true, "168.63.129.17": false, "fe80::1%eth0": true, "::1%lo": true, "2001:db8::1%eth0": false, // lsn-allow-ip: the WireServer of Azure, a test vector of the dial guard
		"64:ff9b::c000:201": false, "::192.0.2.1": false, "::ffff:0:c000:201": false,
		"10.0.0.5": false, "172.16.4.1": false, "192.168.1.1": false, "192.0.2.8": false, "198.51.100.7": false, "2001:db8::1": false,
		"169.253.0.1": false, // lsn-allow-ip: test vector outside link-local, never dialed
	} {
		if got := Forbidden(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Forbidden(%s) = %v, want %v", addr, got, want)
		}
	}
}

// TestTheCheckNeverCallsAForbiddenAddress checks that a team cannot make the operator call the metadata service, the loopback or
// a port of its own host: no connection is made (a server on the loopback counts zero requests), whether the endpoint is an
// address or a name that resolves to one, and the answer is the same as for any other failure.
func TestTheCheckNeverCallsAForbiddenAddress(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]

	for name, endpoint := range map[string]string{
		"the loopback":        srv.URL,
		"a name for it":       "http://localhost:" + port,
		"the metadata":        "http://169.254.169.254",
		"the metadata of AWS": "http://[fd00:ec2::254]",
		"the unspecified":     "http://0.0.0.0:" + port,
	} {
		before := requests.Load()
		got, err := S3Inspect(context.Background(), S3Target{Endpoint: endpoint, AccessKeyID: "a", SecretAccessKey: "b"}, "bucket", false)
		if err == nil || got.Exists {
			t.Errorf("%s: %+v %v, want a failure", name, got, err)
		}
		if requests.Load() != before {
			t.Errorf("%s: the server on the loopback received a request", name)
		}
	}
	// The dial itself says the same thing for any forbidden address.
	_, err := guardedDialContext(false, "")(context.Background(), "tcp", "169.254.169.254:80")
	if !errors.Is(err, errForbiddenAddress) {
		t.Errorf("dial of the metadata address: %v", err)
	}
	// With the tests' switch the loopback is reached: the server of the test receives the request.
	before := requests.Load()
	_, _ = S3Inspect(context.Background(), S3Target{Endpoint: srv.URL, AllowLocal: true, AccessKeyID: "a", SecretAccessKey: "b"},
		"bucket", false)
	if requests.Load() == before {
		t.Error("with AllowLocal the server of the test received nothing")
	}
}

// TestTheHostIsCheckedBeforeAnyRequest checks that a host that resolves to a forbidden address is refused before a request, so that
// an HTTPS_PROXY, which hides the address from the dial, does not let a team aim the operator at the loopback.
func TestTheHostIsCheckedBeforeAnyRequest(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	for _, host := range []string{"127.0.0.1", "localhost", "169.254.169.254", "[::1]"} {
		if err := CheckHost(context.Background(), strings.Trim(host, "[]"), false); !errors.Is(err, errForbiddenAddress) {
			t.Errorf("%s: %v", host, err)
		}
	}
	if err := CheckHost(context.Background(), "127.0.0.1", true); err != nil {
		t.Errorf("with AllowLocal: %v", err)
	}
	if err := CheckHost(context.Background(), "10.1.2.3", false); err != nil {
		t.Errorf("an address of the cluster network: %v", err)
	}
}

// TestTheProxyOfTheEnvironmentIsTheOnlyAddressLetThrough checks that the address of the proxy is dialled as it is, the loopback
// included, and that nothing else on the loopback is.
func TestTheProxyOfTheEnvironmentIsTheOnlyAddressLetThrough(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer proxy.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	addr := strings.TrimPrefix(proxy.URL, "http://")

	conn, err := guardedDialContext(false, addr)(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("the proxy on the loopback: %v", err)
	}
	_ = conn.Close()
	if _, err := guardedDialContext(false, addr)(context.Background(), "tcp", strings.TrimPrefix(other.URL, "http://")); !errors.Is(err, errForbiddenAddress) {
		t.Errorf("another port of the loopback: %v", err)
	}
	if _, err := guardedDialContext(false, "")(context.Background(), "tcp", addr); !errors.Is(err, errForbiddenAddress) {
		t.Errorf("with no proxy the loopback is refused: %v", err)
	}
}

func TestProxyAddress(t *testing.T) {
	u, _ := url.Parse("https://s3.example.com")
	for proxy, want := range map[string]string{
		"": "", "http://127.0.0.1:3128": "127.0.0.1:3128", "http://proxy.corp": "proxy.corp:80", "https://proxy.corp": "proxy.corp:443",
		"http://[::1]:8080": "[::1]:8080",
	} {
		tr := &http.Transport{}
		if proxy != "" {
			p, _ := url.Parse(proxy)
			tr.Proxy = http.ProxyURL(p)
		}
		if got := proxyAddress(tr, u); got != want {
			t.Errorf("proxy %q: %q, want %q", proxy, got, want)
		}
	}
}
