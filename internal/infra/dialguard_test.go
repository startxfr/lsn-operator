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
	"strings"
	"sync/atomic"
	"testing"
)

func TestForbidden(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "127.1.2.3": true, "::1": true, "0.0.0.0": true, "::": true,
		"169.254.169.254": true, "169.254.0.1": true, "fe80::1": true, "fd00:ec2::254": true,
		"::ffff:169.254.169.254": true, "::ffff:127.0.0.1": true, "100.100.100.200": true, "192.0.0.192": true,
		"224.0.0.1": true, "ff02::1": true,
		"10.0.0.5": false, "172.16.4.1": false, "192.168.1.1": false, "8.8.8.8": false, "2001:db8::1": false, // lsn-allow-ip: test vector of the dial guard, never dialled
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
	_, err := guardedDialContext(false)(context.Background(), "tcp", "169.254.169.254:80")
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
