/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// What a server of a team sends is read up to a limit, and what goes over it is a failure (ADR-0024; round of the independent review: the
// limits that the documentation states were held by no test).

// A header block of an S3 service of more than maxResponseHeaders is a failure, and one of less is read.
func TestTheHeadersOfAnS3ServiceAreReadUpToTheLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		size    int
		allowed bool
	}{"under the limit": {maxResponseHeaders / 2, true}, "over the limit": {maxResponseHeaders + 4096, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Padding", strings.Repeat("a", tc.size))
			w.WriteHeader(http.StatusOK)
		}))
		got, err := S3Inspect(context.Background(), S3Target{Endpoint: srv.URL, Region: "us-east-1", AccessKeyID: "a", SecretAccessKey: "b", AllowLocal: true, OneTry: true},
			"bucket", false)
		srv.Close()
		if tc.allowed && (err != nil || !got.Exists) {
			t.Errorf("%s: %+v %v, want the answer", name, got, err)
		}
		if !tc.allowed && err == nil {
			t.Errorf("%s: the headers were read", name)
		}
	}
}

// The same for an OpenSearch.
func TestTheHeadersOfAnOpenSearchAreReadUpToTheLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		size    int
		allowed bool
	}{"under the limit": {maxResponseHeaders / 2, true}, "over the limit": {maxResponseHeaders + 4096, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Padding", strings.Repeat("a", tc.size))
			_, _ = w.Write([]byte(`{}`))
		}))
		err := OpenSearchPing(context.Background(), srv.URL, "u", "p")
		srv.Close()
		if tc.allowed && err != nil {
			t.Errorf("%s: %v, want the answer", name, err)
		}
		if !tc.allowed && err == nil {
			t.Errorf("%s: the headers were read", name)
		}
	}
}

// serve answers each connection with what reply writes, then closes it.
func serve(t *testing.T, reply func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf) // what the check sends first
				reply(conn)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// A line of more than maxReplyLine bytes from a Valkey is a failure; one that fits is read.
func TestTheReplyOfAValkeyIsReadUpToTheLimit(t *testing.T) {
	port := serve(t, func(c net.Conn) { _, _ = c.Write([]byte("+" + strings.Repeat("a", maxReplyLine/2) + "\r\n")) })
	if err := ValkeyPing(context.Background(), ValkeyTarget{Host: "127.0.0.1", Port: port}); err != nil {
		t.Errorf("a short reply: %v", err)
	}
	port = serve(t, func(c net.Conn) { _, _ = c.Write([]byte("+" + strings.Repeat("a", maxReplyLine+100) + "\r\n")) })
	if err := ValkeyPing(context.Background(), ValkeyTarget{Host: "127.0.0.1", Port: port}); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("a reply of %d bytes: %v, want it to be too long", maxReplyLine+100, err)
	}
}

// A message of a PostgreSQL that announces more than maxProtocolMessage bytes is refused at once, without reading its body.
func TestAMessageOfAPostgreSQLOverTheLimitIsRefusedAtOnce(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		header := make([]byte, 5)
		header[0] = 'R'
		binary.BigEndian.PutUint32(header[1:], uint32(maxProtocolMessage+1000))
		_, _ = c.Write(header) // and never the body: a check that waited for it would wait for the server to close
		time.Sleep(2 * time.Second)
	})
	start := time.Now()
	err := PostgreSQLLogin(context.Background(), PostgreSQLTarget{Host: "127.0.0.1", Port: port, Database: "d", User: "u", Password: "p", TLS: DatabaseTLS{Mode: "disable"}})
	if err == nil || time.Since(start) > time.Second {
		t.Errorf("a message over the limit: %v after %v, want a refusal at once", err, time.Since(start))
	}
}

// The limits that the documents state are the limits of the code (see the same test in the controller package for the times and the counts).
func TestTheLimitsOfTheDocumentsAreTheLimitsOfTheCode(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return regexp.MustCompile(`\s+`).ReplaceAllString(string(raw), " ")
	}
	guide := read("../../docs/user-guide/upgrading.md")
	adr := read("../../docs/adr/ADR-0024-per-suite-isolation-of-external-data.md")
	for _, tc := range []struct {
		doc    string
		phrase string
		got    any
		want   any
	}{
		{guide, "a line of 512 bytes for a Valkey", maxReplyLine, 512},
		{guide, "64 KiB for a message of a PostgreSQL and 1 MiB for a whole login", [2]int{maxProtocolMessage, maxLoginBytes}, [2]int{64 << 10, 1 << 20}},
		{guide, "256 KiB for the body of an answer of an S3 service and 64 KiB for its headers", [2]int{maxResponseBody, maxResponseHeaders}, [2]int{256 << 10, 64 << 10}},
		{adr, "a line of 512 bytes (Valkey), a message of 64 KiB and 1 MiB for a whole login (PostgreSQL), 256 KiB of an", [2]int{maxReplyLine, maxLoginBytes}, [2]int{512, 1 << 20}},
		{guide, "has at most 255 characters", MaxBucketName, 255},
		{guide, "`destinationPath` is at most 1024 characters, an endpoint at most 2048", [2]int{maxDestinationLength, maxEndpointLength}, [2]int{1024, 2048}},
		{guide, "cut at 512 characters", 512, 512},
		{adr, "two for each step of an S3 call", probeStepTimeout, 2 * time.Second},
		{guide, "gives up on a probe after five seconds, with two seconds for each step of the connection", CheckTimeout, 5 * time.Second},
	} {
		if !strings.Contains(tc.doc, tc.phrase) {
			t.Errorf("the phrase %q is no longer in the document", tc.phrase)
			continue
		}
		if tc.got != tc.want {
			t.Errorf("the document says %q and the code has %v, want %v", tc.phrase, tc.got, tc.want)
		}
	}
}
