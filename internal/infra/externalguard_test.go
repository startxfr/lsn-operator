/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

// A redirect is never followed, whatever it points at (lsn-security B8): a server of a team that answered 302 to a URL with a path of
// its own, over plain HTTP, would otherwise get the Basic header there and undo the rule on the endpoint. The proxy of the environment is
// the only address that the dial lets through unchecked.
func TestAnOpenSearchRedirectIsNeverFollowed(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		t.Errorf("a request reached the place of the redirect: %s %s, authorization %q", r.Method, r.URL, r.Header.Get("Authorization"))
	}))
	defer other.Close()
	var asked atomic.Int32
	team := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, other.URL+"/admin/do?action=delete&id=7", http.StatusFound)
	}))
	defer team.Close()
	err := OpenSearchPing(context.Background(), team.URL, "u", "p")
	if err == nil || !strings.Contains(err.Error(), "redirect is not followed") {
		t.Errorf("a redirect must be a failure of the check, got %v", err)
	}
	if asked.Load() != 1 || elsewhere.Load() != 0 {
		t.Errorf("the server of the team received %d requests and the place of the redirect %d, want 1 and 0", asked.Load(), elsewhere.Load())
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

// streamer is a TCP server that answers whatever it is asked with an endless stream that holds no line break, and counts the bytes
// that it managed to send before the check gave up.
func streamer(t *testing.T) (host string, port int, sent *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	sent = &atomic.Int64{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				// The head of a PostgreSQL message that announces 200 MiB (an authentication request), then endless bytes with no line break.
				if _, err := c.Write([]byte{'R', 0x0c, 0x80, 0x00, 0x00}); err != nil {
					return
				}
				chunk := make([]byte, 32<<10)
				for i := range chunk {
					chunk[i] = 'x'
				}
				for {
					n, err := c.Write(chunk)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port, sent
}

// A server that streams without a line break is not read past a few kilobytes by the check of Valkey, and says so at once.
func TestAValkeyThatNeverEndsALineIsNotReadToTheEnd(t *testing.T) {
	host, port, _ := streamer(t)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	started := time.Now()
	err := ValkeyPing(context.Background(), ValkeyTarget{Host: host, Port: port})
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("want the refusal of a reply that is too long, got %v", err)
	}
	if time.Since(started) > 2*time.Second {
		t.Errorf("the check took %v: it read the stream", time.Since(started))
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 8<<20 {
		t.Errorf("the check allocated %d MiB for a reply of one line", grown>>20)
	}
}

// The check of PostgreSQL does not accept a message of more than 64 KiB, and the answers of an S3 service are cut.
func TestWhatAServerSendsIsBounded(t *testing.T) {
	host, port, sent := streamer(t)
	started := time.Now()
	err := PostgreSQLLogin(context.Background(), PostgreSQLTarget{Host: host, Port: port, Database: "d", User: "u", Password: "p",
		TLS: DatabaseTLS{Mode: "disable"}})
	if err == nil || time.Since(started) > 3*time.Second {
		t.Errorf("PostgreSQL: %v after %v", err, time.Since(started))
	}
	if sent.Load() > 16<<20 {
		t.Errorf("PostgreSQL: the check read %d MiB", sent.Load()>>20)
	}

	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		chunk := []byte(strings.Repeat("a", 32<<10))
		for i := 0; i < 2048; i++ { // 64 MiB
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer big.Close()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err = S3Inspect(context.Background(), S3Target{Endpoint: big.URL, AllowLocal: true, AccessKeyID: "a", SecretAccessKey: "b"}, "bkt", true)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Error("S3: an answer of 64 MiB must not be read as an answer")
	}
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 16<<20 {
		t.Errorf("S3: the check allocated %d MiB for an answer of 64 MiB", grown>>20)
	}
}

// A server that sends endless ParameterStatus messages, each one small and each one with a name of its own, is not read to the end: pgx
// keeps every one of them before the login is over (lsn-security B1b).
func TestAPostgreSQLThatNeverStopsSendingStatusesIsNotReadToTheEnd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	var written atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				value := strings.Repeat("v", 30<<10)
				for i := 0; ; i++ {
					name := fmt.Sprintf("param_%d", i)
					body := name + "\x00" + value + "\x00"
					msg := append([]byte{'S', 0, 0, 0, 0}, body...)
					binary.BigEndian.PutUint32(msg[1:5], uint32(len(body)+4))
					n, err := c.Write(msg)
					written.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	err = PostgreSQLLogin(context.Background(), PostgreSQLTarget{Host: a.IP.String(), Port: a.Port, Database: "d", User: "u", Password: "p",
		TLS: DatabaseTLS{Mode: "disable"}})
	// The check stopped because it had read what a login needs, and not because its time was over (what a clock says depends on the load of
	// the host), and the server could write no more than the buffers of the sockets hold.
	if err == nil || !strings.Contains(err.Error(), errTooMuch.Error()) {
		t.Errorf("the flood: %v, want the refusal to read more than a login needs", err)
	}
	if sent := written.Load(); sent > 64<<20 {
		t.Errorf("the server wrote %d MiB: the check went on reading", sent>>20)
	}
}

// The three checks refuse a service of another namespace, and a name with no domain, before any lookup (lsn-security I6b).
func TestTheChecksRefuseTheServicesOfAnotherNamespace(t *testing.T) {
	ctx := ForTeam(context.Background(), "acme")
	for _, host := range []string{"pg.other.svc", "pg.other.svc.cluster.local", "postgres"} {
		for name, err := range map[string]error{
			"postgresql": PostgreSQLLogin(ctx, PostgreSQLTarget{Host: host, Port: 5432, Database: "d", User: "u", Password: "p", TLS: DatabaseTLS{Mode: "disable"}}),
			"valkey":     ValkeyPing(ctx, ValkeyTarget{Host: host, Port: 6379}),
			"opensearch": OpenSearchPing(ctx, "https://"+host+":9200", "u", "p"),
		} {
			if err == nil || !strings.Contains(err.Error(), errTeamHost.Error()) {
				t.Errorf("%s on %s: want the refusal of the name, got %v", name, host, err)
			}
		}
	}
}

// An OpenSearch endpoint is the address of a server: https, no path, no query, no fragment (lsn-security I6a).
func TestAnOpenSearchEndpointIsTheAddressOfAServer(t *testing.T) {
	allowPlainOpenSearch = false
	defer func() { allowPlainOpenSearch = true }()
	for _, raw := range []string{"https://h.example.test/admin/do?action=delete&id=7", "https://h.example.test/path", "https://h.example.test?x=1",
		"https://h.example.test/#frag", "http://h.example.test:9200", "ftp://h.example.test"} {
		if _, err := OpenSearchURL(raw, "u", "p"); err == nil {
			t.Errorf("OpenSearchURL(%q) was accepted", raw)
		}
	}
	for _, raw := range []string{"https://h.example.test", "https://h.example.test:9200", "https://h.example.test:9200/"} {
		if _, err := OpenSearchURL(raw, "u", "p"); err != nil {
			t.Errorf("OpenSearchURL(%q): %v", raw, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Errorf("a request reached the server: %s", r.URL) }))
	defer srv.Close()
	allowPlainOpenSearch = true
	if err := OpenSearchPing(context.Background(), srv.URL+"/admin/do?action=delete", "u", "p"); err == nil {
		t.Error("the check sent a request to a path")
	}
}

// An OpenSearch that answers with a 1xx is not a success: the check wants a 2xx (lsn-security).
func TestAnOpenSearchThatAnswersWithAnInformationIsNotUp(t *testing.T) {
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
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: close\r\n\r\n"))
			}()
		}
	}()
	err = OpenSearchPing(context.Background(), "http://"+l.Addr().String(), "u", "p")
	if err == nil {
		t.Error("a 101 was taken for an OpenSearch that is up")
	}
}
