/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// listenerThatRecords is a TCP listener that counts what it receives, for a check that must send nothing.
func listenerThatRecords(t *testing.T) (net.Addr, *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var received atomic.Int64
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					received.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr(), &received
}

// A user name, a password or a database name with a line break or a NUL is refused before any connection: a line-oriented service of
// another team that the check is pointed at would run the rest of it as commands (round of the independent review, A).
func TestACheckSendsNothingWhenAValueHoldsALineBreakOrANUL(t *testing.T) {
	addr, received := listenerThatRecords(t)
	tcp := addr.(*net.TCPAddr)
	for _, bad := range []string{"x\r\nflush_all", "x\nflush_all", "x\rflush_all", "x\x00y", "\r\n", "\x00"} {
		for name, run := range map[string]func() error{
			"valkey password": func() error {
				return ValkeyPing(context.Background(), ValkeyTarget{Host: "127.0.0.1", Port: tcp.Port, Password: bad})
			},
			"valkey user": func() error {
				return ValkeyPing(context.Background(), ValkeyTarget{Host: "127.0.0.1", Port: tcp.Port, Username: bad, Password: "p"})
			},
			"postgresql user": func() error {
				return PostgreSQLLogin(context.Background(), PostgreSQLTarget{Host: "127.0.0.1", Port: tcp.Port, Database: "d", User: bad, Password: "p",
					TLS: DatabaseTLS{Mode: "disable"}})
			},
			"postgresql password": func() error {
				return PostgreSQLLogin(context.Background(), PostgreSQLTarget{Host: "127.0.0.1", Port: tcp.Port, Database: "d", User: "u", Password: bad,
					TLS: DatabaseTLS{Mode: "disable"}})
			},
			"postgresql database": func() error {
				return PostgreSQLLogin(context.Background(), PostgreSQLTarget{Host: "127.0.0.1", Port: tcp.Port, Database: bad, User: "u", Password: "p",
					TLS: DatabaseTLS{Mode: "disable"}})
			},
		} {
			err := run()
			if err == nil || err.Error() != errControlBytes.Error() || strings.Contains(err.Error(), "flush_all") {
				t.Errorf("%s %q: %v, want the fixed refusal", name, bad, err)
			}
		}
	}
	time.Sleep(100 * time.Millisecond) // what was sent has been read by now
	if got := received.Load(); got != 0 {
		t.Errorf("the listener received %d bytes, want none", got)
	}
}

// A value with none of them is still sent: the refusal is not a refusal of everything.
func TestACheckSendsAValueThatHoldsNoLineBreak(t *testing.T) {
	addr, received := listenerThatRecords(t)
	tcp := addr.(*net.TCPAddr)
	_ = ValkeyPing(context.Background(), ValkeyTarget{Host: "127.0.0.1", Port: tcp.Port, Password: "p@ss w0rd"})
	if received.Load() == 0 {
		t.Error("nothing was sent for an ordinary password")
	}
}

// A credential is sent only to a server that answers a fixed command as a Redis does: a line-oriented service (a cache that answers
// ERROR to what it does not know) reads each value of the AUTH as a line of its own, and a password of `flush_all` has no CR or LF in it
// (lsn-security, must-fix 2).
func TestAValkeyCheckSendsNoCredentialToAServerThatIsNotOne(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	var mu sync.Mutex
	var lines []string
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					for _, line := range strings.Split(strings.ReplaceAll(string(buf[:n]), "\r\n", "\n"), "\n") {
						if line != "" {
							mu.Lock()
							lines = append(lines, line)
							mu.Unlock()
							_, _ = conn.Write([]byte("ERROR\r\n")) // what a memcached says of a line that it does not know
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	err = ValkeyPing(context.Background(), ValkeyTarget{Host: "127.0.0.1", Port: port, Username: "stats", Password: "flush_all"})
	if err == nil || err.Error() != errNotValkey.Error() {
		t.Errorf("a server that answers ERROR: %v, want %q", err, errNotValkey)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	for _, line := range lines {
		if line != "*1" && line != "$4" && line != "PING" {
			t.Errorf("the server received %q: only the fixed PING may be sent before the server has answered as a Redis", line)
		}
	}
}
