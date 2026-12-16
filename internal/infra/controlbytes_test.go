/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net"
	"strings"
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
