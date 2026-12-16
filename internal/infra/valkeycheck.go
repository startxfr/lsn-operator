/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ValkeyTarget is a Valkey or Redis server to check, as an app would reach it.
type ValkeyTarget struct {
	Host     string
	Port     int
	Username string
	Password string
}

// ValkeyPingFunc authenticates to a server and pings it, and returns why it failed. The
// error never contains the password.
type ValkeyPingFunc func(ctx context.Context, t ValkeyTarget) error

// ValkeyPing sends AUTH, when there is a password, then PING, in the Redis protocol.
func ValkeyPing(ctx context.Context, t ValkeyTarget) error {
	if err := refuseControlBytes(t.Username, t.Password); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	// The host is written by a team: the address is checked when it is dialled (ADR-0024).
	conn, err := teamDial(ctx, guardedDialContext(allowLocalDial, ""), "")(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// A reply is one short line: a server that streams without a line break is not read past this.
	r := bufio.NewReaderSize(conn, maxReplyLine)
	if t.Password != "" {
		args := []string{"AUTH", t.Password}
		if t.Username != "" {
			args = []string{"AUTH", t.Username, t.Password}
		}
		if err := command(conn, r, args...); err != nil {
			return fmt.Errorf("AUTH: %w", err)
		}
	}
	if err := command(conn, r, "PING"); err != nil {
		return fmt.Errorf("PING: %w", err)
	}
	return nil
}

// errControlBytes is the refusal of a user name, a password or a database name that holds a line break or a NUL: a line-oriented service (a
// cache, a mail server) that a team points the check at would take the rest of it for commands of its own, and the startup message of a
// PostgreSQL would take it for parameters. Nothing is sent, and the text holds none of the values.
var errControlBytes = errors.New("the user, the password or the database name holds a line break or a NUL character")

// refuseControlBytes fails when a value that goes on the wire as it is holds a CR, a LF or a NUL.
func refuseControlBytes(values ...string) error {
	for _, v := range values {
		if strings.ContainsAny(v, "\r\n\x00") {
			return errControlBytes
		}
	}
	return nil
}

// maxReplyLine is the longest line that a check of a Valkey reads.
const maxReplyLine = 512

// command sends one command and reads a simple-string reply; an error reply is returned
// as is: servers do not repeat the arguments in it.
func command(conn net.Conn, r *bufio.Reader, args ...string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := conn.Write([]byte(b.String())); err != nil {
		return err
	}
	raw, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return errors.New("the reply is too long")
	}
	if err != nil {
		return err
	}
	line := strings.TrimRight(string(raw), "\r\n")
	switch {
	case strings.HasPrefix(line, "+"):
		return nil
	case strings.HasPrefix(line, "-"):
		return errors.New(strings.TrimPrefix(line, "-"))
	default:
		return fmt.Errorf("unexpected reply %q", line)
	}
}
