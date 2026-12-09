/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// PostgreSQLLoginFunc logs in to a database and returns why it failed. The error never
// contains the password.
type PostgreSQLLoginFunc func(ctx context.Context, host string, port int, database, user, password string) error

// checkTimeout bounds each connectivity check of an external component.
const checkTimeout = 5 * time.Second

// PostgreSQLLogin logs in to an external database as an app would: TLS when the server
// offers it (sslmode prefer), then a ping.
func PostgreSQLLogin(ctx context.Context, host string, port int, database, user, password string) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	// The password stays out of the connection string, so that no error can quote it.
	u := url.URL{
		Scheme:   "postgres",
		User:     url.User(user),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		Path:     "/" + database,
		RawQuery: "sslmode=prefer&connect_timeout=5",
	}
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return err
	}
	cfg.Password = password
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	return conn.Ping(ctx)
}
