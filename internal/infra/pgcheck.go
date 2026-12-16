/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// PostgreSQLTarget is a database to log in to, as an app would.
type PostgreSQLTarget struct {
	Host     string
	Port     int
	Database string
	User     string
	Password string
	TLS      DatabaseTLS
}

// PostgreSQLLoginFunc logs in to a database and returns why it failed. The error never
// contains the password.
type PostgreSQLLoginFunc func(ctx context.Context, t PostgreSQLTarget) error

// checkTimeout bounds each connectivity check of an external component.
const checkTimeout = 5 * time.Second

// CheckTimeout is checkTimeout for the controller: a check of a team starts only when the pass has that much time left, so that the deadline
// of the pass never cuts it, and a cut says nothing of the target.
const CheckTimeout = checkTimeout

// maxProtocolMessage is the longest message of a PostgreSQL server that a check reads (the default of pgx is about a gigabyte).
const maxProtocolMessage = 64 << 10

// maxLoginBytes is the most that a check of a PostgreSQL reads from a server in all, whatever it sends.
const maxLoginBytes = 1 << 20

var errTooMuch = errors.New("the server sent more than a login needs")

// cappedConn is a connection that reads at most left bytes.
type cappedConn struct {
	net.Conn
	left int
}

func (c *cappedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuch
	}
	if len(p) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= n
	return n, err
}

// PostgreSQLLogin logs in with the TLS of the target, as libpq does for its sslmode,
// then pings.
func PostgreSQLLogin(ctx context.Context, t PostgreSQLTarget) error {
	if err := refuseControlBytes(t.User, t.Password, t.Database); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	tlsConfig, err := PostgreSQLTLSConfig(t.Host, t.TLS)
	if err != nil {
		return err
	}
	// The password stays out of the connection string, so that no error can quote it.
	// sslmode=disable only keeps pgx from setting TLS up itself: TLSConfig below does.
	u := url.URL{
		Scheme:   "postgres",
		User:     url.User(t.User),
		Host:     net.JoinHostPort(t.Host, strconv.Itoa(t.Port)),
		Path:     "/" + t.Database,
		RawQuery: "sslmode=disable&connect_timeout=5",
	}
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return err
	}
	cfg.Password = t.Password
	cfg.TLSConfig = tlsConfig
	cfg.Fallbacks = nil
	// A server of a team can announce a message of a gigabyte: what a login needs is a few lines.
	cfg.MaxProtocolMessageBodyLen = maxProtocolMessage
	// The host is written by a team: pgx resolves it and dials each address through the guard, which refuses the forbidden ones.
	dial := guardedDialContext(allowLocalDial, "")
	// pgx resolves the host itself and dials the addresses: the name goes through TeamHost first.
	cfg.LookupFunc = func(ctx context.Context, host string) ([]string, error) {
		return teamLookup(ctx, host, net.DefaultResolver.LookupHost)
	}
	cfg.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		// pgx keeps every ParameterStatus that a server sends before the login is over: the size of one message is not the size of
		// what it holds. A login reads a few kilobytes; what a server sends past maxLoginBytes is not read, TLS included.
		return &cappedConn{Conn: conn, left: maxLoginBytes}, nil
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	return conn.Ping(ctx)
}

// teamLookup resolves the name that a host is for the team that wrote it (resolveName): lookup is given that name, and never the host as it
// was written.
func teamLookup(ctx context.Context, host string, lookup func(context.Context, string) ([]string, error)) ([]string, error) {
	name, err := resolveName(ctx, host)
	if err != nil {
		return nil, err
	}
	return lookup(ctx, name)
}

// PostgreSQLTLSConfig is the TLS of a libpq sslmode: none for disable, encryption without
// checks for require, the chain for verify-ca, the chain and the host name for verify-full.
func PostgreSQLTLSConfig(host string, t DatabaseTLS) (*tls.Config, error) {
	switch t.Mode {
	case "disable":
		return nil, nil
	case "require":
		// require encrypts without checking the server, as libpq does.
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, nil //nolint:gosec // sslmode require
	case "verify-ca", SSLModeVerifyFull:
	default:
		return nil, fmt.Errorf("unknown sslmode %q", t.Mode)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(t.CA) {
		return nil, errors.New("ca.crt holds no PEM certificate")
	}
	if t.Mode == SSLModeVerifyFull {
		return &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}, nil
	}
	// verify-ca checks the chain but not the name: Go has no such mode, so the chain is
	// verified by hand.
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // the chain is verified below
		MinVersion:         tls.VersionTLS12,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the server sent no certificate")
			}
			certs := make([]*x509.Certificate, 0, len(raw))
			for _, r := range raw {
				c, err := x509.ParseCertificate(r)
				if err != nil {
					return err
				}
				certs = append(certs, c)
			}
			inter := x509.NewCertPool()
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			_, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter})
			return err
		},
	}, nil
}
