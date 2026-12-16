/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"net"
	"testing"
)

// The names that a team may use are not only refused: a name that is accepted and rewritten reaches the resolver and the dial as the
// absolute name, and not as it was written (round of the independent review, B).
func TestTheDialOfATeamReachesTheAbsoluteName(t *testing.T) {
	var dialled string
	inner := func(_ context.Context, _, address string) (net.Conn, error) {
		dialled = address
		return nil, net.ErrClosed
	}
	for name, tc := range map[string]struct{ in, want string }{
		"a name with a domain":         {"pg.other:6379", "pg.other.:6379"},
		"a name with a final dot":      {"pg.other.:6379", "pg.other.:6379"},
		"a name in capitals":           {"PG.Other:6379", "pg.other.:6379"},
		"a service of its namespace":   {"pg.acme:6379", "pg.acme:6379"},
		"a service of the cluster, ok": {"pg.acme.svc:6379", "pg.acme.svc:6379"},
		"an address":                   {"10.1.2.3:6379", "10.1.2.3:6379"},
	} {
		dialled = ""
		ctx := ForTeam(context.Background(), "acme")
		_, _ = teamDial(ctx, inner, "")(ctx, "tcp", tc.in)
		if dialled != tc.want {
			t.Errorf("%s: %q reached the dial as %q, want %q", name, tc.in, dialled, tc.want)
		}
	}
	// A name that a team may not use never reaches the dial; the address of the proxy is dialled as it is.
	dialled = ""
	ctx := ForTeam(context.Background(), "acme")
	if _, err := teamDial(ctx, inner, "")(ctx, "tcp", "pg.other.svc:6379"); err == nil || dialled != "" {
		t.Errorf("a service of another namespace: %v, dialled %q", err, dialled)
	}
	_, _ = teamDial(ctx, inner, "proxy:3128")(ctx, "tcp", "proxy:3128")
	if dialled != "proxy:3128" {
		t.Errorf("the proxy was dialled as %q", dialled)
	}
	// A check that is not for a team dials the name as it is.
	dialled = ""
	_, _ = teamDial(context.Background(), inner, "")(context.Background(), "tcp", "pg.other:6379")
	if dialled != "pg.other:6379" {
		t.Errorf("a name that no team wrote was dialled as %q", dialled)
	}
}

// The lookup of the PostgreSQL check is given the absolute name too.
func TestThePostgreSQLLookupIsGivenTheAbsoluteName(t *testing.T) {
	var asked string
	lookup := func(_ context.Context, name string) ([]string, error) {
		asked = name
		return []string{"192.0.2.1"}, nil // lsn-allow-ip: documentation address (RFC 5737), never dialled by this test
	}
	ctx := ForTeam(context.Background(), "acme")
	if _, err := teamLookup(ctx, "pg.other", lookup); err != nil || asked != "pg.other." {
		t.Errorf("the lookup was given %q (%v), want pg.other.", asked, err)
	}
	asked = ""
	if _, err := teamLookup(ctx, "pg.other.svc", lookup); err == nil || asked != "" {
		t.Errorf("a service of another namespace: %v, looked up %q", err, asked)
	}
	if _, err := teamLookup(context.Background(), "pg.other", lookup); err != nil || asked != "pg.other" {
		t.Errorf("a name that no team wrote was looked up as %q (%v)", asked, err)
	}
}
