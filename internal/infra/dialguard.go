/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// errForbiddenAddress is what the dial of a check says when the address is one that the operator never calls on behalf of a
// team: the answer is the same for a refusal and for a failure, so that it tells nothing about the network.
var errForbiddenAddress = errors.New("the address is not one that the operator calls")

// forbiddenPrefixes are the addresses that the checks of the operator never dial, whatever name resolved to them: the loopback
// and the unspecified addresses, the link-local ranges (the metadata service of the clouds is 169.254.169.254 and fd00:ec2::254),
// the multicast ranges, and the other addresses of the metadata services (Alibaba, Oracle).
var forbiddenPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("100.100.100.200/32"), netip.MustParsePrefix("192.0.0.192/32"),
}

// Forbidden tells whether the operator never dials the address.
func Forbidden(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range forbiddenPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// guardedDialContext resolves the host, refuses it when any of its addresses is forbidden, and dials the address that was checked,
// so that a name that resolves to another address a moment later (a rebinding) is not dialled. With allowLocal, which only the
// tests set, nothing is refused.
func guardedDialContext(allowLocal bool) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: checkTimeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if allowLocal {
			return dialer.DialContext(ctx, network, address)
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%s resolves to no address", host)
		}
		for _, ip := range ips {
			if Forbidden(ip) {
				return nil, errForbiddenAddress
			}
		}
		var last error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}

// CheckHost resolves a host and refuses it when any of its addresses is forbidden. The dial refuses the address that it connects to;
// behind an HTTPS_PROXY the dial only sees the proxy, so the host that a team named is checked here, before any request, whatever
// the transport. With allowLocal, which only the tests set, nothing is refused.
func CheckHost(ctx context.Context, host string, allowLocal bool) error {
	if allowLocal {
		return nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if Forbidden(ip) {
			return errForbiddenAddress
		}
	}
	return nil
}
