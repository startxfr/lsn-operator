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

// embeddedIPv4 are the IPv6 prefixes that carry an IPv4 address and are routed to it: the NAT64 prefix (RFC 6052, the last 32 bits),
// the IPv4-compatible addresses (::a.b.c.d, RFC 4291, deprecated) and the IPv4-translated ones (::ffff:0:a.b.c.d, RFC 2765), both in
// the last 32 bits too, and 6to4 (2002::/16, RFC 3056, in bits 16 to 47). An address of these is as forbidden as the IPv4 address that
// it carries.
var embeddedIPv4 = []struct {
	prefix netip.Prefix
	at     int // the first byte of the IPv4 address
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12}, {netip.MustParsePrefix("::/96"), 12}, {netip.MustParsePrefix("::ffff:0:0:0/96"), 12},
	{netip.MustParsePrefix("2002::/16"), 2},
}

// forbiddenPrefixes are the addresses that the checks of the operator never dial, whatever name resolved to them: the loopback
// and the unspecified addresses, the link-local ranges (the metadata service of the clouds is 169.254.169.254 and fd00:ec2::254, and the one of Google fd20:ce::254),
// the multicast ranges, the other addresses of the metadata services (Alibaba, Oracle, the WireServer of Azure), and the NAT64 prefix
// of local use (RFC 8215), whose embedded address depends on the length that its network gives the prefix and is not read.
var forbiddenPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd00:ec2::/32"), netip.MustParsePrefix("fd20:ce::254/128"),
	netip.MustParsePrefix("100.100.100.200/32"), netip.MustParsePrefix("192.0.0.192/32"), netip.MustParsePrefix("168.63.129.16/32"), // lsn-allow-ip: the metadata addresses of Alibaba, Oracle and Azure, which the operator never dials
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// Forbidden tells whether the operator never dials the address.
func Forbidden(ip netip.Addr) bool {
	// A zone ("fe80::1%eth0") makes an address match no prefix: it is not part of what is called.
	ip = ip.WithZone("").Unmap()
	for _, e := range embeddedIPv4 {
		if e.prefix.Contains(ip) {
			b := ip.As16()
			if Forbidden(netip.AddrFrom4([4]byte(b[e.at : e.at+4]))) {
				return true
			}
		}
	}
	for _, p := range forbiddenPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// guardedDialContext resolves the host, refuses it when any of its addresses is forbidden, and dials the address that was checked,
// so that a name that resolves to another address a moment later (a rebinding) is not dialled. With allowLocal, which only the
// tests set, nothing is refused. proxy is the address (host:port) of the HTTP proxy that the transport uses for the request, empty
// for none: it was set by the cluster admin in the environment of the operator, not by a team, so it is dialled as it is, which lets
// a proxy on the loopback (a sidecar) work. Behind a proxy the dial sees nothing else: the host of the team is checked by CheckHost,
// and the proxy must refuse the same addresses.
func guardedDialContext(allowLocal bool, proxy string) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: probeStepTimeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if allowLocal || proxy != "" && address == proxy {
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

// allowLocalDial lets the checks of the PostgreSQL, Valkey and OpenSearch servers of a team dial loopback and link-local addresses.
// Only the tests set it, as they set AllowLocal of an S3 target.
var allowLocalDial bool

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
