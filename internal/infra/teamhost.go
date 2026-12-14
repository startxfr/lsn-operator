/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package infra

import (
	"context"
	"errors"
	"net"
	"strings"
)

type teamNamespaceKey struct{}

// ForTeam says that the checks that run under the context dial hosts that a team of the namespace wrote: the names that they resolve
// are read by TeamHost.
func ForTeam(ctx context.Context, namespace string) context.Context {
	return context.WithValue(ctx, teamNamespaceKey{}, namespace)
}

// TeamNamespace is the namespace of the team that ForTeam gave a context.
func TeamNamespace(ctx context.Context) (string, bool) { return teamNamespace(ctx) }

func teamNamespace(ctx context.Context) (string, bool) {
	ns, ok := ctx.Value(teamNamespaceKey{}).(string)
	return ns, ok
}

// errTeamHost is what a check says when the name that a team wrote is one that it may not name. It tells nothing about the network.
var errTeamHost = errors.New("the host is a name that a team may not use here: a name with no domain, or a service of another namespace")

// TeamHost is the name that a check resolves for a host that a team of namespace wrote. The pod of the operator has the search domains
// of its own namespace and of the cluster, so a short name resolves in the namespace of the operator, and "service.namespace" in any
// namespace; it would let a team reach the services of the others. So:
//   - an address is dialled as it is;
//   - a name with no domain is refused;
//   - a name of the cluster (a label svc or pod, with the namespace before it) is refused unless it is the namespace of the team, and
//     is resolved as it is written;
//   - "service.namespace" is resolved as it is written for the namespace of the team, and otherwise like any other name;
//   - any other name is resolved as an absolute name (with the final dot), so that no search domain applies to it.
func TeamHost(host, namespace string) (string, error) {
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return host, nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", errTeamHost
	}
	// The last label svc or pod is the one that the resolver of the cluster reads: the namespace is the label before it.
	for i := len(labels) - 1; i >= 1; i-- {
		if labels[i] == "svc" || labels[i] == "pod" {
			if labels[i-1] != namespace {
				return "", errTeamHost
			}
			if i == len(labels)-1 {
				return host, nil // "service.namespace.svc": the search domains of the cluster complete it
			}
			return name + ".", nil // with a domain after it, it is a full name: resolved as it is, no search domain applies
		}
	}
	if len(labels) == 2 && labels[1] == namespace {
		return host, nil
	}
	return name + ".", nil
}

// resolveName is TeamHost for the checks that run under a context made by ForTeam, and the name as it is for the others.
func resolveName(ctx context.Context, host string) (string, error) {
	if ns, ok := teamNamespace(ctx); ok {
		return TeamHost(host, ns)
	}
	return host, nil
}

// teamDial gives the dial of a check the name of TeamHost for the host that it is given, which it never does for the address of the proxy.
func teamDial(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), proxy string) func(context.Context, string, string) (net.Conn, error) {
	return func(c context.Context, network, address string) (net.Conn, error) {
		if address != proxy || proxy == "" {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if host, err = resolveName(ctx, host); err != nil {
				return nil, err
			}
			address = net.JoinHostPort(host, port)
		}
		return dial(c, network, address)
	}
}
