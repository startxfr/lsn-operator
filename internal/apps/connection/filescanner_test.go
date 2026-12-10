/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package connection

import (
	"net/url"
	"slices"
	"testing"
)

// TestBackendURLIsAllowed checks that the webhook URL that the scanner calls names a host
// that Django allows: the token of a verdict is bound to that URL, and Django refuses a
// host that is not in DJANGO_ALLOWED_HOSTS.
func TestBackendURLIsAllowed(t *testing.T) {
	for _, name := range []string{"docs", "drive", "my-docs"} {
		u, err := url.Parse(BackendURL(name, "acme"))
		if err != nil {
			t.Fatal(err)
		}
		if u.Scheme != "http" || u.Port() != "" || u.Path != "" {
			t.Errorf("BackendURL(%s) = %s, want a plain http origin on port 80", name, u)
		}
		if hosts := BackendHosts(name, "acme"); !slices.Contains(hosts, u.Hostname()) {
			t.Errorf("BackendURL(%s) host %s is not in BackendHosts %v", name, u.Hostname(), hosts)
		}
	}
}
