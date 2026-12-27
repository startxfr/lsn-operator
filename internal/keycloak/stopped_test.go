/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"encoding/json"
	"testing"
)

// TestAStopIsReadFailClosed (E' of lsn-main's ruling M3 on 6270e979): a listed client decodes enabled, serviceAccountsEnabled,
// publicClient and bearerOnly so that any of them that the answer lacks makes the client Stopped, while the bool fields keep their
// meaning (a missing one is false, as before), which the drift of the clients of the Suites reads.
func TestAStopIsReadFailClosed(t *testing.T) {
	const all = `"enabled":true,"serviceAccountsEnabled":true,"publicClient":false,"bearerOnly":false`
	for name, c := range map[string]struct {
		fields                      string
		enabled, sa, public, bearer bool
		unread, stopped             bool
	}{
		"all four, a working client": {all, true, true, false, false, false, false},
		"disabled":                   {`"enabled":false,"serviceAccountsEnabled":true,"publicClient":false,"bearerOnly":false`, false, true, false, false, false, true},
		"service accounts off":       {`"enabled":true,"serviceAccountsEnabled":false,"publicClient":false,"bearerOnly":false`, true, false, false, false, false, true},
		"public":                     {`"enabled":true,"serviceAccountsEnabled":true,"publicClient":true,"bearerOnly":false`, true, true, true, false, false, true},
		"bearer-only":                {`"enabled":true,"serviceAccountsEnabled":true,"publicClient":false,"bearerOnly":true`, true, true, false, true, false, true},
		"no enabled":                 {`"serviceAccountsEnabled":true,"publicClient":false,"bearerOnly":false`, false, true, false, false, true, true},
		"no serviceAccountsEnabled":  {`"enabled":true,"publicClient":false,"bearerOnly":false`, true, false, false, false, true, true},
		"no publicClient":            {`"enabled":true,"serviceAccountsEnabled":true,"bearerOnly":false`, true, true, false, false, true, true},
		"no bearerOnly":              {`"enabled":true,"serviceAccountsEnabled":true,"publicClient":false`, true, true, false, false, true, true},
		"none of them":               {``, false, false, false, false, true, true},
		"a null bearerOnly":          {`"enabled":true,"serviceAccountsEnabled":true,"publicClient":false,"bearerOnly":null`, true, true, false, false, true, true},
	} {
		body := `{"id":"id-1","clientId":"lsn-operator-dev"`
		if c.fields != "" {
			body += "," + c.fields
		}
		body += "}"
		var lc listedClient
		if err := json.Unmarshal([]byte(body), &lc); err != nil {
			t.Fatal(err)
		}
		got := lc.oidc()
		if got.Enabled != c.enabled || got.ServiceAccountsEnabled != c.sa || got.Public != c.public || got.BearerOnly != c.bearer ||
			got.StateUnread != c.unread || got.Stopped() != c.stopped {
			t.Errorf("%s: enabled %v sa %v public %v bearer %v unread %v stopped %v", name, got.Enabled, got.ServiceAccountsEnabled,
				got.Public, got.BearerOnly, got.StateUnread, got.Stopped())
		}
	}
}
