package controller

import (
	"testing"

	"github.com/startxfr/lsn-operator/internal/keycloak"
)

// The Admin API client of a Keycloak is kept between passes, so its token is reused. It is kept only for what it was made with: a
// client that trusts the system roots must never be handed back to a pass that asks for the service CA alone, nor the reverse.
func TestTheAdminClientIsKeptOnlyForTheInputsItWasMadeWith(t *testing.T) {
	const url = "https://kc.example.svc:8443"
	creds := keycloak.ClientCredentials{ClientID: "a", Secret: "b"}
	base := keycloak.Config{URL: url, CA: []byte("CA ONE"), OnlyCA: true}
	cases := []struct {
		name  string
		cfg   keycloak.Config
		creds keycloak.ClientCredentials
		again bool // a new client is made
	}{
		{"the same inputs", base, creds, false},
		{"another CA", keycloak.Config{URL: url, CA: []byte("CA TWO"), OnlyCA: true}, creds, true},
		{"the same CA, trusted beside the system roots", keycloak.Config{URL: url, CA: []byte("CA ONE")}, creds, true},
		{"other credentials", base, keycloak.ClientCredentials{ClientID: "a", Secret: "c"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cache adminCache
			made := 0
			make := func() (keycloak.Admin, error) { made++; return keycloak.NewFake(), nil }
			if _, err := cache.get(base, creds, make); err != nil {
				t.Fatal(err)
			}
			if _, err := cache.get(tc.cfg, tc.creds, make); err != nil {
				t.Fatal(err)
			}
			if got := made == 2; got != tc.again {
				t.Errorf("clients made: %d, a new one was expected: %v", made, tc.again)
			}
		})
	}
}
