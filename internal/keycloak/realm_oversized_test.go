/*
Copyright 2026 STARTX.

SPDX-License-Identifier: MIT
*/

package keycloak

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestARealmOverTheBoundsIsOversized holds M3 of the reviews of decision I, round 1: an answer of GetRealm that is the realm asked,
// over the bounds of the operator (more attributes than it reads, a JSON object over the bounds of the read of a realm, more JSON
// values than its bound), is RealmOversized; a page, a list, a realm of another name or a 2xx that is not a 200 never is. The other
// readers keep the error that they had: the Error of a 200 that is not a realm, or ErrUnusable. Bodies stay under 2 MiB.
func TestARealmOverTheBoundsIsOversized(t *testing.T) {
	ctx := context.Background()
	attributes := func(realm string, n int) string {
		var b strings.Builder
		fmt.Fprintf(&b, `{"realm":%q,"attributes":{`, realm)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"a%d":"v"`, i)
		}
		b.WriteString(`}}`)
		return b.String()
	}
	big := `{"realm":"acme","attributes":{"a":"` + strings.Repeat("x", 1600<<10) + `"}}`
	values := `{"realm":"acme","attributes":{"a":"b"},"x":[` + strings.TrimSuffix(strings.Repeat("0,", 5000), ",") + `]}`
	for name, c := range map[string]struct {
		body, typ string
		oversized bool
		unusable  bool // ErrUnusable, as before
		ok        bool
	}{
		"513 attributes":                    {body: attributes("acme", 513), typ: "application/json", oversized: true},
		"512 attributes":                    {body: attributes("acme", 512), typ: "application/json", ok: true},
		"513 attributes of another realm":   {body: attributes("other", 513), typ: "application/json"},
		"a JSON object over its bound":      {body: big, typ: "application/json", oversized: true, unusable: true},
		"a JSON object over its values":     {body: values, typ: "application/json", oversized: true, unusable: true},
		"a page over the bound":             {body: "<html>" + strings.Repeat("x", 1600<<10), typ: "text/html", unusable: true},
		"a JSON object as a page":           {body: big, typ: "text/html", unusable: true},
		"a JSON list over the bound":        {body: `[` + strings.Repeat(`"x",`, 400<<10) + `"x"]`, typ: "application/json", unusable: true},
		"a JSON object that the bound cuts": {body: `{"realm":"acme","x":"` + strings.Repeat("\xff", 1600<<10), typ: "application/json", unusable: true},
	} {
		a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: c.typ, realmBody: c.body})
		_, err := a.GetRealm(ctx, "acme")
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := RealmOversized(err); got != c.oversized {
			t.Errorf("%s: oversized %v, want %v (%v)", name, got, c.oversized, err)
		}
		if got := errors.Is(err, ErrUnusable); got != c.unusable {
			t.Errorf("%s: unusable %v, want %v (%v)", name, got, c.unusable, err)
		}
	}
	// A 2xx that is not a 200 is never the realm.
	for _, status := range []int{http.StatusCreated, http.StatusPartialContent} {
		_, err := verdictOf(status, "application/json", "", []byte(big), realmBounds)
		var ue *unusableError
		if !errors.As(err, &ue) || ue.objectOverBounds || RealmOversized(err) {
			t.Errorf("%d: %v", status, err)
		}
	}
}
