package keycloak

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// The specs of lsn-security's mutant addendum on ef05e0d1 (sections A to C): guards that were right and pinned by no test.

// clientsAnswer is a realm whose list of clients is body.
func clientsAnswer(t *testing.T, body string) *client {
	t.Helper()
	return startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json",
		clientsBody: body})
}

// TestAnEscapedQuoteKeepsTheCount holds J3: an escaped quote in a string never hides the values that follow.
func TestAnEscapedQuoteKeepsTheCount(t *testing.T) {
	const limit = 50
	body := `["\"",` + strings.Repeat(`{},`, limit+1) + `"x"]`
	if !jsonValuesOver([]byte(body), limit) {
		t.Error("an escaped quote hid the values")
	}
	if keep, err := verdictOf(http.StatusOK, "application/json", "", []byte(body), answerBounds{body: 1 << 20, values: limit}); keep ||
		!errors.Is(err, ErrUnusable) {
		t.Errorf("through the transport: %v, %v", keep, err)
	}
}

// TestACompressedSuccessIsRefused holds Z9 and CE1: a 200 with a Content-Encoding and a body is refused, never an empty success; a
// bodiless 204 with that header is taken.
func TestACompressedSuccessIsRefused(t *testing.T) {
	if keep, err := verdictOf(http.StatusOK, "application/json", "gzip", []byte{0x1f, 0x8b, 1, 2}, defaultBounds); keep ||
		!errors.Is(err, ErrUnusable) {
		t.Errorf("a compressed 200: %v, %v", keep, err)
	}
	if keep, err := verdictOf(http.StatusNoContent, "", "gzip", nil, defaultBounds); keep || err != nil {
		t.Errorf("a bodiless 204: %v, %v", keep, err)
	}
}

// TestTheEntriesOfAListOfClientsArePinned holds EN3, EN8 and EN11: an entry over 256 KiB, a clientId of 256 characters, a mapper of 65
// settings are refused, each one by value.
func TestTheEntriesOfAListOfClientsArePinned(t *testing.T) {
	ctx := context.Background()
	own := `{"id":"rm","clientId":"realm-management","attributes":{}}`
	for name, entry := range map[string]string{
		"an entry of 256 KiB and one byte": `{"id":"c","clientId":"c","attributes":{"a":"` +
			strings.Repeat("a", 256<<10+1-len(`{"id":"c","clientId":"c","attributes":{"a":""}}`)) + `"}}`,
		"a clientId of 256 characters": `{"id":"c","clientId":"` + strings.Repeat("é", 256) + `","attributes":{}}`,
		"a mapper of 65 settings": `{"id":"c","clientId":"c","attributes":{},"protocolMappers":[{"config":{` +
			strings.TrimSuffix(strings.Repeat(`"k":"v",`, 1), ",") + manyKeys(65) + `}}]}`,
	} {
		if _, err := clientsAnswer(t, "["+own+","+entry+"]").ListClients(ctx, "acme"); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	for name, entry := range map[string]string{
		"a clientId of 255 characters": `{"id":"c","clientId":"` + strings.Repeat("é", 255) + `","attributes":{}}`,
		"a mapper of 64 settings":      `{"id":"c","clientId":"c","attributes":{},"protocolMappers":[{"config":{"k":"v"` + manyKeys(63) + `}}]}`,
	} {
		if _, err := clientsAnswer(t, "["+own+","+entry+"]").ListClients(ctx, "acme"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// manyKeys is n more distinct keys of a JSON object, each after a comma.
func manyKeys(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(`,"k` + strings.Repeat("x", i+1) + `":"v"`)
	}
	return b.String()
}

// TestEscapesInAListAreRead holds L4: strings that hold escaped quotes and braces decode to their entries.
func TestEscapesInAListAreRead(t *testing.T) {
	a := startProxied(t, &proxiedKeycloak{listBody: `[{"realm":"a\"}{b","displayName":"{[\"]}"},{"realm":"master"}]`})
	names, err := a.realmNames(context.Background())
	if err != nil || !slices.Equal(names, []string{`a"}{b`, "master"}) {
		t.Errorf("%q, %v", names, err)
	}
}

// TestACutKeepsUTF8 holds ER5: a message of characters of two bytes, cut at its bound, stays valid UTF-8 within the bound.
func TestACutKeepsUTF8(t *testing.T) {
	for _, pad := range []int{0, 1} {
		m := capMessage(strings.Repeat("a", pad) + strings.Repeat("é", 300))
		if !utf8.ValidString(m) || len(m) > maxMessage {
			t.Errorf("pad %d: %d bytes, valid %v", pad, len(m), utf8.ValidString(m))
		}
	}
}

// TestRoleMappingsTakeA200Only holds R2, RM1 and N20: a 201 or a 203 of valid role mappings, a client role without an id, and a client
// mapping without an id are refused.
func TestRoleMappingsTakeA200Only(t *testing.T) {
	good := `{"realmMappings":[{"id":"r","name":"create-realm"}],"clientMappings":{"a-realm":{"id":"c","client":"a-realm",` +
		`"mappings":[{"id":"r2","name":"view-realm"}]}}}`
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"a 201":                    {http.StatusCreated, good},
		"a 203":                    {http.StatusNonAuthoritativeInfo, good},
		"a client role without id": {http.StatusOK, strings.Replace(good, `"id":"r2",`, "", 1)},
		"a client mapping, no id":  {http.StatusOK, strings.Replace(good, `"id":"c",`, "", 1)},
	} {
		a := realmNotFoundServer(t, tc.status, "application/json", tc.body, `[]`)
		if _, err := a.RoleMappings(context.Background(), MasterRealm, "u"); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	a := realmNotFoundServer(t, http.StatusNonAuthoritativeInfo, "application/json", `[{"id":"r","name":"create-realm"}]`, `[]`)
	if _, err := a.RealmRoleMappings(context.Background(), MasterRealm, "u"); err == nil {
		t.Error("realm role mappings in a 203: read")
	}
}

// TestTheHTMLDisplayNameIsSent holds DN2: the realm that the operator writes carries its HTML display name, so an old one goes.
func TestTheHTMLDisplayNameIsSent(t *testing.T) {
	if rep := realmRep(Realm{Name: "acme", DisplayNameHTML: ""}); rep.DisplayNameHTML == nil || *rep.DisplayNameHTML != "" {
		t.Errorf("%+v", rep.DisplayNameHTML)
	}
}

// TestADeletedRealmForgetsTheList holds MM3: a realm that the operator deletes makes the list of the pass be read again.
func TestADeletedRealmForgetsTheList(t *testing.T) {
	k := &realmsBehindAProxy{realms: []string{"acme"}}
	a := startHandler(t, k)
	ctx := WithProbeMemo(context.Background())
	_, _ = a.GetRealm(ctx, "other")
	_ = a.DeleteRealm(ctx, "acme")
	_, _ = a.GetRealm(ctx, "other")
	if k.lists < 2 {
		t.Errorf("the list was read %d times around a delete, want it read again", k.lists)
	}
}
