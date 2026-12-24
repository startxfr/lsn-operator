package keycloak

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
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

// TestAConfigurationIsTheOneAskedFor holds MH of lsn-main's verdict on 13e82922: a 204, an empty 200, {} or null is never the
// configuration of a step, which a write would then reset.
func TestAConfigurationIsTheOneAskedFor(t *testing.T) {
	for name, tc := range map[string]struct {
		status   int
		ct, body string
	}{
		"a 204":                 {http.StatusNoContent, "application/json", ""},
		"an empty text 200":     {http.StatusOK, "text/plain", ""},
		"an empty object":       {http.StatusOK, "application/json", "{}"},
		"null":                  {http.StatusOK, "application/json", "null"},
		"another configuration": {http.StatusOK, "application/json", `{"id":"other","alias":"a"}`},
	} {
		a := realmNotFoundServer(t, tc.status, tc.ct, tc.body, `[]`)
		if got, err := a.AuthenticatorConfig(context.Background(), "acme", "cfg-1"); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	a := realmNotFoundServer(t, http.StatusOK, "application/json", `{"id":"cfg-1","alias":"a","config":{"k":"v"}}`, `[]`)
	if got, err := a.AuthenticatorConfig(context.Background(), "acme", "cfg-1"); err != nil || got.Alias != "a" {
		t.Errorf("the configuration: %+v, %v", got, err)
	}
}

// TestTheReadsThatGateAWriteTakeA200List holds S5, S6, S7 of lsn-main's verdict on 13e82922 and N5 of lsn-security's R11: the flows,
// the steps of a flow and the user profile refuse a 204, an empty text 200, a 201 or 203, a list with a null, and a profile without
// attributes.
func TestTheReadsThatGateAWriteTakeA200List(t *testing.T) {
	ctx := context.Background()
	flow := `[{"id":"f","alias":"browser","topLevel":true,"builtIn":true}]`
	for name, tc := range map[string]struct {
		status   int
		ct, body string
	}{
		"a 204":                 {http.StatusNoContent, "application/json", ""},
		"an empty text 200":     {http.StatusOK, "text/plain", ""},
		"a 201 with a list":     {http.StatusCreated, "application/json", flow},
		"a 203 with a list":     {http.StatusNonAuthoritativeInfo, "application/json", flow},
		"an empty list":         {http.StatusOK, "application/json", `[]`},
		"a list with a null":    {http.StatusOK, "application/json", `[null]`},
		"a flow without its id": {http.StatusOK, "application/json", `[{"alias":"browser"}]`},
	} {
		a := realmNotFoundServer(t, tc.status, tc.ct, tc.body, `[]`)
		if _, err := a.Flows(ctx, "acme"); err == nil {
			t.Errorf("flows, %s: read", name)
		}
		if name == "a 204" || name == "an empty text 200" || name == "a 201 with a list" || name == "a 203 with a list" {
			if _, err := a.Executions(ctx, "acme", "flow"); err == nil {
				t.Errorf("steps, %s: read", name)
			}
		}
	}
	if flows, err := realmNotFoundServer(t, http.StatusOK, "application/json", flow, `[]`).Flows(ctx, "acme"); err != nil ||
		len(flows) != 1 || flows[0].Alias != "browser" {
		t.Errorf("the flows: %+v, %v", flows, err)
	}
	for name, body := range map[string]string{"an empty object": `{}`, "no attribute": `{"attributes":[]}`,
		// The rows of lsn-main's verdict on f8cb1241: each attribute an object with a name that is a non-empty text, under "attributes".
		"a null attribute": `{"attributes":[null]}`, "an attribute without name": `{"attributes":[{}]}`,
		"Attributes": `{"Attributes":[{"name":"username"}]}`, "an empty name": `{"attributes":[{"name":""}]}`,
		"a name not a text": `{"attributes":[{"name":5}]}`} {
		if _, err := realmNotFoundServer(t, http.StatusOK, "application/json", body, `[]`).UserProfile(ctx, "acme"); err == nil {
			t.Errorf("profile, %s: read", name)
		}
	}
	if _, err := realmNotFoundServer(t, http.StatusOK, "application/json", `{"attributes":[{"name":"username"}]}`, `[]`).
		UserProfile(ctx, "acme"); err != nil {
		t.Errorf("a profile: %v", err)
	}
}

// TestAStepConfigurationWithoutAnIdIsNothing holds a nit of lsn-main's verdict on 13e82922: a create of the configuration of a step that
// gives no id in its Location is ErrNothing, never an empty id recorded.
func TestAStepConfigurationWithoutAnIdIsNothing(t *testing.T) {
	a := realmNotFoundServer(t, http.StatusCreated, "application/json", "", `[]`)
	if id, err := a.CreateStepConfig(context.Background(), "acme", "exec-1", AuthenticatorConfig{Alias: "a"}); !errors.Is(err, ErrNothing) ||
		id != "" {
		t.Errorf("%q, %v", id, err)
	}
}

// TestAListCutPastTheFirstMiBIsNoAnswer holds T38 of lsn-security's mutants on 2fbec518 (after its spec): a list of the realms that
// announces 1.5 MiB and is cut after about 1.2 MiB, past the first MiB, is no answer, never an answer that the operator cannot use.
func TestAListCutPastTheFirstMiBIsNoAnswer(t *testing.T) {
	const announced = 1536 << 10
	var b strings.Builder
	b.WriteString("[")
	for i := 0; b.Len() < 1200<<10; i++ {
		fmt.Fprintf(&b, `{"realm":"r%07d"},`, i)
	}
	prefix := b.String()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/master/protocol/openid-connect/token":
			writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
		case "/admin/realms":
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", announced)
			_, _ = rw.WriteString(prefix)
			_ = rw.Flush()
			_ = conn.Close()
		default:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(proxyPage))
		}
	}))
	defer srv.Close()
	admin, err := New(Config{URL: srv.URL, Timeout: 10 * time.Second}, ClientCredentials{ClientID: "lsn-operator-dev", Secret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = admin.GetRealm(context.Background(), "x")
	var e *Error
	if ProbeAnswered(err) || RealmNotFoundAnswer(err) || errors.Is(err, ErrNotFound) || !NoAnswer(err) ||
		errors.As(err, &e) && e.ProbeUnusable {
		t.Errorf("a list cut past the first MiB: %v (%+v)", err, e)
	}
}

// TestAFlowWithAnEmptyIdAndNullFlows holds U17 and U19 of lsn-security's mutants on 2fbec518 (after its specs).
func TestAFlowWithAnEmptyIdAndNullFlows(t *testing.T) {
	ctx := context.Background()
	empty := realmNotFoundServer(t, http.StatusOK, "application/json", `[{"id":"","alias":"browser","topLevel":true,"builtIn":true}]`, `[]`)
	if _, err := empty.Flows(ctx, "acme"); err == nil || !strings.Contains(err.Error(), "a flow without its id") {
		t.Errorf("a flow with an empty id: %v", err)
	}
	for _, body := range []string{`null`, ` null`, "\nnull"} {
		a := realmNotFoundServer(t, http.StatusOK, "application/json", body, `[]`)
		if _, err := a.Flows(ctx, "acme"); err == nil || !strings.Contains(err.Error(), "not the flows of a realm") {
			t.Errorf("%q: %v", body, err)
		}
	}
}
