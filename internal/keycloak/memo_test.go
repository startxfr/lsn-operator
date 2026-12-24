package keycloak

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// clientsSeeOwnRealms is a Keycloak behind a proxy that answers 404 pages for any realm: the token of each client is its name, the
// initial admin lists every realm, and the client of the operator may list none (403).
type clientsSeeOwnRealms struct {
	mu    sync.Mutex
	lists map[string]int
}

func (k *clientsSeeOwnRealms) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch r.URL.Path {
	case "/realms/master/protocol/openid-connect/token":
		_ = r.ParseForm()
		who := r.PostForm.Get("username")
		if who == "" {
			who = r.PostForm.Get("client_id")
		}
		writeJSON(w, map[string]any{"access_token": who, "expires_in": 300, "token_type": "Bearer"})
	case "/admin/realms":
		who := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		k.lists[who]++
		if who != "admin" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeJSON(w, []map[string]any{{"realm": "master"}, {"realm": "acme"}})
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, proxyPage)
	}
}

// TestTheMemoKeepsTheListOfEachClient holds MA of lsn-main's review of 374d9fdb: in one pass, the list of the realms that the initial
// admin read never confirms a 404 that the client of the operator got from something in front of Keycloak, on the same base. The
// realm of the check stays unconfirmed for the client, so the gate stays closed; a change of the realms forgets every list.
func TestTheMemoKeepsTheListOfEachClient(t *testing.T) {
	k := &clientsSeeOwnRealms{lists: map[string]int{}}
	srv := httptest.NewTLSServer(k)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	cfg := Config{URL: srv.URL + "/", CA: ca, Timeout: 5 * time.Second}
	admin, err := New(cfg, AdminPassword{Username: "admin", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	own, err := New(cfg, ClientCredentials{ClientID: "lsn-operator-dev", Secret: "s"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithProbeMemo(context.Background())
	if _, err := admin.GetRealm(ctx, "gone"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the admin's own 404, that its list confirms: %v", err)
	}
	_, err = own.GetRealm(ctx, "_lsn-operator-admin-api-check")
	var e *Error
	if errors.Is(err, ErrNotFound) || RealmNotFoundAnswer(err) || !errors.As(err, &e) || !e.Unconfirmed || !e.ProbeForbidden {
		t.Fatalf("the client's 404 was confirmed by the list of another client: %v (%+v)", err, e)
	}
	if k.lists["admin"] != 1 || k.lists["lsn-operator-dev"] != 1 {
		t.Errorf("lists read %v, want one per client", k.lists)
	}
	// The admin reads its list from the memo again; a realm made by the client forgets the lists of both.
	_, _ = admin.GetRealm(ctx, "gone")
	if k.lists["admin"] != 1 {
		t.Errorf("the admin read its list %d times in a pass, want 1", k.lists["admin"])
	}
	own.(*client).forgetRealmNames(ctx)
	_, _ = admin.GetRealm(ctx, "gone")
	if k.lists["admin"] != 2 {
		t.Errorf("a change of the realms by one client kept the list of another: %d reads, want 2", k.lists["admin"])
	}
}

// listSize is the size of the lists of listOfOneRealm: under 2 MiB (the host rule).
const listSize = 2<<20 - 4096

// listOfOneRealm is a brief list of the realms of about listSize bytes: one realm whose name, or display name, is filler, then master.
func listOfOneRealm(field, filler string) string {
	size := listSize
	head, tail := `[{"realm":"r","`+field+`":"`, `"},{"realm":"master"}]`
	if field == "realm" {
		head = `[{"realm":"`
	}
	n := (size - len(head) - len(tail)) / len(filler)
	return head + strings.Repeat(filler, n) + tail
}

// TestALargeListOfTheRealmsCostsLittle holds MB of lsn-main's review of 374d9fdb, on bodies under 2 MiB (the host rule): a list whose
// strings are not UTF-8 is refused before any decode, and a valid list whose name or display name is long is decoded with no copy
// of that string. What reading it allocates stays a small multiple of the body (lsn-security measured 17.8 and 8.5 times on 374d9fdb).
func TestALargeListOfTheRealmsCostsLittle(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		body     string
		unusable bool
		factor   float64
		length   bool
	}{
		"a long ASCII name, its length announced": {listOfOneRealm("realm", "a"), false, 1.6, true},
		"a name that is not UTF-8":                {listOfOneRealm("realm", "\xff"), true, 3, false},
		"a display name that is not UTF-8":        {listOfOneRealm("displayName", "\xff"), true, 3, false},
		"a long ASCII name":                       {listOfOneRealm("realm", "a"), false, 3, false},
		"a long escaped name":                     {listOfOneRealm("realm", `\u00e9`), false, 3, false},
		"a long ASCII display name":               {listOfOneRealm("displayName", "a"), false, 3, false},
		"a long escaped display name":             {listOfOneRealm("displayName", `\u00e9`), false, 3, false},
	} {
		if len(tc.body) > 2<<20 {
			t.Fatalf("%s: a body of %d bytes", name, len(tc.body))
		}
		a := startProxied(t, &proxiedKeycloak{listBody: tc.body, listLength: tc.length})
		_, _ = a.realmNames(ctx) // the TLS connection and the token
		var names []string
		var err error
		grown := allocOf(func() { names, err = a.realmNames(ctx) })
		t.Logf("%s: %.2f times the body", name, float64(grown)/float64(len(tc.body)))
		if got := float64(grown) / float64(len(tc.body)); got > tc.factor {
			t.Errorf("%s: reading the list allocated %.2f times the body, want at most %.1f", name, got, tc.factor)
		}
		if tc.unusable != errors.Is(err, ErrUnusable) {
			t.Errorf("%s: %v, want unusable %v", name, err, tc.unusable)
		}
		if !tc.unusable && (err != nil || !slices.Contains(names, "master")) {
			t.Errorf("%s: %v, %v; want the list read", name, names, err)
		}
	}
}

// redirecting answers 302 to the token endpoint, or to every call of the Admin API once logged in.
type redirecting struct{ login bool }

func (k redirecting) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/realms/master/protocol/openid-connect/token" && !k.login {
		writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
		return
	}
	w.Header().Set("Location", "https://sso.example.org/elsewhere")
	w.WriteHeader(http.StatusFound)
}

// TestARedirectKeepsTheURLOut holds S1 of lsn-main's review of 374d9fdb: a redirect, of the token endpoint or of the Admin API, is an
// Error with its status, and its text names neither the URL of the request nor where it points.
func TestARedirectKeepsTheURLOut(t *testing.T) {
	for _, login := range []bool{false, true} {
		a := startHandler(t, redirecting{login: login})
		_, err := a.GetRealm(context.Background(), "acme")
		var e *Error
		if !errors.As(err, &e) || e.Status != http.StatusFound || e.Login != login || NoAnswer(err) {
			t.Errorf("login %v: %v (%+v), want an Error 302", login, err, e)
		}
		if text := err.Error(); strings.Contains(text, "127.0.0.1") || strings.Contains(text, "https://") ||
			strings.Contains(text, "example.org") {
			t.Errorf("login %v: the text names a URL: %q", login, text)
		}
	}
}

// TestSafeTextDropsControlAndBidi holds S7 of lsn-main's review of 374d9fdb: no control, bidirectional or zero width character, and
// no byte that is not UTF-8, survives in a text that reaches a condition.
func TestSafeTextDropsControlAndBidi(t *testing.T) {
	in := "a\nb\r\x00c\u202ed\u2066e\u200bf\xffg\u061ch"
	got := SafeText(in)
	if got != "abcdef\ufffdgh" {
		t.Errorf("SafeText(%q) = %q", in, got)
	}
	if m := capMessage(strings.Repeat("\u202e", 300) + "x"); m != "x" {
		t.Errorf("capMessage kept the overrides: %q", m)
	}
	if RealmNotFoundAnswer(&Error{Status: http.StatusNotFound, AdminNotFound: true, Unconfirmed: true, ProbeListed: true}) {
		t.Error("a JSON 404 whose list names the realm proves it absent (S6)")
	}
	if !RealmNotFoundAnswer(&Error{Status: http.StatusNotFound, AdminNotFound: true}) {
		t.Error("Keycloak's own JSON 404 is not taken")
	}
}

// realmsBehindAProxy holds realms that the operator makes, lists them, and answers every read of a realm with a page 404.
type realmsBehindAProxy struct {
	mu     sync.Mutex
	realms []string
	lists  int
}

func (k *realmsBehindAProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case r.URL.Path == "/realms/master/protocol/openid-connect/token":
		writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
	case strings.HasPrefix(r.URL.Path, "/admin/realms") && r.Method == http.MethodPost:
		var rep struct {
			Realm string `json:"realm"`
		}
		_ = json.NewDecoder(r.Body).Decode(&rep)
		k.realms = append(k.realms, rep.Realm)
		w.WriteHeader(http.StatusCreated)
	case r.URL.Path == "/admin/realms":
		k.lists++
		list := make([]map[string]any, 0, 1+len(k.realms))
		list = append(list, map[string]any{"realm": "master"})
		for _, name := range k.realms {
			list = append(list, map[string]any{"realm": name})
		}
		writeJSON(w, list)
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, proxyPage)
	}
}

// TestARealmMadeInThePassIsListedAgain holds T3 of lsn-main's review of 374d9fdb: a realm that the operator makes forgets the list
// of the pass, so that a page 404 of that realm right after is never confirmed by the list read before it was made.
func TestARealmMadeInThePassIsListedAgain(t *testing.T) {
	k := &realmsBehindAProxy{}
	a := startHandler(t, k)
	ctx := WithProbeMemo(context.Background())
	if _, err := a.GetRealm(ctx, "acme"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before it is made: %v", err)
	}
	if err := a.CreateRealm(ctx, Realm{Name: "acme", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.GetRealm(ctx, "acme"); errors.Is(err, ErrNotFound) {
		t.Errorf("a realm made in the pass is gone on the list read before: %v", err)
	}
	if k.lists != 2 {
		t.Errorf("the list was read %d times, want 2", k.lists)
	}
}

// TestRoleMappingsOverTheirValuesAreRefusedBeforeTheDecode holds S8 of lsn-main's review of 374d9fdb.
func TestRoleMappingsOverTheirValuesAreRefusedBeforeTheDecode(t *testing.T) {
	body := `{"realmMappings":[` + strings.TrimSuffix(strings.Repeat(`{},`, roleMappingBounds.values+1), ",") + `]}`
	a := realmNotFoundServer(t, http.StatusOK, "application/json", body, `[]`)
	if _, err := a.RoleMappings(context.Background(), "master", "u"); !errors.Is(err, ErrUnusable) {
		t.Errorf("%d values of role mappings: %v, want unusable", roleMappingBounds.values+1, err)
	}
}

// TestLargeAnswersWaitForASlot holds the slot of the large answers (lsn-security's R11 on 374d9fdb, mutation 9 of its reviewer B):
// while both slots are held, a list over the default bounds waits, and gives up with its context; a small one does not wait.
func TestLargeAnswersWaitForASlot(t *testing.T) {
	large := startProxied(t, &proxiedKeycloak{listBody: listOfOneRealm("displayName", "a")})
	small := startProxied(t, &proxiedKeycloak{realms: []string{"master"}})
	_, _ = large.realmNames(context.Background()) // the TLS connection and the token
	_, _ = small.realmNames(context.Background())
	if n := len(largeAnswers); n != 0 {
		t.Fatalf("%d slots held before the spec", n)
	}
	largeAnswers <- struct{}{}
	largeAnswers <- struct{}{}
	defer func() { <-largeAnswers; <-largeAnswers }()
	if n := len(largeAnswers); n != 2 {
		t.Fatalf("%d slots held, want the 2 of the spec (a slot leaked before)", n)
	}
	long, cancelLong := context.WithTimeout(context.Background(), 30*time.Second) // a busy host: no wait is measured here
	defer cancelLong()
	if _, err := small.realmNames(long); err != nil {
		t.Errorf("a small list waited for a slot: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := large.realmNames(ctx); err == nil {
		t.Error("a large list was decoded while both slots were held")
	}
}

// v05RealmRoles are 18 roles of the client <realm>-realm of master, for the bound specs. Not a live read: Keycloak 26.0.0 gives the
// creator of a realm 17 roles (AdminRoles.ALL_REALM_ROLES), impersonation coming only as a composite of the admin of master, so the
// bounds sized on 18 per realm stay on the safe side (lsn-main's nit on 9b97d782; its pre-tag check settles the live list).
var v05RealmRoles = []string{"create-client", "impersonation", "manage-authorization", "manage-clients", "manage-events",
	"manage-identity-providers", "manage-realm", "manage-users", "query-clients", "query-groups", "query-realms", "query-users",
	"view-authorization", "view-clients", "view-events", "view-identity-providers", "view-realm", "view-users"}

// v05RoleMappings are the role mappings of the service account of a client of v0.5 that made n realms, in Keycloak's shape.
func v05RoleMappings(n int) string {
	uuid := func(kind string, i, j int) string {
		return fmt.Sprintf("%08x-0000-4000-8000-%s%07x%05x", i, kind, i, j)
	}
	role := func(i, j int, name, container string, client bool) string {
		return fmt.Sprintf(`{"id":"%s","name":"%s","description":"${role_%s}","composite":false,"clientRole":%t,"containerId":"%s"}`,
			uuid("r", i, j), name, name, client, container)
	}
	var b strings.Builder
	b.WriteString(`{"realmMappings":[` + role(0, 0, "create-realm", uuid("m", 0, 0), false) + `,` +
		role(0, 1, "default-roles-master", uuid("m", 0, 0), false) + `],"clientMappings":{`)
	for i := 1; i <= n; i++ {
		if i > 1 {
			b.WriteString(",")
		}
		client := fmt.Sprintf("realm%04d-realm", i)
		fmt.Fprintf(&b, `"%s":{"id":"%s","client":"%s","mappings":[`, client, uuid("c", i, 0), client)
		for j, name := range v05RealmRoles {
			if j > 0 {
				b.WriteString(",")
			}
			b.WriteString(role(i, j+1, name, uuid("c", i, 0), true))
		}
		b.WriteString("]}")
	}
	b.WriteString("}}")
	return b.String()
}

// TestTheRoleMappingsOfV05Realms measures the bound of the role mappings in Keycloak's shape (lsn-main's and lsn-security's
// conditions on 374d9fdb): the client of v0.5 of 555 realms (9992 roles) is read whole, under the values bound, and the one of 556
// realms (10010 roles) is refused as too many, never read in part. Every body is under 2 MiB (the host rule).
func TestTheRoleMappingsOfV05Realms(t *testing.T) {
	for n, ok := range map[int]bool{60: true, 555: true, 556: false} {
		body := v05RoleMappings(n)
		if len(body) > 2<<20 {
			t.Fatalf("%d realms: a body of %d bytes", n, len(body))
		}
		if jsonValuesOver([]byte(body), roleMappingBounds.values) {
			t.Errorf("%d realms: over the values bound, which the count of the roles must come before", n)
		}
		a := realmNotFoundServer(t, http.StatusOK, "application/json", body, `[]`)
		roles, err := a.RoleMappings(context.Background(), MasterRealm, "sa-1")
		if ok && (err != nil || roles.Count() != 18*n+2 || len(roles.Clients) != n) {
			t.Errorf("%d realms: %d roles of %d clients, %v", n, roles.Count(), len(roles.Clients), err)
		}
		if !ok && (!errors.Is(err, ErrTooManyRoles) || roles.Count() != 0) {
			t.Errorf("%d realms: %d roles, %v; want ErrTooManyRoles and nothing", n, roles.Count(), err)
		}
		t.Logf("%d realms: %d bytes", n, len(body))
	}
}

// TestEachRequestKeepsItsOwnBounds holds Z1, Z5 and Z6 of lsn-security's R11 on 374d9fdb: a realm over its 1.5 MiB, under the limit
// of the client, is refused; a realm over its 5000 values is refused; a valid list of clients over 1.5 MiB is read whole. Every
// body is under 2 MiB (the host rule).
func TestEachRequestKeepsItsOwnBounds(t *testing.T) {
	ctx := context.Background()
	big := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{"a":"` + strings.Repeat("a", 1600<<10) + `"}}`})
	if _, err := big.GetRealm(ctx, "acme"); !errors.Is(err, ErrUnusable) {
		t.Errorf("a realm of 1.6 MiB: %v, want unusable", err)
	}
	many := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json",
		realmBody: `{"realm":"acme","attributes":{"a":"b"},"x":[` + strings.TrimSuffix(strings.Repeat("0,", realmBounds.values+1), ",") + `]}`})
	if _, err := many.GetRealm(ctx, "acme"); !errors.Is(err, ErrUnusable) {
		t.Errorf("a realm of %d values: %v, want unusable", realmBounds.values+1, err)
	}
	var b strings.Builder
	b.WriteString(`[{"id":"rm","clientId":"realm-management","attributes":{}}`)
	for i := range 8 {
		fmt.Fprintf(&b, `,{"id":"c%d","clientId":"c%d","attributes":{"a":"%s"}}`, i, i, strings.Repeat("a", 200<<10))
	}
	b.WriteString("]")
	if b.Len() <= defaultBounds.body || b.Len() > 2<<20 {
		t.Fatalf("a list of %d bytes", b.Len())
	}
	list := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json",
		clientsBody: b.String()})
	if got, err := list.ListClients(ctx, "acme"); err != nil || len(got) != 9 {
		t.Errorf("a valid list of clients of %d bytes: %d clients, %v", b.Len(), len(got), err)
	}
}

// TestALookupOfOneClientTakesNoSlot holds lsn-main's ruling on 374d9fdb: the list of one clientId is read within the default bounds,
// so a long answer is refused at once, never waits for a slot of the large answers.
func TestALookupOfOneClientTakesNoSlot(t *testing.T) {
	var b strings.Builder
	b.WriteString(`[{"id":"c","clientId":"c","attributes":{}}`)
	for i := range 7 {
		fmt.Fprintf(&b, `,{"id":"x%d","clientId":"x%d","attributes":{"a":"%s"}}`, i, i, strings.Repeat("a", 230<<10))
	}
	b.WriteString("]")
	a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, clientsStatus: http.StatusOK, clientsType: "application/json",
		clientsBody: b.String()})
	_, _ = a.realmNames(context.Background()) // the TLS connection and the token
	if n := len(largeAnswers); n != 0 {
		t.Fatalf("%d slots held before the spec", n)
	}
	largeAnswers <- struct{}{}
	largeAnswers <- struct{}{}
	defer func() { <-largeAnswers; <-largeAnswers }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // refused at once; a busy host may be slow to say so
	defer cancel()
	if _, err := a.FindClient(ctx, "acme", "c"); !errors.Is(err, ErrUnusable) {
		t.Errorf("a lookup of %d bytes: %v, want unusable at once", b.Len(), err)
	}
}

// grantsRecorder answers the read of a realm role with another role, and records the grants.
type grantsRecorder struct {
	mu     sync.Mutex
	grants int
}

func (k *grantsRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case r.URL.Path == "/realms/master/protocol/openid-connect/token":
		writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/roles/create-realm"):
		writeJSON(w, map[string]any{"id": "r-admin", "name": "admin"})
	case r.Method == http.MethodPost:
		k.grants++
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// TestARoleReadIsTheRoleAskedFor holds lsn-security's R11 on 374d9fdb: a role read under the name asked for, that answers another
// one, is never granted.
func TestARoleReadIsTheRoleAskedFor(t *testing.T) {
	k := &grantsRecorder{}
	a := startHandler(t, k)
	if err := a.AddRealmRoles(context.Background(), MasterRealm, "u", "create-realm"); err == nil || k.grants != 0 {
		t.Errorf("a role read as another: %v, %d grants", err, k.grants)
	}
}
