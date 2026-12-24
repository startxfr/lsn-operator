package keycloak

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// probedKeycloak answers the read of a realm with a 404 (Keycloak's own JSON, or a page), and the list of the realms as it is told.
type probedKeycloak struct {
	listStatus           int // the status of the list, 200 when unset
	jsonNotFound         bool
	listType, listEncode string
	listBody             []byte
	announced            int // a Content-Length over the body: the answer is cut
}

func (k probedKeycloak) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/realms/master/protocol/openid-connect/token":
		writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
	case "/admin/realms":
		w.Header().Set("Content-Type", k.listType)
		if k.listEncode != "" {
			w.Header().Set("Content-Encoding", k.listEncode)
		}
		if k.announced > 0 {
			w.Header().Set("Content-Length", strconv.Itoa(k.announced))
		}
		if k.listStatus != 0 {
			w.WriteHeader(k.listStatus)
		}
		_, _ = w.Write(k.listBody)
	default:
		if k.jsonNotFound {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Realm not found."}`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, proxyPage)
	}
}

// TestOnlyAJSONListIsOverItsBounds holds lsn-security's points 1 and 2 on ef05e0d1 and lsn-main's ruling: ProbeOverBounds is set only
// for a JSON list over its bytes, values or entries; a page, an object, a body that is not UTF-8, a compressed one or one cut short
// never is. No case confirms the 404, and none is Keycloak's own 404 with a list that answered as the gate takes it.
func TestOnlyAJSONListIsOverItsBounds(t *testing.T) {
	oldList, oldEntry := realmListBounds, realmEntryBounds
	realmListBounds = answerBounds{body: 4 << 10, values: 200}
	t.Cleanup(func() { realmListBounds, realmEntryBounds = oldList, oldEntry })
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`[{"realm":"master"}]`))
	_ = zw.Close()
	long := []byte(`[{"realm":"master","displayName":"` + strings.Repeat("a", 8<<10) + `"}]`)
	many := []byte("[" + strings.TrimSuffix(strings.Repeat(`{"realm":"r"},`, 150), ",") + "]")
	wide := []byte(`[{"realm":"master","x":[` + strings.TrimSuffix(strings.Repeat("0,", 70), ",") + `]}]`)
	for name, tc := range map[string]struct {
		k    probedKeycloak
		over bool
	}{
		"a JSON list over its bytes":    {probedKeycloak{listType: "application/json", listBody: long}, true},
		"a JSON list over its values":   {probedKeycloak{listType: "application/json", listBody: many}, true},
		"a JSON list with a wide entry": {probedKeycloak{listType: "application/json", listBody: wide}, true},
		"a page over its bytes":         {probedKeycloak{listType: "text/html", listBody: bytes.Repeat([]byte("<p>"), 4<<10)}, false},
		"a JSON object over its bytes":  {probedKeycloak{listType: "application/json", listBody: []byte(`{"a":"` + strings.Repeat("a", 8<<10) + `"}`)}, false},
		"a JSON object over its values": {probedKeycloak{listType: "application/json", listBody: []byte(`{"a":[` + strings.TrimSuffix(strings.Repeat("0,", 300), ",") + `]}`)}, false},
		"a 200 page":                    {probedKeycloak{listType: "text/html", listBody: []byte(proxyPage)}, false},
		"a 200 JSON object":             {probedKeycloak{listType: "application/json", listBody: []byte(`{"realms":["master"]}`)}, false},
		"a 200 body that is not UTF-8":  {probedKeycloak{listType: "application/json", listBody: []byte("[{\"realm\":\"\xff\"}]")}, false},
		"a 200 compressed list":         {probedKeycloak{listType: "application/json", listEncode: "gzip", listBody: gz.Bytes()}, false},
		"a 200 list cut short":          {probedKeycloak{listType: "application/json", listBody: []byte(`[{"realm":"master"}`), announced: 4000}, false},
	} {
		for _, jsonNotFound := range []bool{false, true} {
			tc.k.jsonNotFound = jsonNotFound
			_, err := startHandler(t, tc.k).GetRealm(context.Background(), "acme")
			var e *Error
			if !errors.As(err, &e) || !e.Unconfirmed || e.ProbeOverBounds != tc.over || errors.Is(err, ErrNotFound) ||
				RealmNotFoundAnswer(err) || ProbeAnswered(err) != tc.over || e.AdminNotFound != jsonNotFound {
				t.Errorf("%s, JSON 404 %v: %v (%+v)", name, jsonNotFound, err, e)
			}
		}
	}
}

// TestNoUnconfirmedErrorIsNotFound holds (d) of lsn-security's specs on ef05e0d1: whatever the probe answered, an unconfirmed 404 never
// matches ErrNotFound; Keycloak's own JSON 404 opens the gate only with a confirmed or refused list.
func TestNoUnconfirmedErrorIsNotFound(t *testing.T) {
	probes := map[string]func(*Error){
		"forbidden": func(e *Error) { e.ProbeForbidden = true }, "unanswered": func(e *Error) { e.ProbeUnanswered = true },
		"forbidden JSON": func(e *Error) { e.ProbeForbidden, e.ProbeForbiddenJSON = true, true },
		"listed":         func(e *Error) { e.ProbeListed = true }, "401": func(e *Error) { e.ProbeStatus = http.StatusUnauthorized },
		"404": func(e *Error) { e.ProbeStatus = http.StatusNotFound }, "login": func(e *Error) { e.ProbeLogin = true },
		"unusable":    func(e *Error) { e.ProbeUnusable = true },
		"over bounds": func(e *Error) { e.ProbeUnusable, e.ProbeOverBounds = true, true },
	}
	for name, set := range probes {
		for _, adminNotFound := range []bool{false, true} {
			e := &Error{Op: "read realm x", Status: http.StatusNotFound, Unconfirmed: true, AdminNotFound: adminNotFound}
			set(e)
			if errors.Is(e, ErrNotFound) {
				t.Errorf("%s, JSON 404 %v: an unconfirmed 404 is ErrNotFound", name, adminNotFound)
			}
			if want := adminNotFound && name == "forbidden JSON"; RealmNotFoundAnswer(e) != want {
				t.Errorf("%s, JSON 404 %v: RealmNotFoundAnswer %v, want %v", name, adminNotFound, !want, want)
			}
		}
	}
	if !RealmNotFoundAnswer(&Error{Status: http.StatusNotFound, AdminNotFound: true}) {
		t.Error("Keycloak's own JSON 404, confirmed, is not taken")
	}
}

// TestABodyCutShortIsNoAnswer holds S-a and MF of lsn-main's verdict on ef05e0d1: a body shorter than its announced length is an error,
// not an answer; an announced length that the bound refuses allocates nothing for it.
func TestABodyCutShortIsNoAnswer(t *testing.T) {
	if _, err := readBounded(strings.NewReader("abc"), 100, 10); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("3 bytes of 10: %v", err)
	}
	if _, err := readBounded(strings.NewReader(""), 100, 10); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("0 bytes of 10: %v", err)
	}
	if _, err := readBounded(strings.NewReader(strings.Repeat("a", 1<<20+10)), 4<<20, 2<<20); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a cut after the first MiB: %v", err)
	}
	if b, err := readBounded(strings.NewReader("abc"), 100, 3); err != nil || string(b) != "abc" {
		t.Errorf("3 bytes of 3: %q, %v", b, err)
	}
	var b []byte
	var err error
	if grown := allocOf(func() { b, err = readBounded(strings.NewReader("abc"), 100, 1<<40) }); grown > 64<<10 || err != nil ||
		string(b) != "abc" {
		t.Errorf("an announced length of 2^40: %d bytes allocated, %q, %v", grown, b, err)
	}
}

// TestTheSlotIsHeldThroughTheDecode holds S-f of lsn-main's verdict on ef05e0d1: a large list holds one slot while it is decoded and
// gives it back after, when the decode works, when it fails, and when the context ends after the slot was taken.
func TestTheSlotIsHeldThroughTheDecode(t *testing.T) {
	if n := len(largeAnswers); n != 0 {
		t.Fatalf("%d slots held before the spec", n)
	}
	good := listOfOneRealm("displayName", "a")
	bad := strings.Replace(good, `{"realm":"master"}`, `null`, 1)
	for name, tc := range map[string]struct {
		body   string
		cancel bool
	}{"a decode that works": {body: good}, "a decode that fails": {body: bad}, "a context that ends": {body: good, cancel: true}} {
		a := startProxied(t, &proxiedKeycloak{listBody: tc.body})
		_, _ = a.realmNames(context.Background()) // the TLS connection and the token
		ctx, cancel := context.WithCancel(context.Background())
		inside := -1
		decodeHook = func() {
			inside = len(largeAnswers)
			if tc.cancel {
				cancel()
			}
		}
		_, _ = a.realmNames(ctx)
		decodeHook = nil
		cancel()
		if inside != 1 || len(largeAnswers) != 0 {
			t.Errorf("%s: %d slots during the decode, %d after", name, inside, len(largeAnswers))
		}
	}
	s := &largeRead{}
	if err := s.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.acquire(context.Background()); err == nil {
		t.Error("a large read took two slots")
	}
	s.release()
	if n := len(largeAnswers); n != 0 {
		t.Errorf("%d slots held after a release", n)
	}
}

// TestALongKeyIsRefused holds S-e of lsn-main's verdict on ef05e0d1: a key over 4 KiB is refused before any decode.
func TestALongKeyIsRefused(t *testing.T) {
	if !jsonValuesOver([]byte(`{"`+strings.Repeat("k", maxJSONKey+1)+`":1}`), 100) {
		t.Error("a key of 4 KiB and one byte is taken")
	}
	if jsonValuesOver([]byte(`{"`+strings.Repeat("k", maxJSONKey)+`":1}`), 100) {
		t.Error("a key of 4 KiB is refused")
	}
	a := startProxied(t, &proxiedKeycloak{listBody: `[{"realm":"master","` + strings.Repeat("k", 64<<10) + `":1}]`})
	if _, err := a.realmNames(context.Background()); !errors.Is(err, ErrUnusable) {
		t.Errorf("a list with a key of 64 KiB: %v", err)
	}
}

// TestTheRealmRolesAreReadNarrow holds ME of lsn-main's verdict on ef05e0d1: the realm role mappings are read into names, and an
// answer that is not a list of named roles is an error.
func TestTheRealmRolesAreReadNarrow(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		ok   bool
	}{
		"two roles":      {`[{"id":"1","name":"create-realm"},{"id":"2","name":"offline_access"}]`, true},
		"no role":        {`[]`, true},
		"an object":      {`{"name":"create-realm"}`, false},
		"a role no name": {`[{"id":"1"}]`, false},
		"null":           {`null`, false},
	} {
		a := realmNotFoundServer(t, http.StatusOK, "application/json", tc.body, `[]`)
		names, err := a.RealmRoleMappings(context.Background(), MasterRealm, "u")
		if (err == nil) != tc.ok || tc.ok && name == "two roles" && (len(names) != 2 || names[0] != "create-realm") {
			t.Errorf("%s: %v, %v", name, names, err)
		}
	}
}

// TestAnAnnouncedLengthThatIsNotMetCostsLittle holds lsn-security's nit on ef05e0d1: 18 bytes under an announced length of 12 MiB
// allocate at most the first buffer of 1 MiB, then fail.
func TestAnAnnouncedLengthThatIsNotMetCostsLittle(t *testing.T) {
	var err error
	if grown := allocOf(func() { _, err = readBounded(strings.NewReader(`[{"realm":"master"}]`), 12<<20+1, 12<<20) }); grown > 1<<20+64<<10 ||
		!errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("%d bytes allocated, %v", grown, err)
	}
}

// grantRecorder records the path and the body of a grant of client roles.
type grantRecorder struct {
	mu         sync.Mutex
	path, body string
}

func (k *grantRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if r.URL.Path == "/realms/master/protocol/openid-connect/token" {
		writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
		return
	}
	b, _ := io.ReadAll(r.Body)
	k.path, k.body = r.Method+" "+r.URL.Path, string(b)
	w.WriteHeader(http.StatusNoContent)
}

// TestAGrantGoesToTheIdOfTheClient holds S9 of lsn-security's R11 on ef05e0d1: the roles of a client are granted at the id of that
// client, with the ids and names that the role mappings gave.
func TestAGrantGoesToTheIdOfTheClient(t *testing.T) {
	k := &grantRecorder{}
	a := startHandler(t, k)
	err := a.GrantClientRoles(context.Background(), MasterRealm, "u-1", ClientRoles{ID: "c-9", ClientID: "acme-realm",
		Roles: []RoleRef{{ID: "r-1", Name: "manage-realm"}, {ID: "r-2", Name: "view-realm"}}})
	if err != nil || k.path != "POST /admin/realms/master/users/u-1/role-mappings/clients/c-9" ||
		!strings.Contains(k.body, `"id":"r-1"`) || !strings.Contains(k.body, `"name":"manage-realm"`) ||
		!strings.Contains(k.body, `"id":"r-2"`) || !strings.Contains(k.body, `"name":"view-realm"`) {
		t.Errorf("%v: %s %s", err, k.path, k.body)
	}
}

// TestALineSeparatorIsDropped holds S10 of lsn-security's R11 on ef05e0d1.
func TestALineSeparatorIsDropped(t *testing.T) {
	if got := SafeText("a\u2028b\u2029c"); got != "abc" {
		t.Errorf("%q", got)
	}
}

// TestARealmNameThatIsNotAStringSpoilsTheList holds S11 of lsn-security's R11 on ef05e0d1: a long array, object or number as the name
// of a realm makes the list one that the operator does not use, never a list that confirms a page 404.
func TestARealmNameThatIsNotAStringSpoilsTheList(t *testing.T) {
	for name, value := range map[string]string{
		"an array":  "[" + strings.TrimSuffix(strings.Repeat("1,", 2000), ",") + "]",
		"an object": `{"a":"` + strings.Repeat("a", 4000) + `"}`,
		"a number":  strings.Repeat("9", 4000),
	} {
		k := probedKeycloak{listType: "application/json", listBody: []byte(`[{"realm":` + value + `},{"realm":"master"}]`)}
		_, err := startHandler(t, k).GetRealm(context.Background(), "acme")
		var e *Error
		if errors.Is(err, ErrNotFound) || !errors.As(err, &e) || !e.ProbeUnusable {
			t.Errorf("%s: %v (%+v)", name, err, e)
		}
	}
}

// TestTheBoundsOfARealmArePinned holds S12 of lsn-security's R11 on ef05e0d1 (Z6, Z1): 5000 values are the bound of a realm, and a
// realm that is valid JSON with blanks past 1.5 MiB is refused for its size.
func TestTheBoundsOfARealmArePinned(t *testing.T) {
	if realmBounds.values != 5000 || realmBounds.body != 1536<<10 {
		t.Fatalf("the bounds of a realm moved: %+v", realmBounds)
	}
	ctx := context.Background()
	values := func(n int) string {
		return `{"realm":"acme","attributes":{"a":"b"},"x":[` + strings.TrimSuffix(strings.Repeat("0,", n), ",") + `]}`
	}
	// The realm itself, its name, its attributes and their value, the list: 5 values before the zeros.
	for n, ok := range map[int]bool{5000 - 5: true, 5000 - 4: false} {
		a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json", realmBody: values(n)})
		if _, err := a.GetRealm(ctx, "acme"); (err == nil) != ok {
			t.Errorf("a realm of %d values: %v", n+5, err)
		}
	}
	blanks := `{"realm":"acme","attributes":{"a":"b"}}` + strings.Repeat(" ", 1536<<10)
	a := startProxied(t, &proxiedKeycloak{realms: []string{"acme"}, realmType: "application/json", realmBody: blanks})
	if _, err := a.GetRealm(ctx, "acme"); !errors.Is(err, ErrUnusable) || !strings.Contains(err.Error(), "operator does not read") {
		t.Errorf("a valid realm with blanks past its bound: %v", err)
	}
}

// TestAnEmptyListOfStepsIsNoFlow holds MF of lsn-main's verdict on ef05e0d1: an empty answer to the steps of a flow is an error, never a
// flow without steps that would get them again.
func TestAnEmptyListOfStepsIsNoFlow(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "an object": `{}`, "null": "null"} {
		a := realmNotFoundServer(t, http.StatusOK, "application/json", body, `[]`)
		if _, err := a.Executions(context.Background(), "acme", "flow"); err == nil {
			t.Errorf("%s: steps read", name)
		}
	}
	a := realmNotFoundServer(t, http.StatusOK, "application/json", `[]`, `[]`)
	if steps, err := a.Executions(context.Background(), "acme", "flow"); err != nil || len(steps) != 0 {
		t.Errorf("a flow with no step: %v, %v", steps, err)
	}
}

// TestOnlyKeycloaksOwnJSON403OfTheListOpensTheGate holds the F-A refinement of lsn-main's verdict on ef05e0d1 with the real client:
// Keycloak's own JSON 404 of the realm opens a gate only with a list refused by a 403 whose body is a JSON object; an empty list, a
// list whose names are all skipped, a 403 page, a 403 with an empty JSON body or with an array, proves nothing.
func TestOnlyKeycloaksOwnJSON403OfTheListOpensTheGate(t *testing.T) {
	long := `[{"realm":"` + strings.Repeat("a", 300) + `"}]`
	for name, tc := range map[string]struct {
		k    probedKeycloak
		open bool
	}{
		"a JSON 403":             {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":"HTTP 403 Forbidden"}`)}, true},
		"an empty 200 list":      {probedKeycloak{listType: "application/json", listBody: []byte(`[]`)}, false},
		"only long names":        {probedKeycloak{listType: "application/json", listBody: []byte(long)}, false},
		"a 403 page":             {probedKeycloak{listStatus: 403, listType: "text/html", listBody: []byte("<html>Forbidden</html>")}, false},
		"a 403, empty JSON body": {probedKeycloak{listStatus: 403, listType: "application/json"}, false},
		"a 403, a JSON array":    {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`["forbidden"]`)}, false},
		// G1 of lsn-main's verdict on 13e82922: only Keycloak's own error object, with a string "error".
		"a 403, an empty object":     {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{}`)}, false},
		"a 403, another message":     {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"message":"Forbidden"}`)}, false},
		"a 403, an error not a text": {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":5}`)}, false},
		// F1 of lsn-main's list on 2fbec518: Keycloak's error object only.
		"a 403, a null error":     {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":null}`)}, false},
		"a 403, an empty error":   {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":""}`)}, false},
		"a 403, a null last":      {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":"x","error":null}`)}, false},
		"a 403, Error":            {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"Error":"x"}`)}, false},
		"a 403 of Spring":         {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"timestamp":"t","status":403,"error":"Forbidden","path":"/admin/realms"}`)}, false},
		"a 403, with description": {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":"HTTP 403 Forbidden","error_description":"x"}`)}, true},
		"a 403, a text last":      {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":null,"error":"x"}`)}, true},
		"a 403 over 4 KiB":        {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":"` + strings.Repeat("x", 5<<10) + `"}`)}, false},
		// lsn-main's verdict on f8cb1241: an error_description that is neither a text nor null is no Keycloak object.
		"a 403, a description not a text": {probedKeycloak{listStatus: 403, listType: "application/json", listBody: []byte(`{"error":"HTTP 403 Forbidden","error_description":5}`)}, false},
	} {
		tc.k.jsonNotFound = true
		_, err := startHandler(t, tc.k).GetRealm(context.Background(), "acme")
		var e *Error
		if !errors.As(err, &e) || errors.Is(err, ErrNotFound) || RealmNotFoundAnswer(err) != tc.open || !e.AdminNotFound {
			t.Errorf("%s: %v (%+v), want open %v", name, err, e, tc.open)
		}
	}
}

// TestTheJSON403FlagIsTheListsOwn holds lsn-main's check 1 on the F-A refinement: the JSON flag is the one of the 403 of the list,
// never of the 404 of the realm read; in a nested probe (a client whose 404 is checked by the read of its realm), the flag travels with
// ProbeForbidden, and a 404 of a client never opens a gate.
func TestTheJSON403FlagIsTheListsOwn(t *testing.T) {
	page403 := probedKeycloak{jsonNotFound: true, listStatus: 403, listType: "text/html", listBody: []byte("<html>no</html>")}
	_, err := startHandler(t, page403).GetRealm(context.Background(), "acme")
	var e *Error
	if !errors.As(err, &e) || e.ProbeForbiddenJSON || !e.ProbeForbidden || RealmNotFoundAnswer(err) {
		t.Errorf("a 403 page of the list, a JSON 404 of the realm: %v (%+v)", err, e)
	}
	inner := &Error{Op: "read realm acme", Status: http.StatusNotFound, Unconfirmed: true, AdminNotFound: true, ProbeForbidden: true,
		ProbeForbiddenJSON: true}
	outer := &Error{Op: "list the clients of realm acme", Status: http.StatusNotFound}
	outer.Unconfirmed = true
	classifyProbe(outer, inner, false)
	// G2 of lsn-main's verdict on 13e82922: the flag never travels from the read of a realm to the 404 of an object.
	if !outer.ProbeForbidden || outer.ProbeForbiddenJSON || RealmNotFoundAnswer(outer) || errors.Is(outer, ErrNotFound) {
		t.Errorf("the nested probe: %+v", outer)
	}
	direct := &Error{Op: "list the clients of realm acme", Status: http.StatusNotFound, Unconfirmed: true}
	classifyProbe(direct, &Error{Op: "read realm acme", Status: http.StatusForbidden, JSONBody: true}, false)
	if direct.ProbeForbiddenJSON {
		t.Errorf("a JSON 403 of the read of a realm set the flag: %+v", direct)
	}
}

// TestAFailedListIsNeverRememberedAsEmpty holds MM1 of lsn-security's mutants on ef05e0d1: in one pass, a list of the realms that
// failed is read again for the next 404, and never taken for an empty list (a refusal).
func TestAFailedListIsNeverRememberedAsEmpty(t *testing.T) {
	k := probedKeycloak{jsonNotFound: true, listStatus: http.StatusBadGateway, listType: "text/html", listBody: []byte("<html>502</html>")}
	a := startHandler(t, k)
	ctx := WithProbeMemo(context.Background())
	for _, realm := range []string{"a", "b"} {
		_, err := a.GetRealm(ctx, realm)
		var e *Error
		if !errors.As(err, &e) || e.ProbeForbidden || !e.ProbeUnanswered || RealmNotFoundAnswer(err) {
			t.Errorf("realm %s: %v (%+v)", realm, err, e)
		}
	}
}

// TestAJSONListOneByteOverItsBound holds Z1 of lsn-security's mutants on ef05e0d1: a valid JSON list of exactly its bound and one byte is
// refused for its size, as a list over its bounds.
func TestAJSONListOneByteOverItsBound(t *testing.T) {
	old := realmListBounds
	realmListBounds = answerBounds{body: 4 << 10, values: old.values}
	t.Cleanup(func() { realmListBounds = old })
	head, tail := `[{"realm":"master","displayName":"`, `"}]`
	body := head + strings.Repeat("a", realmListBounds.body+1-len(head)-len(tail)) + tail
	if len(body) != realmListBounds.body+1 {
		t.Fatalf("a body of %d bytes", len(body))
	}
	_, err := startHandler(t, probedKeycloak{listType: "application/json", listBody: []byte(body)}).GetRealm(context.Background(), "acme")
	var e *Error
	if !errors.As(err, &e) || !e.ProbeOverBounds || RealmNotFoundAnswer(err) || !ProbeAnswered(err) {
		t.Errorf("%v (%+v)", err, e)
	}
}

// refusedRelogin answers the read of a realm with a page 404 and the list with 401; the login that follows is refused.
type refusedRelogin struct {
	mu     sync.Mutex
	logins int
}

func (k *refusedRelogin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch r.URL.Path {
	case "/realms/master/protocol/openid-connect/token":
		k.logins++
		if k.logins > 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"unauthorized_client"}`)
			return
		}
		writeJSON(w, map[string]any{"access_token": "t", "expires_in": 300, "token_type": "Bearer"})
	case "/admin/realms":
		w.WriteHeader(http.StatusUnauthorized)
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, proxyPage)
	}
}

// TestARefusedLoginOfTheProbeIsNamed holds P4 of lsn-security's mutants on ef05e0d1: a probe whose login is refused gives ProbeLogin,
// not a status, and its text names the login.
func TestARefusedLoginOfTheProbeIsNamed(t *testing.T) {
	_, err := startHandler(t, &refusedRelogin{}).GetRealm(context.Background(), "acme")
	var e *Error
	if !errors.As(err, &e) || !e.ProbeLogin || e.ProbeStatus != 0 || !strings.Contains(err.Error(), "login of the probe") {
		t.Errorf("%v (%+v)", err, e)
	}
}

// TestAnErrorBodyIsReadWithinItsCap holds F2 of lsn-main's list on 2fbec518: an error body over 4 KiB is never decoded; a body of about
// 1 MiB with many keys costs almost nothing to refuse.
func TestAnErrorBodyIsReadWithinItsCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"error":"x"`)
	for i := 0; b.Len() < 1<<20; i++ {
		b.WriteString(`,"k` + strconv.Itoa(i) + `":1`)
	}
	b.WriteString("}")
	body := []byte(b.String())
	var got bool
	if grown := allocOf(func() { got = errorMessage(body) != "" || keycloakRealmNotFound(body) }); got || grown > 64<<10 {
		t.Errorf("a body of %d bytes: %v, %d bytes allocated", len(body), got, grown)
	}
	if errorMessage([]byte(`{"error":"HTTP 403 Forbidden"}`)) == "" || !keycloakRealmNotFound([]byte(`{"error":"Realm not found."}`)) {
		t.Error("Keycloak's own errors are refused")
	}
}
