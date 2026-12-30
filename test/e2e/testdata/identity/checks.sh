#!/bin/sh
# Checks of the managed identity e2e test, run in the platform namespace by a Job (curl
# image), against the Keycloak Service. MODE=login: a test user signs in with a password
# grant on a test client, and the Docs client authenticates with the secret of its
# connection Secret. MODE=delete-docs-client: delete the Docs client, as in the console.
# MODE=delete-client and MODE=client-absent: delete the client CLIENT, or check that it is
# not in the realm. MODE=realm-d4-edit: give the realm an attribute that the operator does not
# know and a setting changed as in the console; MODE=realm-attributes: print its tag, its Suite
# UID, that attribute and that setting (D4 of decision I).
# Environment: KC (Keycloak URL), REALM, OP_ID and OP_SECRET (the lsn-operator client),
# DOCS_ID and DOCS_SECRET (the Docs client). Prints OK or FAIL lines, then ALL CHECKS PASSED.
set -u
fail() { echo "FAIL $*"; exit 1; }
# field prints the first value of a string field of a JSON answer.
field() { grep -o "\"$1\":\"[^\"]*\"" | head -1 | sed 's/^.*:"//; s/"$//'; }

op=$(curl -s -d grant_type=client_credentials -d "client_id=$OP_ID" --data-urlencode "client_secret=$OP_SECRET" \
  "$KC/realms/master/protocol/openid-connect/token" | field access_token)
[ -n "$op" ] || fail "no token for the lsn-operator client"
admin() { curl -s -H "Authorization: Bearer $op" -H 'Content-Type: application/json' "$@"; }

# jtop reads one JSON object on its input. MODE=get-top KEY prints the value of a top-level member, get-attr KEY a string of
# the top-level attributes object, edit the realm with e2e.example.org/unknown added to its top-level attributes and
# registrationAllowed true. The members are parsed (strings, escapes, nesting): an "attributes" of a nested object (a client,
# a provider) is never read. It never prints the body but in mode edit, and fails on what it cannot parse.
JTOP='
function fail(m) { print "JSON " m > "/dev/stderr"; bad = 1; exit 2 }
function ws(str, i) { while (i <= length(str) && index(" \t\r\n", substr(str, i, 1)) > 0) i++; return i }
function strend(str, i,   c) {
  for (i++; i <= length(str); i++) { c = substr(str, i, 1); if (c == "\\") i++; else if (c == "\"") return i }
  fail("an unterminated string")
}
function valend(str, i,   c, d) {
  c = substr(str, i, 1)
  if (c == "\"") return strend(str, i)
  if (c == "{" || c == "[") {
    for (d = 0; i <= length(str); i++) {
      c = substr(str, i, 1)
      if (c == "\"") i = strend(str, i)
      else if (c == "{" || c == "[") d++
      else if (c == "}" || c == "]") { d--; if (d == 0) return i }
    }
    fail("an unterminated object or array")
  }
  while (i <= length(str) && index(",}] \t\r\n", substr(str, i, 1)) == 0) i++
  return i - 1
}
function members(str, K, VS, VE,   i, n, e) {
  i = ws(str, 1)
  if (substr(str, i, 1) != "{") fail("not an object")
  i = ws(str, i + 1)
  if (substr(str, i, 1) == "}") return 0
  for (n = 0; ; ) {
    if (substr(str, i, 1) != "\"") fail("a member without a key")
    e = strend(str, i); n++; K[n] = substr(str, i + 1, e - i - 1)
    i = ws(str, e + 1)
    if (substr(str, i, 1) != ":") fail("a key without a value")
    i = ws(str, i + 1); VS[n] = i; VE[n] = valend(str, i)
    i = ws(str, VE[n] + 1)
    if (substr(str, i, 1) == ",") { i = ws(str, i + 1); continue }
    if (substr(str, i, 1) == "}") return n
    fail("a member that does not end")
  }
}
function member(str, key, K, VS, VE,   n, j) {
  n = members(str, K, VS, VE)
  for (j = 1; j <= n; j++) if (K[j] == key) return j
  return 0
}
{ body = body (NR > 1 ? "\n" : "") $0 }
END {
  if (bad) exit 2
  t = member(body, "attributes", TK, TS, TE)
  if (MODE == "get-top") { j = member(body, KEY, K, VS, VE); if (j) print substr(body, VS[j], VE[j] - VS[j] + 1); exit 0 }
  if (MODE == "get-attr") {
    if (!t) exit 0
    attrs = substr(body, TS[t], TE[t] - TS[t] + 1)
    j = member(attrs, KEY, K, VS, VE)
    if (j && substr(attrs, VS[j], 1) == "\"") print substr(attrs, VS[j] + 1, VE[j] - VS[j] - 1)
    exit 0
  }
  if (MODE == "edit") {
    # The realm with the attribute e2e.example.org/unknown in its top-level attributes, and registrationAllowed true.
    if (!t || substr(body, TS[t], 1) != "{") fail("no top-level attributes object")
    r = member(body, "registrationAllowed", K, VS, VE)
    if (!r) fail("no top-level registrationAllowed")
    rs = VS[r]; re = VE[r]
    add = "\"e2e.example.org/unknown\":\"kept\""
    inner = ws(body, TS[t] + 1)
    if (substr(body, inner, 1) != "}") add = add ","
    # The later position first, so that the earlier one does not move.
    if (rs > TS[t]) { body = substr(body, 1, rs - 1) "true" substr(body, re + 1); body = substr(body, 1, TS[t]) add substr(body, TS[t] + 1) }
    else { body = substr(body, 1, TS[t]) add substr(body, TS[t] + 1); body = substr(body, 1, rs - 1) "true" substr(body, re + 1) }
    printf "%s", body
    exit 0
  }
  fail("an unknown mode")
}
'
jtop() { awk -v MODE="$1" -v KEY="${2:-}" "$JTOP"; }
# selfcheck fails when the parser reads a nested attributes object, or misses the top-level one (F7 of lsn-main's round 2).
selfcheck() {
  # A nested "attributes" before the top-level one, then after it (item 12 of round 4: a parser of the last match must fail too).
  for decoy in '{"clients":[{"attributes":{"e2e.example.org/unknown":"nested"}}],"attributes":{"a":"b"},"registrationAllowed":false}' \
    '{"attributes":{"a":"b"},"clients":[{"attributes":{"e2e.example.org/unknown":"nested","a":"no"}}],"registrationAllowed":false}'; do
    [ -z "$(printf '%s' "$decoy" | jtop get-attr e2e.example.org/unknown)" ] || fail "the parser reads a nested attributes object"
    [ "$(printf '%s' "$decoy" | jtop get-attr a)" = b ] || fail "the parser misses the top-level attributes"
  done
}

case "${MODE:-login}" in
login)
  code=$(admin -o /dev/null -w '%{http_code}' -X POST "$KC/admin/realms/$REALM/users" -d \
    '{"username":"e2e","email":"e2e@example.com","emailVerified":true,"enabled":true,"firstName":"E","lastName":"Two",
      "credentials":[{"type":"password","value":"e2e-password","temporary":false}]}')
  case "$code" in 201|409) echo "OK test user ($code)";; *) fail "create the test user: $code";; esac
  code=$(admin -o /dev/null -w '%{http_code}' -X POST "$KC/admin/realms/$REALM/clients" -d \
    '{"clientId":"e2e-login","publicClient":true,"directAccessGrantsEnabled":true,"standardFlowEnabled":false}')
  case "$code" in 201|409) echo "OK test client ($code)";; *) fail "create the test client: $code";; esac
  token=$(curl -s -d grant_type=password -d client_id=e2e-login -d username=e2e -d password=e2e-password -d scope=openid \
    "$KC/realms/$REALM/protocol/openid-connect/token" | field access_token)
  [ -n "$token" ] || fail "no token for the test user"
  email=$(curl -s -H "Authorization: Bearer $token" "$KC/realms/$REALM/protocol/openid-connect/userinfo" | field email)
  [ "$email" = "e2e@example.com" ] || fail "userinfo: $email"
  echo "OK sign-in of the test user (userinfo $email)"
  # The Docs client has neither a service account nor direct grants: with the right
  # secret Keycloak answers unauthorized_client, with a wrong one invalid_client.
  answer=$(curl -s -d grant_type=client_credentials -d "client_id=$DOCS_ID" --data-urlencode "client_secret=$DOCS_SECRET" \
    "$KC/realms/$REALM/protocol/openid-connect/token" | field error)
  [ "$answer" = unauthorized_client ] || fail "the Docs client secret: $answer"
  echo "OK the Docs client authenticates with its connection Secret"
  ;;
delete-client)
  id=$(admin "$KC/admin/realms/$REALM/clients?clientId=$CLIENT" | field id)
  [ -n "$id" ] || fail "no client $CLIENT"
  code=$(admin -o /dev/null -w '%{http_code}' -X DELETE "$KC/admin/realms/$REALM/clients/$id")
  [ "$code" = 204 ] || fail "delete the client $CLIENT: $code"
  echo "OK the client $CLIENT is deleted"
  ;;
client-absent)
  id=$(admin "$KC/admin/realms/$REALM/clients?clientId=$CLIENT" | field id)
  [ -z "$id" ] || fail "the client $CLIENT is still in the realm"
  echo "OK the client $CLIENT is not in the realm"
  ;;
flow-order)
  # The steps of the first broker login flow with their priorities, in the order that
  # Keycloak lists them (no secret).
  admin "$KC/admin/realms/$REALM/authentication/flows/lsn%20first%20broker%20login/executions" |
    grep -oE '"(displayName|level|priority)":[^,}]*' | sed 's/^/STEP /'
  echo "OK the steps of the flow are listed"
  ;;
realm-d4-edit)
  selfcheck
  body=$(admin "$KC/admin/realms/$REALM")
  [ "$(printf '%s' "$body" | jtop get-top registrationAllowed)" = false ] || fail "registration is not off in the realm"
  [ -n "$(printf '%s' "$body" | jtop get-attr lasuite.startx.fr/managed)" ] || fail "the realm has no tag in its top-level attributes"
  new=$(printf '%s' "$body" | jtop edit) || fail "the realm cannot be edited"
  # The realm goes on the standard input, never on the command line (C6 of lsn-security's round 2).
  code=$(printf '%s' "$new" | admin -o /dev/null -w '%{http_code}' -X PUT "$KC/admin/realms/$REALM" --data-binary @-)
  [ "$code" = 204 ] || fail "update the realm: $code"
  after=$(admin "$KC/admin/realms/$REALM")
  [ "$(printf '%s' "$after" | jtop get-attr e2e.example.org/unknown)" = kept ] || fail "the update did not set the attribute"
  echo "OK the realm has an unknown attribute and a drifted setting"
  ;;
realm-attributes)
  selfcheck
  body=$(admin "$KC/admin/realms/$REALM")
  unknown=$(printf '%s' "$body" | jtop get-attr e2e.example.org/unknown)
  [ -n "$unknown" ] || fail "no attribute e2e.example.org/unknown in the top-level attributes of the realm"
  echo "ATTR managed=$(printf '%s' "$body" | jtop get-attr lasuite.startx.fr/managed)" \
    "uid=$(printf '%s' "$body" | jtop get-attr lasuite.startx.fr/suite-uid) unknown=$unknown" \
    "registrationAllowed=$(printf '%s' "$body" | jtop get-top registrationAllowed)"
  ;;
delete-docs-client)
  id=$(admin "$KC/admin/realms/$REALM/clients?clientId=docs" | field id)
  [ -n "$id" ] || fail "no Docs client"
  code=$(admin -o /dev/null -w '%{http_code}' -X DELETE "$KC/admin/realms/$REALM/clients/$id")
  [ "$code" = 204 ] || fail "delete the Docs client: $code"
  echo "OK the Docs client is deleted"
  ;;
esac
echo "ALL CHECKS PASSED"
