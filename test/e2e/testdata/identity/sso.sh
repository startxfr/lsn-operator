#!/bin/sh
# Single sign-on and global logout of the managed identity e2e test (WP-0013 O5, WP-0005
# S6), run in the Suite namespace by a Job (curl image), as a browser would:
# 1. sign in to Docs through Keycloak, with the test user;
# 2. sign in to Drive and Messages silently (silent=true, prompt=none): Keycloak answers
#    with a code and no login page, and each app opens its session;
# 3. sign in to a second client of the realm (an extraClients entry) with prompt=none;
# 4. sign out from that second client (RP-initiated logout with its ID token);
# 5. Keycloak calls the back-channel logout of Docs, Drive and Messages, through their
#    public hosts (a TLS proxy whose CA the platform trusts), and their sessions end:
#    users/me answers 401 or 403 in each app.
#
# Keycloak is reached by its Service: its public URL https://auth.e2e.test is rewritten,
# and the X-Forwarded headers stand for the router. Each app is reached by its backend
# Service with its Host header. The cookies are kept by hand, one jar per site, as Keycloak
# and the apps set Secure ones. Environment: KC (Keycloak Service URL), REALM, DOCS_HOST,
# DOCS_NAME, SECOND_ID, SECOND_SECRET, KC_USER, KC_PASSWORD (never printed). Prints OK
# lines, the SHA-256 of the Docs session key, then ALL CHECKS PASSED, or FAIL and exits.
set -eu

public="https://auth.e2e.test"
second="https://second.e2e.test"
work=/tmp/work
mkdir -p "$work"
for site in kc docs drive messages; do : >"$work/jar-$site"; done
n=0

fail() { echo "FAIL $*"; exit 1; }
ok() { echo "OK $*"; }
cookies() { awk 'BEGIN{ORS="; "} {print}' "$work/jar-$1"; }
remember() {
  jar="$work/jar-$1"
  tr -d '\r' <"$2" | sed -n 's/^[Ss]et-[Cc]ookie: *\([^=]*\)=\([^;]*\).*/\1=\2/p' | while IFS= read -r c; do
    grep -v "^${c%%=*}=" "$jar" >"$jar.tmp" || true
    echo "$c" >>"$jar.tmp"
    mv "$jar.tmp" "$jar"
  done
}
# fetch <site> <curl arguments>: a request with the cookies of site, which keeps the
# cookies that it sets.
fetch() {
  site="$1"
  shift
  n=$((n + 1))
  curl -sS -D "$work/fetch$n" -H "Cookie: $(cookies "$site")" "$@"
  remember "$site" "$work/fetch$n"
}
location() { tr -d '\r' <"$1" | sed -n 's/^[Ll]ocation: //p' | tail -1; }
status() { tr -d '\r' <"$1" | sed -n 's/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | tail -1; }
# kc calls Keycloak by its Service for one of its public URLs.
kc() {
  url="$1"
  shift
  fetch kc -H "X-Forwarded-Proto: https" -H "X-Forwarded-Host: auth.e2e.test" "$@" "${KC}${url#"$public"}"
}
# app <app> <host> <path> <curl arguments>: a request to the backend of an app.
app() {
  name="$1"
  host="$2"
  path="$3"
  shift 3
  backend="http://${name}-backend"
  [ "$name" = docs ] && backend="http://${DOCS_NAME}-backend"
  fetch "$name" -H "Host: ${host}" -H "X-Forwarded-Proto: https" "$@" "${backend}${path}"
}
me() { app "$1" "$2" /api/v1.0/users/me/ -o /dev/null -w '%{http_code}'; }
field() { grep -o "\"$1\":\"[^\"]*\"" | head -1 | sed 's/^.*:"//; s/"$//'; }
param() { echo "$1" | sed -n "s/.*[?&]$2=\([^&]*\).*/\1/p"; }

echo "== sign in to Docs through Keycloak"
app docs "$DOCS_HOST" /api/v1.0/authenticate/ -o /dev/null
auth="$(location "$work/fetch$n")"
case "$auth" in "$public"/*/protocol/openid-connect/auth*) ;; *) fail "authenticate: ${auth}" ;; esac
kc "$auth" -o "$work/login.html"
action="$(sed -n 's/.*action="\([^"]*\)".*/\1/p' "$work/login.html" | head -1 | sed 's/&amp;/\&/g')"
[ -n "$action" ] || fail "login: no form ($(status "$work/fetch$n"))"
kc "$action" -o /dev/null --data-urlencode "username=${KC_USER}" --data-urlencode "password=${KC_PASSWORD}"
callback="$(location "$work/fetch$n")"
case "$callback" in "https://${DOCS_HOST}/api/v1.0/callback/"*) ;; *) fail "login: no callback ($(status "$work/fetch$n"))" ;; esac
app docs "$DOCS_HOST" "${callback#https://${DOCS_HOST}}" -o /dev/null
# The session cookie of an app ends with sessionid (its name carries a prefix).
grep -q '^[^=]*sessionid=' "$work/jar-docs" ||
  fail "callback: no Docs session ($(status "$work/fetch$n") $(location "$work/fetch$n"); cookies: $(sed 's/=.*//' "$work/jar-docs" | tr '\n' ' '))"
code="$(me docs "$DOCS_HOST")"
[ "$code" = 200 ] || fail "users/me: ${code}"
ok "sign-in to Docs (users/me 200)"
echo "SESSION $(sed -n 's/^[^=]*sessionid=//p' "$work/jar-docs" | head -1 | tr -d '\n' | sha256sum | cut -d' ' -f1)"
# The test reads the session in the database here (WP-0013 C5: does it hold oidc_sid?),
# then lets the script go on.
echo "SIGNED-IN"
i=0
until [ -e /tmp/continue ]; do
  i=$((i + 1))
  [ "$i" -lt 120 ] || fail "the test did not let the script go on"
  sleep 1
done

for name in drive messages; do
  host="${name}.e2e.test"
  echo "== silent sign-in to ${name}"
  app "$name" "$host" "/api/v1.0/authenticate/?silent=true" -o /dev/null
  auth="$(location "$work/fetch$n")"
  case "$auth" in "$public"/*/protocol/openid-connect/auth*prompt=none*) ;; *) fail "${name} authenticate: ${auth}" ;; esac
  kc "$auth" -o /dev/null
  callback="$(location "$work/fetch$n")"
  case "$callback" in "https://${host}/api/v1.0/callback/"*code=*) ;; *) fail "${name}: no code from Keycloak ($(status "$work/fetch$n") ${callback})" ;; esac
  case "$callback" in *error=*) fail "${name}: ${callback}" ;; esac
  app "$name" "$host" "${callback#https://${host}}" -o /dev/null
  code="$(me "$name" "$host")"
  [ "$code" = 200 ] || fail "${name} users/me after the silent sign-in: ${code}"
  ok "silent sign-in to ${name} (a code, no login page; users/me 200)"
done

echo "== silent sign-in to a second client of the realm"
redirect="${second}/callback"
kc "${public}/realms/${REALM}/protocol/openid-connect/auth?client_id=${SECOND_ID}&response_type=code&scope=openid&prompt=none&state=e2e&nonce=e2e&redirect_uri=$(printf %s "$redirect" | sed 's/:/%3A/g; s/\//%2F/g')" -o /dev/null
back="$(location "$work/fetch$n")"
case "$back" in "$redirect"*code=*) ;; *) fail "prompt=none: $(status "$work/fetch$n") ${back}" ;; esac
case "$back" in *error=*) fail "prompt=none: ${back}" ;; esac
ok "silent sign-in to ${SECOND_ID} (a code, no login page)"
token="$(curl -sS -d grant_type=authorization_code -d "client_id=${SECOND_ID}" --data-urlencode "client_secret=${SECOND_SECRET}" \
  -d "code=$(param "$back" code)" --data-urlencode "redirect_uri=${redirect}" \
  -H "X-Forwarded-Proto: https" -H "X-Forwarded-Host: auth.e2e.test" \
  "${KC}/realms/${REALM}/protocol/openid-connect/token")"
id_token="$(echo "$token" | field id_token)"
[ -n "$id_token" ] || fail "token of ${SECOND_ID}: $(echo "$token" | field error)"
ok "tokens of ${SECOND_ID}"

echo "== sign out from the second client"
kc "${public}/realms/${REALM}/protocol/openid-connect/logout?id_token_hint=${id_token}&post_logout_redirect_uri=$(printf %s "${second}/" | sed 's/:/%3A/g; s/\//%2F/g')" -o "$work/logout.html"
code="$(status "$work/fetch$n")"
case "$code" in 302|200) ;; *) fail "logout: ${code}" ;; esac
ok "logout at Keycloak (${code})"

echo "== the sessions of the apps end through the back-channel logout"
for name in docs drive messages; do
  host="${name}.e2e.test"
  [ "$name" = docs ] && host="$DOCS_HOST"
  i=0
  while :; do
    code="$(me "$name" "$host")"
    case "$code" in 401|403) break ;; esac
    i=$((i + 1))
    [ "$i" -lt 30 ] || fail "${name} still signs the user in after the logout (users/me ${code})"
    sleep 2
  done
  ok "${name} signed out by the back-channel logout (users/me ${code})"
done
echo "ALL CHECKS PASSED"
