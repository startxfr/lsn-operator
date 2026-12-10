#!/bin/sh
# Single sign-on and global logout of the managed identity e2e test (WP-0013 O5, WP-0005
# S6), run in the Suite namespace by a Job (curl image), as a browser would:
# 1. sign in to Docs through Keycloak, with the test user;
# 2. sign in to Drive and Messages silently (silent=true, prompt=none): Keycloak answers
#    with a code and no login page, and each app opens its session;
# 3. upload a file to Drive, through the object storage, until the item is ready; with
#    the file scanner (/sso/eicar.txt given), the EICAR test file too, which the scanner
#    refuses, then a clean attachment and EICAR on a Docs document;
# 4. sign in to a second client of the realm (an extraClients entry) with prompt=none;
# 5. sign out from that second client (RP-initiated logout with its ID token);
# 6. Keycloak calls the back-channel logout of Docs, Drive and Messages, through their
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

echo "== upload a file to Drive"
# As the Drive frontend does: create the item with its size, PUT the file to the object
# storage with the presigned URL of the item (with the ACL of /config/, which the URL
# signs), then end the upload; the malware check (the file scanner of the Suite, or the
# Dummy backend without it) makes it ready. Django checks the CSRF token of a POST against the cookie: the
# script chooses its own, as a browser keeps the one it gets.
drive="drive.e2e.test"
csrf="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
echo "csrftoken=${csrf}" >>"$work/jar-drive"
post() {
  path="$1"
  shift
  app drive "$drive" "$path" -X POST -H "X-CSRFToken: ${csrf}" -H "Origin: https://${drive}" \
    -H "Referer: https://${drive}/" -H "Content-Type: application/json" "$@"
}
printf 'Uploaded by the lsn-operator e2e test.\n' >"$work/e2e.txt"
app drive "$drive" /api/v1.0/config/ -o "$work/config.json"
acl="$(field AWS_S3_UPLOAD_ACL <"$work/config.json")"
# drive_upload <file> <expected state>: uploads a file and waits for the end of its
# analysis: ready for a clean file, suspicious for one that the file scanner refuses.
drive_upload() {
  file="$1"
  want="$2"
  base="$(basename "$file")"
  size="$(wc -c <"$file" | tr -d ' ')"
  post /api/v1.0/items/ -o "$work/item.json" -d "{\"type\":\"file\",\"filename\":\"${base}\",\"size\":${size}}"
  id="$(field id <"$work/item.json")"
  policy="$(field policy <"$work/item.json")"
  [ -n "$policy" ] || fail "Drive item: $(status "$work/fetch$n") $(head -c 300 "$work/item.json")"
  [ -n "$id" ] || fail "Drive item: no id"
  set -- -H "Content-Type: text/plain"
  [ -n "$acl" ] && [ "$acl" != default ] && set -- "$@" -H "x-amz-acl: ${acl}"
  # The presigned URL carries a signature: never print it.
  code="$(curl -sS -o "$work/put.out" -w '%{http_code}' -X PUT "$@" --data-binary "@${file}" "$policy")"
  [ "$code" = 200 ] || fail "PUT to the object storage: ${code} $(head -c 300 "$work/put.out")"
  ok "${base} PUT to the object storage (ACL ${acl:-none})"
  post "/api/v1.0/items/${id}/upload-ended/" -o "$work/ended.json"
  state="$(field upload_state <"$work/ended.json")"
  [ -n "$state" ] || fail "upload-ended: $(status "$work/fetch$n") $(head -c 300 "$work/ended.json")"
  # The analysis is asynchronous with the file scanner: its verdict comes back by the
  # webhook of Drive.
  i=0
  while :; do
    case "$state" in ready | suspicious | file_too_large_to_analyze) break ;; esac
    i=$((i + 1))
    [ "$i" -lt 90 ] || fail "the Drive item ${base} stays ${state}"
    sleep 2
    app drive "$drive" "/api/v1.0/items/${id}/" -o "$work/item.json"
    state="$(field upload_state <"$work/item.json")"
  done
  [ "$state" = "$want" ] || fail "the Drive item ${base} is ${state}, not ${want}"
}
drive_upload "$work/e2e.txt" ready
ok "Drive upload (item ready)"
if [ -f /sso/eicar.txt ]; then
  # The EICAR test file, which every antivirus reports: the file scanner refuses it.
  cp /sso/eicar.txt "$work/eicar.txt"
  drive_upload "$work/eicar.txt" suspicious
  ok "Drive upload of EICAR (item suspicious)"

  echo "== attach a file to a Docs document"
  # As the Docs editor does: the attachment goes through the backend, which stores it,
  # then the file scanner checks it. A clean one becomes ready; EICAR is removed from the
  # document, and media-check no longer finds it (404).
  dpost() {
    path="$1"
    shift
    app docs "$DOCS_HOST" "$path" -X POST -H "X-CSRFToken: ${csrf}" -H "Origin: https://${DOCS_HOST}" \
      -H "Referer: https://${DOCS_HOST}/" "$@"
  }
  echo "csrftoken=${csrf}" >>"$work/jar-docs"
  dpost /api/v1.0/documents/ -H "Content-Type: application/json" -d '{"title":"e2e"}' -o "$work/doc.json"
  doc="$(field id <"$work/doc.json")"
  [ -n "$doc" ] || fail "Docs document: $(status "$work/fetch$n") $(head -c 300 "$work/doc.json")"
  # docs_attach <file> <expected>: ready, or gone (removed from the document).
  docs_attach() {
    file="$1"
    want="$2"
    base="$(basename "$file")"
    dpost "/api/v1.0/documents/${doc}/attachment-upload/" -F "file=@${file};type=text/plain" -o "$work/attach.json"
    check="$(field file <"$work/attach.json")"
    [ -n "$check" ] || fail "Docs attachment ${base}: $(status "$work/fetch$n") $(head -c 300 "$work/attach.json")"
    i=0
    while :; do
      app docs "$DOCS_HOST" "$check" -o "$work/check.json"
      code="$(status "$work/fetch$n")"
      got="$(field status <"$work/check.json")"
      [ "$code" = 404 ] && got=gone
      case "$got" in ready | gone) break ;; esac
      i=$((i + 1))
      [ "$i" -lt 90 ] || fail "the Docs attachment ${base} stays ${got:-$code}"
      sleep 2
    done
    [ "$got" = "$want" ] || fail "the Docs attachment ${base} is ${got}, not ${want}"
  }
  docs_attach "$work/e2e.txt" ready
  ok "Docs attachment (ready)"
  docs_attach "$work/eicar.txt" gone
  ok "Docs attachment of EICAR (removed from the document)"
fi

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
