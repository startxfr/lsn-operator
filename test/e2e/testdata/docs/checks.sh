#!/bin/sh
# Checks of the Docs e2e test, run in the cluster by the docs-checks Job (curl image).
# It signs in through Keycloak like a browser, then checks what the reference install
# checks (lsn-startx-context WP-0004): the media proxy answers 200 with a session, 403
# without one and 403 for an unknown key, and the collaboration WebSocket of yhub is
# accepted (101), which needs yhub to reach the backend through the in-cluster door.
#
# The pods are reached by their Services, over plain HTTP: the Host and
# X-Forwarded-Proto headers stand for the ingress. The cookies are kept by hand from the
# Set-Cookie headers: curl does not keep a Secure cookie received over plain HTTP. Each
# check prints "OK <name>" or exits with "FAIL <name>".
#
# Optional, all off by default (the kind e2e uses none):
#   DOCS_NAMESPACE   reach the Services by their full names, from another namespace;
#   KC_INSECURE=1    accept an untrusted certificate on the Keycloak pages only, as a
#                    browser user would on a lab whose router certificate is its own;
#   DOCS_PUBLIC=1    also check the public URL (https://DOCS_HOST) through the router:
#                    / answers 200 and the media follow the same 200/403 rule; the
#                    router certificate is accepted as with KC_INSECURE.
# The password comes from KC_PASSWORD and is never printed.
set -eu

host="${DOCS_HOST:?}"
name="${DOCS_NAME:?}"
svc="${DOCS_NAMESPACE:+.${DOCS_NAMESPACE}.svc}"
backend="http://${name}-backend${svc}"
media="http://${name}-media-proxy${svc}:8080"
yhub="http://${name}-yhub${svc}:443"
kc_opt=""
[ "${KC_INSECURE:-}" = 1 ] && kc_opt="-k"
user="${KC_USER:?}"
password="${KC_PASSWORD:?}"
jar=/tmp/cookies
work=/tmp/work
mkdir -p "$work"
: >"$jar"
n=0

fail() { echo "FAIL $*"; exit 1; }
ok() { echo "OK $*"; }

# cookies prints the kept cookies as one Cookie header value.
cookies() { awk 'BEGIN{ORS="; "} {print}' "$jar"; }
# remember keeps the cookies that a response headers file sets, the last value winning.
remember() {
  tr -d '\r' <"$1" | sed -n 's/^[Ss]et-[Cc]ookie: *\([^=]*\)=\([^;]*\).*/\1=\2/p' | while IFS= read -r c; do
    grep -v "^${c%%=*}=" "$jar" >"$jar.tmp" || true
    echo "$c" >>"$jar.tmp"
    mv "$jar.tmp" "$jar"
  done
}
# fetch runs curl with the kept cookies and keeps the ones the response sets.
fetch() {
  n=$((n + 1))
  curl -sS -D "$work/fetch$n" -H "Cookie: $(cookies)" "$@"
  remember "$work/fetch$n"
}
# location prints the Location header of a response headers file.
location() { tr -d '\r' <"$1" | sed -n 's/^[Ll]ocation: //p' | tail -1; }
# status prints the status code of a response headers file.
status() { tr -d '\r' <"$1" | sed -n 's/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' | tail -1; }
# app calls the backend as the browser would through the ingress.
app() { fetch -H "Host: ${host}" -H "X-Forwarded-Proto: https" "$@"; }

echo "== sign in through Keycloak"
app -o /dev/null "${backend}/api/v1.0/authenticate/"
auth="$(location "$work/fetch$n")"
case "$auth" in http*/protocol/openid-connect/auth*) ;; *) fail "authenticate: no redirect to Keycloak ($(status "$work/fetch$n") ${auth})" ;; esac

fetch $kc_opt -o "$work/login.html" "$auth"
action="$(sed -n 's/.*action="\([^"]*\)".*/\1/p' "$work/login.html" | head -1 | sed 's/&amp;/\&/g')"
[ -n "$action" ] || fail "login: no form in the Keycloak page"
fetch $kc_opt -o /dev/null --data-urlencode "username=${user}" --data-urlencode "password=${password}" "$action"
callback="$(location "$work/fetch$n")"
case "$callback" in "https://${host}/api/v1.0/callback/"*) ;; *) fail "login: no callback ($(status "$work/fetch$n") ${callback})" ;; esac

app -o /dev/null "${backend}${callback#https://${host}}"
grep -q sessionid "$jar" || fail "callback: no session ($(status "$work/fetch$n") $(location "$work/fetch$n"))"
code="$(app -o "$work/me.json" -w '%{http_code}' "${backend}/api/v1.0/users/me/")"
[ "$code" = 200 ] || fail "users/me: ${code}"
ok "sign-in (users/me 200)"

echo "== upload an attachment"
# A CSRF token of our own: Django compares the cookie with the header.
csrf="e2ecsrftoken0123456789abcdefABCD"
post() {
  n=$((n + 1))
  curl -sS -D "$work/fetch$n" -H "Host: ${host}" -H "X-Forwarded-Proto: https" \
    -H "Cookie: $(cookies)csrftoken=${csrf}" -H "X-CSRFToken: ${csrf}" \
    -H "Origin: https://${host}" -H "Referer: https://${host}/" "$@"
  remember "$work/fetch$n"
}
code="$(post -o "$work/doc.json" -w '%{http_code}' -H 'Content-Type: application/json' \
  -d '{"title":"e2e"}' "${backend}/api/v1.0/documents/")"
[ "$code" = 201 ] || fail "create document: ${code} $(cat "$work/doc.json")"
doc="$(sed -n 's/.*"id": *"\([0-9a-f-]*\)".*/\1/p' "$work/doc.json" | head -1)"
[ -n "$doc" ] || fail "create document: no id"

# A 1x1 PNG.
echo 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==' |
  base64 -d >"$work/pixel.png"
code="$(post -o "$work/upload.json" -w '%{http_code}' -F "file=@$work/pixel.png;type=image/png" \
  "${backend}/api/v1.0/documents/${doc}/attachment-upload/")"
[ "$code" = 201 ] || fail "upload: ${code} $(cat "$work/upload.json")"
key="$(sed -n 's/.*key=\([^"&]*\).*/\1/p' "$work/upload.json" | head -1 | sed 's/%2F/\//g')"
[ -n "$key" ] || fail "upload: no key in $(cat "$work/upload.json")"
ok "upload (201)"

echo "== media proxy"
code="$(app -o "$work/pixel.out" -w '%{http_code}' "${media}/media/${key}")"
[ "$code" = 200 ] && cmp -s "$work/pixel.png" "$work/pixel.out" || fail "media with a session: ${code}"
ok "media with a session (200, same content)"
code="$(curl -sS -o /dev/null -w '%{http_code}' -H "Host: ${host}" -H "X-Forwarded-Proto: https" "${media}/media/${key}")"
[ "$code" = 403 ] || fail "media without a session: ${code}"
ok "media without a session (403)"
code="$(app -o /dev/null -w '%{http_code}' "${media}/media/${doc}/attachments/00000000-0000-0000-0000-000000000000.png")"
[ "$code" = 403 ] || fail "media with an unknown key: ${code}"
ok "media with an unknown key (403)"

if [ "${DOCS_PUBLIC:-}" = 1 ]; then
  echo "== public URL through the router"
  code="$(curl -sS -k -o /dev/null -w '%{http_code}' "https://${host}/")"
  [ "$code" = 200 ] || fail "public /: ${code}"
  ok "public / (200)"
  code="$(curl -sS -k -o "$work/pixel.public" -w '%{http_code}' -H "Cookie: $(cookies)" "https://${host}/media/${key}")"
  [ "$code" = 200 ] && cmp -s "$work/pixel.png" "$work/pixel.public" || fail "public media with a session: ${code}"
  ok "public media with a session (200, same content)"
  code="$(curl -sS -k -o /dev/null -w '%{http_code}' "https://${host}/media/${key}")"
  [ "$code" = 403 ] || fail "public media without a session: ${code}"
  ok "public media without a session (403)"
fi

echo "== collaboration WebSocket"
# yhub accepts the upgrade only after the backend, called through the in-cluster door,
# has authorized the session for this document.
curl -sS -i --http1.1 --max-time 10 -o "$work/ws" \
  -H "Host: ${host}" -H "Origin: https://${host}" -H "Cookie: $(cookies)" \
  -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" \
  -H "Sec-WebSocket-Key: $(head -c 16 /dev/urandom | base64)" \
  "${yhub}/collaboration/ws/v1/docs/${doc}" 2>/dev/null || true
code="$(sed -n '1s/^HTTP\/[0-9.]* \([0-9]*\).*/\1/p' "$work/ws" | tr -d '\r')"
[ "$code" = 101 ] || fail "WebSocket: ${code:-no answer}"
ok "WebSocket (101)"

echo "ALL CHECKS PASSED"
