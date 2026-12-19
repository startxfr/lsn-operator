#!/usr/bin/env bash
# T1 spike of the Grist WP: does the COMMUNITY image (grist-oss) accept OIDC against Keycloak without an activation key?
# Rootless podman, local only; throwaway credentials generated here, kept in a private directory outside every repository and
# removed by `down`. Nothing is pulled from or pushed to quay.io/startx_lsn; no cluster is touched.
# The Grist image is not named here: GRIST_IMG is required, by digest (host/path@sha256:<64 hex>), so that this script names no registry host
# (the checker of the e2e fixtures refuses a Docker Hub reference in hack/). The digest that the spike used is in ADR-0031.
# Usage: GRIST_IMG=<image by digest> grist-spike.sh up | regrist | uid       (probe, formula and down need no image)
#        grist-spike.sh probe | formula | down
set -uo pipefail
SP="${SPIKE_DIR:-${TMPDIR:-/tmp}/grist-spike}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POD=grist-spike
GRIST_IMG="${GRIST_IMG:-}"
KC_TAG="quay.io/keycloak/keycloak:26.0"
H=http://localhost:8080 G=http://localhost:8484
# The private directory is created and removed only if it is a folder named grist-spike, below the home or the temporary folder, never the
# home itself and never a hidden folder (such as ~/.ssh/grist-spike).
spike_dir_is_safe() {
  local p
  p=$(realpath -m -- "$1") || return 1
  [ "${p##*/}" = grist-spike ] || return 1
  case $p in "$HOME"/.*|"${TMPDIR:-/tmp}"/.*) return 1 ;; esac
  case $p in "$HOME"/*|/tmp/*|"${TMPDIR:-/tmp}"/*) ;; *) return 1 ;; esac
  [ "$p" != "$HOME" ] && [ "$p" != / ]
}
# The commands that start Grist need the image, by digest: nothing is guessed, and no registry is implied.
case "${1:-}" in up|regrist|uid)
  [[ $GRIST_IMG =~ ^[a-z0-9.:/_-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] || {
    echo "GRIST_IMG is required: the Grist image by digest, host/path@sha256:<64 hex characters> (see ADR-0031 for the digest of the spike)" >&2; exit 2; } ;;
esac
# Only the commands that write there create it, and only when the path is safe: `down` and the usage text create nothing.
case "${1:-}" in up|regrist|probe|uid|formula)
  spike_dir_is_safe "$SP" || { echo "REFUSED: SPIKE_DIR must be a folder named grist-spike below the home or the temporary folder, not hidden" >&2; exit 2; }
  mkdir -p "$SP"; chmod 700 "$SP" ;;
esac
say() { printf '\n== %s\n' "$*"; }
sec() { [[ -s "$SP/$1" ]] || { umask 077; openssl rand -hex 16 >"$SP/$1"; }; cat "$SP/$1"; }

grist_run() { # <name> <extra podman args...> -- <env args...>
  local name="$1"; shift
  podman run -d --pod "$POD" --name "$name" "$@" \
    -e APP_HOME_URL="$G" -e GRIST_SESSION_SECRET="$(sec session)" -e GRIST_SANDBOX_FLAVOR=pyodide -e GRIST_TELEMETRY_LEVEL=off \
    -e GRIST_OIDC_IDP_ISSUER="$H/realms/spike" -e GRIST_OIDC_IDP_CLIENT_ID=grist-spike -e GRIST_OIDC_IDP_CLIENT_SECRET="$(sec client)" \
    -e GRIST_FORCE_LOGIN=true -e GRIST_IN_SERVICE=true -e GRIST_LOG_LEVEL=info "$GRIST_IMG" >/dev/null
}
wait_http() { local url="$1" n=0; until curl -fsS -o /dev/null "$url" 2>/dev/null; do ((n++ > 90)) && { echo "timeout on $url"; return 1; }; sleep 2; done; echo "up: $url after ~$((n*2)) s"; }

up() {
  say "images by digest"
  kc_digest="$(skopeo inspect --no-creds --format '{{.Digest}}' "docker://$KC_TAG")" || { echo "cannot read the Keycloak digest"; exit 1; }
  KC_IMG="quay.io/keycloak/keycloak@$kc_digest"; echo "grist-oss  $GRIST_IMG"; echo "keycloak   $KC_IMG"; echo "$KC_IMG" >"$SP/kc.img"
  podman pull -q "$GRIST_IMG" >/dev/null && podman pull -q "$KC_IMG" >/dev/null && echo pulled
  say "realm (throwaway secrets in $SP, mode 600)"
  ( umask 077; python3 -I - "$SP" "$(sec client)" "$(sec userpw)" <<'PY'
import json, sys
sp, client, pw = sys.argv[1:4]
realm = {"realm": "spike", "enabled": True, "sslRequired": "none",
  "users": [{"username": "spike", "email": "spike@example.org", "emailVerified": True, "enabled": True, "firstName": "Spike", "lastName": "User",
             "credentials": [{"type": "password", "value": pw, "temporary": False}]}],
  "clients": [{"clientId": "grist-spike", "enabled": True, "protocol": "openid-connect", "publicClient": False, "secret": client,
               "standardFlowEnabled": True, "redirectUris": ["http://localhost:8484/oauth2/callback"], "webOrigins": ["http://localhost:8484"],
               "attributes": {"post.logout.redirect.uris": "http://localhost:8484/*"}}]}
json.dump(realm, open(sp + "/realm.json", "w")); import os; os.chmod(sp + "/realm.json", 0o644)  # the Keycloak user of the container must read it: throwaway secrets, private directory (700)
PY
  )
  podman pod exists "$POD" && podman pod rm -f "$POD" >/dev/null
  podman pod create --name "$POD" -p 8484:8484 -p 8080:8080 >/dev/null
  podman volume create grist-spike-persist >/dev/null 2>&1 || true
  say "Keycloak (dev mode, realm import)"
  podman run -d --pod "$POD" --name kc -v "$SP/realm.json:/opt/keycloak/data/import/realm.json:ro,z" \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$(sec kcadmin)" -e KC_HTTP_ENABLED=true -e KC_HOSTNAME_STRICT=false \
    "$(cat "$SP/kc.img")" start-dev --import-realm >/dev/null
  wait_http "$H/realms/spike/.well-known/openid-configuration" || { podman logs kc 2>&1 | tail -15; exit 1; }
  say "Grist, community image, default user, OIDC variables only (no activation key)"
  grist_run grist -v grist-spike-persist:/persist
  wait_http "$G/status" || { podman logs grist 2>&1 | tail -30; exit 1; }
  podman logs grist 2>&1 | grep -i -E "oidc|activation|edition|login system|error|warn|sandbox|pyodide" | sed -E 's/(secret|key)[=:][^ ]+/\1=<hidden>/Ig' | head -20
  say "who runs the Grist process"
  podman exec grist sh -c 'ps -eo user,pid,args | grep -E "node|grist" | grep -v grep | head -5; id' 2>&1 | head -8
}

regrist() {
  podman rm -f grist grist-uid >/dev/null 2>&1
  grist_run grist -v grist-spike-persist:/persist && wait_http "$G/status"
  podman logs grist 2>&1 | grep -i -E "loginMiddlewareComment|boot|in service|error" | head -5
}

probe() {
  say "GET /status"; curl -si "$G/status" | head -3
  say "where does /login send the browser (PKCE and state values hidden)?"
  curl -s -o /dev/null -D "$SP/h1.txt" "$G/login?next=%2F"
  sed -n '1p' "$SP/h1.txt"; grep -i '^location:' "$SP/h1.txt" | sed -E 's/(state|nonce|code_challenge)=[^&]+/\1=<hidden>/g' | cut -c1-200
  say "cookies of Grist at that step (names and attributes only)"
  grep -i '^set-cookie:' "$SP/h1.txt" | sed -E 's/(set-cookie: [^=]+)=[^;]+/\1=<hidden>/I'
  say "login with the throwaway user, through Keycloak, then the profile; then the logout redirect"
  rm -f "$SP/py-jar.txt"
  python3 -I "$HERE/grist-client.py" "$SP" login && python3 -I "$HERE/grist-client.py" "$SP" logout
}

uid() {
  say "random UID in group 0, as OpenShift restricted-v2 would run it"
  podman rm -f grist >/dev/null 2>&1
  podman volume rm -f grist-spike-persist2 >/dev/null 2>&1; podman volume create grist-spike-persist2 >/dev/null
  podman run --rm -v grist-spike-persist2:/persist --user 0 --entrypoint sh "$GRIST_IMG" -c 'chgrp -R 0 /persist && chmod -R g+rwX /persist'
  grist_run grist-uid --user 12345:0 --security-opt no-new-privileges --cap-drop ALL -v grist-spike-persist2:/persist
  sleep 12; podman ps -a --filter name=grist-uid --format '{{.Names}} {{.Status}}'
  podman logs grist-uid 2>&1 | tail -12 | sed -E 's/(secret|key)[=:][^ ]+/\1=<hidden>/Ig'
  wait_http "$G/status" && podman exec grist-uid id 2>&1 | head -2
}

formula() {
  say "a formula through the pyodide sandbox"
  python3 -I "$HERE/grist-client.py" "$SP" login >/dev/null && python3 -I "$HERE/grist-client.py" "$SP" formula
}

down() {
  say "cleanup"
  podman pod rm -f "$POD" 2>&1 | tail -1
  podman rm -f kc grist grist-uid >/dev/null 2>&1
  podman volume rm -f grist-spike-persist grist-spike-persist2 2>&1 | tail -2
  if spike_dir_is_safe "$SP"; then rm -rf -- "$SP"; echo "private directory removed"; else echo "REFUSED: SPIKE_DIR must be a folder named grist-spike below the home or the temporary folder; nothing removed" >&2; fi
  podman ps -a --format '{{.Names}}' | grep -c -E 'grist|^kc$' | sed 's/^/containers left: /'
}

case "${1:-}" in up) up ;; regrist) regrist ;; probe) probe ;; uid) uid ;; formula) formula ;; down) down ;; *) sed -n '2,8p' "$0"; exit 2 ;; esac
