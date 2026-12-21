#!/usr/bin/env bash
# Copyright 2026 STARTX.
# SPDX-License-Identifier: MIT
#
# grist-db-tls-test.sh: a manual test (not in CI) of the TLS of the connection from Grist to PostgreSQL (WP-0014 T13), at the level of the DRIVER. It runs the helper of the fork
# (app/server/lib/dbSsl.ts, read with git from a commit of lsn-grist-core) and the driver that Grist ships (pg 8.6.0, checked against the integrity of the yarn.lock of that commit)
# against a PostgreSQL 16 that has a test CA. It is evidence for the helper and for pg only: no TypeORM, no chart, no Grist image, no cluster.
#
# What it does and what it never does:
#   - the test CAs, the server key and the server certificate are made here, in a temporary directory that is removed on exit; no key is kept or committed;
#   - the two images are pinned by digest; the containers sit on a private network of their own with no published port, and are removed on exit;
#   - it needs podman, openssl, git and the network (the registry of npm for pg); it takes about 10 seconds, plus the first pull of the two images;
#   - it exits non-zero when a case does not give the outcome that cases.mjs expects: a good CA connects with TLS; a wrong CA, no CA with verify-full, a host name that the
#     certificate does not cover, every mode but verify-full with a CA, and a file with no certificate are refused; and nothing set (the pods today) is the control: the connection is
#     in cleartext.
#
# Usage: hack/grist-db-tls-test.sh <clone of lsn-grist-core> [commit (default HEAD)]
# Point TMPDIR at a disk with room if / is short of space.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
	echo "usage: $0 <clone of lsn-grist-core> [commit]" >&2
	exit 2
fi
fork=$1
commit=${2:-HEAD}
here=$(cd "$(dirname "$0")" && pwd)
POSTGRES_IMAGE=${POSTGRES_IMAGE:-docker.io/library/postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a}
NODE_IMAGE=${NODE_IMAGE:-docker.io/library/node@sha256:2eff7bfe375e165896a9398f15ec98647a1882909c9fb31fca16dd3e1dfe3624}
PG_VERSION=8.6.0

full=$(git -C "$fork" rev-parse --verify "$commit^{commit}")
work=$(mktemp -d)
chmod 700 "$work"
suffix=$$-$RANDOM
net=lsn-grist-dbtls-$suffix
pgname=lsn-grist-dbtls-pg-$suffix
cleanup() {
	podman rm -f "$pgname" >/dev/null 2>&1 || true
	podman network rm "$net" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

# The helper of the fork at the commit, and the integrity that its yarn.lock gives for pg.
mkdir -p "$work/app" "$work/good" "$work/wrong"
git -C "$fork" show "$full:app/server/lib/dbSsl.ts" >"$work/app/dbSsl.ts"
integrity=$(git -C "$fork" show "$full:yarn.lock" | awk -v v="pg@$PG_VERSION:" '$0==v{f=1;next} f&&/integrity/&&!done{print $2;done=1} f&&/^$/{f=0}')
if [ -z "$integrity" ]; then
	echo "FAIL the yarn.lock of $full has no integrity for pg@$PG_VERSION" >&2
	exit 1
fi
printf '%s\n' "$integrity" >"$work/app/pg-integrity"

# Test keys, made now and thrown away: a CA that signs the server, and another CA that does not.
mk_ca() { openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1/ca.key" -out "$1/ca.crt" -days 2 -subj "/CN=$2" >/dev/null 2>&1; }
mk_ca "$work/good" lsn-test-ca-good
mk_ca "$work/wrong" lsn-test-ca-wrong
host=pgtls-rw.acme.svc
openssl req -newkey rsa:2048 -nodes -keyout "$work/server.key" -out "$work/server.csr" -subj "/CN=$host" >/dev/null 2>&1
printf 'subjectAltName=DNS:%s,DNS:pgtls-rw\n' "$host" >"$work/san.ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/good/ca.crt" -CAkey "$work/good/ca.key" -CAcreateserial -out "$work/server.crt" -days 2 -extfile "$work/san.ext" >/dev/null 2>&1
chmod 644 "$work/server.key" "$work/server.crt" # read by the container only, on a private mount, removed with $work
cp "$work/good/ca.crt" "$work/app/good-ca.crt"
cp "$work/wrong/ca.crt" "$work/app/wrong-ca.crt"
cp "$here/grist-db-tls-cases.mjs" "$work/app/cases.mjs"

podman network create "$net" >/dev/null
podman run -d --name "$pgname" --network "$net" --network-alias "$host" --network-alias other-name.acme.svc -e POSTGRES_PASSWORD=pw \
	-v "$work/server.crt:/certs/server.crt:ro,Z" -v "$work/server.key:/certs/server.key:ro,Z" --entrypoint sh "$POSTGRES_IMAGE" \
	-c 'cp /certs/server.crt /certs/server.key /var/lib/postgresql/ && chown postgres:postgres /var/lib/postgresql/server.* && chmod 600 /var/lib/postgresql/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/var/lib/postgresql/server.crt -c ssl_key_file=/var/lib/postgresql/server.key' >/dev/null
ready=0
for _ in $(seq 1 60); do
	if podman exec "$pgname" pg_isready -U postgres >/dev/null 2>&1; then ready=1; break; fi
	sleep 1
done
if [ "$ready" != 1 ]; then
	echo "FAIL the test PostgreSQL did not start" >&2
	exit 1
fi

echo "fork commit $full, pg $PG_VERSION, integrity $integrity"
podman run --rm --network "$net" -v "$work/app:/app:ro,Z" -w /tmp "$NODE_IMAGE" sh -c '
	set -e
	mkdir -p /tmp/t && cd /tmp/t
	npm init -y >/dev/null && npm pkg set type=module >/dev/null
	npm i --silent --no-audit --no-fund pg@'"$PG_VERSION"' >/dev/null 2>&1
	got=$(node -e "const l=require(\"./node_modules/.package-lock.json\");console.log(l.packages[\"node_modules/pg\"].integrity)")
	want=$(cat /app/pg-integrity)
	if [ "$got" != "$want" ]; then echo "FAIL pg was installed with integrity $got, the yarn.lock of the fork says $want" >&2; exit 1; fi
	cp /app/* /tmp/t/
	node cases.mjs
'
