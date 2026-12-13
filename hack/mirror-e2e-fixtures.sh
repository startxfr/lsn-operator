#!/usr/bin/env bash
# Copies the images of hack/e2e-fixtures.tsv from Docker Hub to quay.io/startx_lsn/e2e, every platform, and checks that each copy has the
# digest of its source (a copy that changes the digest would not be the image that the tests pinned). For the person who owns the Quay
# side: you log in to quay.io yourself (`skopeo login quay.io`, or a robot account of the organization with write access); this script
# never reads or writes a credential. It reads Docker Hub anonymously.
#
# Usage: hack/mirror-e2e-fixtures.sh [--go]
#   without --go: dry run. Prints what it would copy, and reads the digest of each source and of each mirror that exists already.
#   --go:         copies the images that are not mirrored yet (the others are checked only), then checks every mirror anonymously.
# Needs skopeo. The Quay repositories must be public afterwards: the e2e jobs pull them without a login.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
list="$root/hack/e2e-fixtures.tsv"
go=false
[ "${1:-}" = --go ] && go=true
command -v skopeo >/dev/null || { echo "skopeo is needed" >&2; exit 2; }

# skopeo takes a tag or a digest, not both: read an image by its digest (a short name for a repository, a port of the registry kept)
by_digest() { local base="${1%@*}" last; last="${base##*/}"; case "$last" in *:*) base="${base%:*}" ;; esac; printf '%s@%s' "$base" "${1##*@}"; }
digest_of() { skopeo inspect --no-tags --format '{{.Digest}}' "docker://$(by_digest "$1")" 2>/dev/null || true; }
fail=0
while IFS=$'\t' read -r name source mirror; do
  case "$name" in ''|'#'*) continue ;; esac
  want="${source##*@}"
  [ "${mirror##*@}" = "$want" ] || { echo "FAIL $name: the digest of the mirror differs from the source in the list" >&2; fail=1; continue; }
  have="$(digest_of "$mirror")"
  if [ "$have" = "$want" ]; then
    echo "ok       $name: already mirrored ($want)"
    continue
  fi
  now="$(digest_of "$source")"
  if [ "$now" != "$want" ]; then
    echo "FAIL     $name: Docker Hub gives ${now:-nothing} for the source, the list pins $want" >&2
    fail=1
    continue
  fi
  if ! $go; then
    echo "would copy $name: $source -> ${mirror%@*}"
    continue
  fi
  echo "copying  $name -> ${mirror%@*}"
  skopeo copy --all --preserve-digests "docker://$(by_digest "$source")" "docker://${mirror%@*}"
  # anonymous read of the result: the repository must be public
  got="$(skopeo inspect --no-tags --no-creds --format '{{.Digest}}' "docker://$(by_digest "$mirror")" 2>/dev/null || true)"
  if [ "$got" = "$want" ]; then echo "ok       $name: mirrored, digest $want"; else echo "FAIL     $name: the mirror gives ${got:-nothing} anonymously (is the repository public?)" >&2; fail=1; fi
done < "$list"
exit $fail
