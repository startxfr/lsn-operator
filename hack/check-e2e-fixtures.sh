#!/usr/bin/env bash
# Checks that the e2e tests and the workflows pull their fixture images from the mirror quay.io/startx_lsn/e2e, pinned by digest, and that no
# docker.io image comes back unnoticed (WP-0012 L161: Docker Hub rate limit). Offline. Run it before a commit that touches an image; CI runs it
# with the lint. hack/e2e-fixtures.tsv is the list: name, source on docker.io, mirror.
# Usage: hack/check-e2e-fixtures.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
fail=0
# 1. no docker.io image in the code of the tests and the workflows: they pull from the mirror
if hits="$(grep -rnE 'docker\.io/[a-z0-9._/-]+' test .github 2>/dev/null)"; then
  echo "FAIL a docker.io image is named in the tests or the workflows (use its mirror, see hack/e2e-fixtures.tsv):" >&2
  echo "$hits" >&2; fail=1
fi
# 2. every mirror reference of the code is listed, by tag, and carries the digest of the list. A Go constant continues on the next line, so the
#    digest is looked for in the file.
mirrors="$(awk -F'\t' '!/^#/ && NF >= 3 {print $3}' hack/e2e-fixtures.tsv)"
refs="$(grep -rhoE 'quay\.io/startx_lsn/e2e/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?' test .github 2>/dev/null | sort -u)"
while IFS= read -r ref; do
  [ -n "$ref" ] || continue
  if ! grep -qxF -- "$ref" <(printf '%s\n' "$mirrors" | sed 's/@sha256:.*//'); then
    echo "FAIL $ref: not in hack/e2e-fixtures.tsv (add it, with its source by digest, and mirror it)" >&2; fail=1
  fi
done <<< "$refs"
while IFS=$'\t' read -r name _ mirror; do
  case "$name" in ''|'#'*) continue ;; esac
  base="${mirror%@*}"; digest="${mirror##*@}"
  files="$(grep -rlF -- "$base" test .github 2>/dev/null || true)"
  for f in $files; do
    grep -qF -- "${digest}" "$f" || { echo "FAIL $name: $f names $base but not its digest ${digest}" >&2; fail=1; }
  done
done < hack/e2e-fixtures.tsv
[ "$fail" = 0 ] && echo "ok: the images of the tests and workflows come from the mirror, pinned by digest, and none from docker.io"
exit $fail
