#!/usr/bin/env bash
# Checks that every docker.io image that the e2e tests and the workflows name is in hack/e2e-fixtures.tsv, pinned by digest, so that none
# comes back unnoticed (WP-0012: Docker Hub rate limit). Offline. Run it before a commit that touches an image; CI runs it with the lint.
# Usage: hack/check-e2e-fixtures.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
fail=0
# the references of the code: docker.io/<repo>:<tag> with its digest on the same line or the next ones of a Go string concatenation
refs="$(grep -rhoE 'docker\.io/[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?' test .github 2>/dev/null | sort -u)"
listed="$(awk -F'\t' '!/^#/ && NF >= 3 {print $2}' hack/e2e-fixtures.tsv)"
while IFS= read -r ref; do
  [ -n "$ref" ] || continue
  base="${ref%@*}"
  if ! grep -qxF -- "$base" <(printf '%s\n' "$listed" | sed 's/@sha256:.*//'); then
    echo "FAIL $ref: not in hack/e2e-fixtures.tsv (add it, pinned by digest, and mirror it)" >&2; fail=1
  fi
done <<< "$refs"
# a listed image whose reference in the code has no digest: a Go constant continues on the next line, so look for the digest in the file
while IFS=$'\t' read -r name source _; do
  case "$name" in ''|'#'*) continue ;; esac
  base="${source%@*}"; digest="${source##*@}"
  files="$(grep -rlF -- "$base" test .github 2>/dev/null || true)"
  for f in $files; do
    grep -qF -- "${digest#sha256:}" "$f" || { echo "FAIL $name: $f names $base but not its digest ${digest}" >&2; fail=1; }
  done
done < hack/e2e-fixtures.tsv
[ "$fail" = 0 ] && echo "ok: every docker.io image of the tests and workflows is listed and pinned"
exit $fail
