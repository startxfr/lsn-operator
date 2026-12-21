#!/usr/bin/env bash
# Compares hack/grist-settings.tsv with the Grist fork at the commit that the table names (WP-0014 T12, ADR-0031): fetches that commit
# by its full SHA from the public fork, with no token, into a fresh empty repository, checks that what came is exactly that commit, and
# runs hack/grist-settings.py --table on it. It fails closed: a fetch that fails, a commit that is not the one asked for, a name that the
# table lacks or that the fork no longer reads, an unreviewed read of the environment, all end in a non-zero exit. Nothing of the fetched
# tree is checked out, installed or run; the script reads it with git show.
# Usage: hack/grist-settings-check.sh [TABLE]
# GRIST_FORK_URL replaces the URL of the fork (the tests of the script use it); the default is the public fork.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
table="${1:-$root/hack/grist-settings.tsv}"
url="${GRIST_FORK_URL:-https://github.com/startxfr/lsn-grist-core.git}"

commit="$(sed -n 's/^# fork commit: \([0-9a-f]\{40\}\)$/\1/p' "$table")"
if ! [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; then
  echo "FAIL $table holds no single line '# fork commit: <40 hex>'" >&2
  exit 1
fi
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
if ! git -C "$tmp" -c transfer.fsckObjects=true fetch -q --depth 1 --no-tags --no-recurse-submodules "$url" "$commit"; then
  echo "FAIL the fork commit $commit cannot be fetched from $url (not pushed yet, or no network): the table is not checked" >&2
  exit 1
fi
got="$(git -C "$tmp" rev-parse FETCH_HEAD)"
if [ "$got" != "$commit" ]; then
  echo "FAIL asked for $commit and got $got" >&2
  exit 1
fi
python3 -I "$root/hack/grist-settings.py" --repo "$tmp" --ref "$commit" --table "$table" --exceptions "$(dirname "$table")/grist-settings-exceptions.tsv" --reviewed "$(dirname "$table")/grist-settings-reviewed.tsv"
echo "ok   $table matches the fork at $commit"
