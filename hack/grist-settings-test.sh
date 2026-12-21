#!/usr/bin/env bash
# Tests hack/grist-settings.py on a small git repository that looks like the fork: the three ways to read a variable (envVar with one
# name, envVar with a list over several lines, process.env in both spellings), a name that is not in the table (the check fails), a
# name that the table holds and the code no longer reads (stale: the check fails), and a file outside app/server, app/gen-server and
# app/common (not read). Offline.
# Usage: hack/grist-settings-test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tool="$root/hack/grist-settings.py"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
failed=0

repo="$tmp/fork"
mkdir -p "$repo/app/server/lib" "$repo/app/gen-server/lib" "$repo/app/client"
git -C "$repo" init -q
cat > "$repo/app/server/lib/a.ts" <<'EOF'
const one = appSettings.section('x').flag({ envVar: 'GRIST_ONE', defaultValue: false });
const many = appSettings.section('y').flag({
  envVar: [
    'GRIST_TWO',
    'GRIST_TWO_OLD',
  ],
});
const dot = process.env.GRIST_DOT;
const idx = process.env['GRIST_IDX'];
EOF
cat > "$repo/app/gen-server/lib/b.ts" <<'EOF'
const q = { envVar: "GRIST_GEN" };
EOF
cat > "$repo/app/client/c.ts" <<'EOF'
const nope = process.env.GRIST_CLIENT_ONLY;
EOF
git -C "$repo" add -A
git -C "$repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m init
ref="$(git -C "$repo" rev-parse HEAD)"

table() { printf '# header\n'; for n in "$@"; do printf '%s\tfree\ttest\n' "$n"; done; }
all=(GRIST_ONE GRIST_TWO GRIST_TWO_OLD GRIST_DOT GRIST_IDX GRIST_GEN)

# expect <description> <exit code> <text in the output or empty> <text not in the output or empty> <args...>
expect() {
  local desc=$1 want=$2 has=$3 hasnt=$4; shift 4
  local rc=0; python3 -I "$tool" "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
  if [ "$rc" != "$want" ]; then echo "FAIL $desc: exit $rc, wanted $want"; cat "$tmp/out" "$tmp/err"; failed=1; return; fi
  if [ -n "$has" ] && ! grep -qF -- "$has" "$tmp/out"; then echo "FAIL $desc: the output has no '$has'"; cat "$tmp/out"; failed=1; return; fi
  if [ -n "$hasnt" ] && grep -qF -- "$hasnt" "$tmp/out"; then echo "FAIL $desc: the output has '$hasnt'"; cat "$tmp/out"; failed=1; return; fi
  echo "ok   $desc"
}

expect "the list names the six variables and how they are read" 0 $'GRIST_TWO_OLD\tappSettings' "GRIST_CLIENT_ONLY" --repo "$repo" --ref "$ref"
expect "a direct read of process.env is listed as env (dot)" 0 $'GRIST_DOT\tenv' "" --repo "$repo" --ref "$ref"
expect "a direct read of process.env is listed as env (index)" 0 $'GRIST_IDX\tenv' "" --repo "$repo" --ref "$ref"
expect "a file of the gen-server is read" 0 $'GRIST_GEN\tappSettings' "" --repo "$repo" --ref "$ref"
table "${all[@]}" > "$tmp/ok.tsv"
expect "every name is in the table: exit 0" 0 "" "unclassified" --repo "$repo" --ref "$ref" --table "$tmp/ok.tsv"
table GRIST_ONE GRIST_TWO GRIST_TWO_OLD GRIST_DOT GRIST_IDX > "$tmp/missing.tsv"
expect "a name that the table lacks fails and is named" 1 $'unclassified\tGRIST_GEN' "" --repo "$repo" --ref "$ref" --table "$tmp/missing.tsv"
table "${all[@]}" GRIST_GONE > "$tmp/stale.tsv"
expect "a name that the code no longer reads fails as stale" 1 $'stale\tGRIST_GONE' "" --repo "$repo" --ref "$ref" --table "$tmp/stale.tsv"

[ "$failed" = 0 ] || { echo "FAILED"; exit 1; }
echo "all checks passed"
