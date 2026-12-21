#!/usr/bin/env bash
# Tests hack/grist-settings.py and hack/grist-settings-check.sh on small git repositories that look like the Grist fork. Offline.
#  - every way to read a name: envVar with one name, with a list over several lines, process.env in both spellings, a key that is not
#    named envVar, setDefaultEnv, getCustomizableValue, a file of stubs/, a python read, a GRIST_ literal;
#  - every read that it cannot resolve, which must fail: a name built by a function, the shorthand `envVar,`, a computed process.env
#    index, a copy of process.env, an os.environ read with a computed name; and the same line once it is in the reviewed exceptions;
#  - a stale exception, a name that the table lacks, a name that the table holds and the code no longer reads;
#  - what the database can store: a name of SettingEnvVar that is not pinned, a filter that is gone, a union that changed shape;
#  - the check script: the zero commit and a commit that is not in the fork (the fetch fails: red), a deleted row (red), the good case.
# Usage: hack/grist-settings-test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tool="$root/hack/grist-settings.py"
check="$root/hack/grist-settings-check.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
failed=0
GIT=(git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false)

# newrepo <dir>: a repository with the files that every case needs; the caller adds files, then calls commit.
newrepo() {
  local d=$1
  mkdir -p "$d/app/server/lib" "$d/app/gen-server/entity" "$d/app/gen-server/lib" "$d/app/client" "$d/app/common" "$d/stubs/app/server" "$d/sandbox"
  git -C "$d" init -q
  git -C "$d" config uploadpack.allowAnySHA1InWant true
  cat > "$d/app/server/lib/gristSettings.ts" <<'EOF'
export const RestartRequiredSettingEnvVar = StringUnion(
  "APP_HOME_URL",
  "GRIST_FORCE_LOGIN",
);
export const ReloadableSettingEnvVar = StringUnion(
  "GRIST_BOOT_KEY",
);
export const SettingEnvVar = StringUnion(
  ...RestartRequiredSettingEnvVar.values,
  ...ReloadableSettingEnvVar.values,
);
EOF
  cat > "$d/app/gen-server/entity/Activation.ts" <<'EOF'
        Object.assign(this.prefs.envVars, pick(props.prefs.envVars, SettingEnvVar.values));
EOF
  cat > "$d/app/server/lib/a.ts" <<'EOF'
const one = appSettings.section('x').flag({ envVar: 'GRIST_ONE', defaultValue: false });
const many = appSettings.section('y').flag({
  envVar: [
    'GRIST_TWO',
    'GRIST_TWO_OLD',
  ],
});
const dot = process.env.GRIST_DOT;
const idx = process.env['GRIST_IDX'];
const home = appSettings.flag("homeUrl").readString({ envVar: "APP_HOME_URL" });
const login = process.env.GRIST_FORCE_LOGIN;
const boot = process.env.GRIST_BOOT_KEY;
EOF
  cat > "$d/app/gen-server/lib/b.ts" <<'EOF'
const q = { envVar: "GRIST_GEN" };
const spec = { envVarClientId: "OAUTH2_X_CLIENT_ID" };
const u = getCustomizableValue("helpCenterUrl", "GRIST_HELP");
EOF
  cat > "$d/stubs/app/server/server.ts" <<'EOF'
setDefaultEnv("GRIST_STUB_DEFAULT", "x");
const port = process.env.PORT;
EOF
  cat > "$d/sandbox/run.py" <<'EOF'
import os
flags = os.environ.get("GVISOR_FLAGS", "")
limit = os.environ["GVISOR_LIMIT_MEMORY"]
EOF
  echo 'const nope = process.env.GRIST_CLIENT_ONLY;' > "$d/app/client/c.ts"
  echo 'const lit = "GRIST_LITERAL_ONLY";' > "$d/app/common/m.ts"
}
commit() {
  git -C "$1" add -A
  "${GIT[@]}" -C "$1" commit -q -m "$2"
  git -C "$1" rev-parse HEAD
}
# table <class for APP_HOME_URL GRIST_FORCE_LOGIN GRIST_BOOT_KEY> <extra names...>: a table with every name of the base repository.
table() {
  local pin=$1; shift
  printf '# header\n'
  for n in APP_HOME_URL GRIST_FORCE_LOGIN GRIST_BOOT_KEY; do printf '%s\t%s\ttest\n' "$n" "$pin"; done
  for n in GRIST_ONE GRIST_TWO GRIST_TWO_OLD GRIST_DOT GRIST_IDX GRIST_GEN OAUTH2_X_CLIENT_ID GRIST_HELP GRIST_STUB_DEFAULT PORT GVISOR_FLAGS GVISOR_LIMIT_MEMORY GRIST_LITERAL_ONLY "$@"; do printf '%s\tfree\ttest\n' "$n"; done
}

# expect <description> <exit code> <text in the output or empty> <text not in the output or empty> <command...>
expect() {
  local desc=$1 want=$2 has=$3 hasnt=$4; shift 4
  local rc=0; "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
  cat "$tmp/err" >> "$tmp/out"
  if [ "$rc" != "$want" ]; then echo "FAIL $desc: exit $rc, wanted $want"; cat "$tmp/out"; failed=1; return; fi
  if [ -n "$has" ] && ! grep -qF -- "$has" "$tmp/out"; then echo "FAIL $desc: the output has no '$has'"; cat "$tmp/out"; failed=1; return; fi
  if [ -n "$hasnt" ] && grep -qF -- "$hasnt" "$tmp/out"; then echo "FAIL $desc: the output has '$hasnt'"; cat "$tmp/out"; failed=1; return; fi
  echo "ok   $desc"
}
py() { python3 -I "$tool" "$@"; }

repo="$tmp/fork"; newrepo "$repo"; ref="$(commit "$repo" base)"
none="$tmp/no-exceptions.tsv"; printf '# none\n' > "$none"
table pinned > "$tmp/ok.tsv"

expect "the way each name is read is listed" 0 $'GRIST_TWO_OLD\tappSettings' "GRIST_CLIENT_ONLY" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "process.env, dot" 0 $'GRIST_DOT\tenv' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "process.env, index" 0 $'GRIST_IDX\tenv' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "a key that holds envVar but is not named envVar" 0 $'OAUTH2_X_CLIENT_ID\tappSettings' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "getCustomizableValue names its second argument" 0 $'GRIST_HELP\tenv' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "stubs/ is read, and setDefaultEnv" 0 $'GRIST_STUB_DEFAULT\tenv' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "a python read is listed" 0 $'GVISOR_LIMIT_MEMORY\tenv' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "a GRIST_ literal anywhere is a name (the net)" 0 $'GRIST_LITERAL_ONLY\tmention' "" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "app/client is not read" 0 "" "GRIST_CLIENT_ONLY" py --repo "$repo" --ref "$ref" --exceptions "$none"
expect "every name is in the table: exit 0" 0 "" "unclassified" py --repo "$repo" --ref "$ref" --table "$tmp/ok.tsv" --exceptions "$none"
grep -v '^GRIST_GEN' "$tmp/ok.tsv" > "$tmp/missing.tsv"
expect "a name that the table lacks fails and is named" 1 $'unclassified\tGRIST_GEN' "" py --repo "$repo" --ref "$ref" --table "$tmp/missing.tsv" --exceptions "$none"
{ cat "$tmp/ok.tsv"; printf 'GRIST_GONE\tfree\ttest\n'; } > "$tmp/stale.tsv"
expect "a name that the code no longer reads fails as stale" 1 $'stale\tGRIST_GONE' "" py --repo "$repo" --ref "$ref" --table "$tmp/stale.tsv" --exceptions "$none"
table free > "$tmp/notpinned.tsv"
expect "a name that the database can store and that is not pinned fails" 1 $'db-writable-not-pinned\tGRIST_BOOT_KEY' "" py --repo "$repo" --ref "$ref" --table "$tmp/notpinned.tsv" --exceptions "$none"

# Reads that the script cannot resolve: each makes it fail; the same line in the exceptions file makes it pass, with the names it yields.
unresolved() { # <description> <file> <line> <why that it must say>
  local d="$tmp/u-$RANDOM"; newrepo "$d"; printf '%s\n' "$3" >> "$d/$2"; local r; r="$(commit "$d" u)"
  expect "$1: it fails, closed" 1 "unresolved" "" py --repo "$d" --ref "$r" --table "$tmp/ok.tsv" --exceptions "$none"
  printf '%s\t%s\tGRIST_BUILT\twhy\n' "$2" "$3" > "$tmp/exc.tsv"
  table pinned GRIST_BUILT > "$tmp/with-built.tsv"
  expect "$1: reviewed in the exceptions file, it passes" 0 "" "unresolved" py --repo "$d" --ref "$r" --table "$tmp/with-built.tsv" --exceptions "$tmp/exc.tsv"
  expect "$1: the exception is stale once the line is gone" 1 $'stale-exception' "" py --repo "$repo" --ref "$ref" --table "$tmp/with-built.tsv" --exceptions "$tmp/exc.tsv"
}
unresolved "a name built by a function" app/server/lib/a.ts 'const built = flag({ envVar: s3EnvVars("BUCKET") });'
unresolved "the shorthand envVar" app/server/lib/a.ts 'const out = { envVar, allowAll: true };'
unresolved "a computed process.env index" app/server/lib/a.ts 'const v = process.env[prefix + suffix];'
unresolved "a copy of process.env" app/server/lib/a.ts 'const copy = { ...process.env };'
unresolved "a read of stubs/ with a computed name" stubs/app/server/server.ts 'if (process.env[name] === undefined) {}'
unresolved "an os.environ read with a computed name" sandbox/run.py 'v = os.environ[name]'

# What the database can store.
d="$tmp/nofilter"; newrepo "$d"; echo 'Object.assign(this.prefs.envVars, props.prefs.envVars);' > "$d/app/gen-server/entity/Activation.ts"; r="$(commit "$d" nofilter)"
expect "the filter of what the API stores is gone: it fails" 1 $'db-filter' "" py --repo "$d" --ref "$r" --table "$tmp/ok.tsv" --exceptions "$none"
d="$tmp/union"; newrepo "$d"; sed -i 's/  ...ReloadableSettingEnvVar.values,/  ...ReloadableSettingEnvVar.values, "GRIST_THIRTEENTH",/' "$d/app/server/lib/gristSettings.ts"; r="$(commit "$d" union)"
expect "a literal added to the union that the database can store fails" 1 $'db-names' "" py --repo "$d" --ref "$r" --table "$tmp/ok.tsv" --exceptions "$none"
d="$tmp/newdb"; newrepo "$d"; sed -i 's/  "GRIST_BOOT_KEY",/  "GRIST_BOOT_KEY",\n  "GRIST_NEW_DB_NAME",/' "$d/app/server/lib/gristSettings.ts"; echo 'const n = process.env.GRIST_NEW_DB_NAME;' >> "$d/app/server/lib/a.ts"; r="$(commit "$d" newdb)"
table pinned GRIST_NEW_DB_NAME > "$tmp/newdb.tsv"
expect "a 13th name that the database can store, not pinned, fails" 1 $'db-writable-not-pinned\tGRIST_NEW_DB_NAME' "" py --repo "$d" --ref "$r" --table "$tmp/newdb.tsv" --exceptions "$none"

# The check script: it fetches the commit that the table names.
export GRIST_FORK_URL="$repo"
{ printf '# fork commit: %s\n' "$ref"; cat "$tmp/ok.tsv"; } > "$tmp/t-ok.tsv"; cp "$none" "$tmp/grist-settings-exceptions.tsv"
expect "check: the table at the right commit passes" 0 "ok   " "" "$check" "$tmp/t-ok.tsv"
{ printf '# fork commit: %s\n' "0000000000000000000000000000000000000000"; cat "$tmp/ok.tsv"; } > "$tmp/t-zero.tsv"
expect "check: the zero commit fails (the fetch fails, red)" 1 "cannot be fetched" "" "$check" "$tmp/t-zero.tsv"
{ printf '# fork commit: %s\n' "1111111111111111111111111111111111111111"; cat "$tmp/ok.tsv"; } > "$tmp/t-nope.tsv"
expect "check: a commit that is not in the fork fails" 1 "cannot be fetched" "" "$check" "$tmp/t-nope.tsv"
{ printf '# fork commit: %s\n' "$ref"; cat "$tmp/missing.tsv"; } > "$tmp/t-del.tsv"
expect "check: a deleted row fails" 1 "unclassified" "" "$check" "$tmp/t-del.tsv"
{ cat "$tmp/ok.tsv"; } > "$tmp/t-nocommit.tsv"
expect "check: a table with no commit line fails" 1 "holds no single line" "" "$check" "$tmp/t-nocommit.tsv"
GRIST_FORK_URL="$tmp/does-not-exist" expect "check: a fork that cannot be reached fails, it never skips" 1 "cannot be fetched" "" "$check" "$tmp/t-ok.tsv"

[ "$failed" = 0 ] || { echo "FAILED"; exit 1; }
echo "all checks passed"
