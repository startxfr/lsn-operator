#!/usr/bin/env bash
# Tests hack/grist-settings.py and hack/grist-settings-check.sh on small git repositories that look like the Grist fork. Offline.
# A base repository passes; each case changes it in one way that the script must catch (the replays of the reviews of lsn-security), or must accept:
#  - every way to read a name, in TypeScript tokens, in Python (ast) and in shell, and the Dockerfile ENV;
#  - every read that it cannot resolve, which must fail: a name built by a function, the shorthand, a literal followed by an operator, a computed
#    index, a copy or an alias of process, an import of process, os.environ and getenv with a computed name, also on the line of a literal read
#    or through `from os import` and `import os as`; each one passes once it is in the exceptions file with its count, and a copy of a reviewed
#    line (the count) or a stale exception fails;
#  - what the database can store: a third spread, a spread or a template in a member union, a comment that closes the union, a lower-case member
#    (accepted), a comment that holds the pick, a write added after the pick, another import of SettingEnvVar, a second pick, a writer elsewhere;
#  - the Dockerfile: a variable that the image sets and the table says is absent;
#  - the check script: the zero commit and a commit that is not in the fork (the fetch fails: red), a deleted row (red), the good case.
# Usage: hack/grist-settings-test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tool="$root/hack/grist-settings.py"
check="$root/hack/grist-settings-check.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
failed=0
GIT=(git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false)

# newrepo <dir>: the base fork. The caller edits files, then calls commit.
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
import { SettingEnvVar } from "app/server/lib/gristSettings";
class Activation {
  public updateFromProperties(props) {
    if (props.prefs.envVars) {
      this.prefs.envVars = this.prefs.envVars || {};
      Object.assign(this.prefs.envVars, pick(props.prefs.envVars, SettingEnvVar.values));
    }
  }
}
EOF
  cat > "$d/app/server/lib/a.ts" <<'EOF'
const one = appSettings.section('x').flag({ envVar: 'GRIST_ONE', defaultValue: false });
const many = appSettings.section('y').flag({
  envVar: [
    'GRIST_TWO',
    // a comment between two names
    'GRIST_TWO_OLD',
  ],
});
const dot = process.env.GRIST_DOT;
const idx = process.env['GRIST_IDX'];
const home = appSettings.flag("homeUrl").readString({ envVar: "APP_HOME_URL" });
const login = process.env.GRIST_FORCE_LOGIN;
const boot = process.env.GRIST_BOOT_KEY;
const text = `the variable ${process.env.GRIST_IN_TEMPLATE} is read`;
process.exit(0);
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
  printf '#!/bin/sh\nexec su "$GRIST_DOCKER_USER" -c run\n' > "$d/sandbox/entry.sh"
  printf 'FROM node:22 AS builder\nENV BUILD_ONLY=1\nFROM node:22\nENV \\\n  NODE_ENV=production \\\n  GRIST_HOST=0.0.0.0\n' > "$d/Dockerfile"
  cat > "$d/app/common/orgNameUtils.ts" <<'ORG'
const BLACKLISTED_SUBDOMAINS = new Set([
  // a comment
  "api", "docs",
  "www",
]);
export function checkSubdomainValidity(subdomain: string): void {
  if (subdomain.startsWith("docs-")) { throw new Error("reserved"); }
  if (subdomain.startsWith("o-")) { throw new Error("reserved"); }
}
ORG
  echo 'const nope = process.env.GRIST_CLIENT_ONLY;' > "$d/app/client/c.ts"
  echo 'const lit = "GRIST_LITERAL_ONLY";' > "$d/app/common/m.ts"
}
commit() {
  git -C "$1" add -A
  "${GIT[@]}" -C "$1" commit -q -m "$2"
  git -C "$1" rev-parse HEAD
}
# table <class of the three names of the database> <extra names...>
table() {
  local pin=$1; shift
  printf '# header\n'
  for n in APP_HOME_URL GRIST_FORCE_LOGIN GRIST_BOOT_KEY; do printf '%s\t%s\ttest\n' "$n" "$pin"; done
  for n in GRIST_ONE GRIST_TWO GRIST_TWO_OLD GRIST_DOT GRIST_IDX GRIST_GEN OAUTH2_X_CLIENT_ID GRIST_HELP GRIST_STUB_DEFAULT PORT GVISOR_FLAGS GVISOR_LIMIT_MEMORY \
    GRIST_LITERAL_ONLY GRIST_IN_TEMPLATE GRIST_DOCKER_USER NODE_ENV GRIST_HOST "$@"; do printf '%s\tfree\ttest\n' "$n"; done
}
none="$tmp/none.tsv"; printf '# none\n' > "$none"
py() { python3 -I "$tool" "$@"; }

# The reviewed file of the base repository: the hash of the block of Activation.ts, and its writers, from what the script says.
base="$tmp/base"; newrepo "$base"; bref="$(commit "$base" base)"
{ py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$none" 2>&1 || true; } > "$tmp/first.out"
hash="$(sed -n 's/.*hash in the reviewed file: \([0-9a-f]\{64\}\).*/\1/p' "$tmp/first.out" | head -1)"
[ "${#hash}" = 64 ] || { echo "FAIL the base repository gave no block hash"; cat "$tmp/first.out"; exit 1; }
mkreviewed() { # <repo> <ref> <out>: the block hash and every writer line, as the script lists them
  { printf 'block\tapp/gen-server/entity/Activation.ts\t%s\ttest\n' "$hash"
    printf 'sitename\tapi\t-\ttest\nsitename\tdocs\t-\ttest\nsitename\twww\t-\ttest\nsiteprefix\tdocs-\t-\ttest\nsiteprefix\to-\t-\ttest\n'
    { py --repo "$1" --ref "$2" --exceptions "$none" --reviewed "$none" 2>&1 >/dev/null || true; } | awk -F'\t' '$1=="writer"{ if (match($3,/[0-9]+ time/)) { n=substr($3,RSTART,RLENGTH-5) } printf "writer\t%s\t%s\t%s\n",$2,$4,n }'
  } > "$3"
}
rev="$tmp/reviewed.tsv"; mkreviewed "$base" "$bref" "$rev"
table pinned > "$tmp/ok.tsv"

# expect <description> <exit code> <text in the output or empty> <text not in the output or empty> <command...>
expect() {
  local desc=$1 want=$2 has=$3 hasnt=$4; shift 4
  local rc=0; "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
  cat "$tmp/err" >> "$tmp/out"
  if [ "$rc" != "$want" ]; then echo "FAIL $desc: exit $rc, wanted $want"; head -20 "$tmp/out"; failed=1; return; fi
  if [ -n "$has" ] && ! grep -qF -- "$has" "$tmp/out"; then echo "FAIL $desc: the output has no '$has'"; head -20 "$tmp/out"; failed=1; return; fi
  if [ -n "$hasnt" ] && grep -qF -- "$hasnt" "$tmp/out"; then echo "FAIL $desc: the output has '$hasnt'"; head -20 "$tmp/out"; failed=1; return; fi
  echo "ok   $desc"
}
run() { py --repo "$1" --ref "$2" --table "$3" --exceptions "${4:-$none}" --reviewed "${5:-$rev}"; }

expect "the base fork passes" 0 "" "unclassified" run "$base" "$bref" "$tmp/ok.tsv"
expect "every way to read a name is listed" 0 $'GRIST_TWO_OLD\tappSettings' "GRIST_CLIENT_ONLY" py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$rev"
expect "process.env in a template expression is read" 0 $'GRIST_IN_TEMPLATE\tenv' "" py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$rev"
expect "a python read, a shell read and the Dockerfile ENV of the final stage" 0 $'GVISOR_LIMIT_MEMORY\tenv' "BUILD_ONLY" py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$rev"
expect "the shell variable and the image variable are listed" 0 $'GRIST_DOCKER_USER\tshell' "" py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$rev"
expect "the image variable is listed" 0 $'GRIST_HOST\timage' "" py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$rev"
expect "getCustomizableValue and setDefaultEnv name their literal" 0 $'GRIST_HELP\tenv' "" py --repo "$base" --ref "$bref" --exceptions "$none" --reviewed "$rev"
grep -v '^GRIST_GEN' "$tmp/ok.tsv" > "$tmp/missing.tsv"
expect "a name that the table lacks fails and is named" 1 $'unclassified\tGRIST_GEN' "" run "$base" "$bref" "$tmp/missing.tsv"
{ cat "$tmp/ok.tsv"; printf 'GRIST_GONE\tfree\ttest\n'; } > "$tmp/stale.tsv"
expect "a name that the code no longer reads fails as stale" 1 $'stale\tGRIST_GONE' "" run "$base" "$bref" "$tmp/stale.tsv"
{ cat "$tmp/ok.tsv"; printf 'NODE_EXTRA_CA_CERTS\trendered\tnot read by the fork\n'; } > "$tmp/outside-no.tsv"
printf 'outside\tNODE_EXTRA_CA_CERTS\t-\twhy\n' >> "$rev.outside"; cat "$rev" "$rev.outside" > "$tmp/rev-outside.tsv"
expect "a row of the outside list is not stale; one that is not listed is" 0 "" "stale" run "$base" "$bref" "$tmp/outside-no.tsv" "$none" "$tmp/rev-outside.tsv"
expect "a row that is not read and not in the outside list is stale" 1 $'stale\tNODE_EXTRA_CA_CERTS' "" run "$base" "$bref" "$tmp/outside-no.tsv"
table free > "$tmp/notpinned.tsv"
expect "a name that the database can store and that is not pinned fails" 1 $'db-writable-not-pinned\tGRIST_BOOT_KEY' "" run "$base" "$bref" "$tmp/notpinned.tsv"
{ cat "$tmp/ok.tsv"; } | sed 's/^NODE_ENV\tfree/NODE_ENV\tabsent/' > "$tmp/image-absent.tsv"
expect "the image sets a variable that the table says is absent: it fails" 1 $'image-sets-absent\tNODE_ENV' "" run "$base" "$bref" "$tmp/image-absent.tsv"

# mutate <description> <expected failure text> <file> <append | sed expression> [exceptions file] : one change of the base repository, which must fail
mutate() {
  local desc=$1 text=$2 file=$3 how=$4 d="$tmp/m-$RANDOM"
  newrepo "$d"
  case "$how" in
    sed:*) sed -i "${how#sed:}" "$d/$file" ;;
    rm)    rm -f "$d/$file" ;;
    *)     printf '%s\n' "$how" >> "$d/$file" ;;
  esac
  local r; r="$(commit "$d" m)"
  expect "$desc" 1 "$text" "" py --repo "$d" --ref "$r" --table "$tmp/ok.tsv" --exceptions "$none" --reviewed "$rev"
}
# Reads that it cannot resolve.
mutate "a name built by a function" "unresolved" app/server/lib/a.ts 'const built = flag({ envVar: s3EnvVars("BUCKET") });'
mutate "the shorthand envVar" "shorthand envVar" app/server/lib/a.ts 'const out = { envVar, allowAll: true };'
mutate "a literal followed by an operator" "unresolved" app/server/lib/a.ts 'const x = flag({ envVar: "GRIST_ONE" + suffix });'
mutate "a literal list followed by a call" "unresolved" app/server/lib/a.ts 'const x = flag({ envVar: ["GRIST_ONE"].concat(more) });'
mutate "a literal followed by ||" "unresolved" app/server/lib/a.ts 'const x = flag({ envVar: "GRIST_ONE" || other });'
mutate "setDefaultEnv with a name that is not a literal" "setDefaultEnv" stubs/app/server/server.ts 'setDefaultEnv("GRIST_ONE" + s, "v");'
mutate "getCustomizableValue with a computed name" "getCustomizableValue" app/gen-server/lib/b.ts 'const v = getCustomizableValue("k", name);'
mutate "a computed process.env index" "process.env that is not read" app/server/lib/a.ts 'const v = process.env[prefix + suffix];'
mutate "a copy of process.env" "process.env that is not read" app/server/lib/a.ts 'const copy = { ...process.env };'
mutate "an alias of process" "process used as a value" app/server/lib/a.ts 'const p = process; const v = p.env.SECRET_ONE;'
mutate "a destructure of process" "process used as a value" app/server/lib/a.ts 'const { env } = process;'
mutate "an import of process" "import or a require of process" app/server/lib/a.ts 'import { env } from "node:process";'
mutate "a require of process" "import or a require of process" app/server/lib/a.ts 'const proc = require("process");'
mutate "a python read with a computed name" "not read with a literal name" sandbox/run.py 'v = os.environ[name]'
mutate "a python computed read on the line of a literal read" "not read with a literal name" sandbox/run.py 'a, b = os.environ["GVISOR_FLAGS"], os.environ[name]'
mutate "a python getenv from os" "not read with a literal name" sandbox/run.py $'from os import getenv\nv = getenv(name)'
mutate "a python alias of os" "not read with a literal name" sandbox/run.py $'import os as o\nv = o.environ[name]'
mutate "a python os.environ copy" "not read with a literal name" sandbox/run.py 'env = dict(os.environ)'
mutate "a file of a type that it does not know" "unknown-file-type" app/server/lib/new.xyz 'x'
mutate "a .tsx file is read" "unresolved" app/server/lib/new.tsx 'const v = process.env[name];'
mutate "a .cjs file is read" "unresolved" app/server/lib/new.cjs 'const v = process.env[name];'
mutate "a shell variable that is not in the table" "unclassified" sandbox/entry.sh 'echo "$GRIST_NEW_SHELL_VAR"'
mutate "a variable that the Dockerfile sets and the table lacks" "unclassified" Dockerfile 'ENV GRIST_NEW_IMAGE_VAR=1'
mutate "a Dockerfile without a FROM" "dockerfile" Dockerfile 'sed:s/^FROM.*//'
mutate "no Dockerfile" "dockerfile" Dockerfile rm
# A reviewed line: it passes with its count, a copy fails, and an exception that matches nothing fails.
d="$tmp/exc"; newrepo "$d"; echo 'const built = flag({ envVar: s3EnvVars("BUCKET") });' >> "$d/app/server/lib/a.ts"; r1="$(commit "$d" exc)"
printf 'app/server/lib/a.ts\tconst built = flag({ envVar: s3EnvVars("BUCKET") });\t1\tGRIST_BUILT\twhy\n' > "$tmp/exc.tsv"
table pinned GRIST_BUILT > "$tmp/with-built.tsv"; mkreviewed "$d" "$r1" "$tmp/rev-exc.tsv"
expect "a reviewed line passes with its count and its names" 0 "" "unresolved" run "$d" "$r1" "$tmp/with-built.tsv" "$tmp/exc.tsv" "$tmp/rev-exc.tsv"
echo 'const built = flag({ envVar: s3EnvVars("BUCKET") });' >> "$d/app/server/lib/a.ts"; r2="$(commit "$d" copy)"; mkreviewed "$d" "$r2" "$tmp/rev-exc2.tsv"
expect "a copy of a reviewed line is a new read: the count differs" 1 "2 time(s), reviewed 1" "" run "$d" "$r2" "$tmp/with-built.tsv" "$tmp/exc.tsv" "$tmp/rev-exc2.tsv"
printf 'app/server/lib/a.ts\tconst gone = 1;\t1\t\twhy\n' > "$tmp/exc-stale.tsv"
expect "an exception that matches no line is an error" 1 "stale-exception" "" run "$base" "$bref" "$tmp/ok.tsv" "$tmp/exc-stale.tsv"
printf 'app/server/lib/other.ts\tconst built = flag({ envVar: s3EnvVars("BUCKET") });\t1\tGRIST_BUILT\twhy\n' > "$tmp/exc-file.tsv"
expect "an exception keyed on another file does not cover the line" 1 "unresolved" "" run "$d" "$r1" "$tmp/with-built.tsv" "$tmp/exc-file.tsv" "$tmp/rev-exc.tsv"
# A name that the operator pins to the empty string must be read so that an empty value counts as set.
emptypin() { # <description> <accepted values source, or empty> <expected exit> <text>
  local d="$tmp/e-$RANDOM"; newrepo "$d"
  printf 'const v = appSettings.flag("x").readString({ envVar: "GRIST_EMPTYPIN"%s });\n' "$2" >> "$d/app/server/lib/a.ts"
  local r; r="$(commit "$d" e)"
  table pinned GRIST_EMPTYPIN > "$tmp/emptypin.tsv"
  { cat "$rev"; printf 'emptypin\tGRIST_EMPTYPIN\t-\ttest\n'; } > "$tmp/rev-emptypin.tsv"
  expect "$1" "$3" "$4" "" run "$d" "$r" "$tmp/emptypin.tsv" "$none" "$tmp/rev-emptypin.tsv"
}
emptypin "an empty pin on a name read with no acceptedValues passes" "" 0 ""
emptypin "an empty pin on a name whose acceptedValues hold the empty string passes" ', acceptedValues: ["", "on"]' 0 ""
emptypin "an empty pin on a name whose acceptedValues lack the empty string fails" ', acceptedValues: ["on", "off"]' 1 $'emptypin\tGRIST_EMPTYPIN'
emptypin "an empty pin on a name whose acceptedValues are not a literal list fails" ', acceptedValues: allowed' 1 $'emptypin\tGRIST_EMPTYPIN'
d="$tmp/e-gone"; newrepo "$d"; r="$(commit "$d" e)"; { cat "$rev"; printf 'emptypin\tGRIST_NOT_READ\t-\ttest\n'; } > "$tmp/rev-gone.tsv"
expect "an empty pin on a name that the fork does not read fails" 1 $'emptypin\tGRIST_NOT_READ' "" run "$d" "$r" "$tmp/ok.tsv" "$none" "$tmp/rev-gone.tsv"
# The names that Grist reserves for a site: the list of the fork is the reviewed one.
mutate "a reserved site name added in the fork" "site-names" app/common/orgNameUtils.ts 'sed:s|  "www",|  "www", "newname",|'
mutate "a reserved site name removed in the fork" "site-names" app/common/orgNameUtils.ts 'sed:s|  "api", "docs",|  "docs",|'
mutate "a reserved site prefix added in the fork" "site-names" app/common/orgNameUtils.ts 'sed:s|  if (subdomain.startsWith("o-"))|  if (subdomain.startsWith("x-")) { throw new Error("reserved"); }\n  if (subdomain.startsWith("o-"))|'
mutate "no list of reserved site names" "site-names" app/common/orgNameUtils.ts rm
# What the database can store.
mutate "the pick only in a comment" "db-filter" app/gen-server/entity/Activation.ts 'sed:s|Object.assign(this.prefs.envVars, pick(props.prefs.envVars, SettingEnvVar.values));|// Object.assign(this.prefs.envVars, pick(props.prefs.envVars, SettingEnvVar.values));|'
mutate "a write added after the pick" "db-filter" app/gen-server/entity/Activation.ts 'sed:s|^    }$|      Object.assign(this.prefs.envVars, props.prefs.envVars);\n    }|'
mutate "a second import of SettingEnvVar" "db-filter" app/gen-server/entity/Activation.ts 'import { SettingEnvVar } from "elsewhere";'
mutate "a SettingEnvVar that is shadowed" "db-filter" app/gen-server/entity/Activation.ts 'const SettingEnvVar = { values: [] };'
mutate "a third spread in SettingEnvVar" "db-names" app/server/lib/gristSettings.ts 'sed:s|  ...ReloadableSettingEnvVar.values,|  ...ReloadableSettingEnvVar.values,\n  ...OtherNames.values,|'
mutate "a literal in SettingEnvVar" "db-names" app/server/lib/gristSettings.ts 'sed:s|  ...ReloadableSettingEnvVar.values,|  ...ReloadableSettingEnvVar.values, "GRIST_THIRTEENTH",|'
mutate "a spread inside a member union" "db-names" app/server/lib/gristSettings.ts 'sed:s|  "GRIST_BOOT_KEY",|  "GRIST_BOOT_KEY",\n  ...Other.values,|'
mutate "a template member in a union" "db-names" app/server/lib/gristSettings.ts 'sed:s|  "GRIST_BOOT_KEY",|  "GRIST_BOOT_KEY",\n  `GRIST_${x}`,|'
d="$tmp/lower"; newrepo "$d"; sed -i 's|  "GRIST_BOOT_KEY",|  "GRIST_BOOT_KEY",\n  "https_proxy",|' "$d/app/server/lib/gristSettings.ts"; r="$(commit "$d" lower)"
{ cat "$tmp/ok.tsv"; printf 'https_proxy\tfree\ttest\n'; } > "$tmp/lower.tsv"
expect "a lower-case member of a union is a name that the database can store, and it must be pinned" 1 $'db-writable-not-pinned\thttps_proxy' "" run "$d" "$r" "$tmp/lower.tsv"
d="$tmp/comment"; newrepo "$d"; sed -i 's|  "GRIST_BOOT_KEY",|  "GRIST_BOOT_KEY", // ); and more\n  "GRIST_NEW_DB_NAME",|' "$d/app/server/lib/gristSettings.ts"; echo 'const n = process.env.GRIST_NEW_DB_NAME;' >> "$d/app/server/lib/a.ts"; r="$(commit "$d" comment)"
table pinned GRIST_NEW_DB_NAME > "$tmp/commentdb.tsv"
expect "a name after a comment that holds a closing parenthesis is still in the union" 1 $'db-writable-not-pinned\tGRIST_NEW_DB_NAME' "" run "$d" "$r" "$tmp/commentdb.tsv"
mutate "a writer elsewhere" "writer" app/server/lib/a.ts 'activation.prefs!.envVars = { GRIST_ONE: "x" };'
mutate "a copy of a reviewed writer line" "writer" app/gen-server/entity/Activation.ts 'sed:s|      this.prefs.envVars = this.prefs.envVars \|\| {};|      this.prefs.envVars = this.prefs.envVars \|\| {};\n      this.prefs.envVars = this.prefs.envVars \|\| {};|'

# The check script: it fetches the commit that the table names.
export GRIST_FORK_URL="$base"
{ printf '# fork commit: %s\n' "$bref"; cat "$tmp/ok.tsv"; } > "$tmp/t-ok.tsv"; cp "$none" "$tmp/grist-settings-exceptions.tsv"; cp "$rev" "$tmp/grist-settings-reviewed.tsv"
expect "check: the table at the right commit passes" 0 "ok   " "" "$check" "$tmp/t-ok.tsv"
{ printf '# fork commit: %s\n' "0000000000000000000000000000000000000000"; cat "$tmp/ok.tsv"; } > "$tmp/t-zero.tsv"
expect "check: the zero commit fails (the fetch fails, red)" 1 "cannot be fetched" "" "$check" "$tmp/t-zero.tsv"
{ printf '# fork commit: %s\n' "1111111111111111111111111111111111111111"; cat "$tmp/ok.tsv"; } > "$tmp/t-nope.tsv"
expect "check: a commit that is not in the fork fails" 1 "cannot be fetched" "" "$check" "$tmp/t-nope.tsv"
{ printf '# fork commit: %s\n' "$bref"; cat "$tmp/missing.tsv"; } > "$tmp/t-del.tsv"
expect "check: a deleted row fails" 1 "unclassified" "" "$check" "$tmp/t-del.tsv"
cp "$tmp/ok.tsv" "$tmp/t-nocommit.tsv"
expect "check: a table with no commit line fails" 1 "holds no single line" "" "$check" "$tmp/t-nocommit.tsv"
# A git that answers another commit for FETCH_HEAD: the comparison must catch it.
mkdir -p "$tmp/shim"; real_git="$(command -v git)"
printf '#!/bin/sh\ncase "$*" in *"rev-parse FETCH_HEAD"*) echo 2222222222222222222222222222222222222222; exit 0;; esac\nexec %s "$@"\n' "$real_git" > "$tmp/shim/git"; chmod +x "$tmp/shim/git"
PATH="$tmp/shim:$PATH" expect "check: a fetch that answers another commit fails" 1 "and got" "" "$check" "$tmp/t-ok.tsv"
GRIST_FORK_URL="$tmp/does-not-exist" expect "check: a fork that cannot be reached fails, it never skips" 1 "cannot be fetched" "" "$check" "$tmp/t-ok.tsv"

[ "$failed" = 0 ] || { echo "FAILED"; exit 1; }
echo "all checks passed"
