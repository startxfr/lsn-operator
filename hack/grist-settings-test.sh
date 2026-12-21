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
import { pickEnvVars } from "app/server/lib/pickEnvVars";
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
  cat >> "$d/app/server/lib/gristSettings.ts" <<'EOF'
export function pickSettingEnvVars(stored: unknown): Record<string, string> {
  return pickEnvVars(stored, SettingEnvVar.values);
}
EOF
  cat > "$d/app/server/lib/pickEnvVars.ts" <<'EOF'
export function pickEnvVars(stored: unknown, allowed: readonly string[]): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof stored !== "object" || stored === null) { return out; }
  const names = new Set<string>(allowed);
  for (const key of Object.keys(stored)) {
    if (names.has(key) && typeof (stored as any)[key] === "string") { out[key] = (stored as any)[key]; }
  }
  return out;
}
EOF
  cat > "$d/app/server/lib/AppSettings.ts" <<'EOF'
export class AppSettings {
  private _vars?: Record<string, string>;
  public setEnvVars(vars: Record<string, string>): void {
    this._vars = vars;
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
import { pickSettingEnvVars } from "app/server/lib/gristSettings";
setDefaultEnv("GRIST_STUB_DEFAULT", "x");
const port = process.env.PORT;
appSettings.setEnvVars(pickSettingEnvVars(activation.prefs?.envVars));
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

# The reviewed file of the base repository: the hashes of the read-side filter, from what the script says.
base="$tmp/base"; newrepo "$base"; bref="$(commit "$base" base)"
mkreviewed() { # <repo> <ref> <out>: the hashes of the filter, of AppSettings and of the site names as the script lists them, and the site names
  { printf 'sitename\tapi\t-\ttest\nsitename\tdocs\t-\ttest\nsitename\twww\t-\ttest\nsiteprefix\tdocs-\t-\ttest\nsiteprefix\to-\t-\ttest\n'
    { py --repo "$1" --ref "$2" --exceptions "$none" --reviewed "$none" 2>&1 >/dev/null || true; } | awk -F'\t' '$1=="read-filter" && $3 ~ /hash there/ { n=split($3, a, " "); h=a[n]; kind=($2 ~ /#/) ? "funchash" : "filehash"; printf "%s\t%s\t%s\ttest\n", kind, $2, h }'
  } > "$3"
}
rev="$tmp/reviewed.tsv"; mkreviewed "$base" "$bref" "$rev"
grep -c "hash" "$rev" | grep -qx 4 || { echo "FAIL the base repository gave no four hashes"; cat "$rev"; exit 1; }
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
# Round 3 of lsn-security (A1 to A5): forms that read a name or the environment and that the first version could not see.
mutate "a quoted envVar key with a name that is built" "is not one literal name" app/server/lib/a.ts 'const q = flag({ "envVar": s3EnvVars("Q") });'
mutate "a computed literal envVar key with a name that is built" "is not one literal name" app/server/lib/a.ts 'const q = flag({ ["envVar"]: s3EnvVars("C") });'
mutate "a template envVar key with a name that is built" "is not one literal name" app/server/lib/a.ts $'const q = flag({ [`envVar`]: s3EnvVars("T") });'
mutate "envVar assigned through a member" "assigned through a member" app/server/lib/a.ts 'opts.envVar = "GRIST_NEW_ASSIGNED";'
mutate "a computed key in a file that builds settings" "computed key" app/server/lib/a.ts 'const o = { [k]: { envVar: "GRIST_ONE" } };'
mutate "process reached through globalThis" "reached through a member" app/server/lib/a.ts 'const v = globalThis.process.env.GRIST_NEW_GT;'
mutate "process reached through a string index of global" "require of process" app/server/lib/a.ts 'const v = global["process"].env.GRIST_NEW_G;'
mutate "a require with a computed argument" "an argument that is not one plain string" app/server/lib/a.ts 'const m = require(name);'
mutate "a dynamic import with a computed argument" "an argument that is not one plain string" app/server/lib/a.ts 'const m = await import(name);'
mutate "a require of process in a template without an expression" "import or a require of process" app/server/lib/a.ts $'const m = require(`process`);'
mutate "a comment ended by U+2028 hides nothing" "unclassified" app/server/lib/a.ts $'// a comment \u2028 const v = process.env.GRIST_NEW_LS;'
mutate "a comment ended by a carriage return hides nothing" "unclassified" app/server/lib/a.ts $'// a comment \r const v = process.env.GRIST_NEW_CR;'
mutate "a comment inside a template expression" "unclassified" app/server/lib/a.ts $'const t = `${1 /* } */}`; const v = process.env.GRIST_NEW_TC;'
mutate "a backslash outside a literal" "tokenize" app/server/lib/a.ts 'const v = \u0070rocess.env.GRIST_NEW_ESC;'
mutate "an unterminated template expression" "tokenize" app/server/lib/a.ts 'const t = `${ 1 + `;'
mutate "an alias of getCustomizableValue" "an alias" app/server/lib/a.ts 'const g = getCustomizableValue;'
mutate "a comment that names process.env is a place to read" "unresolved" app/server/lib/a.ts '// reads process.env.GRIST_IN_A_COMMENT somewhere'
mutate "envVars in a string is a place to read" "unresolved" app/server/lib/a.ts 'const doc = "the envVars of the install";'
mutate "a server file that imports app/client" "imports app/client" app/server/lib/a.ts 'import { zz } from "app/client/lib/zz";'
mutate "a string with a unicode escape of process" "import or a require of process" app/server/lib/a.ts 'const m = require("\u0070rocess");'
# The should-fix list of round 3: Python aliases, shell forms, files without an extension, the Dockerfile.
mutate "a python alias of os" "os used as a value" sandbox/run.py $'o = os\nv = o.environ[name]'
mutate "a python getattr of os" "os used as a value" sandbox/run.py 'v = getattr(os, "environ")[name]'
mutate "a python __import__" "dynamic import" sandbox/run.py 'v = __import__("os").environ["GRIST_NEW_PY2"]'
mutate "a python import_module" "dynamic import" sandbox/run.py $'import importlib\nv = importlib.import_module("os").getenv(name)'
mutate "a python import of posix" "posix or nt" sandbox/run.py 'import posix'
mutate "a shell indirect expansion" "indirect expansion" sandbox/entry.sh 'echo "${!name}"'
mutate "a shell printenv" "printenv" sandbox/entry.sh 'printenv "$name"'
mutate "a shell lower-case variable that is not assigned" "unclassified" sandbox/entry.sh 'echo "$https_proxy"'
mutate "a shell two-letter variable" "unclassified" sandbox/entry.sh 'echo "$AB"'
mutate "an extensionless node script with a shebang is read as node" "unresolved" sandbox/tool $'#!/usr/bin/env node\nconst v = process.env[name];'
mutate "an extensionless python script with a shebang is read as python" "not read with a literal name" sandbox/tool2 $'#!/usr/bin/python3\nimport os\nv = os.environ[name]'
mutate "an extensionless file with no shebang is an error" "unknown-file-type" sandbox/tool3 'x'
mutate "a Dockerfile stage that the final stage starts from" "unclassified" Dockerfile 'sed:s/^FROM node:22$/FROM builder/'
mutate "a Dockerfile CMD that sets a variable with env" "at run time" Dockerfile 'CMD ["env", "NEW_VAR_CMD=1", "run"]'
mutate "a Dockerfile ENTRYPOINT with NAME=value in shell form" "at run time" Dockerfile 'ENTRYPOINT env NEW_VAR_EP=1 run'
mutate "a Dockerfile escape directive" "escape" Dockerfile 'sed:1i# escape=\x60'
d="$tmp/sym"; newrepo "$d"; ln -s a.ts "$d/app/server/lib/link.ts"; r="$(commit "$d" sym)"
expect "a symbolic link in a scanned directory is an error" 1 "symlink-or-submodule" "" run "$d" "$r" "$tmp/ok.tsv"
d="$tmp/subm"; newrepo "$d"; git -C "$d" update-index --add --cacheinfo 160000,1111111111111111111111111111111111111111,app/server/lib/sub >/dev/null; "${GIT[@]}" -C "$d" commit -q -m sub; r="$(git -C "$d" rev-parse HEAD)"
expect "a submodule in a scanned directory is an error" 1 "symlink-or-submodule" "" run "$d" "$r" "$tmp/ok.tsv"
# A reviewed line: it passes with its count, a copy fails, and an exception that matches nothing fails.
d="$tmp/exc"; newrepo "$d"; echo 'const built = flag({ envVar: s3EnvVars("BUCKET") });' >> "$d/app/server/lib/a.ts"; r1="$(commit "$d" exc)"
table pinned GRIST_BUILT > "$tmp/with-built.tsv"; mkreviewed "$d" "$r1" "$tmp/rev-exc.tsv"
# an exception holds the hash of the function that holds the line: the script says it, the test copies it (a change of the function is tested below)
printf 'app/server/lib/a.ts\tconst built = flag({ envVar: s3EnvVars("BUCKET") });\t1\tGRIST_BUILT\t\twhy\n' > "$tmp/exc.tsv"
scope="$(py --repo "$d" --ref "$r1" --table "$tmp/with-built.tsv" --exceptions "$tmp/exc.tsv" --reviewed "$tmp/rev-exc.tsv" 2>&1 | sed -n 's/^scope-changed.*(hash \([0-9a-f,]*\),.*/\1/p' | head -1)" || true
[ -n "$scope" ] || { echo "FAIL the script gave no scope hash for a reviewed line"; failed=1; }
printf 'app/server/lib/a.ts\tconst built = flag({ envVar: s3EnvVars("BUCKET") });\t1\tGRIST_BUILT\t%s\twhy\n' "$scope" > "$tmp/exc.tsv"
expect "a reviewed line passes with its count and its names" 0 "" "unresolved" run "$d" "$r1" "$tmp/with-built.tsv" "$tmp/exc.tsv" "$tmp/rev-exc.tsv"
echo 'const built = flag({ envVar: s3EnvVars("BUCKET") });' >> "$d/app/server/lib/a.ts"; r2="$(commit "$d" copy)"; mkreviewed "$d" "$r2" "$tmp/rev-exc2.tsv"
expect "a copy of a reviewed line is a new read: the count differs" 1 "2 time(s), reviewed 1" "" run "$d" "$r2" "$tmp/with-built.tsv" "$tmp/exc.tsv" "$tmp/rev-exc2.tsv"
printf 'app/server/lib/a.ts\tconst gone = 1;\t1\t\t\twhy\n' > "$tmp/exc-stale.tsv"
expect "an exception that matches no line is an error" 1 "stale-exception" "" run "$base" "$bref" "$tmp/ok.tsv" "$tmp/exc-stale.tsv"
printf 'app/server/lib/other.ts\tconst built = flag({ envVar: s3EnvVars("BUCKET") });\t1\tGRIST_BUILT\t\twhy\n' > "$tmp/exc-file.tsv"
# the same line in a function that changed: the reviewed scope no longer matches
dd="$tmp/exc-scope"; newrepo "$dd"; printf 'function f(a) {\n  const built = flag({ envVar: s3EnvVars("BUCKET") });\n  return a;\n}\n' >> "$dd/app/server/lib/a.ts"; rs="$(commit "$dd" scope)"
printf 'app/server/lib/a.ts\t  const built = flag({ envVar: s3EnvVars("BUCKET") });\t1\tGRIST_BUILT\t\twhy\n' | sed 's/\t  const/\tconst/' > "$tmp/exc-s1.tsv"; mkreviewed "$dd" "$rs" "$tmp/rev-s.tsv"
sc2="$(py --repo "$dd" --ref "$rs" --table "$tmp/with-built.tsv" --exceptions "$tmp/exc-s1.tsv" --reviewed "$tmp/rev-s.tsv" 2>&1 | sed -n 's/^scope-changed.*(hash \([0-9a-f,]*\),.*/\1/p' | head -1)" || true
awk -F'\t' -v h="$sc2" 'BEGIN{OFS="\t"}{$5=h; print}' "$tmp/exc-s1.tsv" > "$tmp/exc-s2.tsv"
expect "a reviewed line in a function that did not change passes" 0 "" "unresolved" run "$dd" "$rs" "$tmp/with-built.tsv" "$tmp/exc-s2.tsv" "$tmp/rev-s.tsv"
sed -i 's/  return a;/  return a + 1;/' "$dd/app/server/lib/a.ts"; rs2="$(commit "$dd" scope2)"; mkreviewed "$dd" "$rs2" "$tmp/rev-s2.tsv"
expect "the same reviewed line in a function that changed fails until it is read again" 1 "scope-changed" "" run "$dd" "$rs2" "$tmp/with-built.tsv" "$tmp/exc-s2.tsv" "$tmp/rev-s2.tsv"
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
emptypin "an empty pin with acceptedValues given by a spread fails" ', ...shared' 1 $'emptypin\tGRIST_EMPTYPIN'
emptypin "an empty pin with a shorthand acceptedValues fails" ', acceptedValues' 1 $'emptypin\tGRIST_EMPTYPIN'
emptypin "an empty pin with a quoted acceptedValues that lacks the empty string fails" ', "acceptedValues": ["on"]' 1 $'emptypin\tGRIST_EMPTYPIN'
emptypin "an empty pin whose real acceptedValues come after a nested one that holds the empty string fails" ', nested: { acceptedValues: [""] }, acceptedValues: ["on"]' 1 $'emptypin\tGRIST_EMPTYPIN'
d="$tmp/e-gone"; newrepo "$d"; r="$(commit "$d" e)"; { cat "$rev"; printf 'emptypin\tGRIST_NOT_READ\t-\ttest\n'; } > "$tmp/rev-gone.tsv"
expect "an empty pin on a name that the fork does not read fails" 1 $'emptypin\tGRIST_NOT_READ' "" run "$d" "$r" "$tmp/ok.tsv" "$none" "$tmp/rev-gone.tsv"
# The names that Grist reserves for a site: the list of the fork is the reviewed one.
mutate "a rule of the site name added in the fork (a minimum length)" "read-filter" app/common/orgNameUtils.ts 'if (subdomain.length < 5) { throw new Error("short"); }'
mutate "a reserved site name added in the fork" "site-names" app/common/orgNameUtils.ts 'sed:s|  "www",|  "www", "newname",|'
mutate "a reserved site name removed in the fork" "site-names" app/common/orgNameUtils.ts 'sed:s|  "api", "docs",|  "docs",|'
mutate "a reserved site prefix added in the fork" "site-names" app/common/orgNameUtils.ts 'sed:s|  if (subdomain.startsWith("o-"))|  if (subdomain.startsWith("x-")) { throw new Error("reserved"); }\n  if (subdomain.startsWith("o-"))|'
mutate "no list of reserved site names" "site-names" app/common/orgNameUtils.ts rm
# What the database can store.
# The reading side of the database: the filter and the sources are the reviewed ones, and every setEnvVars call passes the filter.
mutate "acceptedValues assigned through a member" "assigned through a member" app/server/lib/a.ts 'query.acceptedValues = ["a"];'
# Round 4 of lsn-security (R1 to R3): the barrier cannot be reached around.
mutate "setEnvVars bound to a variable" "setEnvVars used other than" app/server/lib/a.ts $'const set = appSettings.setEnvVars.bind(appSettings);\nset(raw);'
mutate "setEnvVars destructured and called with call" "setEnvVars used other than" app/server/lib/a.ts $'const { setEnvVars } = appSettings;\nsetEnvVars.call(appSettings, raw);'
mutate "setEnvVars applied" "setEnvVars used other than" app/server/lib/a.ts 'appSettings.setEnvVars.apply(appSettings, [raw]);'
mutate "setEnvVars through a computed member" "something other than a plain key" app/server/lib/a.ts 'appSettings["setEnvVars"](raw);'
mutate "setEnvVars on another AppSettings variable with raw prefs" "something other than pickSettingEnvVars" app/server/lib/a.ts 'other.setEnvVars(raw);'
mutate "pickSettingEnvVars imported from another module" "must be imported exactly once" stubs/app/server/server.ts 'sed:s|from "app/server/lib/gristSettings"|from "app/server/lib/zzPick2"|'
mutate "pickSettingEnvVars imported with an alias" "must be imported exactly once" stubs/app/server/server.ts 'sed:s|import { pickSettingEnvVars }|import { somethingElse as pickSettingEnvVars }|'
mutate "pickSettingEnvVars declared locally" "used other than as a call" stubs/app/server/server.ts 'const pickSettingEnvVars = (o) => o;'
mutate "pickSettingEnvVars as a member of a namespace" "used other than as a call" app/server/lib/a.ts 'ns.pickSettingEnvVars(raw);'
mutate "gristSettings.ts imports pickEnvVars from another module" "must be imported exactly once" app/server/lib/gristSettings.ts 'sed:s|from "app/server/lib/pickEnvVars"|from "app/server/lib/zzPick3"|'
mutate "gristSettings.ts imports pickEnvVars twice" "must be imported exactly once" app/server/lib/gristSettings.ts 'import { pickEnvVars } from "app/server/lib/zzPick4";'
mutate "setEnvVars called with the stored prefs as they are" "setEnvVars called with something other than pickSettingEnvVars" app/server/lib/a.ts 'appSettings.setEnvVars(activation.prefs.envVars);'
mutate "setEnvVars called with a spread of the stored prefs" "setEnvVars called with something other than pickSettingEnvVars" app/server/lib/a.ts 'appSettings.setEnvVars({ ...stored, ...more });'
mutate "setEnvVars called through an alias" "setEnvVars called with something other than pickSettingEnvVars" app/server/lib/a.ts 'new AppSettings("x").setEnvVars(raw);'
mutate "the database source reached outside AppSettings.ts" "_envVars" app/server/lib/a.ts 'appSettings._envVars = raw;'
mutate "AppSettings.ts changed (a new setter)" "read-filter" app/server/lib/AppSettings.ts 'sed:s|^  public setEnvVars|  public setMore(v: any) { this._vars = v; }\n  public setEnvVars|'
mutate "pickEnvVars changed (names no longer filtered)" "read-filter" app/server/lib/pickEnvVars.ts 'sed:s|names.has(key) \&\& ||'
mutate "pickSettingEnvVars changed (another list)" "read-filter" app/server/lib/gristSettings.ts 'sed:s|SettingEnvVar.values);|[...SettingEnvVar.values, "GRIST_X"]);|'
mutate "pickEnvVars missing" "read-filter" app/server/lib/pickEnvVars.ts rm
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
