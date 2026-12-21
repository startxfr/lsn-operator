#!/usr/bin/env python3
"""List the settings variables that the Grist server of the fork reads, and check them against a table (WP-0014 T12, ADR-0031).

It reads the fork at one commit with `git show` only: nothing of the fork is checked out, installed or run.
Scanned: app/ (but app/client), stubs/ and sandbox/, plus the Dockerfile. TypeScript and JavaScript are read as TOKENS (comments
dropped, strings and templates told apart), Python through its own `ast`, shell scripts for $NAME. A file of a type that it does not
know is an error, never a skip.

A name is found when the code spells it as a literal:
  envVar: 'NAME'   envVar: ['A', 'B']   (any key whose name holds envVar; each literal must be followed by , } ) or ] and nothing else)
  process.env.NAME   process.env['NAME']   os.environ['NAME']   os.environ.get('NAME')   os.getenv('NAME')   'NAME' in os.environ
  setDefaultEnv('NAME', ...)   getCustomizableValue('key', 'NAME')   (the two wrappers that take a name; the call must be literal)
  any 'GRIST_...' string literal (a net for a name that a helper reads), $NAME and ${NAME} in the shell scripts, ENV of the Dockerfile
It FAILS CLOSED on a read of the environment that it cannot resolve: an envVar whose value is not a literal or a list of literals, the
shorthand `envVar,`, a literal followed by an operator, a process that is not read as process.env.NAME or process.env['NAME'] (an alias,
a copy, a spread, a computed index, an import of process), an os.environ or getenv that is not read with a literal name (also through
`from os import ...` and `import os as ...`), a call of a wrapper with a computed name. Each such place must be in the reviewed
exceptions file, by file and exact line text AND the number of occurrences of that text: a copy of a reviewed line is a new read.

It also reads what the database can store (app/server/lib/gristSettings.ts) and checks, on tokens, that the member unions hold only
quoted names, that SettingEnvVar is exactly the two spreads, that app/gen-server/entity/Activation.ts imports it from there and that its
`if (props.prefs.envVars) {...}` block is the reviewed one (its hash is in the reviewed file); and every line that writes or passes the
install settings (setEnvVars, updateEnvVars, updatePrefs, updateFromProperties, envVars) must be in the reviewed list of writers.

Usage: hack/grist-settings.py --repo PATH_TO_THE_FORK --ref COMMIT [--table hack/grist-settings.tsv]
       [--exceptions FILE] [--reviewed FILE]
Without --table it prints NAME<TAB>how<TAB>first file. With --table it prints what fails and exits 1 when there is one.
Offline, read only. Not covered: a name that no literal of the sources spells, what the base image of the Dockerfile sets, node_modules.
"""
import argparse
import ast
import hashlib
import os
import re
import shlex
import subprocess
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from grist_settings_tokens import TokenizeError, tokenize  # noqa: E402

UP = r"[A-Z][A-Z0-9_]{2,}"
ANY = r"[A-Za-z][A-Za-z0-9_]{2,}"
DIRS = ["app", "stubs", "sandbox"]
SKIP_PREFIX = ("app/client/",)
CODE_JS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
IGNORED_EXT = (".json", ".md", ".csv", ".txt", ".xlsx", ".lock", ".in", ".data", ".yml", ".yaml", ".svg", ".png", ".css", ".html", ".gitignore")
SETTINGS_FILE = "app/server/lib/gristSettings.ts"
ACTIVATION_FILE = "app/gen-server/entity/Activation.ts"
SITE_FILE = "app/common/orgNameUtils.ts"
WRITER_IDS = {"setEnvVars", "updateEnvVars", "updatePrefs", "updateFromProperties", "envVars"}
OPEN, CLOSE = {"(": ")", "[": "]", "{": "}"}, {")", "]", "}"}
PY_ENV_ATTRS = {"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv"}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout


def isp(t, v):
    return t is not None and t.kind == "p" and t.val == v


def at(toks, i):
    return toks[i] if 0 <= i < len(toks) else None


def lit_value(toks, k):
    """Value tokens at k: ([names], index after, ok). ok False when it is not one literal or a list of literals."""
    t = at(toks, k)
    if t is not None and t.kind == "str":
        return ([t.val] if re.fullmatch(ANY, t.val) else []), k + 1, bool(re.fullmatch(ANY, t.val))
    if isp(t, "["):
        names, j = [], k + 1
        while True:
            t = at(toks, j)
            if t is not None and t.kind == "str" and re.fullmatch(ANY, t.val):
                names.append(t.val)
                j += 1
                if isp(at(toks, j), ","):
                    j += 1
                    if isp(at(toks, j), "]"):
                        return names, j + 1, True
                    continue
                if isp(at(toks, j), "]"):
                    return names, j + 1, True
            return [], j, False
    return [], k, False


def ends_ok(toks, j):
    t = at(toks, j)
    return t is None or (t.kind == "p" and t.val in {",", "}", ")", "]", ";"})


def accepted_values(toks, i):
    """The acceptedValues of the object literal that holds the token i: (has, empty_ok). empty_ok is False when the list is not literal or lacks the empty string."""
    depth, a = 0, i
    while a > 0:
        a -= 1
        t = toks[a]
        if isp(t, "}"):
            depth += 1
        elif isp(t, "{"):
            if depth == 0:
                break
            depth -= 1
    depth, b = 0, i
    while b < len(toks) - 1:
        b += 1
        t = toks[b]
        if isp(t, "{"):
            depth += 1
        elif isp(t, "}"):
            if depth == 0:
                break
            depth -= 1
    for k in range(a, b):
        if toks[k].kind == "id" and toks[k].val == "acceptedValues" and isp(at(toks, k + 1), ":"):
            if not isp(at(toks, k + 2), "["):
                return True, False
            vals, j = [], k + 3
            while j < len(toks) and not isp(toks[j], "]"):
                if toks[j].kind == "str":
                    vals.append(toks[j].val)
                elif not isp(toks[j], ","):
                    return True, False
                j += 1
            return True, "" in vals
    return False, True


def scan_js(text):
    """Returns (found [(name, how)], flagged [(line, why)], writers [line])."""
    toks = tokenize(text)
    found, flagged, writers, accepts = [], [], [], []
    for i, t in enumerate(toks):
        prev, nxt = at(toks, i - 1), at(toks, i + 1)
        after_dot = prev is not None and prev.kind == "p" and prev.val in {".", "?.", "!."}
        if t.kind == "str":
            if t.val in ("process", "node:process"):
                flagged.append((t.line, "an import or a require of process"))
            if re.fullmatch(r"GRIST_[A-Z0-9_]+", t.val):
                found.append((t.val, "mention"))
        if t.kind != "id":
            continue
        v = t.val
        if v in WRITER_IDS:
            writers.append(t.line)
        if v == "process" and not after_dot and not isp(nxt, "("):
            if isp(nxt, ".") and at(toks, i + 2) is not None and at(toks, i + 2).kind == "id" and at(toks, i + 2).val == "env":
                k = i + 3
                a = at(toks, k)
                if isp(a, ".") and at(toks, k + 1) is not None and at(toks, k + 1).kind == "id" and re.fullmatch(UP, at(toks, k + 1).val) \
                        and not isp(at(toks, k + 2), "("):
                    found.append((at(toks, k + 1).val, "env"))
                elif isp(a, "[") and at(toks, k + 1) is not None and at(toks, k + 1).kind == "str" and re.fullmatch(ANY, at(toks, k + 1).val) \
                        and isp(at(toks, k + 2), "]"):
                    found.append((at(toks, k + 1).val, "env"))
                else:
                    flagged.append((t.line, "process.env that is not read with a literal name"))
            elif isp(nxt, ".") and at(toks, i + 2) is not None and at(toks, i + 2).kind == "id":
                pass  # process.argv, process.exit, process.on...: not the environment
            else:
                flagged.append((t.line, "process used as a value (alias, argument, import, typeof)"))
        elif "envvar" in v.lower() and not after_dot:
            if isp(nxt, ":") or (isp(nxt, "?") and isp(at(toks, i + 2), ":")):
                k = i + (2 if isp(nxt, ":") else 3)
                names, j, ok = lit_value(toks, k)
                if ok and ends_ok(toks, j):
                    found.extend((n, "appSettings") for n in names)
                    has, empty_ok = accepted_values(toks, i)
                    accepts.extend((n, has, empty_ok) for n in names)
                else:
                    flagged.append((t.line, f"{v} is not one literal name or a list of literal names, each followed by , or }}"))
            elif isp(nxt, "=") and at(toks, i + 2) is not None and at(toks, i + 2).kind == "str":
                names, j, ok = lit_value(toks, i + 2)
                if ok and ends_ok(toks, j):
                    found.extend((n, "appSettings") for n in names)
                else:
                    flagged.append((t.line, f"{v} is assigned something that is not a plain literal name"))
            elif v.startswith("envVar") and prev is not None and prev.kind == "p" and prev.val in {"{", ","} and nxt is not None and nxt.kind == "p" and nxt.val in {",", "}"}:
                flagged.append((t.line, f"shorthand {v}"))
            elif v == "envVars" and prev is not None and prev.kind == "p" and prev.val in {"{", ","} and nxt is not None and nxt.kind == "p" and nxt.val in {",", "}"}:
                flagged.append((t.line, f"shorthand {v}"))
        elif v in ("setDefaultEnv", "getCustomizableValue") and isp(nxt, "("):
            a1, a2 = at(toks, i + 2), at(toks, i + 4)
            if v == "setDefaultEnv" and a1 is not None and a1.kind == "str" and re.fullmatch(ANY, a1.val) and isp(at(toks, i + 3), ","):
                found.append((a1.val, "env"))
            elif v == "getCustomizableValue" and a1 is not None and a1.kind == "str" and isp(at(toks, i + 3), ",") \
                    and a2 is not None and a2.kind == "str" and re.fullmatch(ANY, a2.val) and (isp(at(toks, i + 5), ",") or isp(at(toks, i + 5), ")")):
                found.append((a2.val, "env"))
            else:
                flagged.append((t.line, f"a call of {v} whose name is not a literal"))
    return found, flagged, writers, toks, accepts


def scan_py(text):
    """Python through ast. Returns (found, flagged)."""
    found, flagged = [], []
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return found, [(e.lineno or 1, "python that does not parse")]
    os_names, from_names = set(), {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "os" or a.name.startswith("os."):
                    os_names.add(a.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for a in node.names:
                if a.name in PY_ENV_ATTRS:
                    from_names[a.asname or a.name] = a.name
                elif a.name == "*":
                    flagged.append((node.lineno, "from os import *"))
    parent = {}
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node):
            parent[ch] = node

    def const(n):
        return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(ANY, n.value) else None

    for node in ast.walk(tree):
        kind = None
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in os_names and node.attr in PY_ENV_ATTRS:
            kind = node.attr
        elif isinstance(node, ast.Name) and node.id in from_names and isinstance(node.ctx, ast.Load):
            kind = from_names[node.id]
        if kind is None:
            continue
        p, ok = parent.get(node), False
        if kind in ("environ", "environb"):
            if isinstance(p, ast.Subscript) and p.value is node and const(p.slice):
                found.append((const(p.slice), "env"))
                ok = True
            elif isinstance(p, ast.Attribute) and p.value is node and p.attr == "get" and isinstance(parent.get(p), ast.Call) \
                    and parent[p].func is p and parent[p].args and const(parent[p].args[0]):
                found.append((const(parent[p].args[0]), "env"))
                ok = True
            elif isinstance(p, ast.Compare) and node in p.comparators and len(p.ops) == 1 and isinstance(p.ops[0], (ast.In, ast.NotIn)) and const(p.left):
                found.append((const(p.left), "env"))
                ok = True
        elif kind in ("getenv", "getenvb") and isinstance(p, ast.Call) and p.func is node and p.args and const(p.args[0]):
            found.append((const(p.args[0]), "env"))
            ok = True
        if not ok:
            flagged.append((node.lineno, f"{kind} that is not read with a literal name"))
    return found, flagged


def scan_sh(text):
    return [(m.group(1), "shell") for m in re.finditer(r"\$\{?([A-Z][A-Z0-9_]{2,})\b", text)]


def scan_dockerfile(text):
    """The ENV of the final stage. Returns (names, errors)."""
    lines, cur = [], ""
    for raw in text.split("\n"):
        s = raw.rstrip()
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        lines.append(cur + s)
        cur = ""
    stage, names = None, {}
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        word = s.split(None, 1)[0].upper()
        if word == "FROM":
            stage, names = s, {}
        elif word == "ENV" and stage is not None:
            try:
                parts = shlex.split(s[3:].strip(), comments=False)
            except ValueError:
                return [], ["a Dockerfile ENV line that cannot be parsed"]
            if parts and "=" not in parts[0]:
                names[parts[0]] = True
            else:
                for p in parts:
                    if "=" in p:
                        names[p.split("=", 1)[0]] = True
                    else:
                        return [], ["a Dockerfile ENV line that is neither NAME value nor NAME=value"]
    if stage is None:
        return [], ["no FROM in the Dockerfile: the final stage is not found"]
    return sorted(names), []


def union_args(toks, name):
    """Tokens inside StringUnion( ... ) of `export const name = StringUnion(...)`, or None."""
    for i in range(len(toks) - 5):
        if [t.val for t in toks[i:i + 3]] == ["export", "const", name] and isp(toks[i + 3], "=") and toks[i + 4].val == "StringUnion" and isp(toks[i + 5], "("):
            depth, j, out = 1, i + 6, []
            while j < len(toks) and depth:
                t = toks[j]
                if t.kind == "p" and t.val in OPEN:
                    depth += 1
                elif t.kind == "p" and t.val in CLOSE:
                    depth -= 1
                    if not depth:
                        break
                out.append(t)
                j += 1
            return out
    return None


def block_hash(toks):
    """Hash of the tokens of the `if (props.prefs.envVars) {...}` block of Activation.ts, or None (also None when there are two)."""
    pat = ["if", "(", "props", ".", "prefs", ".", "envVars", ")", "{"]
    starts = [i for i in range(len(toks) - len(pat)) if [t.val for t in toks[i:i + len(pat)]] == pat]
    if len(starts) != 1:
        return None
    depth, j = 1, starts[0] + len(pat)
    body = toks[starts[0]:j]
    while j < len(toks) and depth:
        t = toks[j]
        if isp(t, "{"):
            depth += 1
        elif isp(t, "}"):
            depth -= 1
        body.append(t)
        j += 1
    return hashlib.sha256("\n".join(f"{t.kind}:{t.val}" for t in body).encode()).hexdigest()


def load_tsv(path, cols, kind):
    out = []
    if not path or not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for no, raw in enumerate(fh.read().split("\n"), 1):
            if not raw or raw.startswith("#"):
                continue
            c = raw.split("\t")
            if len(c) != cols:
                sys.exit(f"{path}:{no}: {kind}: want {cols} tab-separated columns, got {len(c)}")
            out.append(c)
    return out


def main():
    ap = argparse.ArgumentParser(description="List the settings variables of the Grist fork")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--ref", required=True)
    ap.add_argument("--table", help="the classification table to check the names against")
    ap.add_argument("--exceptions", help="the reviewed exceptions file (default: next to the table, or next to this script)")
    ap.add_argument("--reviewed", help="the reviewed hashes, writers and outside names (default: next to the table, or next to this script)")
    a = ap.parse_args()
    here = os.path.dirname(os.path.abspath(a.table or __file__))
    exceptions = {}
    for f, line, count, names, _why in load_tsv(a.exceptions or os.path.join(here, "grist-settings-exceptions.tsv"), 5, "exception"):
        exceptions[(f, line)] = (int(count), [n for n in names.split(",") if n])
    reviewed = load_tsv(a.reviewed or os.path.join(here, "grist-settings-reviewed.tsv"), 4, "reviewed")
    errors = []

    listing = git(a.repo, "ls-tree", "-r", "--name-only", a.ref, "--", *DIRS, "Dockerfile").split("\n")
    if "Dockerfile" not in listing:
        errors.append("dockerfile\tno Dockerfile at the root of the fork: the variables of the image are not read")
    found = {}  # name -> (how, file)
    rank = {"appSettings": 0, "env": 1, "exception": 1, "image": 1, "shell": 2, "mention": 3}

    def add(n, how, f):
        if n not in found or rank[how] < rank[found[n][0]]:
            found[n] = (how, f)

    flagged_all = {}  # (file, line text) -> [why]
    refuses_empty = set()  # names read with acceptedValues that lack the empty string
    writer_lines = {}  # (file, line text) -> count
    toks_of = {}
    for f in sorted(x for x in listing if x and not x.startswith(SKIP_PREFIX)):
        if f == "Dockerfile":
            names, errs = scan_dockerfile(git(a.repo, "show", f"{a.ref}:{f}"))
            errors.extend(f"dockerfile\t{e}" for e in errs)
            for n in names:
                add(n, "image", f)
            continue
        ext = os.path.splitext(f)[1] if "." in os.path.basename(f) else ""
        text = None
        if f.endswith(CODE_JS + (".py", ".sh")) or ext == "":
            text = git(a.repo, "show", f"{a.ref}:{f}")
        elif ext in IGNORED_EXT or f.endswith(".d.ts"):
            continue
        else:
            errors.append(f"unknown-file-type\t{f}\tadd it to the scanned or to the ignored types after a read")
            continue
        lines = text.split("\n")
        try:
            if f.endswith(CODE_JS):
                names, flagged, writers, toks, accepts = scan_js(text)
                for n, has, empty_ok in accepts:
                    if has and not empty_ok:
                        refuses_empty.add(n)
                if f in (SETTINGS_FILE, ACTIVATION_FILE):
                    toks_of[f] = toks
                for ln in writers:
                    key = (f, lines[ln - 1].strip())
                    writer_lines[key] = writer_lines.get(key, 0) + 1
            elif f.endswith(".py"):
                names, flagged = scan_py(text)
            elif f.endswith(".sh") or (ext == "" and text.startswith("#!")):
                names, flagged = scan_sh(text), []
            else:
                if ext == "":
                    continue
                names, flagged = [], []
        except TokenizeError as e:
            errors.append(f"tokenize\t{f}\t{e}")
            continue
        for n, how in names:
            add(n, how, f)
        for ln, why in flagged:
            flagged_all.setdefault((f, lines[ln - 1].strip() if ln - 1 < len(lines) else ""), []).append(why)

    for (f, snippet), whys in sorted(flagged_all.items()):
        want = exceptions.get((f, snippet))
        if want is None or want[0] != len(whys):
            errors.append(f"unresolved\t{f}\t{len(whys)} time(s), reviewed {want[0] if want else 0}\t{whys[0]}\t{snippet}")
        else:
            for n in want[1]:
                add(n, "exception", f)
    for key in sorted(set(exceptions) - set(flagged_all)):
        errors.append(f"stale-exception\t{key[0]}\t{key[1]}")

    # What the database can store.
    settings_toks = toks_of.get(SETTINGS_FILE)
    db_names = []
    if settings_toks is None:
        errors.append(f"db-names\t{SETTINGS_FILE}\tnot found")
    else:
        for u in ("RestartRequiredSettingEnvVar", "ReloadableSettingEnvVar"):
            args = union_args(settings_toks, u)
            ok = args is not None and args and all(t.kind == "str" and re.fullmatch(ANY, t.val) or isp(t, ",") for t in args) \
                and all((args[i].kind == "str") == (i % 2 == 0) for i in range(len(args) - (1 if isp(args[-1], ",") else 0)))
            if not ok:
                errors.append(f"db-names\t{SETTINGS_FILE}\t{u} is not a list of quoted names only")
            else:
                db_names += [t.val for t in args if t.kind == "str"]
        args = union_args(settings_toks, "SettingEnvVar")
        want_args = ["...", "RestartRequiredSettingEnvVar", ".", "values", ",", "...", "ReloadableSettingEnvVar", ".", "values"]
        got = [t.val for t in args] if args is not None else None
        if got is not None and got and got[-1] == ",":
            got = got[:-1]
        if got != want_args:
            errors.append(f"db-names\t{SETTINGS_FILE}\tSettingEnvVar is not exactly the two spreads of the two unions")
        if sum(1 for t in settings_toks if t.kind == "id" and t.val == "SettingEnvVar") < 1:
            errors.append(f"db-names\t{SETTINGS_FILE}\tSettingEnvVar is not defined here")
    act = toks_of.get(ACTIVATION_FILE)
    if act is None:
        errors.append(f"db-filter\t{ACTIVATION_FILE}\tnot found")
    else:
        imp = [i for i in range(len(act) - 6) if act[i].val == "import" and any(t.val == "SettingEnvVar" for t in act[i:i + 8])
               and any(t.kind == "str" and t.val == "app/server/lib/gristSettings" for t in act[i:i + 12])]
        if len(imp) != 1 or sum(1 for t in act if t.kind == "id" and t.val == "SettingEnvVar") != 2:
            errors.append(f"db-filter\t{ACTIVATION_FILE}\tSettingEnvVar must be imported once from app/server/lib/gristSettings and used once (the pick)")
        h = block_hash(act)
        reviewed_hash = [c[2] for c in reviewed if c[0] == "block" and c[1] == ACTIVATION_FILE]
        if h is None:
            errors.append(f"db-filter\t{ACTIVATION_FILE}\tthe block `if (props.prefs.envVars) {{...}}` is not found exactly once")
        elif h not in reviewed_hash:
            errors.append(f"db-filter\t{ACTIVATION_FILE}\tthe envVars block changed: read it, then put this hash in the reviewed file: {h}")
    db_names = sorted(set(db_names))
    for n in db_names:
        if n not in found:
            errors.append(f"db-name-unread\t{n}\tin SettingEnvVar but not found in the list")

    # The names that Grist reserves for a site (the operator refuses a namespace that has one: grist.CheckSiteName): the file of the fork must say what the reviewed file says.
    try:
        otoks = tokenize(git(a.repo, "show", f"{a.ref}:{SITE_FILE}"))
    except (TokenizeError, subprocess.CalledProcessError) as e:
        otoks = None
        errors.append(f"site-names\t{SITE_FILE}\tcannot be read: {e}")
    if otoks is not None:
        names, prefixes = set(), []
        for i in range(len(otoks) - 4):
            if otoks[i].val == "BLACKLISTED_SUBDOMAINS" and isp(otoks[i + 1], "=") and [t.val for t in otoks[i + 2:i + 6]] == ["new", "Set", "(", "["]:
                j = i + 6
                while j < len(otoks) and not isp(otoks[j], "]"):
                    if otoks[j].kind == "str":
                        names.add(otoks[j].val)
                    j += 1
        for i in range(len(otoks) - 5):
            if [t.val for t in otoks[i:i + 4]] == ["subdomain", ".", "startsWith", "("] and otoks[i + 4].kind == "str":
                prefixes.append(otoks[i + 4].val)
        want_names = {c[1] for c in reviewed if c[0] == "sitename"}
        want_prefixes = [c[1] for c in reviewed if c[0] == "siteprefix"]
        if not names:
            errors.append(f"site-names\t{SITE_FILE}\tBLACKLISTED_SUBDOMAINS is not found")
        if names != want_names:
            errors.append(f"site-names\t{SITE_FILE}\tthe reserved names changed: new {sorted(names - want_names)}, gone {sorted(want_names - names)}; update grist.ReservedSiteNames and the reviewed file")
        if prefixes != want_prefixes:
            errors.append(f"site-names\t{SITE_FILE}\tthe reserved prefixes are {prefixes}, reviewed {want_prefixes}; update grist.ReservedSitePrefixes and the reviewed file")

    # Every writer or passer of the install settings is reviewed, with its count.
    rw = {(c[1], c[2]): int(c[3]) for c in reviewed if c[0] == "writer"}
    reviewed_writers = {}
    for c in reviewed:
        if c[0] == "writer":
            reviewed_writers[(c[1], c[2])] = int(c[3])
    for key, cnt in sorted(writer_lines.items()):
        if reviewed_writers.get(key) != cnt:
            errors.append(f"writer\t{key[0]}\t{cnt} time(s), reviewed {reviewed_writers.get(key, 0)}\t{key[1]}")
    for key in sorted(set(reviewed_writers) - set(writer_lines)):
        errors.append(f"stale-writer\t{key[0]}\t{key[1]}")
    del rw

    # A name that the operator pins to the empty string must be one that Grist counts as set when it is empty: with acceptedValues that lack "" an empty value
    # is refused or ignored, and the database would be read (ADR-0031).
    for c in reviewed:
        if c[0] == "emptypin":
            if c[1] not in found:
                errors.append(f"emptypin\t{c[1]}\tpinned to empty in the reviewed file but not read by the fork")
            elif c[1] in refuses_empty:
                errors.append(f"emptypin\t{c[1]}\tis pinned to the empty string but read with acceptedValues that lack it: the empty pin is not honoured")
    outside = {c[1] for c in reviewed if c[0] == "outside"}
    if a.table:
        classes = {}
        with open(a.table, encoding="utf-8") as fh:
            for ln in fh.read().split("\n"):
                if ln and not ln.startswith("#"):
                    c = ln.split("\t")
                    classes[c[0]] = c[1]
        for n in sorted(set(found) - set(classes)):
            errors.append(f"unclassified\t{n}\t{found[n][0]}\t{found[n][1]}")
        for n in sorted(set(classes) - set(found) - outside):
            errors.append(f"stale\t{n}")
        for n in sorted(outside - set(classes)):
            errors.append(f"outside-unlisted\t{n}\tit is in the reviewed outside list but not in the table")
        for n in db_names:
            if classes.get(n) != "pinned":
                errors.append(f"db-writable-not-pinned\t{n}\tclass {classes.get(n)!r}: the database can store it, so the operator must pin it")
        for n, how_file in sorted(found.items()):
            if how_file[0] == "image" and classes.get(n) == "absent":
                errors.append(f"image-sets-absent\t{n}\tthe Dockerfile sets a variable that the table says must be absent")
        for e in errors:
            print(e)
        print(f"# {len(found)} variables at {a.ref}: {len(errors)} problem(s); {len(db_names)} names can be stored through Grist's API", file=sys.stderr)
        sys.exit(1 if errors else 0)

    for e in errors:
        print(e, file=sys.stderr)
    for n in sorted(found):
        print(f"{n}\t{found[n][0]}\t{found[n][1]}")
    print(f"# {len(found)} variables at {a.ref}, {len(errors)} unresolved; {len(db_names)} names can be stored through Grist's API", file=sys.stderr)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
