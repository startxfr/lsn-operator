#!/usr/bin/env python3
"""List the settings variables that the Grist server of the fork reads, and check them against a table (WP-0014 T12, ADR-0031).

It reads the sources of the fork at one commit, with `git show` only: nothing of the fork is checked out, installed or run.
Scanned: app/ (but app/client), stubs/ and sandbox/, the files .ts .js .mjs and .py.

A name is found when the code spells it as a literal:
  envVar: 'NAME'   envVar: ['A', 'B']   (any key whose name holds envVar: envVarClientId, preferredEnvVar)
  process.env.NAME   process.env['NAME']   os.environ['NAME']   os.environ.get('NAME')   os.getenv('NAME')
  setDefaultEnv('NAME', ...)   getCustomizableValue('key', 'NAME')   (the two wrappers that take a name)
  any 'GRIST_...' string literal (a net for a name that a helper reads)
It FAILS CLOSED on a read of the environment that it cannot resolve: an envVar whose value is not a literal or a list of literals
(an identifier, a call, a template, the shorthand `envVar,`), a process.env that is not read with a literal name (an index that is
computed, a copy, an alias, a spread), an os.environ read that is not literal. Each such place must be listed, by file and exact line,
in the reviewed exceptions file, with the names that it yields: hack/grist-settings-exceptions.tsv. An exception that no longer
matches a line is an error too.

It also reads the names that Grist lets the database store (the union SettingEnvVar of app/server/lib/gristSettings.ts) and checks
that app/gen-server/entity/Activation.ts still filters what an API call stores with pick(..., SettingEnvVar.values). With --table,
every one of those names must be classed pinned.

Usage: hack/grist-settings.py --repo PATH_TO_THE_FORK --ref COMMIT [--table hack/grist-settings.tsv] [--exceptions FILE]
Without --table it prints NAME<TAB>how<TAB>first file. With --table it prints what fails and exits 1 when there is one.
Offline, read only. Not covered: shell scripts, and a name that no literal of the sources spells.
"""
import argparse
import os
import re
import subprocess
import sys

UP = r"[A-Z][A-Z0-9_]{2,}"
ANY = r"[A-Za-z][A-Za-z0-9_]{2,}"  # an envVar literal may be lower case (https_proxy)
DIRS = ["app", "stubs", "sandbox"]
SKIP_PREFIX = ("app/client/",)
EXT = (".ts", ".js", ".mjs", ".py")
SETTINGS_FILE = "app/server/lib/gristSettings.ts"
ACTIVATION_FILE = "app/gen-server/entity/Activation.ts"

KEY = re.compile(r"(?<![\w.$])(\w*[eE]nvVar\w*)\s*\??\s*:(?!:)")
SHORTHAND = re.compile(r"(?<![\w.$])(envVar\w*)\s*(?=,|\})")
PROC = re.compile(r"process\.env")
PROC_DOT = re.compile(r"\.(" + UP + r")\b")
PROC_IDX = re.compile(r"\[\s*(['\"])(" + UP + r")\1\s*\]")
PY_ENV = re.compile(r"\bos\.environ\b|\bos\.getenv\b|\benviron\b")
PY_LIT = re.compile(r"""os\.environ\[\s*(['"])(""" + UP + r""")\1\s*\]|os\.environ\.get\(\s*(['"])(""" + UP + r""")\3|os\.getenv\(\s*(['"])(""" + UP + r""")\5""")
WRAP_DEFAULT = re.compile(r"setDefaultEnv\(\s*(['\"])(" + UP + r")\1")
WRAP_CUSTOM = re.compile(r"getCustomizableValue\(\s*(['\"])[^'\"]*\1\s*,\s*(['\"])(" + UP + r")\2")
GRIST_LIT = re.compile(r"""(['"])(GRIST_[A-Z0-9_]+)\1""")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def scan_literal_value(text, pos):
    """Value after `envVar:` at pos: (names, ok). ok is False when it is not a literal or a list of literals."""
    i = re.compile(r"\s*").match(text, pos).end()
    if i >= len(text):
        return [], False
    q = text[i]
    if q in "'\"":
        j = text.find(q, i + 1)
        lit = text[i + 1:j] if j > 0 else ""
        if j > 0 and re.fullmatch(ANY, lit):
            return [lit], True
        return [], False
    if q == "[":
        j = text.find("]", i)
        if j < 0:
            return [], False
        inner = text[i + 1:j]
        if "[" in inner:
            return [], False
        parts = [p.strip() for p in inner.split(",")]
        parts = [p for p in parts if p]
        names = []
        for p in parts:
            mm = re.fullmatch(r"(['\"])(" + ANY + r")\1", p)
            if not mm:
                return [], False
            names.append(mm.group(2))
        return names, bool(names)
    return [], False


def scan_file(path, text):
    """Returns (found: list of (name, how, line)), flagged: list of (line_no, why))."""
    found, flagged = [], []
    if path.endswith(".py"):
        lit_lines = set()
        for m in PY_LIT.finditer(text):
            n = m.group(2) or m.group(4) or m.group(6)
            found.append((n, "env", line_of(text, m.start())))
            lit_lines.add(line_of(text, m.start()))
        for m in PY_ENV.finditer(text):
            ln = line_of(text, m.start())
            if ln not in lit_lines:
                flagged.append((ln, "os.environ read that is not a literal name"))
        return found, flagged
    for m in KEY.finditer(text):
        names, ok = scan_literal_value(text, m.end())
        ln = line_of(text, m.start())
        if ok:
            found.extend((n, "appSettings", ln) for n in names)
        else:
            flagged.append((ln, f"{m.group(1)} is not a literal name or a list of literal names"))
    for m in SHORTHAND.finditer(text):
        flagged.append((line_of(text, m.start()), f"shorthand {m.group(1)}"))
    for m in PROC.finditer(text):
        after = text[m.end():m.end() + 200]
        d, ix = PROC_DOT.match(after), PROC_IDX.match(after)
        ln = line_of(text, m.start())
        if d:
            found.append((d.group(1), "env", ln))
        elif ix:
            found.append((ix.group(2), "env", ln))
        else:
            flagged.append((ln, "process.env that is not read with a literal name"))
    for m in WRAP_DEFAULT.finditer(text):
        found.append((m.group(2), "env", line_of(text, m.start())))
    for m in WRAP_CUSTOM.finditer(text):
        found.append((m.group(3), "env", line_of(text, m.start())))
    for m in GRIST_LIT.finditer(text):
        found.append((m.group(2), "mention", line_of(text, m.start())))
    return found, flagged


def load_exceptions(path):
    ex = {}
    if not path or not os.path.exists(path):
        return ex
    with open(path, encoding="utf-8") as fh:
        for no, raw in enumerate(fh.read().splitlines(), 1):
            if not raw or raw.startswith("#"):
                continue
            cols = raw.split("\t")
            if len(cols) != 4:
                sys.exit(f"{path}:{no}: want FILE, LINE, NAMES, WHY (4 tab-separated columns)")
            f, snippet, names, why = cols
            ex[(f, snippet)] = ([n for n in names.split(",") if n], why)
    return ex


def union_members(text, name):
    m = re.search(r"export const " + name + r"\s*=\s*StringUnion\((.*?)\);", text, re.S)
    if not m:
        return None
    return re.findall(r"['\"](" + UP + r")['\"]", m.group(1))


def main():
    ap = argparse.ArgumentParser(description="List the settings variables of the Grist fork")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--ref", required=True)
    ap.add_argument("--table", help="the classification table to check the names against")
    ap.add_argument("--exceptions", help="the reviewed exceptions file (default: next to the table, or next to this script)")
    a = ap.parse_args()
    exc_path = a.exceptions or os.path.join(os.path.dirname(os.path.abspath(a.table or __file__)), "grist-settings-exceptions.tsv")
    exceptions = load_exceptions(exc_path)
    errors = []

    files = [f for f in git(a.repo, "ls-tree", "-r", "--name-only", a.ref, "--", *DIRS).splitlines()
             if f.endswith(EXT) and not f.startswith(SKIP_PREFIX)]
    found = {}  # name -> (how, file)
    rank = {"appSettings": 0, "env": 1, "exception": 1, "mention": 2}
    used = set()
    for f in sorted(files):
        text = git(a.repo, "show", f"{a.ref}:{f}")
        names, flagged = scan_file(f, text)
        lines = text.splitlines()
        for n, how, _ln in names:
            if n not in found or rank[how] < rank[found[n][0]]:
                found[n] = (how, f)
        for ln, why in flagged:
            snippet = lines[ln - 1].strip() if ln - 1 < len(lines) else ""
            key = (f, snippet)
            if key in exceptions:
                used.add(key)
                for n in exceptions[key][0]:
                    if n not in found or rank["exception"] < rank[found[n][0]]:
                        found[n] = ("exception", f)
            else:
                errors.append(f"unresolved\t{f}:{ln}\t{why}\t{snippet}")
    for key in sorted(set(exceptions) - used):
        errors.append(f"stale-exception\t{key[0]}\t{key[1]}")

    # What the database can store: the names of SettingEnvVar, and the filter that applies them.
    settings = git(a.repo, "show", f"{a.ref}:{SETTINGS_FILE}")
    restart = union_members(settings, "RestartRequiredSettingEnvVar")
    reload_ = union_members(settings, "ReloadableSettingEnvVar")
    union = re.search(r"export const SettingEnvVar\s*=\s*StringUnion\((.*?)\);", settings, re.S)
    ok_union = bool(union) and "...RestartRequiredSettingEnvVar.values" in union.group(1) \
        and "...ReloadableSettingEnvVar.values" in union.group(1) \
        and not re.findall(r"['\"]" + UP + r"['\"]", union.group(1))
    activation = git(a.repo, "show", f"{a.ref}:{ACTIVATION_FILE}")
    db_names = sorted(set((restart or []) + (reload_ or [])))
    if not restart or not reload_ or not ok_union:
        errors.append(f"db-names\t{SETTINGS_FILE}\tthe unions RestartRequiredSettingEnvVar, ReloadableSettingEnvVar and SettingEnvVar are not as expected")
    if "pick(props.prefs.envVars, SettingEnvVar.values)" not in activation:
        errors.append(f"db-filter\t{ACTIVATION_FILE}\tthe filter pick(props.prefs.envVars, SettingEnvVar.values) is not found")
    for n in db_names:
        if n not in found:
            errors.append(f"db-name-unread\t{n}\tin SettingEnvVar but not found in the list")

    if a.table:
        classes, outside = {}, set()
        with open(a.table, encoding="utf-8") as fh:
            for ln in fh.read().splitlines():
                if ln and not ln.startswith("#"):
                    c = ln.split("\t")
                    classes[c[0]] = c[1]
                    if c[1] == "rendered" and c[2].startswith("not read by the fork:"):
                        outside.add(c[0])  # set by the chart for something else than Grist (Node, the Downward API)
        for n in sorted(set(found) - set(classes)):
            errors.append(f"unclassified\t{n}\t{found[n][0]}\t{found[n][1]}")
        for n in sorted(set(classes) - set(found) - outside):
            errors.append(f"stale\t{n}")
        for n in db_names:
            if classes.get(n) != "pinned":
                errors.append(f"db-writable-not-pinned\t{n}\tclass {classes.get(n)!r}: the database can store it, so the operator must pin it")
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
