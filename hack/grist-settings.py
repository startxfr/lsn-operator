#!/usr/bin/env python3
"""List the settings variables that the Grist server of the fork reads, and check them against a table (WP-0014 T12, ADR-0031).

It reads the fork at one commit with `git cat-file --batch` only: nothing of the fork is checked out, installed or run.
Scanned: app/ (but app/client), stubs/ and sandbox/, plus the Dockerfile. NOT scanned: ext/, static/, plugins/ and node_modules (they are not part of the server code that
the image runs from these directories; the Dockerfile copies ext/ from a build context that the STARTX image does not give). TypeScript and JavaScript are read as TOKENS
(comments dropped, strings unescaped, templates read with their expressions), Python through its own `ast`, shell scripts for $NAME. A file of a type that it does not know is an
error, never a skip; a file with no extension is read by its shebang; a symbolic link or a submodule is an error.

A name is found when the code spells it as a literal:
  envVar: 'NAME'   envVar: ['A', 'B']   "envVar": ...   ["envVar"]: ...   (each literal must be followed by , } ) or ] and nothing else)
  process.env.NAME   process.env['NAME']   os.environ['NAME']   os.environ.get('NAME')   os.getenv('NAME')   'NAME' in os.environ
  setDefaultEnv('NAME', ...)   getCustomizableValue('key', 'NAME')   (the two wrappers that take a name; the call must be literal)
  any 'GRIST_...' string literal (a net for a name that a helper reads), $NAME and ${NAME} in the shell scripts, ENV of the Dockerfile (also inherited through FROM a stage)
It FAILS CLOSED on a read of the environment that it cannot resolve: an envVar whose value is not a literal or a list of literals, the shorthand `envVar,`, a computed key of
an object in a file that builds settings, a literal followed by an operator, a process that is not read as process.env.NAME or process.env['NAME'] (an alias, a copy, a spread, a
computed index, process reached through a member, an import or a require of process, a require or an import( with anything but one plain string), an os.environ or getenv that
is not read with a literal name (also through `from os import ...`, `import os as ...`, an alias of os, a dynamic import, posix), an alias of the two wrappers, a call of a
wrapper with a computed name, ${!name}, printenv, env, a CMD that sets variables. A RAW-TEXT NET counts, on every line, the words process.env, envVar, envVars, environ and getenv, and
fails on a word that the tokenizer did not see as code (a comment, a string, a regular expression, or a tokenizer that lost its place). Each such place must be in the reviewed
exceptions file, by file, exact line text, number of occurrences AND the hash of the function that holds it (a change anywhere in that function makes the check fail).

The reading side of the database (what Grist's database can set): every call of AppSettings.setEnvVars must pass pickSettingEnvVars(...), `_envVars` is not reached outside
AppSettings.ts, and the code that filters and that holds the sources is the reviewed one (file or function token hashes in the reviewed file: AppSettings.ts, pickEnvVars.ts,
pickSettingEnvVars, the helper that builds the S3 names, the site name rules). The member unions of gristSettings.ts are checked on tokens (quoted names only, SettingEnvVar is exactly
the two spreads); the names that the API can store are the 12 of SettingEnvVar, and the table must pin them. Whatever writes the row (a new route, a script), only those names reach
the settings, so the writers are no longer listed.

Usage: hack/grist-settings.py --repo PATH_TO_THE_FORK --ref COMMIT [--table hack/grist-settings.tsv]
       [--exceptions FILE] [--reviewed FILE]
Without --table it prints NAME<TAB>how<TAB>first file. With --table it prints what fails and exits 1 when there is one.
Offline, read only. Not covered: a name that no literal of the sources spells (a name built by a string concatenation that the script cannot see in a form it does not know), what the base
image of the Dockerfile sets, node_modules, the content of the database.
"""
import argparse
import ast
import hashlib
import json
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
IGNORED_NAMES = ("Dockerfile", "Makefile")  # read once: sandbox/docker/Dockerfile builds the gvisor sandbox image, not the image of the server; the Makefiles build the sandbox
IGNORED_EXT = (".json", ".md", ".csv", ".txt", ".xlsx", ".lock", ".in", ".data", ".yml", ".yaml", ".svg", ".png", ".css", ".html", ".gitignore")
SETTINGS_FILE = "app/server/lib/gristSettings.ts"
SITE_FILE = "app/common/orgNameUtils.ts"
REQUIRED_HASHES = [
    ("filehash", "app/server/lib/AppSettings.ts"),
    ("filehash", "app/server/lib/pickEnvVars.ts"),
    ("filehash", "app/common/orgNameUtils.ts"),
    ("funchash", "app/server/lib/gristSettings.ts#pickSettingEnvVars"),
]
OPEN, CLOSE = {"(": ")", "[": "]", "{": "}"}, {")", "]", "}"}
PY_ENV_ATTRS = {"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv"}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout


class Blobs:
    """The files of the fork at one commit, read with ONE git process (`git cat-file --batch`) instead of one `git show` per file."""

    def __init__(self, repo, ref, paths):
        self.data = {}
        if not paths:
            return
        req = "".join(f"{ref}:{p}\n" for p in paths).encode()
        out = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input=req, check=True, capture_output=True).stdout
        pos = 0
        for p in paths:
            nl = out.index(b"\n", pos)
            head = out[pos:nl].decode().split()
            if len(head) != 3 or head[1] != "blob":
                if len(head) >= 2 and head[-1] == "missing":
                    pos = nl + 1
                    continue
                raise SystemExit(f"cat-file: cannot read {p}: {' '.join(head)}")
            size = int(head[2])
            self.data[p] = out[nl + 1:nl + 1 + size].decode("utf-8", errors="replace")
            pos = nl + 1 + size + 1

    def get(self, path):
        if path not in self.data:
            raise subprocess.CalledProcessError(128, ["git", "cat-file", path])
        return self.data[path]


def shebang(text):
    """The kind of script that a #! line names: "js" (node, deno, bun), "py" (python), "sh" (sh, bash, dash, zsh, ksh), or None (no shebang, or an interpreter that is not known)."""
    first = text.split("\n", 1)[0]
    if not first.startswith("#!"):
        return None
    words = first[2:].split()
    interp = os.path.basename(words[0]) if words else ""
    if interp == "env":
        interp = next((os.path.basename(w) for w in words[1:] if not w.startswith("-") and "=" not in w), "")
    if interp in ("node", "nodejs", "deno", "bun"):
        return "js"
    if interp.startswith("python"):
        return "py"
    if interp in ("sh", "bash", "dash", "zsh", "ksh", "ash"):
        return "sh"
    return None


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
    """The acceptedValues of the object literal that holds the token i, read at the depth of that object only: (has, empty_ok). empty_ok is False when the list is not literal, lacks the empty
    string, or when the object has a spread or a shorthand or a quoted or computed acceptedValues that the script cannot read as a literal list (it then counts as refusing the empty string)."""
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
    level, unknown, result = 0, False, None
    for k in range(a + 1, b):
        t = toks[k]
        if t.kind == "p" and t.val in {"{", "(", "["}:
            level += 1
            continue
        if t.kind == "p" and t.val in {"}", ")", "]"}:
            level -= 1
            continue
        if level != 0:
            continue
        if isp(t, "...") :
            unknown = True
        is_key = t.val == "acceptedValues" and t.kind in ("id", "str")
        if is_key and isp(at(toks, k + 1), ":"):
            if not isp(at(toks, k + 2), "["):
                result = (True, False)
                continue
            vals, j, lit = [], k + 3, True
            while j < len(toks) and not isp(toks[j], "]"):
                if toks[j].kind == "str":
                    vals.append(toks[j].val)
                elif not isp(toks[j], ","):
                    lit = False
                j += 1
            result = (True, lit and "" in vals)
        elif is_key:
            result = (True, False)  # shorthand or computed: not a literal list
    if result is None and unknown:
        return True, False
    return result if result is not None else (False, True)


def tok_hash(toks):
    return hashlib.sha256("\n".join(f"{t.kind}:{t.val}" for t in toks).encode()).hexdigest()


def scope_of(toks, idx):
    """The tokens of the innermost function body (a block that follows `)` or `=>`, a type annotation allowed between) that holds the token idx, with its header; else the whole top-level
    statement. A change anywhere in that function changes its hash: an exception is reviewed for the function that it sits in, not for a line."""
    depth, j = 0, idx
    while j > 0:
        j -= 1
        t = toks[j]
        if isp(t, "}"):
            depth += 1
        elif isp(t, "{"):
            if depth:
                depth -= 1
                continue
            k, seen = j, 0
            while k > 0 and seen < 40:
                k -= 1
                if isp(toks[k], ")") or isp(toks[k], "=>"):
                    return span(toks, header_start(toks, k), j)
                if isp(toks[k], ";") or isp(toks[k], "{") or isp(toks[k], "}"):
                    break
                seen += 1
    # top level: from the previous statement end to the end of the statement that holds idx
    a = idx
    depth = 0
    while a > 0:
        t = toks[a - 1]
        if isp(t, "}") and depth == 0 and a - 1 < idx:
            break
        if isp(t, ";") and depth == 0:
            break
        a -= 1
    return span(toks, a, idx)


def scope_hash_of(toks, idx):
    return tok_hash(scope_of(toks, idx))[:12] if idx >= 0 else ""


def function_tokens(toks, name):
    """The tokens of `export function name(...) {...}` or of a method or const named name: from its declaration to the end of its body; None when it is not there exactly once."""
    starts = [i for i in range(1, len(toks) - 1) if toks[i].kind == "id" and toks[i].val == name and isp(toks[i + 1], "(")
              and toks[i - 1].kind == "id" and toks[i - 1].val in {"function", "public", "private", "protected", "static"}]
    if len(starts) != 1:
        return None
    a = starts[0] - 1
    return span(toks, a, starts[0])


def header_start(toks, k):
    """Start of the header of a function whose `)` or `=>` is at k: back to the previous `;`, `{` or `}`."""
    a = k
    while a > 0 and not (toks[a - 1].kind == "p" and toks[a - 1].val in {";", "{", "}"}):
        a -= 1
    return a


def span(toks, a, inner):
    """From a to the end of the block that starts at or after inner (matching braces); a statement with no block ends at its `;`."""
    j, depth, started = a, 0, False
    while j < len(toks):
        t = toks[j]
        if isp(t, "{"):
            depth += 1
            started = True
        elif isp(t, "}"):
            depth -= 1
            if started and depth <= 0 and not isp(at(toks, j + 1), "{"):  # `): { type } {`: the body follows the type literal
                return toks[a:j + 1]
        elif isp(t, ";") and depth == 0 and j >= inner:
            return toks[a:j + 1]
        j += 1
    return toks[a:]


NET = re.compile(r"\bprocess\s*(?:\?\.|\.|\[)\s*(?:env\b|[\"'`]env)|\benvVars?\b|\benviron\b|\bgetenv\b")


def net(text, toks):
    """The raw-text net: every line is counted for the words that read or hold the environment (process.env, envVar, envVars, environ, getenv); a word that the tokenizer did not turn into an identifier
    of that line sits in a comment, a string, a template or a regular expression (or the tokenizer lost its place). Returns [(line, why)]."""
    seen = {}
    for t in toks:
        if t.kind == "id" and t.val in ("env", "envVar", "envVars", "environ", "getenv"):
            seen[t.line] = seen.get(t.line, 0) + 1
    out = []
    for no, ln in enumerate(text.split("\n"), 1):
        m = len(NET.findall(ln))
        if m > seen.get(no, 0):
            out.append((no, "a word of the environment (process.env, envVar, envVars, environ, getenv) that is in a comment, a string or a regular expression, or that the tokenizer did not see as code"))
    return out


def in_import(toks, i):
    """True when the token i is in an import or export statement (a names list, not a use)."""
    j = i
    while j > 0 and i - j < 60:
        j -= 1
        t = toks[j]
        if t.kind == "p" and t.val in {";", "}"} and j < i - 1 and not (t.val == "}" and j + 1 < len(toks) and toks[j + 1].kind == "id" and toks[j + 1].val == "from"):
            return False
        if t.kind == "id" and t.val in {"import", "export"}:
            return True
    return False


def import_flags(toks, name, source):
    """Every use of the name `name` in a file must be the one that `import { name } from "source"` gives: exactly one such import, with no `as`, from exactly that module; and each other
    occurrence is a call `name(` that is not a member (`x.name(`), not a declaration (const, let, var, function, class), not a parameter, not an alias. Returns [(token index, why)]."""
    out, imports = [], []
    for i, t in enumerate(toks):
        if not (t.kind == "id" and t.val == name):
            continue
        prev, nxt = at(toks, i - 1), at(toks, i + 1)
        # inside an import statement?
        j = i
        while j > 0 and not (toks[j].kind == "id" and toks[j].val == "import") and not isp(toks[j], ";") and i - j < 40:
            j -= 1
        if toks[j].kind == "id" and toks[j].val == "import":
            k = i
            while k < len(toks) and not (toks[k].kind == "id" and toks[k].val == "from") and k - i < 40:
                k += 1
            src = at(toks, k + 1)
            imports.append((i, src.val if src is not None and src.kind == "str" else None, isp(prev, ",") or isp(prev, "{"), (nxt is not None and nxt.kind == "id" and nxt.val == "as") or (prev is not None and prev.kind == "id" and prev.val == "as")))
            continue
        if isp(nxt, "(") and not isp(prev, ".") and not isp(prev, "?.") and not (prev is not None and prev.kind == "id" and prev.val in {"const", "let", "var", "function", "class", "as", "public", "private", "protected", "static", "async"}):
            continue
        out.append((i, f"{name} is used other than as a call of the function that `import {{ {name} }} from \"{source}\"` gives (a member, a declaration, a parameter, an alias, a shadow)"))
    good = [x for x in imports if x[1] == source and x[2] and not x[3]]
    if len(imports) != 1 or len(good) != 1:
        first = next((i for i, t in enumerate(toks) if t.kind == "id" and t.val == name), 0)
        out.append((first, f"{name} must be imported exactly once, from \"{source}\" and with no `as` (found {len(imports)} import(s), {len(good)} that qualify)"))
    return out


def scan_js(text, path=""):
    """Returns (found [(name, how)], flagged [(line, why, token index)], toks, accepts)."""
    toks = tokenize(text)
    found, flagged, accepts = [], [], []
    # a computed key matters where the file builds settings (a name that holds envVar, or appSettings): elsewhere it is an ordinary object
    reads_settings = any(x.kind == "id" and ("envvar" in x.val.lower() or x.val == "appSettings") for x in toks)

    def flag(t, i, why):
        flagged.append((t.line, why, i))

    def envvar_key(t, i, v, k):
        """An envVar key at tokens[i] (named v), whose value starts at token k."""
        names, j, ok = lit_value(toks, k)
        if ok and ends_ok(toks, j):
            found.extend((n, "appSettings") for n in names)
            has, empty_ok = accepted_values(toks, i)
            accepts.extend((n, has, empty_ok) for n in names)
        else:
            flag(t, i, f"{v} is not one literal name or a list of literal names, each followed by , or }}")

    for i, t in enumerate(toks):
        prev, nxt = at(toks, i - 1), at(toks, i + 1)
        after_dot = prev is not None and prev.kind == "p" and prev.val in {".", "?.", "!."}
        if t.kind in ("str", "tpl"):
            if t.val in ("process", "node:process"):
                flag(t, i, "an import or a require of process")
            if t.val.startswith("app/client/") and not path.startswith("stubs/app/client/"):
                flag(t, i, "a server file imports app/client, which the script does not scan")
            if re.fullmatch(r"GRIST_[A-Z0-9_]+", t.val):
                found.append((t.val, "mention"))
            # a quoted key: "envVar": ..., `envVar`: ..., ["envVar"]: ...
            if t.kind == "str" and "envvar" in t.val.lower() and re.fullmatch(r"[A-Za-z_$][\w$]*", t.val):
                if isp(nxt, ":"):
                    envvar_key(t, i, t.val, i + 2)
                elif isp(nxt, "]") and isp(prev, "[") and isp(at(toks, i + 2), ":"):
                    envvar_key(t, i, t.val, i + 3)
                else:
                    flag(t, i, f"the name {t.val!r} is used as something other than a plain key")
            elif t.kind == "tpl" and "envvar" in t.val.lower() and re.fullmatch(r"[A-Za-z_$][\w$]*", t.val):
                flag(t, i, "a template that holds envVar")
            continue
        if t.kind != "id":
            if isp(t, "[") and (isp(prev, "{") or isp(prev, ",")) and not isp(at(toks, i - 2), "("):
                # a computed key: [x]: value
                depth, j = 1, i + 1
                while j < len(toks) and depth:
                    depth += 1 if isp(toks[j], "[") else (-1 if isp(toks[j], "]") else 0)
                    j += 1
                inner = toks[i + 1:j - 1]
                is_type = any(isp(x, ":") or (x.kind == "id" and x.val == "in") for x in inner)  # [key: string]: an index signature, [K in keyof T]: a mapped type
                if reads_settings and isp(at(toks, j), ":") and not is_type and not (j - i == 3 and toks[i + 1].kind == "str"):
                    flag(t, i, "a computed key of an object literal")
            continue
        v = t.val
        if v == "_envVars" and path != "app/server/lib/AppSettings.ts":
            flag(t, i, "the database source of AppSettings (_envVars) is reached outside AppSettings.ts")
        if v == "setEnvVars":
            declaration = isp(nxt, "(") and prev is not None and prev.kind == "id" and prev.val in {"public", "private", "function", "protected"}
            a1, a2 = at(toks, i + 2), at(toks, i + 3)
            member_call = isp(nxt, "(") and (isp(prev, ".") or isp(prev, "?."))
            if declaration:
                pass
            elif not member_call:
                flag(t, i, "setEnvVars used other than as `x.setEnvVars(pickSettingEnvVars(...))` (bind, call, apply, a destructuring, a computed member, an alias)")
            elif not (a1 is not None and a1.kind == "id" and a1.val == "pickSettingEnvVars" and isp(a2, "(")):
                flag(t, i, "setEnvVars called with something other than pickSettingEnvVars(...): the database source is not filtered to the names of SettingEnvVar")
        if v == "acceptedValues" and after_dot and isp(nxt, "="):
            flag(t, i, "acceptedValues assigned through a member (outside the object literal)")
        if v in ("require", "import") and isp(nxt, "("):
            a1 = at(toks, i + 2)
            if not (a1 is not None and a1.kind == "str" and isp(at(toks, i + 3), ")")):
                flag(t, i, f"{v}( with an argument that is not one plain string")
        if v in ("getCustomizableValue", "setDefaultEnv") and not isp(nxt, "(") and not in_import(toks, i):
            flag(t, i, f"{v} used other than as a call (an alias): the name that it reads is not literal")
        if v == "process" and not isp(nxt, "("):
            if after_dot:
                flag(t, i, "process reached through a member (globalThis.process, global.process, x.process)")
            elif isp(nxt, ".") and at(toks, i + 2) is not None and at(toks, i + 2).kind == "id" and at(toks, i + 2).val == "env":
                k = i + 3
                a = at(toks, k)
                if isp(a, ".") and at(toks, k + 1) is not None and at(toks, k + 1).kind == "id" and re.fullmatch(UP, at(toks, k + 1).val) \
                        and not isp(at(toks, k + 2), "("):
                    found.append((at(toks, k + 1).val, "env"))
                elif isp(a, "[") and at(toks, k + 1) is not None and at(toks, k + 1).kind == "str" and re.fullmatch(ANY, at(toks, k + 1).val) \
                        and isp(at(toks, k + 2), "]"):
                    found.append((at(toks, k + 1).val, "env"))
                else:
                    flag(t, i, "process.env that is not read with a literal name")
            elif isp(nxt, ".") and at(toks, i + 2) is not None and at(toks, i + 2).kind == "id":
                pass  # process.argv, process.exit, process.on...: not the environment
            else:
                flag(t, i, "process used as a value (alias, argument, import, typeof)")
        elif "envvar" in v.lower():
            if after_dot:
                if v == "envVar" and isp(nxt, "="):
                    flag(t, i, f"{v} assigned through a member")
                continue
            if isp(nxt, ":") or (isp(nxt, "?") and isp(at(toks, i + 2), ":")):
                envvar_key(t, i, v, i + (2 if isp(nxt, ":") else 3))
            elif isp(nxt, "=") and at(toks, i + 2) is not None and at(toks, i + 2).kind == "str":
                names, j, ok = lit_value(toks, i + 2)
                if ok and ends_ok(toks, j):
                    found.extend((n, "appSettings") for n in names)
                else:
                    flag(t, i, f"{v} is assigned something that is not a plain literal name")
            elif v.startswith("envVar") and prev is not None and prev.kind == "p" and prev.val in {"{", ","} and nxt is not None and nxt.kind == "p" and nxt.val in {",", "}"}:
                flag(t, i, f"shorthand {v}")
            elif v == "envVars" and prev is not None and prev.kind == "p" and prev.val in {"{", ","} and nxt is not None and nxt.kind == "p" and nxt.val in {",", "}"}:
                flag(t, i, f"shorthand {v}")
        elif v in ("setDefaultEnv", "getCustomizableValue") and isp(nxt, "("):
            a1, a2 = at(toks, i + 2), at(toks, i + 4)
            if v == "setDefaultEnv" and a1 is not None and a1.kind == "str" and re.fullmatch(ANY, a1.val) and isp(at(toks, i + 3), ","):
                found.append((a1.val, "env"))
            elif v == "getCustomizableValue" and a1 is not None and a1.kind == "str" and isp(at(toks, i + 3), ",") \
                    and a2 is not None and a2.kind == "str" and re.fullmatch(ANY, a2.val) and (isp(at(toks, i + 5), ",") or isp(at(toks, i + 5), ")")):
                found.append((a2.val, "env"))
            else:
                flag(t, i, f"a call of {v} whose name is not a literal")
    if path == SETTINGS_FILE:
        if any(t.kind == "id" and t.val == "pickEnvVars" for t in toks):
            for idx, why in import_flags(toks, "pickEnvVars", "app/server/lib/pickEnvVars"):
                flag(toks[idx], idx, why)
    elif path != "app/server/lib/pickEnvVars.ts" and any(t.kind == "id" and t.val == "pickSettingEnvVars" for t in toks):
        for idx, why in import_flags(toks, "pickSettingEnvVars", "app/server/lib/gristSettings"):
            flag(toks[idx], idx, why)
    for ln, why in net(text, toks):
        flagged.append((ln, why, -1))
    return found, flagged, toks, accepts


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
        if isinstance(node, ast.Name) and node.id in os_names and not isinstance(parent.get(node), ast.Attribute):
            flagged.append((node.lineno, "os used as a value (an alias, an argument): its environ is not read with a literal name"))
        elif isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute)) \
                and (getattr(node.func, "id", None) == "__import__" or getattr(node.func, "attr", None) in ("import_module", "__import__")):
            flagged.append((node.lineno, "a dynamic import: the module that it gives is not read as os"))
        elif isinstance(node, ast.Import) and any(a.name.split(".")[0] in ("posix", "nt") for a in node.names):
            flagged.append((node.lineno, "an import of posix or nt, which hold environ like os"))
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in ("posix", "nt"):
            flagged.append((node.lineno, "an import from posix or nt, which hold environ like os"))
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


SH_VAR = re.compile(r"\$(?:\{!?([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))")


def scan_sh(text):
    """Returns (names, flagged). Every $NAME and ${NAME} that is not assigned in the same script is a name that it reads (upper case or not, two letters or more); `${!name}` (an indirect
    expansion), printenv, env, compgen and export -p are reads that the script cannot resolve."""
    assigned = set(re.findall(r"(?:^|[;&|(\s])(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?)?([A-Za-z_][A-Za-z0-9_]*)=", text, re.M))
    assigned |= set(re.findall(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b", text))
    for m in re.finditer(r"\b(?:read|getopts|mapfile|readarray)\b([^\n;|&]*)", text):
        assigned |= set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", m.group(1)))
    names, flagged = [], []
    for no, ln in enumerate(text.split("\n"), 1):
        code = ln.split("#", 1)[0] if not re.search(r"[\"']", ln.split("#", 1)[0]) else ln
        for m in SH_VAR.finditer(code):
            n = m.group(1) or m.group(2)
            if m.group(0).startswith("${!"):
                flagged.append((no, "an indirect expansion ${!name}: the name that it reads is not literal"))
            if re.fullmatch(r"[A-Z][A-Z0-9_]+", n) or n not in assigned:  # an upper-case name is always a name; a lower-case or one-letter name only when the script does not assign it
                names.append((n, "shell"))
        if re.search(r"(?:^|[;&|(\s])(?:printenv|compgen\s+-e|export\s+-p|env)(?:\s|$)", code) or re.search(r"\bos\.environ\b|\bprocess\.env\b", code):
            flagged.append((no, "printenv, env, compgen or export -p: a read of the environment with no literal name"))
    return sorted(set(names)), flagged


def scan_dockerfile(text):
    """The ENV of the final stage, including the ENV that it inherits through `FROM <an earlier stage>`. Returns (names, errors). A CMD or ENTRYPOINT that sets variables (env, NAME=value) is an error,
    and so is the `# escape=` directive."""
    lines, cur = [], ""
    for raw in text.split("\n"):
        s = raw.rstrip()
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        lines.append(cur + s)
        cur = ""
    errors = []
    for ln in lines[:20]:
        if re.match(r"\s*#\s*escape\s*=", ln, re.I):
            errors.append("the # escape= directive changes how a line is continued: the ENV lines are not read")
    stage, names, stages = None, {}, {}
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        word = s.split(None, 1)[0].upper()
        if word == "FROM":
            parts = s.split()
            base = parts[1] if len(parts) > 1 else ""
            alias = parts[parts.index("AS") + 1] if "AS" in [x.upper() for x in parts] and len(parts) > [x.upper() for x in parts].index("AS") + 1 else None
            stage, names = s, dict(stages.get(base, {}))
            if alias:
                stages[alias] = names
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
        elif word in ("CMD", "ENTRYPOINT") and stage is not None:
            try:
                args = json.loads(s.split(None, 1)[1]) if s.split(None, 1)[1:] and s.split(None, 1)[1].lstrip().startswith("[") else shlex.split(s.split(None, 1)[1] if s.split(None, 1)[1:] else "")
            except (ValueError, json.JSONDecodeError):
                args = []
                errors.append(f"a Dockerfile {word} that cannot be parsed")
            if any(a == "env" or a.endswith("/env") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", a) for a in args[:1] + [a for a in args if "=" in a and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", a)]) :
                errors.append(f"a Dockerfile {word} that sets variables at run time (env or NAME=value)")
    if stage is None:
        return [], ["no FROM in the Dockerfile: the final stage is not found"]
    return sorted(names), errors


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
    for f, line, count, names, scopes, _why in load_tsv(a.exceptions or os.path.join(here, "grist-settings-exceptions.tsv"), 6, "exception"):
        exceptions[(f, line)] = (int(count), [n for n in names.split(",") if n], sorted(x for x in scopes.split(",") if x))
    reviewed = load_tsv(a.reviewed or os.path.join(here, "grist-settings-reviewed.tsv"), 4, "reviewed")
    errors = []

    listing = git(a.repo, "ls-tree", "-r", "--name-only", a.ref, "--", *DIRS, "Dockerfile").split("\n")
    # A symbolic link or a submodule in a scanned directory reads or hides what the script cannot see.
    not_files = set()
    for row in git(a.repo, "ls-tree", "-r", a.ref, "--", *DIRS, "Dockerfile").split("\n"):
        mode, _, rest = row.partition(" ")
        if mode in ("120000", "160000"):
            not_files.add(rest.partition(chr(9))[2])
            errors.append(f"symlink-or-submodule\t{rest.partition(chr(9))[2]}\tmode {mode}: a link or a submodule is not read; make it a file or list the target")
    listing = [x for x in listing if x not in not_files]
    blobs = Blobs(a.repo, a.ref, [x for x in listing if x] + [SITE_FILE])
    if "Dockerfile" not in listing:
        errors.append("dockerfile\tno Dockerfile at the root of the fork: the variables of the image are not read")
    found = {}  # name -> (how, file)
    rank = {"appSettings": 0, "env": 1, "exception": 1, "image": 1, "shell": 2, "mention": 3}

    def add(n, how, f):
        if n not in found or rank[how] < rank[found[n][0]]:
            found[n] = (how, f)

    flagged_all = {}  # (file, line text) -> [why]
    refuses_empty = set()  # names read with acceptedValues that lack the empty string
    toks_of = {}
    f_js, f_py = set(), set()  # extensionless files that a shebang makes JavaScript or Python
    for f in sorted(x for x in listing if x and not x.startswith(SKIP_PREFIX)):
        if f == "Dockerfile":
            names, errs = scan_dockerfile(blobs.get(f))
            errors.extend(f"dockerfile\t{e}" for e in errs)
            for n in names:
                add(n, "image", f)
            continue
        ext = os.path.splitext(f)[1] if "." in os.path.basename(f) else ""
        text = None
        if f.endswith(CODE_JS + (".py", ".sh", ".bash")):
            text = blobs.get(f)
        elif ext == "" and os.path.basename(f) in IGNORED_NAMES:
            continue
        elif ext == "":
            text = blobs.get(f)
            kind = shebang(text)
            if kind is None:
                errors.append(f"unknown-file-type\t{f}\tno extension and no shebang: it is not read; give it an extension, a shebang, or list it in IGNORED_NAMES after a read")
                continue
            if kind == "js":
                f_js.add(f)
            elif kind == "py":
                f_py.add(f)
        elif ext in IGNORED_EXT or f.endswith(".d.ts"):
            continue
        else:
            errors.append(f"unknown-file-type\t{f}\tadd it to the scanned or to the ignored types after a read")
            continue
        lines = text.split("\n")
        try:
            if f.endswith(CODE_JS) or f in f_js:
                names, flagged, toks, accepts = scan_js(text, f)
                for n, has, empty_ok in accepts:
                    if has and not empty_ok:
                        refuses_empty.add(n)
                toks_of[f] = toks
                flagged = [(ln, why, scope_hash_of(toks, idx)) for ln, why, idx in flagged]
            elif f.endswith(".py") or f in f_py:
                names, flagged = scan_py(text)
                flagged = [(ln, why, "") for ln, why in flagged]
            elif f.endswith((".sh", ".bash")) or shebang(text) == "sh":
                names, flagged = scan_sh(text)
                flagged = [(ln, why, "") for ln, why in flagged]
            else:
                names, flagged = [], []
        except TokenizeError as e:
            errors.append(f"tokenize\t{f}\t{e}")
            continue
        for n, how in names:
            add(n, how, f)
        for ln, why, scope in flagged:
            flagged_all.setdefault((f, lines[ln - 1].strip() if ln - 1 < len(lines) else ""), []).append((why, scope))

    for (f, snippet), items in sorted(flagged_all.items()):
        want = exceptions.get((f, snippet))
        whys = [w for w, _s in items]
        scopes = sorted(sc for _w, sc in items if sc)
        if want is None or want[0] != len(items):
            errors.append(f"unresolved\t{f}\t{len(items)} time(s), reviewed {want[0] if want else 0}\t{whys[0]}\t{snippet}")
        elif want[2] != scopes:
            errors.append(f"scope-changed\t{f}\tthe function that holds this reviewed line changed (hash {','.join(scopes) or 'none'}, reviewed {','.join(want[2]) or 'none'})\t{snippet}")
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
    # The reading side of the database: every call of AppSettings.setEnvVars is flagged unless its argument is pickSettingEnvVars(...), and the code that does the filtering and the code that
    # holds the sources are the reviewed ones (file or function token hashes in the reviewed file), whatever writes the row.
    reviewed_hash = {(c[0], c[1]): c[2] for c in reviewed if c[0] in ("filehash", "funchash")}
    wanted = list(REQUIRED_HASHES) + sorted((k, t) for (k, t) in reviewed_hash if (k, t) not in REQUIRED_HASHES)
    for kind, target in wanted:
        path, _, fname = target.partition("#")
        toks = toks_of.get(path)
        if toks is None:
            errors.append(f"read-filter\t{path}\tnot found")
            continue
        body = toks if kind == "filehash" else function_tokens(toks, fname)
        if body is None:
            errors.append(f"read-filter\t{target}\tthe function is not found exactly once")
            continue
        h = tok_hash(body)
        want_h = reviewed_hash.get((kind, target))
        if want_h is None:
            errors.append(f"read-filter\t{target}\tnot in the reviewed file: read it, then put this hash there: {h}")
        elif want_h != h:
            errors.append(f"read-filter\t{target}\tchanged: read it, then put this hash in the reviewed file: {h}")
    db_names = sorted(set(db_names))
    for n in db_names:
        if n not in found:
            errors.append(f"db-name-unread\t{n}\tin SettingEnvVar but not found in the list")

    # The names that Grist reserves for a site (the operator refuses a namespace that has one: grist.CheckSiteName): the file of the fork must say what the reviewed file says.
    try:
        otoks = tokenize(blobs.get(SITE_FILE))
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
