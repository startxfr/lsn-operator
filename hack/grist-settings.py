#!/usr/bin/env python3
"""List the settings variables that the Grist server of the fork reads (WP-0014 T12, ADR-0031).

It reads the TypeScript sources of `app/server`, `app/gen-server` and `app/common` at one commit of the fork, with `git`, and prints one line per variable:
NAME<TAB>how<TAB>first file. `how` is `appSettings` (a variable read through AppSettings, so the install administrator
can also set it in the database: the risk of ADR-0031) or `env` (a direct read of process.env: the environment only).

Usage: hack/grist-settings.py --repo PATH_TO_THE_FORK --ref COMMIT [--table hack/grist-settings.tsv]
With --table, it compares the names with the table that holds the class of every name and exits 1 when a name of the fork is not in the
table (unclassified), or when the table holds a name that the fork no longer reads (stale). Run it when the pinned commit of the fork changes.
Offline, read only, no import of the code it reads.
"""
import argparse
import re
import subprocess
import sys

NAME = r"[A-Z][A-Z0-9_]{2,}"
# envVar: 'NAME'   envVar: ['A', 'B']   envVar: ["A"]  (a list may span lines)
ENVVAR = re.compile(r"envVar\s*:\s*(\[[^\]]*\]|'[^']*'|\"[^\"]*\")", re.S)
LITERAL = re.compile(r"""['"](""" + NAME + r""")['"]""")
PROC_DOT = re.compile(r"process\.env\.(" + NAME + r")")
PROC_IDX = re.compile(r"""process\.env\[\s*['"](""" + NAME + r""")['"]\s*\]""")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--ref", required=True)
    ap.add_argument("--table", help="the classification table to check the names against")
    a = ap.parse_args()
    files = [f for f in git(a.repo, "ls-tree", "-r", "--name-only", a.ref, "--", "app/server", "app/gen-server", "app/common").splitlines() if f.endswith(".ts")]
    found = {}  # name -> (how, file)
    for f in sorted(files):
        text = git(a.repo, "show", f"{a.ref}:{f}")
        for m in ENVVAR.finditer(text):
            for n in LITERAL.findall(m.group(1)):
                found.setdefault(n, ("appSettings", f))
        for n in PROC_DOT.findall(text) + PROC_IDX.findall(text):
            if n not in found:
                found[n] = ("env", f)
    if a.table:
        with open(a.table, encoding="utf-8") as fh:
            known = {ln.split("\t")[0] for ln in fh.read().splitlines() if ln and not ln.startswith("#")}
        new, stale = sorted(set(found) - known), sorted(known - set(found))
        for n in new:
            print(f"unclassified\t{n}\t{found[n][0]}\t{found[n][1]}")
        for n in stale:
            print(f"stale\t{n}")
        print(f"# {len(found)} variables at {a.ref}: {len(new)} unclassified, {len(stale)} stale", file=sys.stderr)
        sys.exit(1 if new or stale else 0)
    for n in sorted(found):
        print(f"{n}\t{found[n][0]}\t{found[n][1]}")
    print(f"# {len(found)} variables at {a.ref}", file=sys.stderr)


if __name__ == "__main__":
    main()
