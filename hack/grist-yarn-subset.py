#!/usr/bin/env python3
# Copyright 2026 STARTX.
# SPDX-License-Identifier: MIT
"""Derive an npm package.json and package-lock.json from the yarn.lock (v1) of the Grist fork, for ONE package and everything that it needs (hack/grist-db-tls-test.sh).

The test runs the driver that the Grist image ships (pg) with its dependencies at the exact versions and integrity of the fork's yarn.lock at one commit, so that an unpinned
transitive dependency cannot make it pass on code that the image does not ship. It fails (exit 1) on anything that it cannot pin: a dependency that the lock does not hold, a
package with no integrity, two versions of one package (the layout of the test is flat), a resolved URL that is not on the npm registry over https.

Usage: grist-yarn-subset.py PACKAGE@VERSION OUTDIR   (reads the yarn.lock on the standard input; writes OUTDIR/package.json and OUTDIR/package-lock.json)
"""
import json
import os
import re
import sys


def parse(text):
    blocks, cur = [], []
    for line in text.split("\n"):
        if line.strip() == "":
            if cur:
                blocks.append(cur)
                cur = []
        elif not line.startswith("#"):
            cur.append(line)
    if cur:
        blocks.append(cur)
    entries = {}
    for b in blocks:
        head = b[0]
        if not head.endswith(":") or head.startswith(" "):
            continue
        specs = [s.strip().strip('"') for s in head[:-1].split(",")]
        entry = {"deps": {}}
        section = None
        for line in b[1:]:
            m = re.match(r"^  (\w+) ?(.*)$", line)
            if m and not line.startswith("    "):
                key, val = m.group(1), m.group(2).strip().strip('"')
                section = key if key in ("dependencies", "optionalDependencies") else None
                if key in ("version", "resolved", "integrity"):
                    entry[key] = val
                continue
            d = re.match(r'^    ("?[^" ]+"?) "?([^"]*)"?$', line)
            if d and section == "dependencies":
                entry["deps"][d.group(1).strip('"')] = d.group(2)
        for s in specs:
            entries[s] = entry
    return entries


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, out = sys.argv[1], sys.argv[2]
    entries = parse(sys.stdin.read())
    if root not in entries:
        sys.exit(f"FAIL {root} is not in the yarn.lock")
    name = root.rsplit("@", 1)[0]
    chosen, todo = {}, [(name, root)]
    while todo:
        n, spec = todo.pop()
        e = entries.get(spec)
        if e is None:
            sys.exit(f"FAIL the yarn.lock has no entry for {spec}")
        for need in ("version", "resolved", "integrity"):
            if need not in e:
                sys.exit(f"FAIL the entry of {spec} has no {need}")
        url = e["resolved"].split("#")[0]
        if not re.match(r"^https://registry\.(npmjs\.org|yarnpkg\.com)/", url):
            sys.exit(f"FAIL {spec} is resolved outside the npm registry: {url}")
        if n in chosen:
            if chosen[n]["version"] != e["version"]:
                sys.exit(f"FAIL two versions of {n} ({chosen[n]['version']} and {e['version']}): the flat layout of the test cannot hold both")
            continue
        chosen[n] = {"version": e["version"], "resolved": url, "integrity": e["integrity"], "dependencies": dict(e["deps"])}
        for dn, dr in e["deps"].items():
            todo.append((dn, f"{dn}@{dr}"))
    version = chosen[name]["version"]
    pkg = {"name": "grist-db-tls-test", "version": "0.0.0", "private": True, "type": "module", "dependencies": {name: version}}
    packages = {"": {"name": pkg["name"], "version": pkg["version"], "dependencies": pkg["dependencies"]}}
    for n in sorted(chosen):
        c = chosen[n]
        item = {"version": c["version"], "resolved": c["resolved"], "integrity": c["integrity"]}
        if c["dependencies"]:
            item["dependencies"] = c["dependencies"]
        packages[f"node_modules/{n}"] = item
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "package.json"), "w") as f:
        json.dump(pkg, f, indent=2)
    with open(os.path.join(out, "package-lock.json"), "w") as f:
        json.dump({"name": pkg["name"], "version": pkg["version"], "lockfileVersion": 3, "requires": True, "packages": packages}, f, indent=2)
    print(f"{len(chosen)} packages pinned from the yarn.lock: {', '.join(f'{n}@{chosen[n][chr(118)+chr(101)+chr(114)+chr(115)+chr(105)+chr(111)+chr(110)]}' for n in sorted(chosen))}")


if __name__ == "__main__":
    main()
