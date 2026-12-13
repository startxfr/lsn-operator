#!/usr/bin/env bash
# Checks that the e2e tests, the workflows and the scripts of hack/ pull their fixture images from the mirror quay.io/startx_lsn/e2e, each
# reference pinned by the digest of hack/e2e-fixtures.tsv, and that no Docker Hub image comes back unnoticed (WP-0012 L161: Docker Hub rate
# limit). Offline. CI runs it with the lint. hack/e2e-fixtures.tsv is the list: name, source on docker.io, mirror.
#   1. no docker.io reference in test/, .github/ or hack/ (the files of the mirror itself are the exception);
#   2. no image with no registry host (Docker Hub is the implicit default): an `image:` of a YAML file, or a Go constant named ...Image;
#   3. every quay.io/startx_lsn/e2e reference matches one mirror of the list exactly, tag and digest: each reference is checked on its own, so a
#      second reference by tag alone, or with a wrong digest, next to a good one fails. A Go string cut by `" +` is joined first.
# Usage: hack/check-e2e-fixtures.sh        (CHECK_ROOT=<dir> checks another tree; hack/check-e2e-fixtures-test.sh uses it)
set -euo pipefail
root="${CHECK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$root"
exec python3 -I - "$root" <<'PY'
import os, re, sys

root = sys.argv[1]
mirrors = {}
for line in open("hack/e2e-fixtures.tsv"):
    f = line.rstrip("\n").split("\t")
    if line.startswith("#") or len(f) < 3:
        continue
    mirrors[f[2].split("@")[0]] = f[2]          # name:tag -> name:tag@sha256:...

own = {"hack/e2e-fixtures.tsv", "hack/mirror-e2e-fixtures.sh", "hack/check-e2e-fixtures.sh", "hack/check-e2e-fixtures-test.sh"}
files = []
for top in ("test", ".github", "hack"):
    for d, _, names in os.walk(top):
        for n in names:
            p = os.path.join(d, n)
            if p not in own:
                files.append(p)

fails = []
mirror_ref = re.compile(r"quay\.io/startx_lsn/e2e/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9a-f]+)?")
yaml_image = re.compile(r"^\s*-?\s*image:\s*[\"']?([^\s\"'#]+)", re.M)
go_image = re.compile(r"\b\w*Image\s*=\s*\"([^\"]+)\"")

def has_host(ref):
    first = ref.split("/")[0]
    return "/" in ref and ("." in first or ":" in first or first == "localhost")

for p in files:
    try:
        text = open(p, encoding="utf-8").read()
    except (UnicodeDecodeError, OSError):
        continue
    text = re.sub(r'"\s*\+\s*\n\s*"', "", text)   # a Go string continued on the next line
    for m in re.finditer(r"docker\.io/[A-Za-z0-9._/-]+", text):
        fails.append(f"{p}: {m.group(0)}: a docker.io image (use its mirror, see hack/e2e-fixtures.tsv)")
    values = [m.group(1) for m in yaml_image.finditer(text)]
    if p.endswith(".go"):
        values += [m.group(1) for m in go_image.finditer(text)]
    for v in values:
        if any(c in v for c in "%$"):  # a format verb or a variable: the value is elsewhere
            continue
        if "{{" in v or v.endswith(":"):
            continue
        if not has_host(v):
            fails.append(f"{p}: {v}: no registry host, so Docker Hub (name the mirror, see hack/e2e-fixtures.tsv)")
    for m in mirror_ref.finditer(text):
        ref = m.group(0)
        base = ref.split("@")[0]
        want = mirrors.get(base)
        if want is None:
            fails.append(f"{p}: {ref}: not in hack/e2e-fixtures.tsv (add it, with its source by digest, and mirror it)")
        elif ref != want:
            fails.append(f"{p}: {ref}: want {want} (every reference carries the digest of the list)")

if fails:
    print("\n".join("FAIL " + f for f in sorted(set(fails))), file=sys.stderr)
    sys.exit(1)
print("ok: the images of the tests, workflows and scripts come from the mirror, each pinned by its digest, and none from docker.io")
PY
