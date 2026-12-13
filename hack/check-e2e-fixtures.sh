#!/usr/bin/env bash
# Checks that the e2e tests, the workflows and the scripts of hack/ pull their fixture images from the mirror quay.io/startx_lsn/e2e, each
# reference pinned by the digest of hack/e2e-fixtures.tsv, and that no Docker Hub image comes back unnoticed (WP-0012 L161: Docker Hub rate
# limit). Offline. CI runs it with the lint. hack/e2e-fixtures.tsv is the list: name, source on docker.io, mirror.
#   0. the list itself: every mirror is quay.io/startx_lsn/e2e/<name>:<tag>@sha256:<64 hex>, every source is docker.io/...@sha256:<64 hex>
#      with the same digest as its mirror, no name or mirror twice, and at least one row;
#   1. no docker.io reference in test/, .github/ or hack/ (the files of the mirror itself are the exception), in any case;
#   2. no image with no registry host (Docker Hub is the implicit default), wherever the code names one: a YAML `image:` (block or flow
#      style), a Go field `Image: "..."` or a constant or variable named ...Image, `--image=...` in a Go literal or a command line, and
#      `docker://...`. A format verb or a variable is skipped: the value is elsewhere;
#   3. every quay.io/startx_lsn/e2e reference matches one mirror of the list exactly, tag and digest: each reference is checked on its own, so a
#      second reference by tag alone, or with a wrong digest, next to a good one fails. A Go string cut by `" +` is joined first. At least one
#      such reference must exist, so that a checker that finds nothing does not pass.
# A file with a NUL byte is binary and skipped; any other is read, undecodable bytes replaced. Failures print FAIL <file>:<line>: <reason>.
# Usage: hack/check-e2e-fixtures.sh        (CHECK_ROOT=<dir> checks another tree; hack/check-e2e-fixtures-test.sh uses it)
set -euo pipefail
command -v python3 >/dev/null || { echo "python3 is needed to run $0" >&2; exit 2; }
root="${CHECK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$root"
[ -f hack/e2e-fixtures.tsv ] || { echo "FAIL hack/e2e-fixtures.tsv: the list of the fixture images is missing in $root" >&2; exit 1; }
exec python3 -I - "$root" <<'PY'
import os, re, sys

fails = []
def fail(where, why):
    fails.append(f"{where}: {why}")

# 0. the list
MIRROR = re.compile(r"^quay\.io/startx_lsn/e2e/[a-z0-9._/-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
SOURCE = re.compile(r"^docker\.io/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
mirrors, names = {}, set()
for n, line in enumerate(open("hack/e2e-fixtures.tsv", encoding="utf-8", errors="replace"), 1):
    where = f"hack/e2e-fixtures.tsv:{n}"
    f = line.rstrip("\n").split("\t")
    if line.startswith("#") or not line.strip():
        continue
    if len(f) < 3:
        fail(where, "a row is name, source and mirror, separated by tabs")
        continue
    name, source, mirror = f[0], f[1], f[2]
    if not MIRROR.match(mirror):
        fail(where, f"{mirror}: a mirror is quay.io/startx_lsn/e2e/<name>:<tag>@sha256:<64 hex>")
        continue
    if not SOURCE.match(source):
        fail(where, f"{source}: a source is docker.io/<name>[:<tag>]@sha256:<64 hex>")
    elif source.split("@")[1] != mirror.split("@")[1]:
        fail(where, f"{name}: the source and the mirror carry different digests")
    if name in names:
        fail(where, f"{name}: the name is listed twice")
    names.add(name)
    key = mirror.split("@")[0]
    if key in mirrors:
        fail(where, f"{key}: the mirror is listed twice")
    mirrors[key] = mirror
if not mirrors:
    fail("hack/e2e-fixtures.tsv", "no valid row: the list is empty")

own = {"hack/e2e-fixtures.tsv", "hack/mirror-e2e-fixtures.sh", "hack/check-e2e-fixtures.sh", "hack/check-e2e-fixtures-test.sh"}
files = []
for top in ("test", ".github", "hack"):
    for d, _, fnames in os.walk(top):
        for n in fnames:
            p = os.path.join(d, n)
            if p not in own:
                files.append(p)

HUB = re.compile(r"docker\.io/[A-Za-z0-9._/-]+", re.I)
MIRROR_REF = re.compile(r"quay\.io/startx_lsn/e2e/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?(?:@sha256:[0-9A-Fa-f]*)?", re.I)
# where an image is named: group 1 is the value
NAMED = [
    re.compile(r"\bimage\s*:\s*[\"']?([^\s\"',}\]#]+)", re.I),                  # YAML, block or flow style; Go field Image: "..."
    re.compile(r"\b\w*Image\s*(?::=|=)\s*[\"'`]([^\"'`]+)[\"'`]"),               # a Go constant or variable named ...Image
    re.compile(r"--image[= ]\s*[\"']?([^\s\"',}\]]+)"),                          # --image=... in a Go literal or a command line
    re.compile(r"docker://([^\s\"'`,}\]]+)"),                                    # skopeo, podman
]

def has_host(ref):
    first = ref.split("/")[0]
    return "/" in ref and ("." in first or ":" in first or first == "localhost")

def join_go(text):
    """Join a Go string cut by `" +` and a newline; return the text and, for each offset, the lines removed before it."""
    out, removed, pos, lost = [], [], 0, 0
    for m in re.finditer(r'"\s*\+\s*\n\s*"', text):
        out.append(text[pos:m.start()])
        lost += m.group(0).count("\n")
        removed.append((sum(len(s) for s in out), lost))
        pos = m.end()
    out.append(text[pos:])
    return "".join(out), removed

found_mirror = 0
for p in files:
    try:
        raw = open(p, "rb").read()
    except OSError:
        continue
    if b"\0" in raw:
        continue                                  # a real binary
    text, removed = join_go(raw.decode("utf-8", errors="replace"))
    def line(off):
        extra = 0
        for o, lost in removed:
            if o <= off:
                extra = lost
        return text.count("\n", 0, off) + 1 + extra
    for m in HUB.finditer(text):
        fail(f"{p}:{line(m.start())}", f"{m.group(0)}: a docker.io image (use its mirror, see hack/e2e-fixtures.tsv)")
    for rx in NAMED:
        for m in rx.finditer(text):
            v = m.group(1)
            if any(c in v for c in "%$") or "{{" in v or v.endswith(":") or v == "" or v.startswith("+"):
                continue
            if not has_host(v):
                fail(f"{p}:{line(m.start(1))}", f"{v}: no registry host, so Docker Hub (name the mirror, see hack/e2e-fixtures.tsv)")
    for m in MIRROR_REF.finditer(text):
        found_mirror += 1
        ref = m.group(0)
        base = ref.split("@")[0]
        want = mirrors.get(base)
        if want is None:
            fail(f"{p}:{line(m.start())}", f"{ref}: not in hack/e2e-fixtures.tsv (add it, with its source by digest, and mirror it)")
        elif ref != want:
            fail(f"{p}:{line(m.start())}", f"{ref}: want {want} (every reference carries the digest of the list)")

if not found_mirror and not fails:
    fail("test/ .github/ hack/", "no reference to the mirror quay.io/startx_lsn/e2e found: the checker looks at nothing")
if fails:
    print("\n".join("FAIL " + f for f in sorted(set(fails))), file=sys.stderr)
    sys.exit(1)
print("ok: the images of the tests, workflows and scripts come from the mirror, each pinned by its digest, and none from docker.io")
PY
