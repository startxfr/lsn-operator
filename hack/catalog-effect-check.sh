#!/usr/bin/env bash
# Check of the EFFECT of the catalog (both routes), run after `make catalog-build` and BEFORE `make catalog-push` in the step
# "Build and push the catalog image" of release.yml (ADR-0032, review rel0114 of lsn-security):
#   CATALOG  dist/catalog/lsn-operator/catalog.yaml (what opm rendered from the bundle images themselves)
#   PINNED   dist/semver-pinned.yaml (the template after hack/pin-bundles.sh: every bundle line is a digest reference and a comment "# vV")
#   VERSION  the version of this release (no v)
#   REF      the bundle digest reference this job pushed (hack/image-digest.sh)
# It stops unless: every bundle is named <pkg>.v<version> by digest, names are unique, no bundle is above
# VERSION (semver order), exactly one bundle is VERSION and it is REF, every channel has one head and the
# channel of VERSION has VERSION as its head, every bundle is in a channel, and every "# vV" comment of the
# template is the version that opm read from the bundle of that digest (one bundle per template line).
# The parser reads opm's YAML layout (`---` documents, top-level keys at column 0); anything it does not
# know stops the check.
# Usage: effect-check.sh CATALOG PINNED VERSION REF
set -euo pipefail
export LC_ALL=C
die() { echo "::error::catalog check: $*"; exit 1; }
catalog="${1:?}"; pinned="${2:?}"; version="${3:?}"; ref="${4:?}"; pkg=lsn-operator
[[ -s "$catalog" && -s "$pinned" ]] || die "missing ${catalog} or ${pinned}"

# Records: B name version image | E channel entry | R channel target | P package defaultChannel | X reason
recs="$(awk '
  function unq(s) { sub(/^[ ]+/, "", s); sub(/[ ]+$/, "", s); if (s ~ /^".*"$/ || s ~ /^\047.*\047$/) s = substr(s, 2, length(s) - 2); return s }
  function val(line) { sub(/^[^:]*:[ ]?/, "", line); return unq(line) }
  function flush() {
    if (!indoc || !seen) { indoc = 0; return }
    if (schema == "olm.bundle") {
      if (name == "" || ver == "" || image == "") print "X\tbundle without name, olm.package version or image: " name
      else print "B\t" name "\t" ver "\t" image
    } else if (schema == "olm.channel") {
      if (name == "" || nent == 0) print "X\tchannel without name or entries"
      for (i = 1; i <= nent; i++) print "E\t" name "\t" ent[i]
      for (i = 1; i <= nrep; i++) print "R\t" name "\t" rep[i]
    } else if (schema == "olm.package") {
      print "P\t" name "\t" defch
    } else print "X\tunknown schema: " schema
    indoc = 0
  }
  function reset() { flush(); indoc = 1; seen = 0; schema = name = ver = image = defch = sect = ptype = ""; nent = nrep = 0; inskips = 0 }
  BEGIN { reset() }
  /^---[ ]*$/ { reset(); next }
  /^[ ]*$/ { next }
  { seen = 1 }
  /^[A-Za-z]/ {
    sect = ""; inskips = 0
    if ($0 ~ /^schema:/) schema = val($0)
    else if ($0 ~ /^name:/) name = val($0)
    else if ($0 ~ /^image[:]/) image = val($0)
    else if ($0 ~ /^defaultChannel:/) defch = val($0)
    else if ($0 ~ /^properties:/) sect = "props"
    else if ($0 ~ /^entries:/) sect = "entries"
    next
  }
  sect == "props" && /^- type:/ { ptype = val($0); next }
  sect == "props" && ptype == "olm.package" && /^    version:/ { if (ver != "") print "X\ttwo olm.package versions in " name; ver = val($0); next }
  sect == "entries" && /^- name:/ { ent[++nent] = val($0); inskips = 0; next }
  sect == "entries" && /^  replaces:/ { rep[++nrep] = val($0); inskips = 0; next }
  sect == "entries" && /^  skips:/ { inskips = 1; next }
  sect == "entries" && inskips && /^  - / { s = $0; sub(/^  - /, "", s); rep[++nrep] = unq(s); next }
  sect == "entries" && /^  [A-Za-z]/ { inskips = 0; next }
  sect == "entries" { print "X\tunexpected line in entries: " $0; next }
  END { flush() }
' "$catalog")"

# semver comparison: prints -1, 0 or 1 (build metadata ignored; pre-release identifiers per semver 2.0.0)
semcmp() {
  awk -v a="$1" -v b="$2" '
    function idcmp(x, y,  nx, ny) {
      nx = (x ~ /^[0-9]+$/); ny = (y ~ /^[0-9]+$/)
      if (nx && ny) return (x + 0 < y + 0) ? -1 : (x + 0 > y + 0)
      if (nx) return -1
      if (ny) return 1
      return (x < y) ? -1 : (x > y)
    }
    BEGIN {
      sub(/\+.*/, "", a); sub(/\+.*/, "", b)
      ca = a; pa = ""; if (index(a, "-")) { ca = substr(a, 1, index(a, "-") - 1); pa = substr(a, index(a, "-") + 1) }
      cb = b; pb = ""; if (index(b, "-")) { cb = substr(b, 1, index(b, "-") - 1); pb = substr(b, index(b, "-") + 1) }
      na = split(ca, x, "."); nb = split(cb, y, ".")
      if (na != 3 || nb != 3) { print "ERR"; exit }
      for (i = 1; i <= 3; i++) {
        if (x[i] !~ /^[0-9]+$/ || y[i] !~ /^[0-9]+$/) { print "ERR"; exit }
        if (x[i] + 0 != y[i] + 0) { print (x[i] + 0 < y[i] + 0) ? -1 : 1; exit }
      }
      if (pa == "" && pb == "") { print 0; exit }
      if (pa == "") { print 1; exit }
      if (pb == "") { print -1; exit }
      n = split(pa, p, "."); m = split(pb, q, ".")
      for (i = 1; i <= n && i <= m; i++) { c = idcmp(p[i], q[i]); if (c != 0) { print c; exit } }
      print (n < m) ? -1 : (n > m); exit
    }'
}

[[ -n "$recs" ]] || die "nothing parsed from ${catalog}"
x="$(grep '^X' <<< "$recs" || true)"; [[ -z "$x" ]] || die "${x//$'\n'/; }"
[[ "$(grep -c '^P' <<< "$recs")" -eq 1 && "$(grep '^P' <<< "$recs" | cut -f2)" == "$pkg" ]] || die "expected one olm.package ${pkg}"
bundles="$(grep '^B' <<< "$recs" || true)"; [[ -n "$bundles" ]] || die "no bundle"
dups="$(cut -f2 <<< "$bundles" | sort | uniq -d)"; [[ -z "$dups" ]] || die "bundle names listed twice: ${dups//$'\n'/ }"
nthis=0
while IFS=$'\t' read -r _ name ver image; do
  [[ "$name" == "${pkg}.v${ver}" ]] || die "bundle ${name} has version ${ver}"
  [[ "$image" =~ ^[^@[:space:]]+@sha256:[0-9a-f]{64}$ ]] || die "bundle ${name} is not named by digest: ${image}"
  c="$(semcmp "$ver" "$version")"
  case "$c" in
    1) die "bundle ${name} (${ver}) is above the version of this release ${version}" ;;
    0) nthis=$((nthis + 1)); [[ "$image" == "$ref" ]] || die "bundle ${name} is ${image}, not the bundle this job pushed (${ref})" ;;
    -1) ;;
    *) die "cannot compare ${ver} with ${version}" ;;
  esac
done <<< "$bundles"
[[ "$nthis" -eq 1 ]] || die "${nthis} bundle(s) of version ${version}"

# Channels: one head each; the head of the channel that lists this release is this release.
found=0
for ch in $(grep '^E' <<< "$recs" | cut -f2 | sort -u); do
  heads="$(comm -23 <(grep "^E"$'\t'"${ch}"$'\t' <<< "$recs" | cut -f3 | sort -u) <(grep "^R"$'\t'"${ch}"$'\t' <<< "$recs" | cut -f3 | sort -u))"
  [[ "$(grep -c . <<< "$heads")" -eq 1 ]] || die "channel ${ch} has heads: ${heads//$'\n'/ }"
  if grep -qxF "${pkg}.v${version}" <(grep "^E"$'\t'"${ch}"$'\t' <<< "$recs" | cut -f3); then
    found=1; [[ "$heads" == "${pkg}.v${version}" ]] || die "the head of channel ${ch} is ${heads}, not ${pkg}.v${version}"
  fi
done
[[ "$found" -eq 1 ]] || die "no channel lists ${pkg}.v${version}"
orphans="$(comm -23 <(cut -f2 <<< "$bundles" | sort -u) <(grep '^E' <<< "$recs" | cut -f3 | sort -u))"
[[ -z "$orphans" ]] || die "bundles in no channel: ${orphans//$'\n'/ }"

# The comments of the pinned template are the versions that opm read from the digests, one bundle per line.
lines="$(grep -E '^[[:space:]]*-[[:space:]]+Image:' "$pinned" || true)"
[[ -n "$lines" ]] || die "no bundle line in ${pinned}"
[[ "$(grep -c . <<< "$lines")" -eq "$(grep -c . <<< "$bundles")" ]] || die "$(grep -c . <<< "$lines") template lines but $(grep -c . <<< "$bundles") bundles rendered"
while IFS= read -r line; do
  [[ "$line" =~ ^[[:space:]]*-[[:space:]]+Image:[[:space:]]+([^@[:space:]]+@sha256:[0-9a-f]{64})[[:space:]]+#[[:space:]]+v([^[:space:]]+)$ ]] \
    || die "template line is not 'REF # vV': ${line}"
  img="${BASH_REMATCH[1]}"; cv="${BASH_REMATCH[2]}"
  got="$(awk -F '\t' -v i="$img" '$1 == "B" && $4 == i { print $3 }' <<< "$recs")"
  [[ "$got" == "$cv" ]] || die "the template says v${cv} for ${img}, opm read ${got:-no bundle}"
done <<< "$lines"
echo "catalog check: $(grep -c . <<< "$bundles") bundles, head ${pkg}.v${version}, every template comment matches its bundle"
