#!/usr/bin/env bash
# Rewrites the bundle images of an opm semver template from tags to digests, so that the catalog
# names every bundle by a digest (WP-0012 F-REL-1; oc-mirror needs it too). The release workflow runs
# it on catalog/semver-template.yaml, after the bundle of the release is pushed, and renders the
# catalog from the output. A line that already has a digest, and every other line, is copied as is.
#
# Usage: hack/pin-bundles.sh TEMPLATE OUTPUT
# Needs skopeo. SKOPEO_FLAGS, for a registry without TLS in CI (--tls-verify=false).
set -euo pipefail

in="${1:?usage: pin-bundles.sh TEMPLATE OUTPUT}"
out="${2:?usage: pin-bundles.sh TEMPLATE OUTPUT}"
read -r -a flags <<<"${SKOPEO_FLAGS:-}"
command -v skopeo >/dev/null || { echo "pin-bundles: skopeo is required" >&2; exit 1; }

pinned=0
: >"$out"
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^([[:space:]]*-[[:space:]]+Image:[[:space:]]+)([^@[:space:]]+):([^:@/[:space:]]+)[[:space:]]*$ ]]; then
    prefix="${BASH_REMATCH[1]}"
    repo="${BASH_REMATCH[2]}"
    tag="${BASH_REMATCH[3]}"
    digest="$(skopeo inspect "${flags[@]}" --format '{{.Digest}}' "docker://${repo}:${tag}")"
    if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "pin-bundles: ${repo}:${tag} has no usable digest (got: ${digest:-nothing})" >&2
      exit 1
    fi
    printf '%s%s@%s\n' "$prefix" "$repo" "$digest" >>"$out"
    pinned=$((pinned + 1))
  else
    printf '%s\n' "$line" >>"$out"
  fi
done <"$in"
echo "pin-bundles: ${pinned} bundle images pinned in ${out}" >&2
