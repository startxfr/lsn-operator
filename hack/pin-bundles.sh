#!/usr/bin/env bash
# Pins the bundle of the release being made in a copy of the opm semver template, so that the catalog
# names every bundle by a digest (WP-0012 F-REL-1; oc-mirror needs it too).
#
# The committed template names the bundles of past releases by digest: each digest was read in git
# review and checked against the signature of its own tag, so nothing here asks the registry about a
# past tag, which someone could have moved. The release being made is the one line that still has a
# tag. It is replaced by REF, the digest reference that the registry gave when this job pushed the
# bundle. Any other bundle line with a tag stops the script.
#
# Usage: hack/pin-bundles.sh TEMPLATE OUTPUT TAG REF
#   TAG  the tag of the bundle of this release, such as v0.11.0
#   REF  repository@sha256:digest of the bundle that was just pushed; its repository must be the
#        one of the line that carries TAG
set -euo pipefail

template="${1:?usage: pin-bundles.sh TEMPLATE OUTPUT TAG REF}"
out="${2:?usage: pin-bundles.sh TEMPLATE OUTPUT TAG REF}"
tag="${3:?usage: pin-bundles.sh TEMPLATE OUTPUT TAG REF}"
ref="${4:?usage: pin-bundles.sh TEMPLATE OUTPUT TAG REF}"

if [[ ! "$ref" =~ ^([^@[:space:]]+)@(sha256:[0-9a-f]{64})$ ]]; then
  echo "pin-bundles: REF must be repository@sha256:<64 hex>, got: ${ref}" >&2
  exit 1
fi
ref_repo="${BASH_REMATCH[1]}"

pinned=0
: >"$out"
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^([[:space:]]*-[[:space:]]+Image:[[:space:]]+)([^@[:space:]]+):([^:@/[:space:]]+)([[:space:]]*(#.*)?)$ ]]; then
    prefix="${BASH_REMATCH[1]}"
    repo="${BASH_REMATCH[2]}"
    line_tag="${BASH_REMATCH[3]}"
    if [[ "$line_tag" != "$tag" ]]; then
      echo "pin-bundles: ${repo}:${line_tag} is named by a tag in ${template}: replace it by its digest" >&2
      echo "  (skopeo inspect --format '{{.Digest}}' docker://${repo}:${line_tag}, then verify its signature)" >&2
      exit 1
    fi
    if [[ "$repo" != "$ref_repo" ]]; then
      echo "pin-bundles: ${repo} is not the repository of REF (${ref_repo})" >&2
      exit 1
    fi
    printf '%s%s # %s\n' "$prefix" "$ref" "$tag" >>"$out"
    pinned=$((pinned + 1))
  else
    printf '%s\n' "$line" >>"$out"
  fi
done <"$template"

if [[ "$pinned" -ne 1 ]]; then
  echo "pin-bundles: expected one bundle line with the tag ${tag} in ${template}, found ${pinned}" >&2
  exit 1
fi
echo "pin-bundles: ${tag} pinned to ${ref} in ${out}" >&2
