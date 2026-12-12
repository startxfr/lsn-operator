#!/usr/bin/env bash
# Prints the digest reference of an image that was pushed: <repository>@sha256:<digest>, with the
# repository written as in the reference (for localhost:5000/lsn-operator:ci,
# localhost:5000/lsn-operator@sha256:...). docker lists the digests of every repository the image
# is known by, in no order that matters here: an image that was built as lsn-operator:ci and pushed as
# localhost:5000/lsn-operator:ci lists both, and the first is not the one that was asked for. It fails
# when the image has no digest in the repository of the reference, which is the case of an image
# that was never pushed.
#
# Usage: hack/image-digest.sh IMAGE   (DOCKER=podman to use another client)
set -euo pipefail

image="${1:?usage: image-digest.sh IMAGE}"
docker="${DOCKER:-docker}"

# The repository is the reference without its tag; a port in the host is not a tag.
last="${image##*/}"
case "$last" in
  *:*) repo="${image%:*}" ;;
  *) repo="$image" ;;
esac

ref="$("$docker" inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$image" |
  grep -E "^${repo//./\\.}@sha256:[0-9a-f]{64}\$" | head -n 1 || true)"
if [[ -z "$ref" ]]; then
  echo "image-digest: ${image} has no digest in the repository ${repo}: was it pushed?" >&2
  "$docker" inspect --format '{{json .RepoDigests}}' "$image" >&2 || true
  exit 1
fi
printf '%s\n' "$ref"
