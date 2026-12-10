#!/usr/bin/env bash
# Pulls the images of apps of a suite release into the node of a kind cluster, so that
# the e2e tests do not wait for them. Each image is pulled by its digest, as the release
# pins it, so the pods find it whatever the tag. Errors are reported and ignored: a pod
# pulls a missing image itself.
#
# Usage: hack/prepull-images.sh <kind cluster> <release file> <app>...
#   hack/prepull-images.sh lsn-operator-e2e releases/2027.1.0-alpha.7.yaml docs drive messages filescanner
set -uo pipefail

cluster=${1:?kind cluster}
release=${2:?release file}
shift 2
node="${cluster}-control-plane"

for app in "$@"; do
  for image in $(yq -r ".apps.${app}.images[]" "$release"); do
    tagged=${image%@*}
    name=$tagged
    last=${name##*/}
    [ "$last" != "${last%:*}" ] && name=${name%:*} # drop the tag, keep a registry port
    start=$(date +%s)
    # By digest, as the release pins it; then by tag too, for the charts that name the
    # image by its tag only (the layers are there, so it only resolves the tag).
    if docker exec "$node" crictl pull "${name}@${image##*@}" >/dev/null 2>&1; then
      [ "$tagged" != "$name" ] && docker exec "$node" crictl pull "$tagged" >/dev/null 2>&1
      echo "pulled ${image} in $(($(date +%s) - start)) s"
    else
      echo "could not pull ${image}; the pod will pull it" >&2
    fi
  done
done
