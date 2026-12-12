#!/usr/bin/env bash
# Install and upgrade test through OLM (WP-0006): on a kind cluster of its own, install the
# newest published release from a catalog, then upgrade it to the operator built from the
# working tree, as a cluster with the STARTX catalog would.
#
# The catalog holds two bundles: the newest one listed in catalog/semver-template.yaml that
# exists on Quay, copied into a local registry, and a bundle of this tree with a version just
# above it. A Manual Subscription starts at the published one; its InstallPlan is approved,
# then the upgrade's. The test ends when the new CSV is Succeeded and the old one is gone.
#
# Needs docker, kind, kubectl, skopeo, yq and make. Usage:
#   KIND_VERSIONS_FILE=../lsn-startx-context/environments/kind/versions.yaml hack/olm-upgrade-test.sh
# KEEP=1 keeps the cluster and the registry afterwards.
set -euo pipefail

: "${KIND_VERSIONS_FILE:?set KIND_VERSIONS_FILE to environments/kind/versions.yaml of lsn-startx-context}"
KIND=${KIND:-kind}
CLUSTER=${KIND_CLUSTER:-lsn-operator-olm}
KUBECONFIG=${KUBECONFIG_OLM:-$PWD/bin/olm.kubeconfig}
export KUBECONFIG
REGISTRY_NAME=lsn-olm-registry
REGISTRY_PORT=5002
REGISTRY=localhost:${REGISTRY_PORT}
OLM_VERSION=v0.46.0
OLM_CRDS_SHA256=2ecd51a33dfa00a5abcae7bf47bcc4eea6c6d6b4212bb36d6b887aa6ef6d63c5
OLM_SHA256=3a6cd5caea67bedc11464ad443fa0826d3777d7f1b4f2dfa00766a739f2ab44c
NAMESPACE=lasuite-operator
QUAY_BUNDLE=quay.io/startx_lsn/lsn-operator-bundle
RUN=${GITHUB_RUN_NUMBER:-0}

log() { printf '\n== %s\n' "$*"; }

cleanup() {
  if [ "${KEEP:-}" = 1 ]; then
    echo "KEEP=1: cluster ${CLUSTER} and registry ${REGISTRY_NAME} kept"
    return
  fi
  "$KIND" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# The newest published bundle of the catalog template, and a version just above it. A line of the
# template is a digest with its version as a trailing comment, or, for the release being prepared,
# a tag.
previous=""
previous_ref=""
while read -r ref comment_version; do
  version_tag="$comment_version"
  case "$ref" in *@*) ;; *) version_tag="${ref##*:}" ;; esac
  if skopeo inspect --raw "docker://${ref}" >/dev/null 2>&1; then
    previous=${version_tag#v}
    previous_ref=$ref
    break
  fi
done < <(sed -n -E "s|^[[:space:]]*- Image: (${QUAY_BUNDLE}[^[:space:]]*)([[:space:]]+# (v[^[:space:]]+))?.*|\\1 \\3|p" catalog/semver-template.yaml | tac)
[ -n "$previous" ] || { echo "no published bundle of catalog/semver-template.yaml on Quay"; exit 1; }
case "$previous" in
  *-*) version="${previous}.ci.${RUN}" ;;
  *) IFS=. read -r major minor patch <<<"$previous"; version="${major}.${minor}.$((patch + 1))-ci.${RUN}" ;;
esac
log "upgrade from v${previous} to v${version}"

log "local registry and kind cluster"
docker rm -f "$REGISTRY_NAME" >/dev/null 2>&1 || true
docker run -d --name "$REGISTRY_NAME" -p "127.0.0.1:${REGISTRY_PORT}:5000" "$(yq -r .registry.image "$KIND_VERSIONS_FILE")" >/dev/null
"$KIND" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
"$KIND" create cluster --name "$CLUSTER" --image "$(yq -r .cluster.nodeImage "$KIND_VERSIONS_FILE")" \
  --kubeconfig "$KUBECONFIG" --wait 120s --config - <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
- |-
  [plugins."io.containerd.grpc.v1.cri".registry]
    config_path = "/etc/containerd/certs.d"
EOF
docker network connect kind "$REGISTRY_NAME" 2>/dev/null || true
for node in $("$KIND" get nodes --name "$CLUSTER"); do
  docker exec "$node" mkdir -p "/etc/containerd/certs.d/${REGISTRY}"
  printf '[host."http://%s:5000"]\n' "$REGISTRY_NAME" | docker exec -i "$node" cp /dev/stdin "/etc/containerd/certs.d/${REGISTRY}/hosts.toml"
done

log "images and catalog"
skopeo copy --all --dest-tls-verify=false "docker://${previous_ref}" \
  "docker://${REGISTRY}/lsn-operator-bundle:v${previous}"
make docker-build IMG="${REGISTRY}/lsn-operator:ci"
docker push "${REGISTRY}/lsn-operator:ci"
make bundle VERSION="$version" IMG="${REGISTRY}/lsn-operator:ci"
make bundle-build BUNDLE_IMG="${REGISTRY}/lsn-operator-bundle:ci"
docker push "${REGISTRY}/lsn-operator-bundle:ci"
mkdir -p dist
printf 'Schema: olm.semver\nGenerateMajorChannels: true\nGenerateMinorChannels: false\nCandidate:\n  Bundles:\n  - Image: %s\n  - Image: %s\n' \
  "${REGISTRY}/lsn-operator-bundle:v${previous}" "${REGISTRY}/lsn-operator-bundle:ci" >dist/olm-upgrade.yaml
make catalog-build CATALOG_TEMPLATE=dist/olm-upgrade.yaml OPM_RENDER_FLAGS=--use-http \
  CATALOG_IMG="${REGISTRY}/lsn-operator-catalog:ci"
docker push "${REGISTRY}/lsn-operator-catalog:ci"

log "OLM ${OLM_VERSION}"
olm_dir=$(mktemp -d)
for f in crds.yaml olm.yaml; do
  curl -sSfL -o "${olm_dir}/${f}" "https://github.com/operator-framework/operator-lifecycle-manager/releases/download/${OLM_VERSION}/${f}"
done
printf '%s  %s\n%s  %s\n' "$OLM_CRDS_SHA256" "${olm_dir}/crds.yaml" "$OLM_SHA256" "${olm_dir}/olm.yaml" | sha256sum -c -
kubectl create -f "${olm_dir}/crds.yaml"
kubectl wait --for=condition=Established --timeout=60s -f "${olm_dir}/crds.yaml"
kubectl create -f "${olm_dir}/olm.yaml"
kubectl -n olm delete catalogsource operatorhubio-catalog --ignore-not-found
kubectl -n olm rollout status deployment/olm-operator --timeout=180s
kubectl -n olm rollout status deployment/catalog-operator --timeout=180s

log "Subscription at v${previous}"
kubectl apply -f - <<EOF
apiVersion: operators.coreos.com/v1alpha1
kind: CatalogSource
metadata: {name: lsn-operator, namespace: olm}
spec:
  sourceType: grpc
  image: ${REGISTRY}/lsn-operator-catalog:ci
  displayName: lsn-operator CI
---
apiVersion: v1
kind: Namespace
metadata: {name: ${NAMESPACE}}
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata: {name: ${NAMESPACE}, namespace: ${NAMESPACE}}
spec: {}
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata: {name: lsn-operator, namespace: ${NAMESPACE}}
spec:
  name: lsn-operator
  channel: candidate-v0
  source: lsn-operator
  sourceNamespace: olm
  startingCSV: lsn-operator.v${previous}
  installPlanApproval: Manual
EOF

# approve waits for the InstallPlan of a CSV, approves it, and waits for the CSV.
approve() {
  local csv=$1 plan=""
  for _ in $(seq 1 60); do
    plan=$(kubectl -n "$NAMESPACE" get installplan -o \
      jsonpath="{range .items[?(@.spec.clusterServiceVersionNames[0]==\"${csv}\")]}{.metadata.name}{end}" 2>/dev/null)
    [ -n "$plan" ] && break
    sleep 5
  done
  [ -n "$plan" ] || { echo "no InstallPlan for ${csv}"; kubectl -n "$NAMESPACE" get subscription,installplan -o yaml; exit 1; }
  kubectl -n "$NAMESPACE" patch installplan "$plan" --type=merge -p '{"spec":{"approved":true}}'
  for _ in $(seq 1 60); do
    [ "$(kubectl -n "$NAMESPACE" get csv "$csv" -o jsonpath='{.status.phase}' 2>/dev/null)" = Succeeded ] && {
      echo "${csv} Succeeded (InstallPlan ${plan})"
      return
    }
    sleep 5
  done
  echo "${csv} did not succeed"
  kubectl -n "$NAMESPACE" get csv,installplan,pods -o wide
  kubectl -n "$NAMESPACE" get csv "$csv" -o yaml || true
  exit 1
}

approve "lsn-operator.v${previous}"
log "upgrade to v${version}"
approve "lsn-operator.v${version}"
for _ in $(seq 1 30); do
  kubectl -n "$NAMESPACE" get csv "lsn-operator.v${previous}" >/dev/null 2>&1 || break
  sleep 5
done
if kubectl -n "$NAMESPACE" get csv "lsn-operator.v${previous}" >/dev/null 2>&1; then
  echo "the CSV lsn-operator.v${previous} is still there after the upgrade"
  exit 1
fi
image=$(kubectl -n "$NAMESPACE" get deployment lsn-operator-controller-manager \
  -o jsonpath='{.spec.template.spec.containers[0].image}')
[ "$image" = "${REGISTRY}/lsn-operator:ci" ] || { echo "operator image ${image}"; exit 1; }
kubectl -n "$NAMESPACE" rollout status deployment/lsn-operator-controller-manager --timeout=180s
kubectl wait --for=condition=Established --timeout=60s crd/suites.lasuite.startx.fr crd/suiteplatforms.lasuite.startx.fr
log "OLM installed v${previous} and upgraded it to v${version}"
