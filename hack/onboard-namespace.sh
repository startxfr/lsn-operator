#!/usr/bin/env bash
# Enrols namespaces for the operator (ADR-0028). The operator writes only in a namespace that the cluster admin has
# enrolled: a Suite namespace carries the label lasuite.startx.fr/tenant-of=<platform>, and every namespace it writes in
# (a Suite namespace, a platform namespace) holds the RoleBinding lsn-operator-tenant that binds the ClusterRole of the
# same name to the ServiceAccount of the operator. Run it as a cluster admin: nobody else may do either.
#
# Usage:
#   hack/onboard-namespace.sh [--apply] --platform <platform> <namespace>...   namespaces of Suites of that platform
#   hack/onboard-namespace.sh [--apply] --platform-namespace <namespace>...    namespaces of SuitePlatforms
#   hack/onboard-namespace.sh [--apply] --all                                  everything the cluster already uses
#
# Without --apply it prints the manifests, for review and for a GitOps repository; with --apply it applies them.
# --operator-namespace and --service-account say where the operator runs (found from its Deployment when not given).
#
# It never binds a role to a person: the delegation roles of the La Suite admins (lsn-operator-suite-admin, lsn-operator-<app>-admin,
# lsn-operator-viewer) are bound by RoleBinding in the namespaces of the Suites by whoever manages that team, and never in a
# platform namespace, which holds the admin credentials of the external components (ADR-0024).
set -euo pipefail

apply=0 all=0 mode=tenant platform="" operator_ns="" service_account="lsn-operator-controller-manager"
namespaces=()
while (($#)); do
  case "$1" in
    --apply) apply=1 ;;
    --all) all=1 ;;
    --platform) platform="${2:?--platform needs a SuitePlatform name}"; shift ;;
    --platform-namespace) mode=platform ;;
    --operator-namespace) operator_ns="${2:?--operator-namespace needs a namespace}"; shift ;;
    --service-account) service_account="${2:?--service-account needs a name}"; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) echo "onboard-namespace: unknown option $1" >&2; exit 2 ;;
    *) namespaces+=("$1") ;;
  esac
  shift
done

if [[ -z "$operator_ns" ]]; then
  operator_ns="$(kubectl get deployments --all-namespaces -o jsonpath='{range .items[?(@.metadata.name=="lsn-operator-controller-manager")]}{.metadata.namespace}{"\n"}{end}' | head -n 1)"
  [[ -n "$operator_ns" ]] || { echo "onboard-namespace: cannot find the operator Deployment: give --operator-namespace" >&2; exit 1; }
fi

system() { [[ "$1" == default || "$1" == openshift || "$1" == kube-* || "$1" == openshift-* ]]; }

# manifest <namespace> [<platform>]: the manifests that enrol a namespace; the label only for a Suite namespace.
manifest() {
  local ns="$1" plat="${2:-}"
  system "$ns" && { echo "onboard-namespace: $ns belongs to the cluster, the operator never writes there" >&2; return 1; }
  printf -- '---\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n' "$ns"
  [[ -z "$plat" ]] || printf '  labels:\n    lasuite.startx.fr/tenant-of: %s\n' "$plat"
  printf -- '---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: lsn-operator-tenant\n  namespace: %s\n' "$ns"
  printf 'roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: lsn-operator-tenant\n'
  printf 'subjects:\n- kind: ServiceAccount\n  name: %s\n  namespace: %s\n' "$service_account" "$operator_ns"
}

out="$(mktemp)"
trap 'rm -f "$out"' EXIT
if ((all)); then
  # The namespace of each Suite, for its platform, and the namespace of each platform.
  while read -r ns plat; do
    [[ -n "$ns" ]] && manifest "$ns" "$plat" >>"$out"
  done < <(kubectl get suites --all-namespaces -o jsonpath='{range .items[*]}{.metadata.namespace} {.spec.platformRef.name}{"\n"}{end}' | sort -u)
  while read -r ns; do
    [[ -n "$ns" ]] && manifest "$ns" >>"$out"
  done < <(kubectl get suiteplatforms -o jsonpath='{range .items[*]}{.spec.namespace}{"\n"}{end}' | sort -u)
else
  [[ ${#namespaces[@]} -gt 0 ]] || { echo "onboard-namespace: give namespaces, or --all" >&2; exit 2; }
  if [[ "$mode" == tenant && -z "$platform" ]]; then
    echo "onboard-namespace: --platform <name> is required for the namespace of a Suite" >&2
    exit 2
  fi
  for ns in "${namespaces[@]}"; do
    if [[ "$mode" == tenant ]]; then manifest "$ns" "$platform" >>"$out"; else manifest "$ns" >>"$out"; fi
  done
fi

if ((apply)); then
  # A namespace that exists keeps its other labels: apply merges the label of enrolment into it.
  kubectl apply -f "$out"
else
  cat "$out"
fi
