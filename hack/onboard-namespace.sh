#!/usr/bin/env bash
# Enrols namespaces for the operator (ADR-0028). The operator writes only in a namespace that the cluster admin has
# enrolled: a Suite namespace carries the label lasuite.startx.fr/tenant-of=<platform>, and every namespace it writes in
# (a Suite namespace, a platform namespace) holds the RoleBinding lsn-operator-tenant that binds the ClusterRole of the
# same name to the ServiceAccount of the operator. Run it as a cluster admin: nobody else may do either.
#
# Usage:
#   hack/onboard-namespace.sh --operator-namespace <ns> [options] --platform <platform> <namespace>...
#                                                    namespaces of Suites of that platform
#   hack/onboard-namespace.sh --operator-namespace <ns> [options] --platform-namespace <namespace>...
#                                                    namespaces of SuitePlatforms
#   hack/onboard-namespace.sh --operator-namespace <ns> [options] --bind-only <namespace>...
#                                                    namespaces where the operator writes with no platform (apps
#                                                    without a Suite, the namespace of a referenced CloudNativePG cluster)
#   hack/onboard-namespace.sh --operator-namespace <ns> [options] --all
#                                                    everything the cluster already uses, the namespaces of the Suites,
#                                                    of the platforms, of the referenced CloudNativePG clusters and of the
#                                                    apps without a Suite (check the pairs first)
#
# Options: --apply (otherwise the manifests are printed), --service-account <name> (default
# lsn-operator-controller-manager), --reassign (change the platform of a namespace that is already enrolled for another).
#
# --operator-namespace is required and is never guessed: the RoleBinding gives the tenant role to the ServiceAccount of
# that namespace, in every namespace enrolled, and a Deployment of the same name in another namespace would be taken for
# the operator. The subject is printed first: check it is the operator.
#
# Without --apply it prints the manifests, for review and for a GitOps repository (apply them server-side, so as to keep
# the labels that other tools set). With --apply it creates a missing namespace, adds the label of enrolment alone
# (kubectl label), and applies the RoleBinding server-side: no label of an existing namespace is removed.
# --all reads the platform of each namespace from the Suites that the teams wrote: it prints them as comments, refuses a
# namespace whose Suites name two platforms, and the pairs must be checked before --apply.
#
# It never binds a role to a person: the delegation roles of the La Suite admins (lsn-operator-suite-admin,
# lsn-operator-<app>-admin, lsn-operator-viewer) are bound by RoleBinding in the namespaces of the Suites by whoever
# manages that team, and never in a platform namespace, which holds the admin credentials of the external components
# (ADR-0024).
set -euo pipefail

label="lasuite.startx.fr/tenant-of"
apply=0 all=0 reassign=0 mode=tenant platform="" operator_ns="" service_account="lsn-operator-controller-manager"
namespaces=()
usage() { sed -n '2,36p' "$0"; }
die() { echo "onboard-namespace: $*" >&2; exit "${2:-1}"; }

while (($#)); do
  case "$1" in
    --apply) apply=1 ;;
    --all) all=1 ;;
    --reassign) reassign=1 ;;
    --platform) platform="${2:?--platform needs a SuitePlatform name}"; shift ;;
    --platform-namespace) mode=platform ;;
    --bind-only) mode=bind ;;
    --operator-namespace) operator_ns="${2:?--operator-namespace needs a namespace}"; shift ;;
    --service-account) service_account="${2:?--service-account needs a name}"; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) die "unknown option $1" 2 ;;
    *) namespaces+=("$1") ;;
  esac
  shift
done

[[ -n "$operator_ns" ]] || die "--operator-namespace is required: it names where the operator runs, and is never guessed (a Deployment of the same name elsewhere would be taken for it)" 2

system() { [[ "$1" == default || "$1" == openshift || "$1" == kube-* || "$1" == openshift-* || "$1" == "$operator_ns" ]]; }

# nslabel <namespace> <escaped label>: the value of a label of a namespace. Empty when the namespace does not exist; any other
# error of kubectl stops the script, since an empty answer would pass for "not enrolled".
nslabel() {
  local out err status=0
  err="$(mktemp)"
  out="$(kubectl get namespace "$1" -o "jsonpath={.metadata.labels.$2}" 2>"$err")" || status=$?
  if ((status == 0)); then
    printf '%s' "$out"
  elif ! grep -q NotFound "$err"; then
    local reason
    reason="$(cat "$err")"
    rm -f "$err"
    die "cannot read the namespace $1: $reason"
  fi
  rm -f "$err"
}
# enrolled <namespace>: the platform a namespace is enrolled for, empty when it is not.
enrolled() { nslabel "$1" 'lasuite\.startx\.fr/tenant-of'; }
# platformof <namespace>: the SuitePlatform whose namespace it is, empty when it is not one.
platformof() { nslabel "$1" 'lasuite\.startx\.fr/platform'; }

# hascrd <plural>: the name of the CRD of an app kind, empty when the cluster has none: it comes with a later bundle, and
# the namespaces are enrolled before the operator moves (a v0.10 cluster has no grists). Only a NotFound of the CRD, an
# answer of the server, means "none": the error of kubectl get on a kind it cannot map is also what a failed discovery
# gives, so it is never taken for an absent kind. Any other error stops the script.
hascrd() {
  local out err status=0
  err="$(mktemp)"
  out="$(kubectl get customresourcedefinition "$1.lasuite.startx.fr" -o name 2>"$err")" || status=$?
  if ((status == 0)); then
    printf '%s' "$out"
  elif ! grep -q NotFound "$err"; then
    local reason
    reason="$(cat "$err")"
    rm -f "$err"
    die "cannot read the CRD $1.lasuite.startx.fr: $reason"
  fi
  rm -f "$err"
}

# plan: lines "<namespace> <platform> <kind>": kind tenant (a namespace of Suites, the platform it is enrolled for),
# platform (the namespace of a SuitePlatform) or bind (a namespace where the operator writes, with no platform: the apps
# without a Suite, the namespace of a referenced CloudNativePG cluster).
plan=()
comments=()
declare -A planned=()
add() {
  local ns="$1" plat="$2" kind="$3"
  system "$ns" && die "$ns belongs to the cluster or is the namespace of the operator: the operator never writes there"
  [[ -z "${planned[$ns]:-}" ]] || return 0
  case "$kind" in
    tenant)
      local have owner
      owner="$(platformof "$ns")"
      [[ -z "$owner" ]] || die "$ns is the namespace of the SuitePlatform $owner: a Suite never runs there"
      have="$(enrolled "$ns")"
      if [[ -n "$have" && "$have" != "$plat" && $reassign -eq 0 ]]; then
        die "$ns is already enrolled for the platform $have, not $plat: give --reassign if that is meant"
      fi ;;
    platform)
      local tenant
      tenant="$(enrolled "$ns")"
      [[ -z "$tenant" ]] || die "$ns is enrolled for the platform $tenant: it holds Suites, and is not a platform namespace" ;;
  esac
  planned[$ns]=1
  plan+=("$ns $plat $kind")
}

if ((all)); then
  # Each query is read into a variable first, so that a failure of kubectl stops the script (set -e does not see the
  # command of a process substitution).
  # The namespace of each Suite, for the platform that its Suites name.
  suites="$(kubectl get suites.lasuite.startx.fr --all-namespaces \
    -o jsonpath='{range .items[*]}{.metadata.namespace} {.spec.platformRef.name} {.metadata.name}{"\n"}{end}' | sort)"
  declare -A seen=()
  while read -r ns plat name; do
    [[ -n "$ns" ]] || continue
    comments+=("# namespace $ns: Suite $name names the platform $plat")
    if [[ -n "${seen[$ns]:-}" && "${seen[$ns]}" != "$plat" ]]; then
      die "the Suites of $ns name two platforms (${seen[$ns]} and $plat): decide which one it belongs to and enrol it by hand"
    fi
    seen[$ns]="$plat"
  done <<<"$suites"
  for ns in "${!seen[@]}"; do add "$ns" "${seen[$ns]}" tenant; done
  # The namespace of each platform, and of the CloudNativePG cluster that a platform references.
  platform_namespaces="$(kubectl get suiteplatforms.lasuite.startx.fr -o jsonpath='{range .items[*]}{.spec.namespace}{"\n"}{end}' | sort -u)"
  while read -r ns; do
    [[ -n "$ns" ]] && add "$ns" "-" platform
  done <<<"$platform_namespaces"
  cnpg_namespaces="$(kubectl get suiteplatforms.lasuite.startx.fr \
    -o jsonpath='{range .items[*]}{.spec.identity.keycloak.database.cnpgClusterRef.namespace}{"\n"}{end}' | sort -u)"
  while read -r ns; do
    [[ -n "$ns" ]] && { comments+=("# namespace $ns: holds a CloudNativePG cluster that a SuitePlatform references"); add "$ns" "-" bind; }
  done <<<"$cnpg_namespaces"
  # The namespaces of the apps: the operator writes in every one. Each line is "<namespace> <apiVersions of its owners
  # of kind Suite>". The comments are hints read from the ownerReferences that the teams can write; the plan does not
  # depend on them.
  apps=""
  for kind in docs drives messages filescanners grists; do
    # Statements of their own: a die inside a command substitution leaves only the subshell, the assignment stops here.
    crd="$(hascrd "$kind")"
    if [[ -z "$crd" ]]; then
      comments+=("# the cluster has no CRD $kind.lasuite.startx.fr: no app of that kind is listed")
      continue
    fi
    found="$(kubectl get "$kind.lasuite.startx.fr" --all-namespaces \
      -o jsonpath='{range .items[*]}{.metadata.namespace} {.metadata.ownerReferences[?(@.kind=="Suite")].apiVersion}{"\n"}{end}')"
    apps+="$found"$'\n'
  done
  apps="$(LC_ALL=C sort -u <<<"$apps")"
  declare -A noted=()
  while read -r ns owners; do
    [[ -n "$ns" ]] || continue
    note="holds an app without a Suite"
    read -ra owned_by <<<"$owners"
    for owner in "${owned_by[@]}"; do
      [[ "$owner" != lasuite.startx.fr/* ]] || note="holds an app of a Suite that is not listed (being deleted?)"
    done
    # An app of a Suite that is listed is in the namespace of that Suite, planned already: nothing to say.
    if [[ "$note" == *"not listed"* && -n "${seen[$ns]:-}" ]]; then
      note=""
    fi
    if [[ -n "$note" && -z "${noted[$ns $note]:-}" ]]; then
      noted[$ns $note]=1
      comments+=("# namespace $ns: $note")
    fi
    add "$ns" "-" bind
  done <<<"$apps"
else
  [[ ${#namespaces[@]} -gt 0 ]] || die "give namespaces, or --all" 2
  if [[ "$mode" == tenant && -z "$platform" ]]; then
    die "--platform <name> is required for the namespace of a Suite" 2
  fi
  for ns in "${namespaces[@]}"; do
    if [[ "$mode" == tenant ]]; then add "$ns" "$platform" tenant; else add "$ns" "-" "$mode"; fi
  done
fi

echo "# The tenant role goes to the ServiceAccount $service_account of the namespace $operator_ns: check that it is the operator."
printf '%s\n' "${comments[@]}"

rolebinding() {
  printf -- '---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: lsn-operator-tenant\n  namespace: %s\n' "$1"
  printf 'roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: lsn-operator-tenant\n'
  printf 'subjects:\n- kind: ServiceAccount\n  name: %s\n  namespace: %s\n' "$service_account" "$operator_ns"
}

for entry in "${plan[@]}"; do
  read -r ns plat kind <<<"$entry"
  if ((apply)); then
    kubectl get namespace "$ns" >/dev/null 2>&1 || kubectl create namespace "$ns"
    current=""
    # A statement of its own: a die inside a command substitution that is part of a test only leaves the subshell.
    [[ "$kind" != tenant ]] || current="$(enrolled "$ns")"
    if [[ "$kind" == tenant && "$current" != "$plat" ]]; then
      overwrite=()
      ((reassign)) && overwrite=(--overwrite)
      kubectl label namespace "$ns" "${overwrite[@]}" "$label=$plat"
    fi
    rolebinding "$ns" | kubectl apply --server-side --field-manager=lsn-onboard -f -
  else
    printf -- '---\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: %s\n' "$ns"
    [[ "$kind" != tenant ]] || printf '  labels:\n    %s: %s\n' "$label" "$plat"
    rolebinding "$ns"
  fi
done
